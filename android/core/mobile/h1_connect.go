// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Candidate data transport. Provider support must be verified before exposing
// this protocol in the public settings or automatic selection.
var h1Hostname = regexp.MustCompile("^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")

func h1Authority(value string) (string, error) {
	host, p, err := net.SplitHostPort(value)
	if err != nil || host == "" || (net.ParseIP(host) == nil && !h1Hostname.MatchString(host)) || strings.Trim(p, "0123456789") != "" {
		return "", errors.New("Invalid CONNECT destination")
	}
	if strings.HasPrefix(value, "[") && (net.ParseIP(host) == nil || !strings.Contains(host, ":")) {
		return "", errors.New("Invalid CONNECT destination")
	}
	port, err := strconv.Atoi(p)
	if err != nil || port < 1 || port > 65535 {
		return "", errors.New("Invalid CONNECT destination")
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

type h1ConnectError struct {
	Status int
	Quota  http.Header
}

func (e *h1ConnectError) Error() string {
	return fmt.Sprintf("HTTP/1.1 CONNECT rejected (%d)", e.Status)
}

type h1ReadConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *h1ReadConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func readH1Headers(reader *bufio.Reader) (*http.Response, error) {
	// Cap total response header bytes before invoking the standard HTTP parser.
	var header bytes.Buffer
	for {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return nil, err
		}
		if header.Len()+len(line) > 16384 {
			return nil, errors.New("HTTP/1.1 response headers too large")
		}
		if !bytes.HasSuffix(line, []byte("\r\n")) {
			return nil, errors.New("Invalid HTTP/1.1 response headers")
		}
		header.Write(line)
		if bytes.Equal(line, []byte("\r\n")) {
			break
		}
	}
	return http.ReadResponse(bufio.NewReader(&header), &http.Request{Method: http.MethodConnect})
}

func openH1Connect(ctx context.Context, edge, identity, destination, token string, roots *x509.CertPool, dial func(context.Context, string) (net.Conn, error)) (net.Conn, error) {
	target, err := h1Authority(destination)
	if err != nil {
		return nil, err
	}
	edge, err = h1Authority(edge)
	if err != nil {
		return nil, err
	}
	if net.ParseIP(identity) == nil && !h1Hostname.MatchString(identity) {
		return nil, errors.New("Invalid edge identity")
	}
	if len(token) == 0 || len(token) > 8192 {
		return nil, errors.New("Invalid proxy pass")
	}
	for _, c := range []byte(token) {
		if c < 0x21 || c > 0x7e {
			return nil, errors.New("Invalid proxy pass")
		}
	}
	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	raw, err := dial(bounded, edge)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, errors.New("Missing proxy socket")
	}
	success := false
	defer func() {
		if !success {
			raw.Close()
		}
	}()
	stop := context.AfterFunc(bounded, func() { raw.Close() })
	defer stop()
	secure := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: identity, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	if err = secure.HandshakeContext(bounded); err != nil {
		return nil, err
	}
	if protocol := secure.ConnectionState().NegotiatedProtocol; protocol != "" && protocol != "http/1.1" {
		return nil, errors.New("Unexpected HTTP/1.1 ALPN")
	}
	if _, err = io.WriteString(secure, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\nProxy-Authorization: Bearer "+token+"\r\n\r\n"); err != nil {
		return nil, err
	}
	reader := bufio.NewReaderSize(secure, 16384)
	response, err := readH1Headers(reader)
	if err != nil {
		return nil, err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		quota := http.Header{}
		for _, key := range []string{"X-Quota-Limit", "X-Quota-Remaining", "X-Quota-Reset"} {
			if value := response.Header.Get(key); value != "" {
				quota.Set(key, value)
			}
		}
		return nil, &h1ConnectError{Status: response.StatusCode, Quota: quota}
	}
	// No body framing is used after a successful CONNECT response. Buffered
	// bytes already belong to the destination and must not be discarded.
	if !stop() || bounded.Err() != nil {
		return nil, context.Canceled
	}
	success = true
	return &h1ReadConn{Conn: secure, reader: reader}, nil
}

type countedH1Conn struct {
	net.Conn
	t    *proxyTunnel
	once sync.Once
}

func (c *countedH1Conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.t.down.Add(int64(n))
	return n, err
}
func (c *countedH1Conn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.t.up.Add(int64(n))
	return n, err
}
func (c *countedH1Conn) Close() error {
	var err error
	c.once.Do(func() { err = c.Conn.Close(); c.t.untrack(c) })
	return err
}
func (t *proxyTunnel) openH1(ctx context.Context, address string) (net.Conn, error) {
	child, cancel := context.WithCancel(t.ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	t.mu.Lock()
	token, id, closed := t.token, t.accountID, t.closed
	t.mu.Unlock()
	if closed {
		return nil, context.Canceled
	}
	host := str(t.server, "host")
	edge := str(t.settings, "edge")
	if edge == "" {
		edge = host
	}
	conn, err := openH1Connect(child, net.JoinHostPort(edge, strconv.Itoa(int(num(t.server, "port")))), host, address, token, t.b.roots, t.raw)
	if err != nil {
		var rejected *h1ConnectError
		if !isHealthProbe(ctx) && errors.As(err, &rejected) && (rejected.Status == 401 || rejected.Status == 403 || rejected.Status == 429) {
			go t.b.rejectedAccount(t, rejected.Status, rejected.Quota.Clone(), id)
		}
		return nil, err
	}
	if ctx.Err() != nil || t.ctx.Err() != nil {
		conn.Close()
		return nil, context.Canceled
	}
	stream := &countedH1Conn{Conn: conn, t: t}
	if !t.track(stream) {
		return nil, context.Canceled
	}
	return stream, nil
}
