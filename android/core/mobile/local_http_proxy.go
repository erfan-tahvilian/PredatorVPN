// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// All outbound connections must be supplied by the already authenticated tunnel.
type localProxyDial func(context.Context, string) (net.Conn, error)

var localProxyHost = regexp.MustCompile("^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")

func localProxyTarget(authority string) (string, error) {
	if len(authority) > 320 || strings.ContainsAny(authority, "/\\?#@ \t\r\n") {
		return "", errors.New("Invalid CONNECT target")
	}
	host, p, err := net.SplitHostPort(authority)
	if strings.HasPrefix(authority, "[") && (net.ParseIP(host) == nil || !strings.Contains(host, ":")) {
		return "", errors.New("Invalid CONNECT target")
	}
	if err != nil || host == "" || (net.ParseIP(host) == nil && !localProxyHost.MatchString(host)) {
		return "", errors.New("Invalid CONNECT target")
	}
	if p == "" || strings.Trim(p, "0123456789") != "" {
		return "", errors.New("Invalid CONNECT port")
	}
	port, err := strconv.Atoi(p)
	if err != nil || port < 1 || port > 65535 {
		return "", errors.New("Invalid CONNECT port")
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}
func localProxyHeaders(headers http.Header) http.Header {
	out := headers.Clone()
	for _, value := range out.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			out.Del(strings.TrimSpace(token))
		}
	}
	for _, key := range []string{"Connection", "Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate", "Keep-Alive", "Upgrade", "TE", "Trailer", "Transfer-Encoding"} {
		out.Del(key)
	}
	return out
}

type localHTTPProxy struct {
	ctx       context.Context
	cancel    context.CancelFunc
	dial      localProxyDial
	listener  net.Listener
	server    *http.Server
	transport *http.Transport
	slots     chan struct{}
	mu        sync.Mutex
	closed    bool
	clients   map[net.Conn]struct{}
}

func startLocalHTTPProxy(parent context.Context, port int, dial localProxyDial) (*localHTTPProxy, error) {
	if port < 0 || port > 65535 || dial == nil {
		return nil, errors.New("Invalid HTTP proxy configuration")
	}
	if parent.Err() != nil {
		return nil, parent.Err()
	}
	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, errors.New("Local HTTP proxy could not start. Check whether its port is already in use")
	}
	ctx, cancel := context.WithCancel(parent)
	p := &localHTTPProxy{ctx: ctx, cancel: cancel, dial: dial, listener: listener, slots: make(chan struct{}, 64), clients: map[net.Conn]struct{}{}}
	p.transport = &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			return nil, errors.New("Invalid proxy network")
		}
		return p.dial(ctx, address)
	}, DisableKeepAlives: true, DisableCompression: true, ResponseHeaderTimeout: 30 * time.Second, MaxResponseHeaderBytes: 65536, MaxConnsPerHost: 16}
	p.server = &http.Server{Handler: p, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 16384, BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() { _ = p.server.Serve(listener); _ = p.Close() }()
	go func() { <-ctx.Done(); _ = p.Close() }()
	return p, nil
}
func (p *localHTTPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p.ctx.Err() != nil {
		http.Error(w, "VPN proxy stopped", http.StatusServiceUnavailable)
		return
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		http.Error(w, "VPN proxy busy", http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodConnect {
		p.connect(w, r)
		return
	}
	if r.Header.Get("Upgrade") != "" || r.URL == nil || r.URL.Scheme != "http" || r.URL.User != nil || r.URL.Fragment != "" || r.URL.Host == "" {
		http.Error(w, "Use an absolute HTTP URL or CONNECT", http.StatusBadRequest)
		return
	}
	host := r.URL.Hostname()
	port := r.URL.Port()
	if port == "" {
		port = "80"
	}
	if _, err := localProxyTarget(net.JoinHostPort(host, port)); err != nil {
		http.Error(w, "Invalid proxy destination", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	request := r.Clone(ctx)
	request.RequestURI = ""
	request.Header = localProxyHeaders(r.Header)
	request.Host = r.URL.Host
	request.URL = &url.URL{Scheme: "http", Host: r.URL.Host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery, ForceQuery: r.URL.ForceQuery}
	response, err := p.transport.RoundTrip(request)
	if err != nil {
		http.Error(w, "VPN proxy connection failed", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	for key, values := range localProxyHeaders(response.Header) {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	_, _ = io.Copy(w, response.Body)
}
func (p *localHTTPProxy) connect(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		http.Error(w, "Invalid CONNECT body", http.StatusBadRequest)
		return
	}
	address, err := localProxyTarget(r.RequestURI)
	if err != nil {
		http.Error(w, "Invalid CONNECT target", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	peer, err := p.dial(ctx, address)
	cancel()
	if err != nil {
		http.Error(w, "VPN proxy connection failed", http.StatusBadGateway)
		return
	}
	defer peer.Close()
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "CONNECT unavailable", http.StatusBadGateway)
		return
	}
	client, buffer, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.clients[client] = struct{}{}
	p.mu.Unlock()
	defer func() { p.mu.Lock(); delete(p.clients, client); p.mu.Unlock() }()
	stop := context.AfterFunc(p.ctx, func() { client.Close(); peer.Close() })
	defer stop()
	if _, err = fmt.Fprint(buffer, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err = buffer.Flush(); err != nil {
		return
	}
	done := make(chan struct{})
	go func() { defer close(done); _, _ = io.Copy(peer, buffer); peer.Close(); client.Close() }()
	_, _ = io.Copy(client, peer)
	client.Close()
	peer.Close()
	<-done
}
func (p *localHTTPProxy) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	clients := make([]net.Conn, 0, len(p.clients))
	for c := range p.clients {
		clients = append(clients, c)
	}
	p.clients = map[net.Conn]struct{}{}
	p.mu.Unlock()
	p.cancel()
	_ = p.listener.Close()
	_ = p.server.Close()
	p.transport.CloseIdleConnections()
	for _, c := range clients {
		_ = c.Close()
	}
	return nil
}
