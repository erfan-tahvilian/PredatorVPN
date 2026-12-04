// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func h1Fixture(t *testing.T, handler http.HandlerFunc) (string, *x509.CertPool, func(context.Context, string) (net.Conn, error)) {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	address := srv.Listener.Addr().String()
	return address, roots, func(ctx context.Context, target string) (net.Conn, error) {
		if target != address {
			return nil, errors.New("unexpected fixture target")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", address)
	}
}
func TestH1CandidateConnect(t *testing.T) {
	edge, roots, dial := h1Fixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 || r.Method != "CONNECT" || r.Host != "example.invalid:443" || r.Header.Get("Proxy-Authorization") != "Bearer fixture-pass" {
			t.Error("wrong CONNECT request")
			w.WriteHeader(403)
			return
		}
		conn, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		io.WriteString(b, "HTTP/1.1 200 Connection Established\r\n\r\nhello")
		b.Flush()
		data := make([]byte, 4)
		if _, err = io.ReadFull(b, data); err == nil {
			conn.Write(data)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := openH1Connect(ctx, edge, "example.com", "example.invalid:443", "fixture-pass", roots, dial)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Establishment context must not own the lifetime of the returned stream.
	cancel()
	conn.SetDeadline(time.Now().Add(time.Second))
	data := make([]byte, 5)
	if _, err = io.ReadFull(conn, data); err != nil || string(data) != "hello" {
		t.Fatal(string(data), err)
	}
	if _, err = conn.Write([]byte("echo")); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(conn, data[:4]); err != nil || string(data[:4]) != "echo" {
		t.Fatal(string(data[:4]), err)
	}
}
func TestH1CandidateRejectsAuthenticationAndCertificate(t *testing.T) {
	calls := 0
	edge, roots, dial := h1Fixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("X-Quota-Remaining", "0")
		w.WriteHeader(403)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := openH1Connect(ctx, edge, "example.com", "example.invalid:443", "fixture", roots, dial)
	var rejected *h1ConnectError
	if !errors.As(err, &rejected) || rejected.Status != 403 || rejected.Quota.Get("X-Quota-Remaining") != "0" {
		t.Fatal(err)
	}
	if _, err = openH1Connect(ctx, edge, "wrong.invalid", "example.invalid:443", "fixture", roots, dial); err == nil {
		t.Fatal("invalid TLS identity accepted")
	}
	if _, err = openH1Connect(ctx, edge, "example.com", "example.invalid:443", "x\r\ninjected", roots, dial); err == nil {
		t.Fatal("injected token accepted")
	}
	if calls != 1 {
		t.Fatal(calls)
	}
}
func TestH1CandidateCancelsHeaderWait(t *testing.T) {
	started := make(chan struct{})
	done := make(chan struct{})
	edge, roots, dial := h1Fixture(t, func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		defer close(done)
		close(started)
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		io.Copy(io.Discard, conn)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	answer := make(chan error, 1)
	go func() {
		_, err := openH1Connect(ctx, edge, "example.com", "example.invalid:443", "fixture", roots, dial)
		answer <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("no CONNECT")
	}
	cancel()
	select {
	case err := <-answer:
		if err == nil {
			t.Fatal("cancel accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("cancel blocked")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("socket survived cancellation")
	}
}
func TestH1CandidateRejectsOversizeHeaders(t *testing.T) {
	edge, roots, dial := h1Fixture(t, func(w http.ResponseWriter, r *http.Request) {
		conn, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		io.WriteString(b, "HTTP/1.1 200 OK\r\nX-Oversize: "+strings.Repeat("x", 17000)+"\r\n\r\n")
		b.Flush()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if c, err := openH1Connect(ctx, edge, "example.com", "example.invalid:443", "fixture", roots, dial); err == nil {
		c.Close()
		t.Fatal("accepted oversized headers")
	}
}

func TestH1CandidateInternalTunnelNestedTLS(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "nested fixture") }))
	defer origin.Close()
	edge, roots, _ := h1Fixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host != strings.TrimPrefix(origin.URL, "https://") || r.Header.Get("Proxy-Authorization") != "Bearer fixture-pass" {
			w.WriteHeader(403)
			return
		}
		peer, err := net.Dial("tcp", r.Host)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		defer peer.Close()
		conn, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(b, "HTTP/1.1 200 Connection Established\r\n\r\n")
		b.Flush()
		done := make(chan struct{})
		go func() { defer close(done); io.Copy(peer, b); peer.Close() }()
		io.Copy(conn, peer)
		conn.Close()
		<-done
	})
	roots.AddCert(origin.Certificate())
	b := NewBackend(&testHost{}, "{}")
	b.roots = roots
	host, p, _ := net.SplitHostPort(edge)
	port, _ := strconv.Atoi(p)
	s := defaults()
	s["transport"] = "h1"
	if err:=validate(copyObject(s));err!=nil{
		t.Fatal("HTTP/1.1 selection rejected",err)
	}
	tunnel := newTunnel(b, s, object{"host": host, "port": port}, "fixture-pass", context.Background())
	defer tunnel.close()
	raw, err := tunnel.request(context.Background(), origin.URL, nil, "")
	if err != nil || string(raw) != "nested fixture" {
		t.Fatal(string(raw), err)
	}
	if tunnel.up.Load() == 0 || tunnel.down.Load() == 0 {
		t.Fatal("missing counters")
	}
	peer, err := tunnel.open(context.Background(), strings.TrimPrefix(origin.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	tunnel.close()
	if _, err = peer.Write([]byte("fixture")); err == nil {
		t.Fatal("stream survived stop")
	}
}
