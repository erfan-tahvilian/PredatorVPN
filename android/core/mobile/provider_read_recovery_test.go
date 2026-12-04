// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProviderReadRecoveryOnlyAllowedReadMethods(t *testing.T) {
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "DELETE"} {
		if providerReadEligible("https://vpn.mozilla.org/api/v1/fpn/token", method) != (method == "GET" || method == "HEAD") {
			t.Fatal(method)
		}
	}
	for _, address := range []string{"https://vpn.mozilla.org/api/v1/fpn/activate", "https://vpn.mozilla.org.evil.test/api/v1/fpn/token", "http://vpn.mozilla.org/api/v1/fpn/token", "https://vpn.mozilla.org:8443/api/v1/fpn/token", "https://vpn.mozilla.org/api/v1/fpn/token?secret=fixture", "https://api.accounts.firefox.com/v1/oauth/token", "https://vpn.mozilla.org//api/v1/fpn/token"} {
		if providerReadEligible(address, "GET") {
			t.Fatal(address)
		}
	}
}
func providerFixture(t *testing.T, handler http.Handler, identity string) (*Backend, *httptest.Server) {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	tr := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "vpn.mozilla.org:443" {
			return nil, errors.New("Unexpected test destination")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: identity, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true}
	t.Cleanup(tr.CloseIdleConnections)
	b := NewBackend(&testHost{}, "{}")
	b.client = &http.Client{Transport: tr, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return b, server
}
func TestProviderReadRecoveryUsesHTTP1AfterHeaderTimeout(t *testing.T) {
	var mu sync.Mutex
	var requests []string
	b, _ := providerFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Proto)
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer fixture" || r.URL.Path != "/api/v1/fpn/token" {
			t.Error("Request identity changed")
		}
		if r.ProtoMajor == 2 {
			<-r.Context().Done()
			return
		}
		w.Write([]byte("{\"token\":\"fixture\"}"))
	}), "example.com")
	headers := http.Header{"Authorization": []string{"Bearer fixture"}}
	raw, _, status, err := b.fetchProviderRead(context.Background(), "https://vpn.mozilla.org/api/v1/fpn/token", "GET", nil, headers, 250*time.Millisecond, time.Second)
	if err != nil || status != 200 || !strings.Contains(string(raw), "fixture") {
		t.Fatal(status, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(requests, ",") != "HTTP/2.0,HTTP/1.1" {
		t.Fatal(requests)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.logs) < 2 || !strings.Contains(str(b.logs[len(b.logs)-2], "message"), "HTTP response headers") {
		t.Fatal("Missing stage diagnosis")
	}
	for _, entry := range b.logs {
		if strings.Contains(str(entry, "message"), "Bearer fixture") {
			t.Fatal("Credential leaked")
		}
	}
}
func TestProviderReadRecoveryDoesNotRetryHTTPResponseOrWrites(t *testing.T) {
	var count atomic.Int32
	b, _ := providerFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { count.Add(1); w.WriteHeader(403); w.Write([]byte("{}")) }), "example.com")
	b.mu.Lock()
	initialLogs := len(b.logs)
	b.mu.Unlock()
	for _, method := range []string{"GET", "POST"} {
		_, _, status, err := b.fetchProviderRead(context.Background(), "https://vpn.mozilla.org/api/v1/fpn/token", method, nil, nil, time.Second, time.Second)
		if err != nil || status != 403 {
			t.Fatal(method, status, err)
		}
	}
	if count.Load() != 2 {
		t.Fatal(count.Load())
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.logs) != initialLogs {
		t.Fatal("Unexpected retry")
	}
}
func TestProviderReadRecoveryRejectsInvalidCertificateAndCancellation(t *testing.T) {
	var count atomic.Int32
	b, _ := providerFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { count.Add(1); w.Write([]byte("{}")) }), "wrong.invalid")
	b.mu.Lock()
	initialLogs := len(b.logs)
	b.mu.Unlock()
	_, _, _, err := b.fetchProviderRead(context.Background(), "https://vpn.mozilla.org/api/v1/fpn/token", "GET", nil, nil, time.Second, time.Second)
	var e *providerReadError
	if !errors.As(err, &e) || e.retry || e.phase != "TLS handshake" {
		t.Fatal(err)
	}
	if count.Load() != 0 {
		t.Fatal("Invalid certificate was accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, _, err = b.fetchProviderRead(ctx, "https://vpn.mozilla.org/api/v1/fpn/token", "GET", nil, nil, time.Second, time.Second)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.logs) != initialLogs {
		t.Fatal("Unexpected retry")
	}
}

func TestProviderTraceDoesNotConfuseWriteFailureWithResponseWait(t *testing.T) {
	trace := &serviceRequestTrace{}
	callbacks := trace.trace()
	callbacks.GotConn(httptrace.GotConnInfo{})
	callbacks.WroteRequest(httptrace.WroteRequestInfo{Err: io.ErrUnexpectedEOF})
	if trace.phase() != "HTTP request write" {
		t.Fatal(trace.phase())
	}
	callbacks.WroteRequest(httptrace.WroteRequestInfo{})
	if trace.phase() != "HTTP response headers" {
		t.Fatal(trace.phase())
	}
	callbacks.GotFirstResponseByte()
	if trace.phase() != "HTTP response body" {
		t.Fatal(trace.phase())
	}
}
func TestProviderReadRecoveryFreshDNSOnlyBeforeHTTP(t *testing.T) {
	var requests atomic.Int32
	b, server := providerFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.ProtoMajor != 1 || r.Header.Get("Authorization") != "Bearer fixture" || r.URL.Path != "/api/v1/fpn/token" {
			t.Error("Unexpected retry request")
		}
		w.Write([]byte("{}"))
	}), "example.com")
	tr := b.client.Transport.(*http.Transport)
	var dials atomic.Int32
	var fresh atomic.Bool
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "vpn.mozilla.org:443" {
			return nil, errors.New("Unexpected test host")
		}
		n := dials.Add(1)
		if n == 1 {
			if ctx.Value(providerFreshDNSKey{}) == true {
				t.Error("Fresh DNS used on initial attempt")
			}
			a, p := net.Pipe()
			go func() { defer p.Close(); _, _ = io.Copy(io.Discard, p) }()
			return a, nil
		}
		fresh.Store(ctx.Value(providerFreshDNSKey{}) == true)
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	_, _, status, err := b.fetchProviderRead(context.Background(), "https://vpn.mozilla.org/api/v1/fpn/token", "GET", nil, http.Header{"Authorization": []string{"Bearer fixture"}}, 300*time.Millisecond, 2*time.Second)
	if err != nil || status != 200 || dials.Load() != 2 || !fresh.Load() || requests.Load() != 1 {
		t.Fatal(status, err, dials.Load(), fresh.Load(), requests.Load())
	}
}
