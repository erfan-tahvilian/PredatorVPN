// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sync/atomic"
	"time"
)

// This is control-plane recovery, not an HTTP/1.1 VPN data transport.
// Never resend account writes or change the destination, proxy or TLS identity.
func providerReadEligible(address, method string) bool {
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" {
		return false
	}
	switch u.Hostname() {
	case "vpn.mozilla.org":
		return u.Path == "/api/v1/fpn/token" || u.Path == "/api/v1/fpn/status"
	case "firefox.settings.services.mozilla.com":
		return u.Path == "/v1/buckets/main/collections/vpn-serverlist/records"
	}
	return false
}

type serviceRequestTrace struct{ stage atomic.Int32 }

func (s *serviceRequestTrace) advance(next int32) {
	for {
		prev := s.stage.Load()
		if next <= prev || s.stage.CompareAndSwap(prev, next) {
			return
		}
	}
}
func (s *serviceRequestTrace) trace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		DNSStart:          func(httptrace.DNSStartInfo) { s.advance(1) },
		ConnectStart:      func(string, string) { s.advance(2) },
		TLSHandshakeStart: func() { s.advance(3) },
		GotConn:           func(httptrace.GotConnInfo) { s.advance(4) },
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				s.advance(5)
			}
		},
		GotFirstResponseByte: func() { s.advance(6) },
	}
}
func (s *serviceRequestTrace) phase() string {
	switch s.stage.Load() {
	case 1:
		return "DNS resolution"
	case 2:
		return "TCP connection"
	case 3:
		return "TLS handshake"
	case 4:
		return "HTTP request write"
	case 5:
		return "HTTP response headers"
	case 6:
		return "HTTP response body"
	default:
		return "network dial"
	}
}
func providerTransientReadError(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return false
	}
	var verification *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	if errors.As(err, &verification) || errors.As(err, &unknown) || errors.As(err, &invalid) || errors.As(err, &hostname) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var network net.Error
	if errors.As(err, &network) && network.Timeout() {
		return true
	}
	var op *net.OpError
	if errors.As(err, &op) {
		return true
	}
	return false
}

type providerReadError struct {
	phase string
	retry bool
	cause error
}

func (e *providerReadError) Error() string {
	suffix := ""
	if e.retry {
		suffix = " after one HTTP/1.1 retry"
	}
	return fmt.Sprintf("Provider service request failed during %s%s. Check the network and retry.", e.phase, suffix)
}
func (e *providerReadError) Unwrap() error { return e.cause }

func (b *Backend) fetchProviderRead(ctx context.Context, address, method string, body []byte, headers http.Header, firstBudget, retryBudget time.Duration) ([]byte, http.Header, int, error) {
	transport, ok := b.client.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil || !providerReadEligible(address, method) || len(body) != 0 {
		return b.fetchUsing(ctx, b.client, address, method, body, headers)
	}
	attempt := func(parent context.Context, client *http.Client, budget time.Duration) ([]byte, http.Header, int, error, *serviceRequestTrace) {
		trace := &serviceRequestTrace{}
		bounded, cancel := context.WithTimeout(parent, budget)
		defer cancel()
		data, h, status, err := b.fetchUsing(httptrace.WithClientTrace(bounded, trace.trace()), client, address, method, body, headers)
		return data, h, status, err, trace
	}
	data, h, status, err, trace := attempt(ctx, b.client, firstBudget)
	if err == nil {
		return data, h, status, nil
	}
	if ctx.Err() != nil {
		return data, h, status, ctx.Err()
	}
	// A response (even an HTTP error) must not be replayed. Certificate
	// verification failures are never retried or downgraded.
	if status != 0 || trace.stage.Load() >= 6 || !providerTransientReadError(ctx, err) {
		return data, h, status, &providerReadError{phase: trace.phase(), cause: err}
	}
	b.log("warn", "Provider service network failure during "+trace.phase()+"; retrying read-only request over HTTP/1.1.")
	fallback := transport.Clone()
	defer fallback.CloseIdleConnections()
	fallback.ForceAttemptHTTP2 = false
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	fallback.Protocols = protocols
	fallback.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	if fallback.TLSClientConfig != nil {
		fallback.TLSClientConfig = fallback.TLSClientConfig.Clone()
		fallback.TLSClientConfig.NextProtos = []string{"http/1.1"}
	}
	client := *b.client
	client.Transport = fallback
	retryContext := ctx
	if phase := trace.stage.Load(); phase >= 1 && phase <= 3 {
		retryContext = context.WithValue(ctx, providerFreshDNSKey{}, true)
	}
	data, h, status, err, trace = attempt(retryContext, &client, retryBudget)
	if err != nil {
		if ctx.Err() != nil {
			return data, h, status, ctx.Err()
		}
		return data, h, status, &providerReadError{phase: trace.phase(), retry: true, cause: err}
	}
	b.log("info", "Provider service HTTP/1.1 control request completed.")
	return data, h, status, nil
}
