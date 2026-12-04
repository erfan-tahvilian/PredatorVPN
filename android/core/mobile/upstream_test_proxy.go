// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strconv"
	"time"
)

func checkUpstreamTLS(ctx context.Context, address, identity string, roots *x509.CertPool, dial localProxyDial) object {
	started := time.Now()
	phase := "proxy"
	raw, err := dial(ctx, address)
	if err == nil && raw == nil {
		err = errors.New("No proxy socket")
	}
	if err != nil {
		if raw != nil {
			raw.Close()
		}
		reason := "proxy-unreachable-or-rejected"
		if ctx.Err() != nil {
			reason = "timeout"
		}
		return object{"ok": false, "phase": phase, "reason": reason}
	}
	defer raw.Close()
	phase = "tls"
	secure := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: identity, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2"}})
	defer secure.Close()
	if err = secure.HandshakeContext(ctx); err == nil && secure.ConnectionState().NegotiatedProtocol == "h2" {
		return object{"ok": true, "phase": phase, "ms": time.Since(started).Milliseconds(), "protocol": "h2"}
	}
	reason := "tls-or-alpn-failed"
	if ctx.Err() != nil {
		reason = "timeout"
	}
	return object{"ok": false, "phase": phase, "reason": reason}
}
func (b *Backend) testUpstreamProxy() (object, error) {
	b.mu.Lock()
	if b.connection != "disconnected" || b.busy || b.pingCancel != nil {
		b.mu.Unlock()
		return nil, errors.New("Disconnect and wait for other operations before testing the proxy")
	}
	settings := copyObject(b.settings)
	servers := append([]object{}, b.servers...)
	latencies := copyObject(b.latencies)
	if !yes(obj(settings, "upstream"), "enabled") {
		b.mu.Unlock()
		return nil, errors.New("Enable and save the upstream proxy first")
	}
	candidates := orderedLocationCandidates(servers, settings, latencies, millis())
	if len(candidates) == 0 {
		b.mu.Unlock()
		return nil, errors.New("Refresh the location catalog before testing the upstream proxy")
	}
	b.busy = true
	b.mu.Unlock()
	b.emit()
	defer func() { b.mu.Lock(); b.busy = false; b.mu.Unlock(); b.emit() }()
	candidate := candidates[0]
	host := str(candidate, "host")
	edge := str(settings, "edge")
	if edge == "" {
		edge = host
	}
	// Use only the protected existing proxy dialer, no pass or account authentication.
	t := &proxyTunnel{b: b, settings: settings}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return checkUpstreamTLS(ctx, net.JoinHostPort(edge, strconv.Itoa(int(num(candidate, "port")))), host, b.roots, t.raw), nil
}
