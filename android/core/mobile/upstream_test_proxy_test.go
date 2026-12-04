// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestUpstreamProxyCertificateAndALPN(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("Probe must not send HTTP account requests") }))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	dial := func(ctx context.Context, address string) (net.Conn, error) {
		if address != "fixture-edge.invalid:443" {
			t.Error("unexpected proxy target", address)
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result := checkUpstreamTLS(ctx, "fixture-edge.invalid:443", "example.com", roots, dial)
	if !yes(result, "ok") || str(result, "protocol") != "h2" {
		t.Fatal(result)
	}
	result = checkUpstreamTLS(ctx, "fixture-edge.invalid:443", "wrong.invalid", roots, dial)
	if yes(result, "ok") || str(result, "phase") != "tls" {
		t.Fatal(result)
	}
	result = checkUpstreamTLS(ctx, "fixture-edge.invalid:443", "example.com", roots, func(context.Context, string) (net.Conn, error) { return nil, errors.New("fixture") })
	if yes(result, "ok") || str(result, "phase") != "proxy" {
		t.Fatal(result)
	}
}
