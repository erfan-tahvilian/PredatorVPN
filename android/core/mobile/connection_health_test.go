// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestMobileHealthPolicyBoundedBackoffAndRecovery(t *testing.T) {
	p := mobileHealthPolicy{}
	for i := 1; i <= 9; i++ {
		state, delay, retire := p.observe(errors.New("fixture outage"))
		expected := time.Duration(i) * 5 * time.Second
		if expected > 30*time.Second {
			expected = 30 * time.Second
		}
		if state != "degraded" || delay != expected || retire != (i == 2) {
			t.Fatal(i, state, delay, retire)
		}
	}
	state, delay, retire := p.observe(nil)
	if state != "verified" || delay != 30*time.Second || retire || p.failures != 0 || p.retired {
		t.Fatal("did not recover")
	}
	for _, err := range []error{&edgeConnectError{403}, &h1ConnectError{Status: 429}} {
		for i := 0; i < 3; i++ {
			_, _, retire = p.observe(err)
			if retire {
				t.Fatal("account rejection retired transport")
			}
		}
	}
}
func TestMobileHealthKeepsRoutesAndIgnoresStaleTunnel(t *testing.T) {
	b := NewBackend(&testHost{}, "{}")
	tunnel := newTunnel(b, defaults(), object{}, "fixture", context.Background())
	defer tunnel.close()
	other := newTunnel(b, defaults(), object{}, "fixture", context.Background())
	defer other.close()
	b.tunnel = tunnel
	b.connection = "connected"
	b.health = object{"state": "verified", "checkedAt": int64(100)}
	if !b.publishHealth(tunnel, "degraded") || b.connection != "connected" || b.tunnel != tunnel || num(b.health, "checkedAt") != 100 {
		t.Fatal("outage removed routes")
	}
	if b.publishHealth(other, "verified") || str(b.health, "state") != "degraded" {
		t.Fatal("stale tunnel changed health")
	}
	if !b.publishHealth(tunnel, "verified") || num(b.health, "checkedAt") <= 100 {
		t.Fatal("recovery not recorded")
	}
	b.Disconnect()
	if b.publishHealth(tunnel, "verified") {
		t.Fatal("disconnected session revived")
	}
}
func TestRenewalRetryBackoffIsBounded(t *testing.T) {
	for i, want := range []time.Duration{time.Minute, 15 * time.Second, 30 * time.Second, time.Minute, time.Minute, time.Minute} {
		if renewalRetryDelay(i) != want {
			t.Fatal(i, renewalRetryDelay(i), want)
		}
	}
}

func TestPhysicalNetworkEventsInvalidateOldProbeAndCoalesce(t *testing.T) {
	b := NewBackend(&testHost{}, "{}")
	tunnel := newTunnel(b, defaults(), object{}, "fixture", context.Background())
	defer tunnel.close()
	b.tunnel = tunnel
	b.connection = "connected"
	b.health = object{"state": "verified", "checkedAt": int64(100)}
	revision := tunnel.networkRevision.Load()
	b.networkChanged(false)
	if str(b.health, "state") != "offline" || tunnel.networkOnline.Load() || b.tunnel != tunnel {
		t.Fatal("offline event changed routes or wrong state")
	}
	if b.publishHealthAt(tunnel, "verified", revision) {
		t.Fatal("old network probe accepted")
	}
	b.networkChanged(true)
	b.networkChanged(true)
	if str(b.health, "state") != "checking" || !tunnel.networkOnline.Load() || len(tunnel.networkWake) != 1 {
		t.Fatal("event coalescing failed")
	}
	if !b.publishHealthAt(tunnel, "verified", tunnel.networkRevision.Load()) {
		t.Fatal("new network probe rejected")
	}
	b.Disconnect()
	b.networkChanged(true)
	if b.connection != "disconnected" {
		t.Fatal("network event revived a disconnected session")
	}
}

func TestNetworkChangeClosesIdleProviderConnectionsWhileDisconnected(t *testing.T) {
	var accepts atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			accepts.Add(1)
		}
	}
	server.Start()
	defer server.Close()
	b := NewBackend(&testHost{}, "{}")
	b.client = &http.Client{Transport: &http.Transport{}}
	defer b.client.CloseIdleConnections()
	request := func() {
		resp, err := b.client.Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	request()
	request()
	if accepts.Load() != 1 {
		t.Fatal("Fixture did not reuse connection", accepts.Load())
	}
	b.networkChanged(true)
	request()
	if accepts.Load() != 2 || b.connection != "disconnected" {
		t.Fatal(accepts.Load(), b.connection)
	}
}
