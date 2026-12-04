// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"context"
	"errors"
	"testing"
	"time"
)

func manualFixture(t *testing.T) (*Backend, *proxyTunnel) {
	b := NewBackend(&testHost{}, "{}")
	tunnel := newTunnel(b, defaults(), object{}, "fixture", context.Background())
	b.tunnel = tunnel
	b.connection = "connected"
	b.health = object{"state": "degraded", "checkedAt": int64(100)}
	b.exit = object{"ip": "192.0.2.2"}
	t.Cleanup(tunnel.close)
	return b, tunnel
}
func TestManualConnectionCheckScope(t *testing.T) {
	b, tunnel := manualFixture(t)
	result, err := b.manualConnectionCheck(func(ctx context.Context, active *proxyTunnel) (object, error) {
		if active != tunnel || !isHealthProbe(ctx) {
			t.Fatal("not diagnostic context")
		}
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 20*time.Second {
			t.Fatal("unbounded check")
		}
		return object{"ip": "192.0.2.1", "country": "DE"}, nil
	})
	if err != nil || str(result, "scope") != "tunnel-https" || str(result, "ip") != "192.0.2.1" || num(result, "elapsedMs") < 0 {
		t.Fatal(result, err)
	}
	if str(b.health, "state") != "degraded" || str(b.exit, "ip") != "192.0.2.2" || b.tunnel != tunnel {
		t.Fatal("manual check mutated monitor or tunnel")
	}
}
func TestManualConnectionCheckRejectsOfflineAndDisconnected(t *testing.T) {
	b, tunnel := manualFixture(t)
	probe := func(context.Context, *proxyTunnel) (object, error) {
		t.Fatal("unexpected network probe")
		return nil, nil
	}
	tunnel.networkOnline.Store(false)
	if _, err := b.manualConnectionCheck(probe); err == nil || err.Error() != "Network offline" {
		t.Fatal(err)
	}
	b.connection = "disconnected"
	if _, err := b.manualConnectionCheck(probe); err == nil {
		t.Fatal("disconnected accepted")
	}
}
func TestManualConnectionCheckRejectsConcurrentAndStaleResults(t *testing.T) {
	b, tunnel := manualFixture(t)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		_, err := b.manualConnectionCheck(func(context.Context, *proxyTunnel) (object, error) {
			close(entered)
			<-release
			return object{"ip": "192.0.2.1"}, nil
		})
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("probe not entered")
	}
	if _, err := b.manualConnectionCheck(func(context.Context, *proxyTunnel) (object, error) { t.Fatal("duplicate probe"); return nil, nil }); err == nil || err.Error() != "A connection test is already in progress." {
		close(release)
		t.Fatal(err)
	}
	tunnel.networkRevision.Add(1)
	close(release)
	if err := <-done; err == nil || err.Error() != "Connection changed while checking." {
		t.Fatal(err)
	}
	if b.checkingConnection {
		t.Fatal("manual gate not released")
	}
}
func TestManualConnectionCheckSanitizesErrorAndDiscardsCancelledTunnel(t *testing.T) {
	b, tunnel := manualFixture(t)
	_, err := b.manualConnectionCheck(func(context.Context, *proxyTunnel) (object, error) {
		return nil, errors.New("private credential fixture")
	})
	if err == nil || err.Error() != "Tunnel HTTPS verification failed." {
		t.Fatal(err)
	}
	_, err = b.manualConnectionCheck(func(ctx context.Context, _ *proxyTunnel) (object, error) {
		tunnel.cancel()
		<-ctx.Done()
		return object{"ip": "192.0.2.1"}, nil
	})
	if err == nil || err.Error() != "Connection changed while checking." {
		t.Fatal(err)
	}
}
