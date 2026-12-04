// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// A transient data-path failure is not authorization to remove VPN routes.
type mobileHealthPolicy struct {
	failures int
	retired  bool
}

func (p *mobileHealthPolicy) observe(err error) (state string, delay time.Duration, retire bool) {
	if err == nil {
		p.failures = 0
		p.retired = false
		return "verified", 30 * time.Second, false
	}
	p.failures++
	delay = time.Duration(p.failures) * 5 * time.Second
	if delay > 30*time.Second {
		delay = 30 * time.Second
	}
	if p.failures >= 2 && !p.retired && !isConnectRejection(err) {
		p.retired = true
		retire = true
	}
	return "degraded", delay, retire
}

type edgeConnectError struct{ status int }

func (e *edgeConnectError) Error() string {
	return fmt.Sprintf("VPN edge rejected connection (%d)", e.status)
}
func isConnectRejection(err error) bool {
	var edge *edgeConnectError
	var h1 *h1ConnectError
	return errors.As(err, &edge) && (edge.status == 401 || edge.status == 403 || edge.status == 429) || errors.As(err, &h1) && (h1.Status == 401 || h1.Status == 403 || h1.Status == 429)
}
func (b *Backend) publishHealth(t *proxyTunnel, state string) bool {
	return b.publishHealthAt(t, state, t.networkRevision.Load())
}
func (b *Backend) publishHealthAt(t *proxyTunnel, state string, revision uint64) bool {
	b.mu.Lock()
	if b.tunnel != t || b.connection != "connected" || t.ctx.Err() != nil || revision != t.networkRevision.Load() {
		b.mu.Unlock()
		return false
	}
	previous := str(b.health, "state")
	var checked any
	if b.health != nil {
		checked = b.health["checkedAt"]
	}
	if state == "verified" {
		checked = millis()
	}
	b.health = object{"state": state, "checkedAt": checked}
	b.mu.Unlock()
	if previous != state || state == "verified" {
		b.emit()
	}
	return true
}

// Retire H2 gracefully. Do not close a live QUIC connection on a probe
// failure: a concurrent CONNECT may not have registered its stream yet.
// h3Session recreates a QUIC connection when its transport actually dies.
func (t *proxyTunnel) retireHealthTransport() {
	t.requestTransport.CloseIdleConnections()
	t.mu.Lock()
	target := t.selected
	t.mu.Unlock()
	if target == nil {
		target = t
	} else {
		target.requestTransport.CloseIdleConnections()
	}
	target.mu.Lock()
	current := target.current
	target.mu.Unlock()
	if current != nil {
		target.discardSession(current)
	}
}
func (t *proxyTunnel) monitor() {
	policy := mobileHealthPolicy{}
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	for {
		changed := false
		select {
		case <-t.ctx.Done():
			return
		case <-timer.C:
		case <-t.networkWake:
			changed = true
		}
		revision := t.networkRevision.Load()
		if !t.networkOnline.Load() {
			timer.Reset(30 * time.Second)
			continue
		}
		if changed {
			t.retireHealthTransport()
		}
		ctx, cancel := context.WithTimeout(healthProbeContext(t.ctx), 20*time.Second)
		_, err := t.exit(ctx, expectedLocationCountry(t.server))
		cancel()
		if t.ctx.Err() != nil {
			return
		}
		if revision != t.networkRevision.Load() {
			timer.Reset(time.Second)
			continue
		}
		wasFailed := policy.failures > 0
		state, delay, retire := policy.observe(err)
		if !t.b.publishHealthAt(t, state, revision) {
			if t.ctx.Err() != nil {
				return
			}
			timer.Reset(time.Second)
			continue
		}
		if err != nil && !wasFailed {
			t.b.log("warn", "Tunnel connectivity check failed. The existing VPN routes remain in place.")
		}
		if err == nil && wasFailed {
			t.b.log("info", "Tunnel connectivity verified again.")
		}
		if retire && revision == t.networkRevision.Load() {
			t.retireHealthTransport()
		}
		timer.Reset(delay)
	}
}
func renewalRetryDelay(failures int) time.Duration {
	if failures < 1 {
		return time.Minute
	}
	delay := 15 * time.Second
	for i := 1; i < failures && delay < time.Minute; i++ {
		delay *= 2
	}
	return delay
}

func (b *Backend) networkChanged(online bool) {
	// Refresh idle control-plane connections even before the VPN starts. Active
	// requests retain their own deadlines and are not replayed by this event.
	b.client.CloseIdleConnections()
	b.mu.Lock()
	t := b.tunnel
	if t == nil || b.connection != "connected" || t.ctx.Err() != nil {
		b.mu.Unlock()
		return
	}
	t.networkOnline.Store(online)
	t.networkRevision.Add(1)
	checked := b.health["checkedAt"]
	state := "checking"
	if !online {
		state = "offline"
	}
	b.health = object{"state": state, "checkedAt": checked}
	b.mu.Unlock()
	select {
	case t.networkWake <- struct{}{}:
	default:
	}
	b.emit()
}
