// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"context"
	"errors"
	"time"
)

// Manual verification is diagnostic only: it neither renews the account nor
// replaces the health monitor's result or changes VPN routes.
func (b *Backend) manualConnectionCheck(probe func(context.Context, *proxyTunnel) (object, error)) (object, error) {
	b.mu.Lock()
	t := b.tunnel
	if t == nil || b.connection != "connected" || t.ctx.Err() != nil {
		b.mu.Unlock()
		return nil, errors.New("Connect before verifying your connection.")
	}
	if b.checkingConnection {
		b.mu.Unlock()
		return nil, errors.New("A connection test is already in progress.")
	}
	if !t.networkOnline.Load() {
		b.mu.Unlock()
		return nil, errors.New("Network offline")
	}
	revision := t.networkRevision.Load()
	b.checkingConnection = true
	b.mu.Unlock()
	defer func() { b.mu.Lock(); b.checkingConnection = false; b.mu.Unlock() }()
	ctx, cancel := context.WithTimeout(healthProbeContext(t.ctx), 20*time.Second)
	defer cancel()
	start := time.Now()
	result, err := probe(ctx, t)
	b.mu.Lock()
	current := b.tunnel == t && b.connection == "connected" && t.ctx.Err() == nil && revision == t.networkRevision.Load() && t.networkOnline.Load()
	b.mu.Unlock()
	if !current {
		return nil, errors.New("Connection changed while checking.")
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, errors.New("Connection test timed out.")
	}
	if err != nil || result == nil || ctx.Err() != nil {
		return nil, errors.New("Tunnel HTTPS verification failed.")
	}
	result["elapsedMs"] = time.Since(start).Milliseconds()
	result["scope"] = "tunnel-https"
	return result, nil
}
