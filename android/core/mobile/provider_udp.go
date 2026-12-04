// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"context"
	"errors"
)

func providerUDPPort(port int) bool {
	switch port {
	case 80, 443, 3478, 8080, 8443:
		return true
	}
	return port >= 49152 && port <= 65534
}

type ownedUDPPeer struct{ peer *proxyTunnel }

func (p *ownedUDPPeer) Close() error { p.peer.close(); return nil }

type countedProviderUDP struct {
	tunneledUDPFlow
	owner *proxyTunnel
}

func (f *countedProviderUDP) Send(payload []byte) error {
	err := f.tunneledUDPFlow.Send(payload)
	if err == nil {
		f.owner.up.Add(int64(len(payload)))
	}
	return err
}
func (f *countedProviderUDP) Receive() ([]byte, error) {
	payload, err := f.tunneledUDPFlow.Receive()
	if err == nil {
		f.owner.down.Add(int64(len(payload)))
	}
	return payload, err
}

// Only the authenticated connection controller constructs this limited relay.
// An already selected H3 edge negotiates Extended CONNECT; H1/H2 use a
// separate authenticated H2 session. Refused flows are never dialled directly.
func newProviderUDPTunnel(b *Backend, settings, server object, token string, ctx context.Context) *proxyTunnel {
	t := newTunnel(b, settings, server, token, ctx)
	udpSettings := copyObject(settings)
	udpSettings["transport"] = "h2"
	peer := newTunnel(b, udpSettings, server, token, t.ctx)
	t.track(&ownedUDPPeer{peer})
	t.udpStats.providerLimited = true
	t.udpStats.candidate.Store(true)
	t.udpFlowOpener = func(ctx context.Context, host string, port int) (tunneledUDPFlow, error) {
		if !providerUDPPort(port) {
			return nil, errors.New("UDP destination port is not supported by the provider")
		}
		t.mu.Lock()
		token, closed, selected := t.token, t.closed, t.selected
		t.mu.Unlock()
		if closed || t.ctx.Err() != nil || ctx.Err() != nil {
			return nil, context.Canceled
		}
		// Explicit H3 or an already verified Automatic H3 selection uses
		// that authenticated edge's CONNECT-UDP stream. A refused flow
		// never opens an H2 or direct destination as a fallback.
		h3 := selected
		if str(settings, "transport") == "h3" {
			h3 = t
		}
		if h3 != nil && str(h3.settings, "transport") == "h3" {
			flow, err := h3.openConnectUDP(ctx, host, port)
			if err != nil {
				return nil, err
			}
			t.mu.Lock()
			stale := t.closed || (h3 != t && t.selected != h3)
			t.mu.Unlock()
			if stale || ctx.Err() != nil {
				flow.Close()
				return nil, context.Canceled
			}
			if h3 == t {
				// The flow already counts against this owner.
				return flow, nil
			}
			return &countedProviderUDP{tunneledUDPFlow: flow, owner: t}, nil
		}
		peer.setToken(token)
		flow, err := peer.openConnectUDP(ctx, host, port)
		if err != nil {
			return nil, err
		}
		return &countedProviderUDP{tunneledUDPFlow: flow, owner: t}, nil
	}
	return t
}
