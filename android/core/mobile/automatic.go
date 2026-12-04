// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/http2"
)

var errH2Negotiation = errors.New("The VPN edge does not support HTTP/2")

func h1FallbackAllowed(h2Error error, failures []error) bool {
	if h2Error == nil {
		return false
	}
	var protocol http2.ConnectionError
	var goaway http2.GoAwayError
	eligible := errors.Is(h2Error, errH2Negotiation) ||
		(errors.As(h2Error, &protocol) && protocol == http2.ConnectionError(http2.ErrCodeProtocol)) ||
		(errors.As(h2Error, &goaway) && goaway.ErrCode == http2.ErrCodeProtocol) ||
		strings.Contains(h2Error.Error(), "tls: no application protocol")
	if !eligible {
		return false
	}
	for _, err := range failures {
		if err == nil {
			continue
		}
		msg := strings.ToLower(err.Error())
		if errors.Is(err, context.Canceled) || strings.Contains(msg, "certificate") ||
			strings.Contains(msg, "authentication") || strings.Contains(msg, "quota") ||
			strings.Contains(msg, "proxy pass") || strings.Contains(msg, "(401)") ||
			strings.Contains(msg, "(403)") || strings.Contains(msg, "(429)") {
			return false
		}
	}
	return true
}

// Select a verified encrypted path. H1 is attempted only on a documented
// H2-specific protocol failure; a failed payload is never replayed.
func (t *proxyTunnel) automatic(ctx context.Context) (*proxyTunnel, error) {
	t.automaticMu.Lock()
	defer t.automaticMu.Unlock()
	t.mu.Lock()
	selected, closed, token, id := t.selected, t.closed, t.token, t.accountID
	t.mu.Unlock()
	if closed {
		return nil, context.Canceled
	}
	if selected != nil {
		return selected, nil
	}
	address := t.probeAddress
	if address == "" {
		address = "https://www.google.com/generate_204"
	}
	modes := []string{"h3", "h2"}
	if yes(obj(t.settings, "upstream"), "enabled") {
		modes = []string{"h2"}
	}
	probes := make([]*proxyTunnel, 0, 3)
	type result struct {
		tunnel *proxyTunnel
		err    error
	}
	answers := make(chan result, len(modes))
	create := func(mode string) *proxyTunnel {
		settings := copyObject(t.settings)
		settings["transport"] = mode
		probe := newTunnel(t.b, settings, t.server, token, t.ctx)
		probe.accountID = id
		probes = append(probes, probe)
		return probe
	}
	probe := func(candidate *proxyTunnel) error {
		attempt, cancel := context.WithTimeout(healthProbeContext(ctx), 25*time.Second)
		defer cancel()
		_, err := candidate.request(attempt, address, nil, "", http.StatusOK, http.StatusNoContent)
		return err
	}
	var winner *proxyTunnel
	defer func() {
		for _, p := range probes {
			if p != winner {
				p.close()
			}
		}
	}()
	selectWinner := func(candidate *proxyTunnel) (*proxyTunnel, error) {
		t.mu.Lock()
		if t.closed || ctx.Err() != nil {
			t.mu.Unlock()
			return nil, context.Canceled
		}
		t.selected = candidate
		t.h3fallback = str(candidate.settings, "transport") == "h2"
		token = t.token
		t.mu.Unlock()
		winner = candidate
		winner.setToken(token)
		winner.requestTransport.CloseIdleConnections()
		t.b.log("info", "Automatic selected "+winner.protocolName()+" after a successful HTTPS response")
		return winner, nil
	}
	for _, mode := range modes {
		p := create(mode)
		go func() { answers <- result{p, probe(p)} }()
	}
	var failures []error
	var h2Error error
	for range modes {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case answer := <-answers:
			if answer.err == nil {
				return selectWinner(answer.tunnel)
			}
			if str(answer.tunnel.settings, "transport") == "h2" {
				h2Error = answer.err
			}
			failures = append(failures, answer.err)
		}
	}
	if ctx.Err() == nil && h1FallbackAllowed(h2Error, failures) {
		for _, p := range probes {
			p.close()
		}
		h1 := create("h1")
		if err := probe(h1); err == nil {
			return selectWinner(h1)
		} else {
			failures = append(failures, err)
		}
	}
	return nil, errors.Join(failures...)
}

// Failed CONNECT request bodies are not replayed. Future streams use HTTP/2
// if a previously selected QUIC path breaks.
func (t *proxyTunnel) fallbackAfter(selected *proxyTunnel) {
	if str(selected.settings, "transport") != "h3" {
		return
	}
	t.automaticMu.Lock()
	defer t.automaticMu.Unlock()
	t.mu.Lock()
	if t.closed || t.selected != selected {
		t.mu.Unlock()
		return
	}
	settings := copyObject(t.settings)
	settings["transport"] = "h2"
	token, id := t.token, t.accountID
	t.mu.Unlock()
	next := newTunnel(t.b, settings, t.server, token, t.ctx)
	next.accountID = id
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		next.close()
		return
	}
	t.selected = next
	t.h3fallback = true
	token = t.token
	t.mu.Unlock()
	next.setToken(token)
	selected.close()
	t.b.log("info", "HTTP/3 interrupted. New connections will use HTTP/2 over TLS")
}
