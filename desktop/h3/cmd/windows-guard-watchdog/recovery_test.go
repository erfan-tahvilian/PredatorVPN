// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

var boot = &policy{Platform: "win32", Mode: "advanced", Interface: "FoxVPN", Owner: strings.Repeat("ab", 12), Peers: []peer{{IP: "1.2.3.4", Protocol: "tcp", Port: 443, Family: 4}}, Stage: "bootstrap"}

func bound() *policy {
	p := *boot
	p.Stage = ""
	p.GUID = "{12345678-1234-1234-1234-123456789abc}"
	p.LUID = "1234"
	return &p
}

type fixture struct {
	busy    bool
	raw     []byte
	actual  *policy
	ops     []string
	fail    string
	foreign bool
}

func (f *fixture) acquire(context.Context) (bool, func() error, error) {
	f.ops = append(f.ops, "lease")
	return !f.busy, func() error { f.ops = append(f.ops, "release"); return nil }, nil
}
func (f *fixture) load(context.Context) ([]byte, error) {
	f.ops = append(f.ops, "load")
	return f.raw, nil
}
func (f *fixture) cas(_ context.Context, b, a []byte) error {
	f.ops = append(f.ops, "cas")
	if !bytes.Equal(b, f.raw) {
		return errors.New("stale")
	}
	f.raw = a
	if f.fail == "cas" {
		return errors.New("ack lost")
	}
	return nil
}
func (f *fixture) owners(context.Context) ([]string, error) {
	if f.foreign {
		return []string{strings.Repeat("cd", 12)}, nil
	}
	if f.actual == nil {
		return nil, nil
	}
	return []string{f.actual.Owner}, nil
}
func (f *fixture) phase(_ context.Context, p *policy) (string, error) {
	if equal(f.actual, p) {
		return "tunnel", nil
	}
	if equal(f.actual, p.bootstrap()) {
		return "bootstrap", nil
	}
	return "unknown", nil
}
func (f *fixture) verifyBootstrap(_ context.Context, p *policy) (bool, error) {
	return equal(f.actual, p) && p.Stage == "bootstrap", nil
}
func (f *fixture) downgrade(_ context.Context, p *policy) error {
	f.ops = append(f.ops, "downgrade")
	r, e := decode(f.raw)
	if e != nil || r.Pending == nil || !equal(r.Pending.Before, p) || !equal(f.actual, p) {
		return errors.New("no committed intent")
	}
	f.actual = p.bootstrap()
	if f.fail == "downgrade" {
		return errors.New("lost ack")
	}
	return nil
}
func TestIdleRecovery(t *testing.T) {
	p := bound()
	f := &fixture{raw: canonical(record{Schema: 1, Current: p}), actual: p}
	s, e := recoverIdle(context.Background(), f)
	if e != nil || s != "blocked" || !equal(f.actual, boot) {
		t.Fatal(s, e)
	}
	r, e := decode(f.raw)
	if e != nil || !equal(r.Current, boot) || r.Pending != nil {
		t.Fatal(r, e)
	}
	if strings.Join(f.ops, ",") != "lease,load,cas,downgrade,cas,release" {
		t.Fatal(f.ops)
	}
}
func TestBusyAndUnknownNeverMutate(t *testing.T) {
	for _, f := range []*fixture{{busy: true}, {foreign: true}, {raw: []byte("{")}, {raw: canonical(record{Schema: 1, Current: bound()}), actual: nil}} {
		s, _ := recoverIdle(context.Background(), f)
		if s != "busy" && s != "uncertain" {
			t.Fatal(s)
		}
		for _, x := range f.ops {
			if x == "cas" || x == "downgrade" {
				t.Fatal(f.ops)
			}
		}
	}
}
func TestLostAcknowledgementRecovery(t *testing.T) {
	p := bound()
	f := &fixture{raw: canonical(record{Schema: 1, Current: p}), actual: p, fail: "downgrade"}
	if s, e := recoverIdle(context.Background(), f); s != "uncertain" || e == nil {
		t.Fatal(s, e)
	}
	f.fail = ""
	if s, e := recoverIdle(context.Background(), f); s != "blocked" || e != nil {
		t.Fatal(s, e)
	}
}
func TestInvalidJournal(t *testing.T) {
	for _, raw := range [][]byte{[]byte(" "), []byte("{\"schema\":1,\"current\":null,\"pending\":null,\"other\":1}"), []byte("{\"schema\":1,\"schema\":1,\"current\":null,\"pending\":null}")} {
		if _, e := decode(raw); e == nil {
			t.Fatal("accepted invalid record")
		}
	}
	p := bound()
	p.LUID = "01"
	if valid(p) {
		t.Fatal("bad LUID")
	}
	p = bound()
	p.Peers = []peer{{IP: "127.0.0.1", Protocol: "tcp", Port: 443, Family: 4}}
	if valid(p) {
		t.Fatal("bad peer")
	}
}
