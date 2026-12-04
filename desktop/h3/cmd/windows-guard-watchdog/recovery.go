// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const maxRecord = 32768

var ownerRE = regexp.MustCompile("^[a-f0-9]{24}$")
var guidRE = regexp.MustCompile("^\\{[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\\}$")

type peer struct {
	IP       string `json:"ip"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Family   int    `json:"family"`
}
type policy struct {
	Platform  string `json:"platform"`
	Mode      string `json:"mode"`
	Interface string `json:"interfaceName"`
	Owner     string `json:"owner"`
	Peers     []peer `json:"peers"`
	Stage     string `json:"stage,omitempty"`
	GUID      string `json:"tunnelGuid,omitempty"`
	LUID      string `json:"tunnelLuid,omitempty"`
}
type transition struct {
	Before *policy `json:"before"`
	After  *policy `json:"after"`
}
type record struct {
	Schema  int         `json:"schema"`
	Current *policy     `json:"current"`
	Pending *transition `json:"pending"`
}

func canonical(v any) []byte { b, _ := json.Marshal(v); return b }
func equal(a, b any) bool    { return bytes.Equal(canonical(a), canonical(b)) }
func (p *policy) bootstrap() *policy {
	q := *p
	q.Stage = "bootstrap"
	q.GUID = ""
	q.LUID = ""
	return &q
}
func valid(p *policy) bool {
	if p == nil || p.Platform != "win32" || p.Interface != "FoxVPN" || !ownerRE.MatchString(p.Owner) || (p.Mode != "standard" && p.Mode != "advanced") || len(p.Peers) < 1 || len(p.Peers) > 16 {
		return false
	}
	if p.Stage == "bootstrap" {
		if p.GUID != "" || p.LUID != "" {
			return false
		}
	} else {
		n, e := strconv.ParseUint(p.LUID, 10, 64)
		if p.Stage != "" || !guidRE.MatchString(p.GUID) || p.GUID == "{00000000-0000-0000-0000-000000000000}" || e != nil || n == 0 || strconv.FormatUint(n, 10) != p.LUID {
			return false
		}
	}
	seen := map[string]bool{}
	for _, v := range p.Peers {
		a, e := netip.ParseAddr(v.IP)
		if e != nil || a.Zone() != "" || a.Is4In6() || v.Port < 1 || v.Port > 65535 || (v.Protocol != "tcp" && v.Protocol != "udp") {
			return false
		}
		if a.Is4() {
			b := a.As4()
			x, y := b[0], b[1]
			if v.Family != 4 || x == 0 || x == 10 || x == 127 || x >= 224 || x == 169 && y == 254 || x == 172 && y >= 16 && y <= 31 || x == 192 && y == 168 || x == 100 && y >= 64 && y <= 127 {
				return false
			}
		} else if v.Family != 6 || a.As16()[0]&0xe0 != 0x20 {
			return false
		}
		key := fmt.Sprintf("%s|%s|%d", v.IP, v.Protocol, v.Port)
		if seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}
func decode(raw []byte) (record, error) {
	if len(raw) == 0 {
		return record{Schema: 1}, nil
	}
	var r record
	if len(raw) > maxRecord || json.Unmarshal(raw, &r) != nil || r.Schema != 1 || !bytes.Equal(raw, canonical(r)) {
		return r, errors.New("invalid or noncanonical journal")
	}
	if r.Current != nil && !valid(r.Current) {
		return r, errors.New("invalid current policy")
	}
	if p := r.Pending; p != nil {
		if !valid(p.Before) || !valid(p.After) || !equal(p.Before, r.Current) || p.Before.Owner != p.After.Owner || p.Before.Mode != p.After.Mode || !equal(p.Before.Peers, p.After.Peers) || (p.Before.Stage == "bootstrap") == (p.After.Stage == "bootstrap") {
			return r, errors.New("invalid transition")
		}
	}
	return r, nil
}
func frame(previous, next []byte) []byte {
	var header [4]byte
	n := uint32(len(previous))
	if n == 0 {
		n = 0xffffffff
	}
	binary.LittleEndian.PutUint32(header[:], n)
	out := append([]byte{}, header[:]...)
	out = append(out, previous...)
	binary.LittleEndian.PutUint32(header[:], uint32(len(next)))
	out = append(out, header[:]...)
	return append(out, next...)
}

type native interface {
	// A lease must exclude every live controller before recovery may inspect
	// or mutate a single rule. It is not a request from an unprivileged user.
	acquire(context.Context) (bool, func() error, error)
	load(context.Context) ([]byte, error)
	cas(context.Context, []byte, []byte) error
	owners(context.Context) ([]string, error)
	phase(context.Context, *policy) (string, error)
	verifyBootstrap(context.Context, *policy) (bool, error)
	downgrade(context.Context, *policy) error
}

func recoverIdle(ctx context.Context, n native) (result string, err error) {
	held, release, err := n.acquire(ctx)
	if err != nil {
		return "uncertain", err
	}
	if !held {
		return "busy", nil
	}
	defer func() {
		if e := release(); e != nil {
			result = "uncertain"
			err = errors.Join(err, e)
		}
	}()
	raw, err := n.load(ctx)
	if err != nil {
		return "uncertain", err
	}
	r, err := decode(raw)
	if err != nil {
		return "uncertain", err
	}
	owners, err := n.owners(ctx)
	if err != nil {
		return "uncertain", err
	}
	if r.Current == nil {
		if len(owners) != 0 {
			return "uncertain", errors.New("unrecorded WFP ownership")
		}
		return "off", nil
	}
	if len(owners) != 1 || owners[0] != r.Current.Owner {
		return "uncertain", errors.New("native ownership differs")
	}
	save := func(next record) error {
		b := canonical(next)
		if len(b) > maxRecord {
			return errors.New("journal bound")
		}
		if e := n.cas(ctx, raw, b); e != nil {
			return e
		}
		raw = b
		r = next
		return nil
	}
	if p := r.Pending; p != nil {
		bound := p.Before
		if bound.Stage == "bootstrap" {
			bound = p.After
		}
		phase, e := n.phase(ctx, bound)
		if e != nil {
			return "uncertain", e
		}
		chosen := p.Before
		if phase != "bootstrap" && phase != "tunnel" {
			return "uncertain", errors.New("ambiguous pending transition")
		}
		if (chosen.Stage == "bootstrap") != (phase == "bootstrap") {
			chosen = p.After
		}
		if e = save(record{Schema: 1, Current: chosen}); e != nil {
			return "uncertain", e
		}
	}
	if r.Current.Stage != "bootstrap" {
		before := r.Current
		after := before.bootstrap()
		phase, e := n.phase(ctx, before)
		if e != nil || phase != "tunnel" {
			return "uncertain", errors.New("old tunnel manifest not proven")
		}
		if e = save(record{Schema: 1, Current: before, Pending: &transition{Before: before, After: after}}); e != nil {
			return "uncertain", e
		}
		if e = n.downgrade(ctx, before); e != nil {
			return "uncertain", e
		}
		present, e := n.verifyBootstrap(ctx, after)
		if e != nil || !present {
			return "uncertain", errors.New("bootstrap readback not proven")
		}
		if e = save(record{Schema: 1, Current: after}); e != nil {
			return "uncertain", e
		}
	}
	present, err := n.verifyBootstrap(ctx, r.Current)
	if err != nil || !present {
		return "uncertain", errors.New("bootstrap not verified")
	}
	owners, err = n.owners(ctx)
	if err != nil || len(owners) != 1 || owners[0] != r.Current.Owner {
		return "uncertain", errors.New("ownership changed")
	}
	return "blocked", nil
}
func nativeArgs(action, root string, p *policy) []string {
	guid := p.GUID
	if guid == "" {
		guid = "-"
	}
	args := []string{action, p.Owner, "--isolated-host", p.Interface, guid, root}
	if p.LUID != "" {
		args = append(args, "--luid="+p.LUID)
	}
	for _, v := range p.Peers {
		args = append(args, strings.Join([]string{v.Protocol, v.IP, strconv.Itoa(v.Port)}, ","))
	}
	return args
}
