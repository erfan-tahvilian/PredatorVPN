// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"encoding/json"
	"testing"
)

func TestRoutingPreferencesAndScope(t *testing.T) {
	s := defaults()
	s["lanAccess"] = false
	s["bypassDomains"] = []any{"Example.COM.", "example.com"}
	s["bypassCidrs"] = []any{"192.0.2.0/24", "2001:db8::/32"}
	if err := normalizeRoutingPreferences(s); err != nil {
		t.Fatal(err)
	}
	if len(list(s, "bypassDomains")) != 1 {
		t.Fatal("duplicate suffix")
	}
	rules := mobileRouteRules(s)
	if str(rules[2].(object), "action") != "reject" || len(rules) != 6 {
		t.Fatal("routing order", rules)
	}
	s["splitMode"] = "include"
	if len(mobileRouteRules(s)) != 4 {
		t.Fatal("destination exceptions must be inactive in selected mode")
	}
	s["splitMode"] = "exclude"
	s["splitTunnelingEnabled"] = false
	if len(mobileRouteRules(s)) != 4 {
		t.Fatal("destination exceptions must be inactive in all-app mode")
	}
	s["bypassCidrs"] = []any{"0.0.0.0/0"}
	if normalizeRoutingPreferences(s) == nil {
		t.Fatal("default route accepted")
	}
}

func TestIPFamilyPreferenceRetainsDualRoutes(t *testing.T) {
	for _, tc := range []struct {
		pref, strategy string
		block          int
	}{{"auto", "prefer_ipv4", 0}, {"dual", "", 0}, {"ipv4", "ipv4_only", 6}, {"ipv6", "ipv6_only", 4}} {
		b := NewBackend(&testHost{}, "{}")
		b.mu.Lock()
		b.settings["ipPreference"] = tc.pref
		b.mu.Unlock()
		var c struct {
			DNS      struct{ Strategy string }
			Inbounds []struct{ Address []string }
			Route    struct{ Rules []object }
		}
		if err := json.Unmarshal([]byte(b.EngineConfig()), &c); err != nil {
			t.Fatal(err)
		}
		if len(c.Inbounds) != 1 || len(c.Inbounds[0].Address) != 2 || c.DNS.Strategy != tc.strategy {
			t.Fatal(tc, c)
		}
		blocked := 0
		for _, rule := range c.Route.Rules {
			if n := int(num(rule, "ip_version")); n > 0 {
				if str(rule, "action") != "reject" {
					t.Fatal(rule)
				}
				blocked = n
			}
		}
		if blocked != tc.block {
			t.Fatal(tc, blocked)
		}
	}
	s := defaults()
	s["ipPreference"] = "invalid"
	if validate(s) == nil {
		t.Fatal("invalid IP preference")
	}
}

func TestManagedVPNConfigurationUsesTunnelDNSAndDualRoutes(t *testing.T) {
	b := NewBackend(&testHost{}, "{}")
	b.settings["lanAccess"] = false
	b.settings["splitTunnelingEnabled"] = false
	b.settings["excludedApps"] = []any{"com.android.chrome"}
	b.settings["bypassDomains"] = []any{"example.test"}
	b.settings["bypassCidrs"] = []any{"192.0.2.0/24"}
	for _, family := range []string{"auto", "ipv4", "ipv6", "dual"} {
		b.settings["ipPreference"] = family
		for _, provider := range []string{"automatic", "cloudflare", "google", "quad9"} {
			b.settings["doh"] = provider
			var c object
			if err := json.Unmarshal([]byte(b.EngineConfig()), &c); err != nil {
				t.Fatal(err)
			}
			inbound := list(c, "inbounds")[0].(object)
			if len(list(inbound, "address")) != 2 || len(list(inbound, "include_package")) != 0 || len(list(inbound, "exclude_package")) != 0 {
				t.Fatal("unexpected route scope")
			}
			dns := list(obj(c, "dns"), "servers")[0].(object)
			if str(dns, "detour") != "fox" {
				t.Fatal("DNS is not tunneled")
			}
			route := obj(c, "route")
			if str(route, "final") != "fox" {
				t.Fatal("non-tunnel fallback")
			}
			for _, raw := range list(route, "rules") {
				r := raw.(object)
				if str(r, "outbound") == "direct" {
					t.Fatal("direct route in managed profile", r)
				}
			}
		}
	}
}

func TestQuickTransportChangesOnlyProtocolAndRejectsUnsafeStates(t *testing.T) {
	h := &testHost{}
	b := NewBackend(h, "{}")
	b.settings["customDns"] = "1.1.1.1"
	before := copyObject(b.settings)
	var reply object
	if err := json.Unmarshal([]byte(b.Call("quickTransport", "[\"h2\"]")), &reply); err != nil || !yes(reply, "ok") {
		t.Fatal(reply, err)
	}
	before["transport"] = "h2"
	want, _ := json.Marshal(before)
	got, _ := json.Marshal(b.settings)
	if string(want) != string(got) {
		t.Fatal("unrelated preferences changed")
	}
	for _, state := range []string{"connecting", "connected", "disconnecting"} {
		b.connection = state
		json.Unmarshal([]byte(b.Call("quickTransport", "[\"h3\"]")), &reply)
		if yes(reply, "ok") {
			t.Fatal("changed live connection")
		}
	}
	b.connection = "disconnected"
	json.Unmarshal([]byte(b.Call("quickTransport", "[\"h1\"]")), &reply)
	if yes(reply, "ok") {
		t.Fatal("unverified H1 accepted")
	}
	h.fail = true
	json.Unmarshal([]byte(b.Call("quickTransport", "[\"h3\"]")), &reply)
	if yes(reply, "ok") || str(b.settings, "transport") != "h2" {
		t.Fatal("failed save changed protocol")
	}
}

func TestLanguagePreferencePreservesNetworkSettings(t *testing.T) {
	h := &testHost{}
	b := NewBackend(h, "{}")
	b.settings["customDns"] = "1.1.1.1"
	before := copyObject(b.settings)
	var reply object
	for _, language := range []string{"fa", "ja", "en"} {
		args, _ := json.Marshal([]any{"language", language})
		if err := json.Unmarshal([]byte(b.Call("appPreference", string(args))), &reply); err != nil || !yes(reply, "ok") {
			t.Fatal(reply, err)
		}
		before["language"] = language
		want, _ := json.Marshal(before)
		got, _ := json.Marshal(b.settings)
		if string(want) != string(got) {
			t.Fatal("unrelated preferences changed")
		}
		restored := NewBackend(&testHost{}, h.saved)
		if str(restored.settings, "language") != language {
			t.Fatal("language not persisted")
		}
	}
	for _, raw := range []string{"[\"language\",\"ar\"]", "[\"language\",false]", "[\"language\",null]"} {
		json.Unmarshal([]byte(b.Call("appPreference", raw)), &reply)
		if yes(reply, "ok") {
			t.Fatal("invalid language accepted")
		}
	}
	h.fail = true
	json.Unmarshal([]byte(b.Call("appPreference", "[\"language\",\"ja\"]")), &reply)
	if yes(reply, "ok") || str(b.settings, "language") != "en" {
		t.Fatal("failed save changed language")
	}
}
