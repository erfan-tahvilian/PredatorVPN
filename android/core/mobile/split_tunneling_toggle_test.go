// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"encoding/json"
	"testing"
)

func TestSplitTunnelingOffDisablesPackageExclusionsWithoutLosingSelection(t *testing.T) {
	b := NewBackend(&testHost{}, "{}")
	b.mu.Lock()
	b.settings["splitTunnelingEnabled"] = false
	b.settings["excludedApps"] = []any{"com.android.chrome"}
	b.settings["splitMode"] = "include"
	b.mu.Unlock()
	type inbound struct {
		Include []string `json:"include_package"`
		Exclude []string `json:"exclude_package"`
	}
	config := func() inbound {
		var c struct {
			Inbounds []inbound `json:"inbounds"`
		}
		if err := json.Unmarshal([]byte(b.EngineConfig()), &c); err != nil {
			t.Fatal(err)
		}
		if len(c.Inbounds) != 1 {
			t.Fatalf("missing TUN: %+v", c)
		}
		return c.Inbounds[0]
	}
	check := func(wantInclude, wantExclude int) {
		actual := config()
		if len(actual.Include) != wantInclude || len(actual.Exclude) != wantExclude {
			t.Fatalf("incorrect package filters: %+v", actual)
		}
		for _, names := range [][]string{actual.Include, actual.Exclude} {
			if len(names) > 0 && names[0] != "com.android.chrome" {
				t.Fatal("selection changed", names)
			}
		}
	}
	check(0, 0)
	b.mu.Lock()
	selected := list(b.settings, "excludedApps")
	b.mu.Unlock()
	if len(selected) != 1 || selected[0] != "com.android.chrome" {
		t.Fatalf("app selection lost: %v", selected)
	}
	b.mu.Lock()
	b.settings["splitTunnelingEnabled"] = true
	b.mu.Unlock()
	check(1, 0)
	b.mu.Lock()
	b.settings["splitMode"] = "exclude"
	b.mu.Unlock()
	check(0, 1)
	b.mu.Lock()
	b.settings["splitTunnelingEnabled"] = false
	b.mu.Unlock()
	check(0, 0)
}

func TestQuickConnectionModesRetainAppList(t *testing.T) {
	b := NewBackend(&testHost{}, "{}")
	b.mu.Lock()
	b.settings["excludedApps"] = []any{"com.android.chrome"}
	b.mu.Unlock()
	for _, mode := range []string{"all", "selected", "exclude", "proxy"} {
		response := b.Call("connectionMode", "[\""+mode+"\"]")
		var value object
		if err := json.Unmarshal([]byte(response), &value); err != nil || !yes(value, "ok") {
			t.Fatalf("mode %s: %v %s", mode, err, response)
		}
		b.mu.Lock()
		s := copyObject(b.settings)
		b.mu.Unlock()
		if len(list(s, "excludedApps")) != 1 {
			t.Fatal("list lost")
		}
		switch mode {
		case "all":
			if yes(s, "proxyOnly") || yes(s, "splitTunnelingEnabled") {
				t.Fatal(mode, s)
			}
		case "selected":
			if yes(s, "proxyOnly") || !yes(s, "splitTunnelingEnabled") || str(s, "splitMode") != "include" {
				t.Fatal(mode)
			}
		case "exclude":
			if yes(s, "proxyOnly") || !yes(s, "splitTunnelingEnabled") || str(s, "splitMode") != "exclude" {
				t.Fatal(mode)
			}
		case "proxy":
			if !yes(s, "proxyOnly") {
				t.Fatal(mode)
			}
		}
	}
}
