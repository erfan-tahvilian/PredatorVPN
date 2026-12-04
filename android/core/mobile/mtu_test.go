// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"encoding/json"
	"testing"
)

func TestTunnelMTUValidationAndMigration(t *testing.T) {
	s := defaults()
	delete(s, "mtu")
	if err := validate(s); err != nil || num(s, "mtu") != 1500 {
		t.Fatalf("legacy migration: %v", err)
	}
	for _, n := range []any{1280, 1370, 1500, float64(1400)} {
		s["mtu"] = n
		if err := validate(s); err != nil {
			t.Fatalf("valid MTU %v: %v", n, err)
		}
		b := &Backend{settings: s}
		var config object
		if err := json.Unmarshal([]byte(b.EngineConfig()), &config); err != nil {
			t.Fatal(err)
		}
		inbound := config["inbounds"].([]any)[0].(map[string]any)
		if num(inbound, "mtu") != num(s, "mtu") {
			t.Fatalf("MTU not applied: %v", inbound["mtu"])
		}
	}
	for _, n := range []any{1279, 1501, 1350.5, "1400", nil} {
		s["mtu"] = n
		if validate(s) == nil {
			t.Fatalf("accepted invalid MTU %v", n)
		}
	}
}
