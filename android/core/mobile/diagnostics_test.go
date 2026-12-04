// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"strings"
	"testing"
)

func TestAndroidDiagnosticsExcludeSensitiveData(t *testing.T) {
	b := NewBackend(&testHost{}, "{}")
	b.logs = []object{{"time": "2026-01-01T00:00:00Z", "level": "warn", "message": "TLS error for alice@example.invalid at 192.0.2.1 /private/path Bearer fixture-secret"}, {"time": "private time", "level": "private level", "message": "https://private.invalid/?key=fixture-secret"}}
	b.settings["customDns"] = "192.0.2.1"
	b.settings["edge"] = "private.invalid"
	report := b.LogExport()
	for _, s := range []string{"alice@example.invalid", "192.0.2.1", "/private/path", "fixture-secret", "private.invalid", "private time", "private level"} {
		if strings.Contains(report, s) {
			t.Fatal("sensitive content leaked")
		}
	}
	for _, s := range []string{"TLS connection or validation", "Other event (details omitted)", "UDP relay: DNS only", "unknown time"} {
		if !strings.Contains(report, s) {
			t.Fatal("missing category", s)
		}
	}
}

func TestDiagnosticsScopeAndBoundedMetadata(t *testing.T) {
	b := NewBackend(&testHost{}, "{}")
	b.health = object{"state": "unknown", "checkedAt": int64(1000)}
	b.settings["mtu"] = 99999
	b.settings["lanAccess"] = false
	b.settings["splitMode"] = "include"
	b.settings["ipPreference"] = "ipv4"
	b.settings["customDns"] = "192.0.2.1"
	b.settings["bypassDomains"] = []any{"private.example"}
	b.logs = make([]object, 1001)
	b.logs[0] = object{"message": "TLS error"}
	report := b.LogExport()
	for _, s := range []string{"Verification scope: tunnel HTTPS only; not a leak or kill switch test", "Android lockdown: check Android VPN settings", "Last verified: 1970-01-01T00:00:01Z", "MTU: unknown", "LAN access: off", "App routing: include", "Custom DNS configured: yes", "Destination exceptions configured: yes", "IP preference: ipv4"} {
		if !strings.Contains(report, s) {
			t.Fatal("missing", s)
		}
	}
	for _, s := range []string{"private.example", "192.0.2.1", "TLS connection or validation"} {
		if strings.Contains(report, s) {
			t.Fatal("unexpected", s)
		}
	}
	if strings.Count(report, "Other event (details omitted)") != 1000 {
		t.Fatal("unbounded events")
	}
}

func TestDiagnosticsPreserveProviderPhasesAndConnectionBoundaries(t *testing.T) {
	for _, phase := range []string{"DNS resolution", "TCP connection", "TLS handshake", "HTTP request write", "HTTP response headers", "HTTP response body", "network dial"} {
		for _, prefix := range []string{"Provider service request failed during ", "Provider service network failure during "} {
			message := prefix + phase + "; token fixture-secret at private.example"
			if got := diagnosticCategory(message); got != "Provider "+phase {
				t.Fatalf("%s: %s", phase, got)
			}
		}
	}
	for _, message := range []string{"Connection attempt started", "Connection attempt cancelled", "Connection stage: location catalog unavailable", "Connection stage: account preparation failed", "Connection stage: tunnel startup failed", "Connection stage: tunnel HTTPS verification failed", "Connection stage: no verified tunnel"} {
		if got := diagnosticCategory(message); got != message {
			t.Fatalf("%s: %s", message, got)
		}
	}
	b := NewBackend(&testHost{}, "{}")
	b.logs = []object{{"message": "Provider service request failed during TCP connection: fixture-secret private.example"}}
	report := b.LogExport()
	if !strings.Contains(report, "Provider TCP connection") || strings.Contains(report, "fixture-secret") || strings.Contains(report, "private.example") {
		t.Fatal("Unexpected export")
	}
}
