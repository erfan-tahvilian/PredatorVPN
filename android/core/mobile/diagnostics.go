// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
)

type diagnosticRule struct {
	pattern *regexp.Regexp
	label   string
}

var diagnosticRules = []diagnosticRule{
	// Structured stages take precedence over incidental account/token words.
	// Export category names only, never raw errors, addresses or identifiers.
	{regexp.MustCompile("(?i)Provider service (request failed|network failure) during DNS resolution"), "Provider DNS resolution"},
	{regexp.MustCompile("(?i)Provider service (request failed|network failure) during TCP connection"), "Provider TCP connection"},
	{regexp.MustCompile("(?i)Provider service (request failed|network failure) during TLS handshake"), "Provider TLS handshake"},
	{regexp.MustCompile("(?i)Provider service (request failed|network failure) during HTTP request write"), "Provider HTTP request write"},
	{regexp.MustCompile("(?i)Provider service (request failed|network failure) during HTTP response headers"), "Provider HTTP response headers"},
	{regexp.MustCompile("(?i)Provider service (request failed|network failure) during HTTP response body"), "Provider HTTP response body"},
	{regexp.MustCompile("(?i)Provider service (request failed|network failure) during network dial"), "Provider network dial"},
	{regexp.MustCompile("^Connection attempt started$"), "Connection attempt started"},
	{regexp.MustCompile("^Connection attempt cancelled$"), "Connection attempt cancelled"},
	{regexp.MustCompile("^Connection stage: location catalog unavailable$"), "Connection stage: location catalog unavailable"},
	{regexp.MustCompile("^Connection stage: account preparation failed$"), "Connection stage: account preparation failed"},
	{regexp.MustCompile("^Connection stage: tunnel startup failed$"), "Connection stage: tunnel startup failed"},
	{regexp.MustCompile("^Connection stage: tunnel HTTPS verification failed$"), "Connection stage: tunnel HTTPS verification failed"},
	{regexp.MustCompile("^Connection stage: no verified tunnel$"), "Connection stage: no verified tunnel"},
	{regexp.MustCompile("(?i)TLS|certificate|handshake"), "TLS connection or validation"},
	{regexp.MustCompile("(?i)DNS|resolve|ENOTFOUND|EAI_AGAIN"), "DNS resolution"},
	{regexp.MustCompile("(?i)quota|allowance|pass was rejected|token|authentication|sign.in|account"), "Account or session"},
	{regexp.MustCompile("(?i)CONNECT rejected|CONNECT timed out|CONNECT closed"), "Proxy CONNECT"},
	{regexp.MustCompile("(?i)TUN|VPN interface|protect.*socket|VPN permission"), "System VPN interface"},
	{regexp.MustCompile("(?i)connectivity check failed|connection interrupted|network offline"), "Connectivity interruption"},
	{regexp.MustCompile("(?i)connectivity verified again|connection recovered"), "Connectivity recovery"},
	{regexp.MustCompile("(?i)HTTP/[23].*tunnel ready|automatic selected HTTP/[23]"), "Transport established"},
	{regexp.MustCompile("(?i)updated server list|locations could not be refreshed"), "Location catalog"},
	{regexp.MustCompile("(?i)routes restored|^Disconnected"), "Tunnel disconnected"},
	{regexp.MustCompile("(?i)system VPN active|Proxy-only mode active"), "Tunnel connected"},
	{regexp.MustCompile("(?i)timeout|timed out|deadline"), "Network timeout"},
}

func diagnosticCategory(message string) string {
	if len(message) > 2000 {
		message = message[:2000]
	}
	for _, r := range diagnosticRules {
		if r.pattern.MatchString(message) {
			return r.label
		}
	}
	return "Other event (details omitted)"
}
func diagnosticChoice(v string, choices ...string) string {
	for _, c := range choices {
		if v == c {
			return c
		}
	}
	return "unknown"
}
func diagnosticBool(value bool, yesText, noText string) string {
	if value {
		return yesText
	}
	return noText
}
func diagnosticTime(value float64) string {
	if math.IsNaN(value) || math.IsInf(value, 0) || value <= 0 || value > 253402300799999 || math.Trunc(value) != value {
		return "unknown time"
	}
	return time.UnixMilli(int64(value)).UTC().Format(time.RFC3339)
}
func (b *Backend) LogExport() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out strings.Builder
	fmt.Fprintf(&out, "Predator VPN - privacy-filtered diagnostics\nVersion: %s\nPlatform: android\nConnection: %s\nTransport: %s\nHealth: %s\n", appVersion, diagnosticChoice(b.connection, "connected", "connecting", "disconnecting", "disconnected"), diagnosticChoice(b.protocolLocked(), "h2", "h3"), diagnosticChoice(str(b.health, "state"), "verified", "checking", "offline", "degraded", "unknown"))
	fmt.Fprintf(&out, "Last verified: %s\nVerification scope: tunnel HTTPS only; not a leak or kill switch test\nAndroid lockdown: check Android VPN settings\n", diagnosticTime(num(b.health, "checkedAt")))
	mode := "system VPN"
	if yes(b.settings, "proxyOnly") {
		mode = "proxy only"
	}
	mtu := num(b.settings, "mtu")
	mtuText := "unknown"
	if mtu >= 1280 && mtu <= 1500 && math.Trunc(mtu) == mtu {
		mtuText = fmt.Sprint(int(mtu))
	}
	udpMode:="DNS only; general UDP unavailable"
 if b.tunnel!=nil && b.tunnel.udpStats.candidate.Load(){udpMode="experimental CONNECT-UDP; not certified"}
 fmt.Fprintf(&out, "Mode: %s\nMTU: %s\nDNS preference: %s\nUDP relay: %s\n", mode, mtuText, diagnosticChoice(str(b.settings, "doh"), "automatic", "cloudflare", "google", "quad9", "off"),udpMode)
	if b.tunnel != nil && b.connection == "connected" {
		stats := &b.tunnel.udpStats
		if stats.candidate.Load(){fmt.Fprintf(&out,"Candidate UDP aggregate counts: flows=%d, sent=%d, received=%d, failed=%d, dropped=%d\n",stats.flows.Load(),stats.sent.Load(),stats.received.Load(),stats.failed.Load(),stats.dropped.Load())}
		fmt.Fprintf(&out, "DNS relay session counts: active=%d, pending=%d, completed=%d, failed=%d, dropped=%d\n", stats.associations.Load(), stats.pending.Load(), stats.completed.Load(), stats.failed.Load(), stats.dropped.Load())
	}
	split := b.settings["splitTunnelingEnabled"] != false
	routing := "all apps"
	if split {
		routing = diagnosticChoice(str(b.settings, "splitMode"), "include", "exclude")
	}
	fmt.Fprintf(&out, "Split tunneling: %s\nUpstream proxy: %s\nLAN access: %s\nIP preference: %s\nApp routing: %s\nCustom DNS configured: %s\nDestination exceptions configured: %s\n", diagnosticBool(split, "on", "off"), diagnosticBool(yes(obj(b.settings, "upstream"), "enabled"), "on", "off"), diagnosticBool(b.settings["lanAccess"] != false, "on", "off"), diagnosticChoice(str(b.settings, "ipPreference"), "auto", "ipv4", "ipv6", "dual"), routing, diagnosticBool(str(b.settings, "customDns") != "", "yes", "no"), diagnosticBool(len(list(b.settings, "bypassDomains"))+len(list(b.settings, "bypassCidrs")) > 0, "yes", "no"))
	out.WriteString("\nEvent categories (raw messages and personal/network identifiers excluded):\n")
	logs := b.logs
	if len(logs) > 1000 {
		logs = logs[len(logs)-1000:]
	}
	for _, entry := range logs {
		stamp := "unknown time"
		if value, err := time.Parse(time.RFC3339, str(entry, "time")); err == nil {
			stamp = value.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(&out, "%s [%s] %s\n", stamp, diagnosticChoice(str(entry, "level"), "info", "warn", "error", "debug"), diagnosticCategory(str(entry, "message")))
	}
	return out.String()
}
