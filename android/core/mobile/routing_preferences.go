// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"errors"
	"net"
	"regexp"
	"strings"
)

var routeDomainLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
var routeNumericLabel = regexp.MustCompile("^[0-9]+$")
var routePrefix = regexp.MustCompile("^([1-9][0-9]{0,2})$")

func normalizeRoutingPreferences(s object) error {
	if _, ok := s["ipPreference"]; !ok {
		s["ipPreference"] = "auto"
	}
	switch str(s, "ipPreference") {
	case "auto", "ipv4", "ipv6", "dual":
	default:
		return errors.New("Invalid IP family preference")
	}

	if _, ok := s["lanAccess"]; !ok {
		s["lanAccess"] = true
	}
	if _, ok := s["lanAccess"].(bool); !ok {
		return errors.New("Invalid LAN access preference")
	}
	for _, key := range []string{"bypassDomains", "bypassCidrs"} {
		if _, ok := s[key]; !ok {
			s[key] = []any{}
		}
		values, ok := s[key].([]any)
		if !ok || len(values) > 100 {
			return errors.New("Invalid destination exception list")
		}
		result := []any{}
		seen := map[string]bool{}
		for _, raw := range values {
			v, ok := raw.(string)
			if !ok {
				return errors.New("Invalid destination exception")
			}
			v = strings.ToLower(strings.TrimSpace(v))
			if key == "bypassDomains" {
				v = strings.TrimSuffix(v, ".")
				labels := strings.Split(v, ".")
				if len(v) > 253 || len(labels) < 2 || net.ParseIP(v) != nil || routeNumericLabel.MatchString(labels[len(labels)-1]) {
					return errors.New("Use a domain suffix without wildcards, URLs or ports")
				}
				for _, label := range labels {
					if !routeDomainLabel.MatchString(label) {
						return errors.New("Invalid domain suffix")
					}
				}
			} else {
				parts := strings.Split(v, "/")
				if len(parts) != 2 || !routePrefix.MatchString(parts[1]) {
					return errors.New("Use an IPv4 or IPv6 CIDR range, not a default route")
				}
				if _, _, err := net.ParseCIDR(v); err != nil {
					return errors.New("Invalid IP CIDR range")
				}
			}
			if !seen[v] {
				result = append(result, v)
				seen[v] = true
			}
		}
		s[key] = result
	}
	return nil
}

func mobileRouteRules(s object) []any { return mobileRouteRulesWithUDP(s,false) }

func mobileRouteRulesWithUDP(s object, generalUDPCandidate bool) []any {
	rules := []any{object{"action": "sniff"}, object{"protocol": "dns", "action": "hijack-dns"}}
	if access, ok := s["lanAccess"].(bool); ok && !access {
		rules = append(rules, object{"ip_is_private": true, "action": "reject"})
	} else {
		rules = append(rules, object{"ip_is_private": true, "action": "route", "outbound": "direct"})
	}
	if !yes(s, "proxyOnly") && yes(s, "splitTunnelingEnabled") && str(s, "splitMode") != "include" {
		if domains := list(s, "bypassDomains"); len(domains) > 0 {
			rules = append(rules, object{"domain_suffix": domains, "action": "route", "outbound": "direct"})
		}
		if cidrs := list(s, "bypassCidrs"); len(cidrs) > 0 {
			rules = append(rules, object{"ip_cidr": cidrs, "action": "route", "outbound": "direct"})
		}
	}
	if !yes(s, "proxyOnly") {
		switch str(s, "ipPreference") {
		case "ipv4":
			rules = append(rules, object{"ip_version": 6, "action": "reject"})
		case "ipv6":
			rules = append(rules, object{"ip_version": 4, "action": "reject"})
		}
	}
	if generalUDPCandidate {return rules}
	return append(rules, object{"network": "udp", "action": "reject"})
}

func mobileDNSStrategy(s object) string {
	switch str(s, "ipPreference") {
	case "ipv4":
		return "ipv4_only"
	case "ipv6":
		return "ipv6_only"
	case "dual":
		return ""
	default:
		return "prefer_ipv4"
	}
}
