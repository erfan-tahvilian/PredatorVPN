// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"errors"
	"regexp"
	"sort"
	"strings"
)

var locationKeyPattern = regexp.MustCompile("^[A-Z]{2}/[A-Za-z0-9._-]{0,80}$")
var countryKeyPattern = regexp.MustCompile("^[A-Z]{2}$")

func locationKey(server object) string {
	key := strings.ToUpper(str(server, "code")) + "/" + str(server, "cityCode")
	if locationKeyPattern.MatchString(key) {
		return key
	}
	return ""
}
func normalizedLocationList(values []any, pattern *regexp.Regexp, limit int) []any {
	out := []any{}
	seen := map[string]bool{}
	for _, v := range values {
		s, ok := v.(string)
		if ok && pattern.MatchString(s) && !seen[s] {
			out = append(out, s)
			seen[s] = true
			if len(out) == limit {
				break
			}
		}
	}
	return out
}
func normalizeLocationPreferences(s object) {
	s["favoriteLocations"] = normalizedLocationList(list(s, "favoriteLocations"), locationKeyPattern, 100)
	s["recentLocations"] = normalizedLocationList(list(s, "recentLocations"), locationKeyPattern, 8)
	s["preferredCountries"] = normalizedLocationList(list(s, "preferredCountries"), countryKeyPattern, 100)
}
func hasLocation(values []any, key string) bool {
	for _, v := range values {
		if s, ok := v.(string); ok && s == key {
			return true
		}
	}
	return false
}
func recordRecentLocation(settings, server object) {
	key := locationKey(server)
	if key == "" {
		return
	}
	result := []any{key}
	for _, v := range list(settings, "recentLocations") {
		if v != key && len(result) < 8 {
			result = append(result, v)
		}
	}
	settings["recentLocations"] = result
}
func changeLocationPreferences(settings object, servers []object, action string, value any) error {
	normalizeLocationPreferences(settings)
	switch action {
	case "favorite":
		key, ok := value.(string)
		if !ok || !locationKeyPattern.MatchString(key) {
			return errors.New("Unknown location")
		}
		previous := list(settings, "favoriteLocations")
		if hasLocation(previous, key) {
			next := []any{}
			for _, v := range previous {
				if v != key {
					next = append(next, v)
				}
			}
			settings["favoriteLocations"] = next
			return nil
		}
		for _, s := range servers {
			if locationKey(s) == key {
				if len(previous) >= 100 {
					return errors.New("Too many favorite locations")
				}
				settings["favoriteLocations"] = append(previous, key)
				return nil
			}
		}
		return errors.New("Unknown location")
	case "clearRecent":
		settings["recentLocations"] = []any{}
	case "countries":
		values, ok := value.([]any)
		if !ok || len(values) > 100 {
			return errors.New("Invalid preferred countries")
		}
		for _, v := range values {
			code, ok := v.(string)
			if !ok || !countryKeyPattern.MatchString(code) {
				return errors.New("Invalid preferred country")
			}
			found := hasLocation(list(settings, "preferredCountries"), code)
			for _, s := range servers {
				if str(s, "code") == code {
					found = true
					break
				}
			}
			if !found {
				return errors.New("Unknown preferred country")
			}
		}
		settings["preferredCountries"] = normalizedLocationList(values, countryKeyPattern, 100)
	default:
		return errors.New("Unsupported location preference")
	}
	return nil
}
func orderedLocationCandidates(servers []object, settings, latencies object, now int64) []object {
	id := str(settings, "serverId")
	rank := func(items []object) []object {
		score := func(s object) float64 {
			r := obj(latencies, str(s, "id"))
			if str(r, "kind") != "real-delay" || num(r, "measuredAt") <= 0 || num(r, "measuredAt") > float64(now) || float64(now)-num(r, "measuredAt") > 300000 || str(settings, "transport") != "auto" && str(r, "protocol") != str(settings, "transport") {
				return 1e99
			}
			if r["ms"] == nil {
				return 1e99
			}
			return num(r, "ms")
		}
		sort.SliceStable(items, func(i, j int) bool { return score(items[i]) < score(items[j]) })
		return items
	}
	out := []object{}
	if id != "REC" {
		key := ""
		parts := strings.Split(id, "/")
		if len(parts) >= 3 {
			key = parts[0] + "/" + parts[1]
		}
		for _, s := range servers {
			if str(s, "id") == id {
				out = append(out, s)
				key = locationKey(s)
				break
			}
		}
		peers := []object{}
		if locationKeyPattern.MatchString(key) {
			for _, s := range servers {
				if str(s, "id") != id && locationKey(s) == key {
					peers = append(peers, s)
				}
			}
		}
		return append(out, rank(peers)...)
	}
	preferred := list(settings, "preferredCountries")
	if len(preferred) > 0 {
		for _, s := range servers {
			if hasLocation(preferred, str(s, "code")) {
				out = append(out, s)
			}
		}
		return rank(out)
	}
	for _, s := range servers {
		if str(s, "code") == "REC" {
			out = append(out, s)
		}
	}
	if len(out) > 0 {
		return rank(out)
	}
	for _, s := range servers {
		if locationKey(s) != "" {
			out = append(out, s)
		}
	}
	return rank(out)
}
func expectedLocationCountry(server object) string {
	code := str(server, "code")
	if countryKeyPattern.MatchString(code) {
		return code
	}
	return ""
}
