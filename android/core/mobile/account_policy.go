// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"errors"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

func sameAccountAuth(a, b object) bool {
	return str(a, "access_token") == str(b, "access_token") && str(a, "refresh_token") == str(b, "refresh_token") && str(a, "email") == str(b, "email")
}
func accountPreferences(saved object) object {
	order := "saved"
	if str(saved, "backupOrder") == "verified" {
		order = "verified"
	}
	return object{"autoSwitch": saved["autoSwitch"] != false, "backupOrder": order, "quotaNotifications": saved["quotaNotifications"] == true}
}
func updateAccountPreferences(saved object, change any) (object, error) {
	next := accountPreferences(saved)
	if value, ok := change.(bool); ok {
		next["autoSwitch"] = value
		return next, nil
	}
	p, ok := change.(map[string]any)
	if !ok || len(p) != 1 {
		return nil, errors.New("Invalid account preference")
	}
	for key, v := range p {
		switch key {
		case "backupOrder":
			if v != "saved" && v != "verified" {
				return nil, errors.New("Invalid account preference")
			}
		case "quotaNotifications":
			if _, ok := v.(bool); !ok {
				return nil, errors.New("Invalid account preference")
			}
		default:
			return nil, errors.New("Invalid account preference")
		}
		next[key] = v
	}
	return next, nil
}

var decimalQuota = regexp.MustCompile("^[0-9]+(\\.[0-9]+)?$")

func quotaAmount(v any) (float64, bool) {
	var n float64
	switch x := v.(type) {
	case string:
		var err error
		value := strings.TrimSpace(x)
		if !decimalQuota.MatchString(value) {
			return 0, false
		}
		n, err = strconv.ParseFloat(value, 64)
		if err != nil {
			return 0, false
		}
	case float64:
		n = x
	case int:
		n = float64(x)
	case int64:
		n = float64(x)
	default:
		return 0, false
	}
	return n, !math.IsNaN(n) && !math.IsInf(n, 0) && n >= 0
}
func orderedAccountIDs(accounts []object, active, exclude string, prefs object, now int64) []string {
	ids := []string{}
	rest := []object{}
	for _, a := range accounts {
		id := str(a, "id")
		if id == "" || id == exclude || len(obj(a, "auth")) == 0 {
			continue
		}
		if id == active {
			ids = append(ids, id)
		} else if yes(prefs, "autoSwitch") {
			rest = append(rest, a)
		}
	}
	if str(prefs, "backupOrder") == "verified" {
		verified := func(a object) bool {
			at := num(a, "checkedAt")
			q := obj(a, "quota")
			remaining, valid := quotaAmount(q["remaining"])
			return str(a, "status") == "ready" && at > 0 && at <= float64(now) && float64(now)-at <= float64((15*time.Minute).Milliseconds()) && (yes(q, "unlimited") || valid && remaining > 0)
		}
		sort.SliceStable(rest, func(i, j int) bool { return verified(rest[i]) && !verified(rest[j]) })
	}
	for _, a := range rest {
		ids = append(ids, str(a, "id"))
	}
	return ids
}
