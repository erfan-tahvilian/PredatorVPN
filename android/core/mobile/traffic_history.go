// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"math"
	"time"
)

const trafficHistoryDays = 90

func trafficDay(now time.Time) string { return now.UTC().Format("2006-01-02") }

func trafficCounter(v float64) int64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 9007199254740991 {
		return 9007199254740991
	}
	return int64(v)
}

func normalizeTrafficHistory(saved object, now time.Time) object {
	days := object{}
	first, last := trafficDay(now.AddDate(0, 0, -trafficHistoryDays+1)), trafficDay(now)
	for key, value := range saved {
		day, err := time.Parse("2006-01-02", key)
		if err != nil || trafficDay(day) != key || key < first || key > last {
			continue
		}
		row, ok := value.(map[string]any)
		if !ok {
			continue
		}
		days[key] = object{"up": trafficCounter(num(row, "up")), "down": trafficCounter(num(row, "down"))}
	}
	return days
}

func restoreTrafficHistory(total object, now time.Time) {
	since := num(total, "historySince")
	if since <= 0 || since > float64(now.UnixMilli()) {
		total["historySince"] = now.UnixMilli()
	}
	total["history"] = normalizeTrafficHistory(obj(total, "history"), now)
}

func addTrafficHistory(total object, up, down int64, now time.Time) {
	days := obj(total, "history")
	key := trafficDay(now)
	if _, ok := days[key]; !ok {
		days = normalizeTrafficHistory(days, now)
	}
	row := obj(days, key)
	days[key] = object{"up": trafficCounter(num(row, "up") + float64(up)), "down": trafficCounter(num(row, "down") + float64(down))}
	total["history"] = days
}
