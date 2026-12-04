// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"testing"
	"time"
)

func TestTrafficHistoryMigrationAndRollover(t *testing.T) {
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	total := object{"totalUp": 500, "totalDown": 1000}
	restoreTrafficHistory(total, now.Add(-time.Second))
	if len(obj(total, "history")) != 0 || num(total, "totalUp") != 500 {
		t.Fatal("migration changed existing counters")
	}
	addTrafficHistory(total, 10, 20, now.Add(-time.Second))
	addTrafficHistory(total, 5, 15, now)
	addTrafficHistory(total, 3, 4, now)
	days := obj(total, "history")
	if num(obj(days, "2026-12-02"), "up") != 10 || num(obj(days, "2026-12-03"), "down") != 19 {
		t.Fatal("unexpected day totals", days)
	}
	days["2026-09-04"] = object{"up": 1}
	days["2026-12-04"] = object{"up": 1}
	restoreTrafficHistory(total, now)
	if len(obj(total, "history")) != 2 {
		t.Fatal("retention failed")
	}
}
