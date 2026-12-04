// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import "testing"

func TestStaleConnectCompletionCannotStopOrClearNewGeneration(t *testing.T) {
	b := NewBackend(&testHost{}, "{}")
	b.epoch = 42
	b.connection = "connecting"
	b.busy = true
	b.finishConnect(41, false)
	if b.epoch != 42 || b.connection != "connecting" || !b.busy {
		t.Fatal("stale failure altered newer attempt")
	}
	b.finishConnect(41, true)
	if b.epoch != 42 || b.connection != "connecting" || !b.busy {
		t.Fatal("stale success altered newer attempt")
	}
	b.finishConnect(42, true)
	if b.busy || b.epoch != 42 || b.connection != "connecting" {
		t.Fatal("current success did not clear busy")
	}
	b.busy = true
	b.finishConnect(42, false)
	if b.epoch != 43 || b.connection != "disconnected" || b.busy {
		t.Fatal("current failure did not clean up")
	}
}
func TestDirectCancelRecordsBoundaryAndIgnoresLateCompletion(t *testing.T) {
	b := NewBackend(&testHost{}, "{}")
	b.epoch = 2
	b.connection = "connecting"
	b.busy = true
	b.Disconnect()
	if b.epoch != 3 || b.busy || b.connection != "disconnected" {
		t.Fatal("cancel failed")
	}
	found := false
	for _, entry := range b.logs {
		if str(entry, "message") == "Connection attempt cancelled" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing cancel boundary")
	}
	b.finishConnect(2, false)
	if b.epoch != 3 {
		t.Fatal("late cleanup advanced epoch")
	}
}
