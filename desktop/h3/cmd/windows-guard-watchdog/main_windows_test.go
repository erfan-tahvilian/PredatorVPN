// SPDX-License-Identifier: GPL-3.0-or-later
//go:build windows

package main

import (
	"context"
	"golang.org/x/sys/windows"
	"testing"
)

func TestWatchdogProtectedACL(t *testing.T) {
	for _, c := range []struct {
		s          string
		root, want bool
	}{
		{"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)", false, true},
		{"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FW;;;BU)", false, false},
		{"O:BUG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)", false, false},
		{"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x4;;;AU)", true, true},
		{"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x40;;;AU)", true, false},
	} {
		sd, e := windows.SecurityDescriptorFromString(c.s)
		if e != nil {
			t.Fatal(e)
		}
		if got := safeACL(sd, c.root); got != c.want {
			t.Fatalf("%s: got %v want %v", c.s, got, c.want)
		}
	}
}
func TestWatchdogExactSessionMutexACL(t *testing.T) {
	for _, c := range []struct {
		s    string
		want bool
	}{
		{"O:BAG:BAD:P(A;;0x001f0001;;;SY)(A;;0x001f0001;;;BA)", true},
		{"O:BAG:BAD:P(A;;0x001f0001;;;SY)(A;;0x001f0001;;;BU)", false},
		{"O:BAG:BAD:(A;;0x001f0001;;;SY)(A;;0x001f0001;;;BA)", false},
	} {
		sd, e := windows.SecurityDescriptorFromString(c.s)
		if e != nil {
			t.Fatal(e)
		}
		if got := exactSessionACL(sd); got != c.want {
			t.Fatalf("got %v want %v", got, c.want)
		}
	}
}

func TestServiceMaintenanceRequiresEmptyJournalAndInventory(t *testing.T) {
	for i, f := range []*fixture{{}, {raw: canonical(record{Schema: 1})}, {raw: canonical(record{Schema: 1, Current: boot}), actual: boot}, {foreign: true}, {raw: []byte("{")}} {
		err := maintenanceClear(context.Background(), f)
		if (err == nil) != (i < 2) {
			t.Fatalf("fixture %d: %v", i, err)
		}
		for _, op := range f.ops {
			if op == "cas" || op == "downgrade" {
				t.Fatal("maintenance must not mutate firewall")
			}
		}
	}
}
func TestServiceACLRejectsUnprivilegedControl(t *testing.T) {
	for _, c := range []struct {
		s    string
		want bool
	}{
		{"O:BAG:BAD:P(A;;0x000f01ff;;;SY)(A;;0x000f01ff;;;BA)(A;;0x00020005;;;BU)", true},
		{"O:BAG:BAD:P(A;;0x000f01ff;;;SY)(A;;0x000f01ff;;;BA)(A;;0x00000020;;;BU)", false},
		{"O:BUG:BAD:P(A;;0x000f01ff;;;SY)(A;;0x000f01ff;;;BA)", false},
	} {
		sd, e := windows.SecurityDescriptorFromString(c.s)
		if e != nil {
			t.Fatal(e)
		}
		if got := serviceACL(sd); got != c.want {
			t.Fatalf("got %v want %v", got, c.want)
		}
	}
}
