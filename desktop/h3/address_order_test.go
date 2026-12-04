// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"net/netip"
	"testing"
)

func TestEdgeFamiliesInterleave(t *testing.T) {
	ips := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")}
	for i, v := range interleaveEdgeFamilies(ips) {
		if v != ips[[]int{0, 2, 1, 3}[i]] {
			t.Fatal("family order")
		}
	}
}
