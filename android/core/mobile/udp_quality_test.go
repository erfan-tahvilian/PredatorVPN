// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"math"
	"testing"
)

func TestUDPEchoQuality(t *testing.T) {
	v := func(n float64) *float64 { return &n }
	r, err := summarizeUDPEcho([]*float64{v(10), v(14), nil, v(20), v(26)})
	if err != nil || r.Sent != 5 || r.Received != 4 || r.TimeoutPercent != 20 || *r.RTTMs != 17.5 || *r.RTTVariationMs != 5 {
		t.Fatal(r, err)
	}
	r, err = summarizeUDPEcho([]*float64{nil, nil})
	if err != nil || r.TimeoutPercent != 100 || r.RTTMs != nil || r.RTTVariationMs != nil {
		t.Fatal(r, err)
	}
	for _, invalid := range [][]*float64{nil, {v(-1)}, {v(math.NaN())}, {v(math.Inf(1))}} {
		if _, err = summarizeUDPEcho(invalid); err == nil {
			t.Fatal("invalid samples accepted")
		}
	}
}
