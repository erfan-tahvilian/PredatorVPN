// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func TestDNSResponseIdentityValidation(t *testing.T) {
	q, _ := hex.DecodeString("123401000001000000000000076578616d706c6503636f6d0000010001")
	response := func(flags uint16) []byte {
		r := append([]byte{}, q...)
		binary.BigEndian.PutUint16(r[2:], flags)
		return r
	}
	for _, flags := range []uint16{0x8180, 0x8183} {
		if err := validateDNSResponse(q, response(flags)); err != nil {
			t.Fatal(err)
		}
	}
	for _, flags := range []uint16{0x0100, 0x8380, 0x8182, 0x8185} {
		if validateDNSResponse(q, response(flags)) == nil {
			t.Fatal("accepted invalid flags", flags)
		}
	}
	for _, offset := range []int{0, 13, len(q) - 3, len(q) - 1} {
		r := response(0x8180)
		r[offset] ^= 1
		if validateDNSResponse(q, r) == nil {
			t.Fatal("accepted mismatched response", offset)
		}
	}
}
