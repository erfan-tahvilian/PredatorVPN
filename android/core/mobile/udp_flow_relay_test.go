// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"context"
	"testing"
	"time"
)

func TestCandidateUDPHeader(t *testing.T) {
	data := []byte{0, 0, 0, 1, 1, 2, 3, 4, 1, 187, 1}
	packet, ok := decodeUDPDatagram(data)
	if !ok || packet.host != "1.2.3.4" || packet.port != 443 || packet.offset != 10 {
		t.Fatal("wrong datagram header")
	}
	for i := 0; i < 3; i++ {
		bad := append([]byte(nil), data...)
		bad[i] = 1
		if _, ok := decodeUDPDatagram(bad); ok {
			t.Fatal("invalid header accepted")
		}
	}
	if _, ok := decodeUDPDatagram(data[:9]); ok {
		t.Fatal("short datagram accepted")
	}
}
func TestCandidateUDPRelayQueueAndCancellation(t *testing.T) {
	stats := new(udpStats)
	relay := newUDPFlowRelay(context.Background(), func(ctx context.Context, _ string, _ int) (tunneledUDPFlow, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}, stats, func([]byte) error { t.Error("unexpected reply"); return nil })
	defer relay.close()
	data := []byte{0, 0, 0, 1, 1, 2, 3, 4, 1, 187, 1}
	p, _ := decodeUDPDatagram(data)
	for i := 0; i < udpQueuePackets; i++ {
		if !relay.enqueue(p, data) {
			t.Fatal("queue unexpectedly full")
		}
	}
	if relay.enqueue(p, data) {
		t.Fatal("unbounded queue")
	}
	relay.close()
	deadline := time.Now().Add(time.Second)
	for stats.flows.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if stats.flows.Load() != 0 {
		t.Fatal("flow reservation leaked")
	}
}
