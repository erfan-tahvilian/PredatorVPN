// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func udpFixturePacket(port uint16) []byte {
	q, _ := hex.DecodeString("123401000001000000000000076578616d706c6503636f6d0000010001")
	head := []byte{0, 0, 0, 1, 192, 0, 2, 1, 0, 0}
	binary.BigEndian.PutUint16(head[8:], port)
	return append(head, q...)
}
func TestUDPDatagramParser(t *testing.T) {
	if _, ok := decodeDNSDatagram(udpFixturePacket(53)); !ok {
		t.Fatal("valid query rejected")
	}
	for _, p := range [][]byte{udpFixturePacket(443), udpFixturePacket(3478), make([]byte, 4353), make([]byte, 9)} {
		if _, ok := decodeDNSDatagram(p); ok {
			t.Fatal("invalid packet accepted")
		}
	}
	for _, offset := range []int{0, 1, 2, 12} {
		p := udpFixturePacket(53)
		p[offset] = 0x80
		if _, ok := decodeDNSDatagram(p); ok {
			t.Fatal("invalid flags accepted")
		}
	}
	if udpSourceAllowed("192.0.2.1", net.IPv4(127, 0, 0, 1)) || !udpSourceAllowed("0.0.0.0", net.IPv4(127, 0, 0, 1)) {
		t.Fatal("source validation")
	}
	var counter atomic.Int64
	for i := 0; i < udpRequestLimit; i++ {
		if !reserveUDP(&counter, udpRequestLimit) {
			t.Fatal(i)
		}
	}
	if reserveUDP(&counter, udpRequestLimit) {
		t.Fatal("resource limit exceeded")
	}
}
func udpControlFixture(t *testing.T, tunnel *proxyTunnel, port int) (net.Conn, *net.UDPAddr) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		c, e := listener.Accept()
		if e == nil {
			defer c.Close()
			tunnel.accept(c)
		}
	}()
	c, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte{5, 1, 0})
	reply := make([]byte, 2)
	if _, err = io.ReadFull(c, reply); err != nil || !bytes.Equal(reply, []byte{5, 0}) {
		t.Fatal(reply, err)
	}
	req := []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(req[8:], uint16(port))
	c.Write(req)
	reply = make([]byte, 10)
	if _, err = io.ReadFull(c, reply); err != nil || reply[1] != 0 {
		t.Fatal(reply, err)
	}
	return c, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(binary.BigEndian.Uint16(reply[8:]))}
}
func TestUDPAssociationPinsSourceAndCancelsPendingQuery(t *testing.T) {
	b := NewBackend(&testHost{}, "{}")
	s := defaults()
	s["doh"] = "cloudflare"
	tunnel := newTunnel(b, s, object{}, "fixture", context.Background())
	defer tunnel.close()
	started := make(chan struct{}, 8)
	canceled := make(chan struct{}, 8)
	tunnel.requestClient.Transport = exitRoundTripper(func(r *http.Request) (*http.Response, error) {
		started <- struct{}{}
		<-r.Context().Done()
		canceled <- struct{}{}
		return nil, r.Context().Err()
	})
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	other, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	c, relay := udpControlFixture(t, tunnel, client.LocalAddr().(*net.UDPAddr).Port)
	other.WriteToUDP(udpFixturePacket(53), relay)
	client.WriteToUDP(udpFixturePacket(443), relay)
	select {
	case <-started:
		t.Fatal("wrong source or general UDP reached resolver")
	case <-time.After(100 * time.Millisecond):
	}
	client.WriteToUDP(udpFixturePacket(53), relay)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("valid DNS did not reach resolver")
	}
	c.Close()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("pending request survived TCP close")
	}
	deadline := time.Now().Add(time.Second)
	for tunnel.udpStats.associations.Load() != 0 || tunnel.udpStats.pending.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("resources not released")
		}
		time.Sleep(time.Millisecond)
	}
	if tunnel.udpStats.dropped.Load() != 2 {
		t.Fatal("wrong drop count", tunnel.udpStats.snapshot())
	}
}
func TestUDPRouteRejectsGeneralTrafficRegardlessOfIPFamily(t *testing.T) {
	for _, family := range []string{"auto", "ipv4", "ipv6", "dual"} {
		for _, mode := range []string{"include", "exclude"} {
			s := defaults()
			s["ipPreference"] = family
			s["splitMode"] = mode
			rules := mobileRouteRules(s)
			last := rules[len(rules)-1].(object)
			if str(last, "network") != "udp" || str(last, "action") != "reject" {
				t.Fatal("general UDP was not rejected", family, mode)
			}
		}
	}
}
