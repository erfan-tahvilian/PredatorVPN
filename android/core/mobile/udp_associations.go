// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"regexp"
	"sync/atomic"
	"time"
)

const udpAssociationLimit = 64
const udpRequestLimit = 128
const udpPerAssociationLimit = 16
const udpIdleTimeout = 120 * time.Second
const udpQueryTimeout = 18 * time.Second

type udpStats struct {
	associations, pending      atomic.Int64
	completed, failed, dropped atomic.Int64
	flows, sent, received      atomic.Int64
	candidate                  atomic.Bool
	providerLimited            bool
}

func (s *udpStats) snapshot() object {
	result := object{"mode": "dns-only", "active": s.associations.Load(), "pending": s.pending.Load(), "completed": s.completed.Load(), "failed": s.failed.Load(), "dropped": s.dropped.Load()}
	if s.candidate.Load() {
		result["mode"] = "candidate-relay"
		if s.providerLimited {
			result["portPolicy"] = "provider-limited"
		}
		result["flows"] = s.flows.Load()
		result["sent"] = s.sent.Load()
		result["received"] = s.received.Load()
	}
	return result
}
func reserveUDP(counter *atomic.Int64, limit int64) bool {
	for {
		n := counter.Load()
		if n >= limit {
			return false
		}
		if counter.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func udpSourceAllowed(host string, peer net.IP) bool {
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsUnspecified() || ip.Equal(peer))
}

var udpHostname = regexp.MustCompile("^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")

type dnsDatagram struct {
	host   string
	offset int
}

func decodeDNSDatagram(buf []byte) (dnsDatagram, bool) {
	if len(buf) < 10 || len(buf) > 4352 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
		return dnsDatagram{}, false
	}
	reader := bytes.NewReader(buf[4:])
	host, err := readAddress(reader, buf[3])
	if err != nil || buf[3] == 3 && !udpHostname.MatchString(host) {
		return dnsDatagram{}, false
	}
	var port [2]byte
	if _, err = io.ReadFull(reader, port[:]); err != nil || binary.BigEndian.Uint16(port[:]) != 53 {
		return dnsDatagram{}, false
	}
	offset := len(buf) - reader.Len()
	if !validDNSQuery(buf[offset:]) {
		return dnsDatagram{}, false
	}
	return dnsDatagram{host, offset}, true
}
func (t *proxyTunnel) udp(conn net.Conn, requestedHost string, requestedPort int) error {
	peer, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || !peer.IP.IsLoopback() || peer.IP.To4() == nil || !udpSourceAllowed(requestedHost, peer.IP) || !reserveUDP(&t.udpStats.associations, udpAssociationLimit) {
		conn.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
		return errors.New("UDP association denied")
	}
	defer t.udpStats.associations.Add(-1)
	ctx, cancel := context.WithCancel(t.ctx)
	defer cancel()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer udp.Close()
	if !t.track(udp) {
		return context.Canceled
	}
	defer t.untrack(udp)
	stop := context.AfterFunc(ctx, func() { udp.Close(); conn.Close() })
	defer stop()
	response := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(response[8:], uint16(udp.LocalAddr().(*net.UDPAddr).Port))
	if _, err = conn.Write(response); err != nil {
		return err
	}
	// EOF or unexpected bytes on the TCP control socket terminate the relay.
	go func() { var b [1]byte; conn.Read(b[:]); cancel() }()
	defer conn.Close()
	limit := make(chan struct{}, udpPerAssociationLimit)
	clientPort := requestedPort
	var relay *udpFlowRelay
	var clientEndpoint atomic.Pointer[net.UDPAddr]
	if t.udpFlowOpener != nil {
		t.udpStats.candidate.Store(true)
		relay = newUDPFlowRelay(ctx, t.udpFlowOpener, &t.udpStats, func(reply []byte) error {
			remote := clientEndpoint.Load()
			if remote == nil || ctx.Err() != nil {
				return context.Canceled
			}
			_, err := udp.WriteToUDP(reply, remote)
			return err
		})
		defer relay.close()
	}
	readSize := 4353
	if relay != nil {
		readSize = udpPacketMax + 1
	}
	readBuffer := make([]byte, readSize)
	udp.SetReadDeadline(time.Now().Add(udpIdleTimeout))
	for {
		n, remote, err := udp.ReadFromUDP(readBuffer)
		if err != nil {
			return nil
		}
		buf := readBuffer[:n]
		if !peer.IP.Equal(remote.IP) || (clientPort != 0 && remote.Port != clientPort) {
			t.udpStats.dropped.Add(1)
			continue
		}
		packet, valid := decodeDNSDatagram(buf)
		if !valid {
			general, ok := decodeUDPDatagram(buf)
			if relay == nil || !ok || general.port == 53 || t.udpStats.providerLimited && !providerUDPPort(general.port) {
				t.udpStats.dropped.Add(1)
				continue
			}
			if clientPort == 0 {
				clientPort = remote.Port
			}
			clientEndpoint.Store(remote)
			if relay.enqueue(general, buf) {
				udp.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			}
			continue
		}
		select {
		case limit <- struct{}{}:
		default:
			t.udpStats.dropped.Add(1)
			continue
		}
		if !reserveUDP(&t.udpStats.pending, udpRequestLimit) {
			<-limit
			t.udpStats.dropped.Add(1)
			continue
		}
		if clientPort == 0 {
			clientPort = remote.Port
		}
		udp.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		go func(buf []byte, remote *net.UDPAddr, packet dnsDatagram) {
			defer func() { <-limit; t.udpStats.pending.Add(-1) }()
			queryCtx, stop := context.WithTimeout(healthProbeContext(ctx), udpQueryTimeout)
			defer stop()
			answer, err := t.dns(queryCtx, buf[packet.offset:], packet.host)
			if queryCtx.Err() != nil {
				if ctx.Err() == nil {
					t.udpStats.failed.Add(1)
				}
				return
			}
			if err != nil || len(answer) > 4096 {
				t.udpStats.failed.Add(1)
				return
			}
			reply := append(append([]byte{}, buf[:packet.offset]...), answer...)
			if _, err = udp.WriteToUDP(reply, remote); err == nil {
				t.udpStats.completed.Add(1)
			} else if ctx.Err() == nil {
				t.udpStats.failed.Add(1)
			}
		}(append([]byte(nil), buf...), remote, packet)
	}
}
