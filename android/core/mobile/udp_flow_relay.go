// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Candidate data plane. The opener is supplied only by trusted transport
// integration; this relay itself never sends a packet to an external address.
const udpPacketMax = 65507
const udpFlowLimit = 128
const udpAssociationFlowLimit = 8
const udpQueuePackets = 16
const udpQueueBytes = 131072
const udpFlowIdle = 30 * time.Second

var udpFlowClock = time.Now()

func udpFlowTick() int64 { return time.Since(udpFlowClock).Nanoseconds() }

type udpPacket struct {
	host         string
	port, offset int
}

func decodeUDPDatagram(buf []byte) (udpPacket, bool) {
	if len(buf) < 7 || len(buf) > udpPacketMax || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
		return udpPacket{}, false
	}
	reader := bytes.NewReader(buf[4:])
	host, err := readAddress(reader, buf[3])
	if err != nil || (buf[3] == 3 && !udpHostname.MatchString(host)) {
		return udpPacket{}, false
	}
	var number [2]byte
	if _, err = io.ReadFull(reader, number[:]); err != nil {
		return udpPacket{}, false
	}
	port := int(binary.BigEndian.Uint16(number[:]))
	if port == 0 {
		return udpPacket{}, false
	}
	return udpPacket{host, port, len(buf) - reader.Len()}, true
}

type tunneledUDPFlow interface {
	Send([]byte) error
	Receive() ([]byte, error)
	Close() error
}
type udpFlowOpener func(context.Context, string, int) (tunneledUDPFlow, error)
type udpFlowRelay struct {
	ctx    context.Context
	cancel context.CancelFunc
	open   udpFlowOpener
	stats  *udpStats
	reply  func([]byte) error
	mu     sync.Mutex
	flows  map[string]*udpRelayFlow
}
type udpRelayFlow struct {
	ctx    context.Context
	cancel context.CancelFunc
	queue  chan []byte
	header []byte
	bytes  int
	last   atomic.Int64
}

func newUDPFlowRelay(ctx context.Context, open udpFlowOpener, stats *udpStats, reply func([]byte) error) *udpFlowRelay {
	child, cancel := context.WithCancel(ctx)
	return &udpFlowRelay{ctx: child, cancel: cancel, open: open, stats: stats, reply: reply, flows: make(map[string]*udpRelayFlow)}
}
func (r *udpFlowRelay) close() { r.cancel() }
func (r *udpFlowRelay) enqueue(packet udpPacket, buf []byte) bool {
	if r.ctx.Err() != nil || packet.port == 53 {
		r.stats.dropped.Add(1)
		return false
	}
	key := net.JoinHostPort(strings.ToLower(packet.host), strconv.Itoa(packet.port))
	r.mu.Lock()
	defer r.mu.Unlock()
	f := r.flows[key]
	if f == nil {
		if len(r.flows) >= udpAssociationFlowLimit || !reserveUDP(&r.stats.flows, udpFlowLimit) {
			r.stats.dropped.Add(1)
			return false
		}
		ctx, cancel := context.WithCancel(r.ctx)
		f = &udpRelayFlow{ctx: ctx, cancel: cancel, queue: make(chan []byte, udpQueuePackets), header: append([]byte(nil), buf[:packet.offset]...)}
		f.last.Store(udpFlowTick())
		r.flows[key] = f
		go r.run(key, f, packet.host, packet.port)
	}
	payload := buf[packet.offset:]
	if f.ctx.Err() != nil || len(f.queue) >= udpQueuePackets || f.bytes+len(payload) > udpQueueBytes {
		r.stats.dropped.Add(1)
		return false
	}
	f.queue <- append([]byte(nil), payload...)
	f.bytes += len(payload)
	f.last.Store(udpFlowTick())
	return true
}
func (r *udpFlowRelay) run(key string, f *udpRelayFlow, host string, port int) {
	defer func() {
		f.cancel()
		r.mu.Lock()
		if r.flows[key] == f {
			delete(r.flows, key)
		}
		r.mu.Unlock()
		r.stats.flows.Add(-1)
	}()
	// Idle supervision covers pending negotiation too; no new flow takes this
	// reservation until its opener and both pumps actually finish.
	timerDone := make(chan struct{})
	go func() {
		defer close(timerDone)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-f.ctx.Done():
				return
			case <-ticker.C:
				if time.Duration(udpFlowTick()-f.last.Load()) >= udpFlowIdle {
					f.cancel()
					return
				}
			}
		}
	}()
	defer func() { f.cancel(); <-timerDone }()
	flow, err := r.open(f.ctx, host, port)
	if err != nil {
		if f.ctx.Err() == nil {
			r.stats.failed.Add(1)
		}
		return
	}
	if flow == nil {
		r.stats.failed.Add(1)
		return
	}
	var once sync.Once
	closeFlow := func() { once.Do(func() { f.cancel(); flow.Close() }) }
	stop := context.AfterFunc(f.ctx, closeFlow)
	defer func() { stop(); closeFlow() }()
	if f.ctx.Err() != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer closeFlow()
		for {
			select {
			case <-f.ctx.Done():
				return
			case payload := <-f.queue:
				r.mu.Lock()
				f.bytes -= len(payload)
				r.mu.Unlock()
				if f.ctx.Err() != nil {
					return
				}
				if err := flow.Send(payload); err != nil {
					if f.ctx.Err() == nil {
						r.stats.failed.Add(1)
					}
					return
				}
				if f.ctx.Err() == nil {
					r.stats.sent.Add(1)
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer closeFlow()
		for {
			payload, err := flow.Receive()
			if err != nil {
				if f.ctx.Err() == nil && err != io.EOF {
					r.stats.failed.Add(1)
				}
				return
			}
			if f.ctx.Err() != nil {
				return
			}
			if len(payload)+len(f.header) > udpPacketMax {
				r.stats.dropped.Add(1)
				continue
			}
			f.last.Store(udpFlowTick())
			if err = r.reply(append(append([]byte(nil), f.header...), payload...)); err != nil {
				if f.ctx.Err() == nil {
					r.stats.failed.Add(1)
				}
				return
			}
			if f.ctx.Err() == nil {
				r.stats.received.Add(1)
			}
		}
	}()
	wg.Wait()
}
