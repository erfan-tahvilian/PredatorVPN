// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
)

// The stream is exclusively to the authenticated edge. No direct destination
// dialing or unnegotiated datagram fallback is permitted. A bounded queue
// limits the memory used by a slow SOCKS consumer.
type h3UDPFlow struct {
	t         *proxyTunnel
	stream    http3.RequestStream
	datagrams bool
	ctx       context.Context
	cancel    context.CancelFunc
	stop      func() bool
	once      sync.Once
	sendMu    sync.Mutex
	incoming  chan []byte
}

func (f *h3UDPFlow) Close() error {
	f.once.Do(func() {
		f.stop()
		f.cancel()
		f.stream.CancelRead(0)
		f.stream.CancelWrite(0)
		f.t.untrack(f)
	})
	return nil
}

func (f *h3UDPFlow) Send(payload []byte) error {
	if len(payload) > maxUDPDatagram {
		return errors.New("UDP datagram exceeds limit")
	}
	f.sendMu.Lock()
	defer f.sendMu.Unlock()
	if err := f.ctx.Err(); err != nil {
		return err
	}
	if f.datagrams {
		err := f.stream.SendDatagram(append([]byte{0}, payload...))
		if err == nil {
			f.t.up.Add(int64(len(payload)))
			return nil
		}
		var tooLarge *quic.DatagramTooLargeError
		if !errors.As(err, &tooLarge) {
			return err
		}
		// The QUIC implementation rejected the oversized packet without sending
		// it. Other failures cannot establish that and must not retry a packet.
	}
	frame, err := encodeUDPDatagram(payload)
	if err != nil {
		return err
	}
	n, err := f.stream.Write(frame)
	if err == nil && n != len(frame) {
		err = io.ErrShortWrite
	}
	if err == nil {
		f.t.up.Add(int64(len(payload)))
	}
	return err
}
func (f *h3UDPFlow) Receive() ([]byte, error) {
	select {
	case <-f.ctx.Done():
		return nil, f.ctx.Err()
	case p := <-f.incoming:
		if err := f.ctx.Err(); err != nil {
			return nil, err
		}
		f.t.down.Add(int64(len(p)))
		return p, nil
	}
}
func (f *h3UDPFlow) deliver(p []byte) bool {
	select {
	case <-f.ctx.Done():
		return false
	case f.incoming <- p:
		return true
	}
}
func (f *h3UDPFlow) readCapsules() {
	defer f.Close()
	for {
		p, e := readUDPDatagram(f.stream)
		if e != nil || !f.deliver(p) {
			return
		}
	}
}
func (f *h3UDPFlow) readDatagrams() {
	defer f.Close()
	for {
		raw, e := f.stream.ReceiveDatagram(f.ctx)
		if e != nil {
			return
		}
		reader := bytes.NewReader(raw)
		id, e := readCapsuleInt(reader)
		if e != nil || id != 0 || reader.Len() > maxUDPDatagram {
			continue
		}
		// The unreliable path may drop packets when the bounded queue is full.
		p := append([]byte(nil), raw[len(raw)-reader.Len():]...)
		select {
		case <-f.ctx.Done():
			return
		case f.incoming <- p:
		default:
		}
	}
}
func (t *proxyTunnel) openH3UDP(child context.Context, target *url.URL, cancel context.CancelFunc, stop func() bool, timer *time.Timer) (tunneledUDPFlow, error) {
	client, err := t.h3Session(child)
	if err != nil {
		return nil, err
	}
	select {
	case <-client.ReceivedSettings():
	case <-child.Done():
		return nil, child.Err()
	}
	settings := client.Settings()
	if settings == nil || !settings.EnableExtendedConnect {
		return nil, errors.New("Peer did not negotiate Extended CONNECT")
	}
	stream, err := client.OpenRequestStream(child)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			stream.CancelRead(0)
			stream.CancelWrite(0)
		}
	}()
	cancelStream := context.AfterFunc(child, func() { stream.CancelRead(0); stream.CancelWrite(0) })
	defer func() {
		if !success {
			cancelStream()
		}
	}()
	stream.SetDeadline(time.Now().Add(10 * time.Second))
	req, err := http.NewRequestWithContext(child, http.MethodConnect, target.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Proto = "connect-udp"
	req.Header.Set("Capsule-Protocol", "?1")
	t.authorizeConnect(req)
	if err = stream.SendRequestHeader(req); err != nil {
		return nil, err
	}
	response, err := stream.ReadResponse()
	if err != nil {
		return nil, err
	}
	if response.StatusCode/100 != 2 {
		return nil, fmt.Errorf("CONNECT-UDP rejected (%d)", response.StatusCode)
	}
	if response.Header.Get("Capsule-Protocol") != "?1" {
		return nil, errors.New("Peer did not confirm Capsule Protocol")
	}
	if !timer.Stop() || child.Err() != nil {
		return nil, context.Canceled
	}
	stream.SetDeadline(time.Time{})
	f := &h3UDPFlow{t: t, stream: stream, datagrams: settings.EnableDatagrams, ctx: child, cancel: cancel, stop: stop, incoming: make(chan []byte, 32)}
	if !t.track(f) {
		return nil, context.Canceled
	}
	success = true
	context.AfterFunc(child, func() { f.Close() })
	go f.readCapsules()
	if f.datagrams {
		go f.readDatagrams()
	}
	return f, nil
}
