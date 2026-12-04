// SPDX-License-Identifier: GPL-3.0-or-later
package main

// Experimental authenticated H3 CONNECT-UDP. The local worker never dials
// packet destinations. Only an internal, trusted construction path may
// enable UDPRelay. Each UDP flow has a separate HTTP request stream.
import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const maxUDPPayload = 65507
const maxCapsule = 65536

func capsuleInt(n uint64) []byte {
	switch {
	case n < 64:
		return []byte{byte(n)}
	case n < 16384:
		b := make([]byte, 2)
		binary.BigEndian.PutUint16(b, uint16(n)|0x4000)
		return b
	case n < 1073741824:
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(n)|0x80000000)
		return b
	default:
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, n|0xc000000000000000)
		return b
	}
}
func readCapsuleInt(r io.Reader) (uint64, error) {
	var b [8]byte
	if _, e := io.ReadFull(r, b[:1]); e != nil {
		return 0, e
	}
	n := 1 << (b[0] >> 6)
	b[0] &= 63
	if _, e := io.ReadFull(r, b[1:n]); e != nil {
		return 0, io.ErrUnexpectedEOF
	}
	var v uint64
	for _, c := range b[:n] {
		v = v<<8 | uint64(c)
	}
	return v, nil
}
func capsulePayload(data []byte) ([]byte, error) {
	if len(data) > maxUDPPayload {
		return nil, errors.New("UDP datagram exceeds limit")
	}
	frame := []byte{0}
	frame = append(frame, capsuleInt(uint64(len(data)+1))...)
	frame = append(frame, 0)
	return append(frame, data...), nil
}
func datagramPayload(data []byte) ([]byte, bool) {
	r := bytes.NewReader(data)
	id, err := readCapsuleInt(r)
	if err != nil || id != 0 || r.Len() > maxUDPPayload {
		return nil, false
	}
	return data[len(data)-r.Len():], true
}
func readCapsulePayload(r io.Reader) ([]byte, error) {
	for i := 0; i < 64; i++ {
		kind, e := readCapsuleInt(r)
		if e != nil {
			return nil, e
		}
		n, e := readCapsuleInt(r)
		if e != nil {
			return nil, e
		}
		if n > maxCapsule {
			return nil, errors.New("Capsule exceeds limit")
		}
		if kind != 0 {
			if _, e = io.CopyN(io.Discard, r, int64(n)); e != nil {
				return nil, e
			}
			continue
		}
		body := make([]byte, int(n))
		if _, e = io.ReadFull(r, body); e != nil {
			return nil, e
		}
		if data, ok := datagramPayload(body); ok {
			return data, nil
		}
	}
	return nil, errors.New("Unsupported datagram capsule sequence")
}
func udpTarget(host string, port int) bool {
	if port < 1 || port > 65535 || host == "" || len(host) > 253 {
		return false
	}
	if net.ParseIP(host) != nil {
		return !strings.Contains(host, "%")
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	for _, c := range host {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
func udpURL(authority, host string, port int) *url.URL {
	number := strconv.Itoa(port)
	return &url.URL{Scheme: "https", Host: authority, Path: "/.well-known/masque/udp/" + host + "/" + number + "/", RawPath: "/.well-known/masque/udp/" + strings.ReplaceAll(url.PathEscape(host), ":", "%3A") + "/" + number + "/"}
}

type udpStream struct {
	stream    *http3.RequestStream
	datagrams bool
}

func (s *udpStream) close() { s.stream.CancelRead(0); s.stream.CancelWrite(0) }
func (w *worker) openUDP(ctx context.Context, host string, port int) (*udpStream, error) {
	if !w.cfg.UDPRelay || !udpTarget(host, port) {
		return nil, errors.New("UDP transport unavailable")
	}
	child, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client, err := w.connection(child)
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
		return nil, errors.New("Peer has not negotiated Extended CONNECT")
	}
	stream, err := client.OpenRequestStream(child)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			stream.CancelRead(0)
			stream.CancelWrite(0)
		}
	}()
	stop := context.AfterFunc(child, func() { stream.CancelRead(0); stream.CancelWrite(0) })
	defer stop()
	stream.SetDeadline(time.Now().Add(10 * time.Second))
	authority := net.JoinHostPort(w.cfg.Host, strconv.Itoa(w.cfg.Port))
	w.tokenMu.RLock()
	token := w.token
	w.tokenMu.RUnlock()
	req := &http.Request{Method: http.MethodConnect, Proto: "connect-udp", URL: udpURL(authority, host, port), Host: authority, Header: make(http.Header)}
	req.Header.Set("Proxy-Authorization", "Bearer "+token)
	req.Header.Set("Capsule-Protocol", "?1")
	req.Header.Set("User-Agent", firefoxUserAgent())
	if err = stream.SendRequestHeader(req); err != nil {
		return nil, err
	}
	response, err := stream.ReadResponse()
	if err != nil {
		return nil, err
	}
	if response.StatusCode/100 != 2 {
		return nil, &connectError{Status: response.StatusCode, Quota: map[string]string{"limit": response.Header.Get("X-Quota-Limit"), "remaining": response.Header.Get("X-Quota-Remaining"), "reset": response.Header.Get("X-Quota-Reset")}}
	}
	if response.Header.Get("Capsule-Protocol") != "?1" {
		return nil, errors.New("Peer did not confirm Capsule Protocol")
	}
	if child.Err() != nil || !stop() {
		return nil, context.Canceled
	}
	stream.SetDeadline(time.Time{})
	ok = true
	return &udpStream{stream: stream, datagrams: settings.EnableDatagrams}, nil
}
func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, e := w.Write(b)
		if e != nil {
			return e
		}
		if n <= 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
func (s *udpStream) send(payload []byte) error {
	if len(payload) > maxUDPPayload {
		return errors.New("UDP datagram exceeds limit")
	}
	if s.datagrams {
		data := append([]byte{0}, payload...)
		err := s.stream.SendDatagram(data)
		if err == nil {
			return nil
		}
		// Only an unsent, oversized datagram can fall back to a capsule. Never
		// retry packets when their delivery is unknown.
		var large *quic.DatagramTooLargeError
		if !errors.As(err, &large) {
			return err
		}
	}
	data, err := capsulePayload(payload)
	if err != nil {
		return err
	}
	return writeAll(s.stream, data)
}
func readLocalDatagram(r io.Reader) ([]byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > maxUDPPayload {
		return nil, errors.New("Invalid UDP frame length")
	}
	data := make([]byte, n)
	_, err := io.ReadFull(r, data)
	return data, err
}
func writeLocalDatagram(w io.Writer, data []byte) error {
	if len(data) > maxUDPPayload {
		return errors.New("Invalid UDP frame length")
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(data)))
	if err := writeAll(w, size[:]); err != nil {
		return err
	}
	return writeAll(w, data)
}
func (s *udpStream) bridge(conn net.Conn) {
	ctx, cancel := context.WithCancel(context.Background())
	var once sync.Once
	closeAll := func() { once.Do(func() { cancel(); conn.Close(); s.close() }) }
	defer closeAll()
	var wg sync.WaitGroup
	var mu sync.Mutex
	reply := func(data []byte) error { mu.Lock(); defer mu.Unlock(); return writeLocalDatagram(conn, data) }
	pump := func(fn func()) { wg.Add(1); go func() { defer wg.Done(); defer closeAll(); fn() }() }
	pump(func() {
		for {
			p, e := readLocalDatagram(conn)
			if e != nil || s.send(p) != nil {
				return
			}
		}
	})
	pump(func() {
		for {
			p, e := readCapsulePayload(s.stream)
			if e != nil || reply(p) != nil {
				return
			}
		}
	})
	if s.datagrams {
		pump(func() {
			for {
				p, e := s.stream.ReceiveDatagram(ctx)
				if e != nil {
					return
				}
				if data, ok := datagramPayload(p); ok && reply(data) != nil {
					return
				}
			}
		})
	}
	wg.Wait()
}
func (w *worker) handleUDP(conn net.Conn, target destination) {
	if !w.cfg.UDPRelay || w.udpActive.Add(1) > 128 {
		if w.cfg.UDPRelay {
			w.udpActive.Add(-1)
		}
		frame(conn, map[string]any{"ok": false, "error": "UDP transport unavailable"})
		return
	}
	defer w.udpActive.Add(-1)
	stream, err := w.openUDP(context.Background(), target.Host, target.Port)
	if err != nil {
		reply := map[string]any{"ok": false, "error": "HTTP/3 UDP negotiation failed"}
		var rejected *connectError
		if errors.As(err, &rejected) {
			reply["status"] = rejected.Status
			reply["quota"] = rejected.Quota
		}
		frame(conn, reply)
		return
	}
	defer stream.close()
	if frame(conn, map[string]any{"ok": true}) != nil {
		return
	}
	conn.SetDeadline(time.Time{})
	stream.bridge(conn)
}
