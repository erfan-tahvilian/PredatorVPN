// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Experimental HTTP/2 CONNECT-UDP. The production route and SOCKS policy
// deliberately do not call this until authenticated provider support is proven.
const maxUDPDatagram = 65507
const maxUDPCapsule = 65536

func capsuleInt(value uint64) ([]byte, error) {
	switch {
	case value < 64:
		return []byte{byte(value)}, nil
	case value < 16384:
		b := make([]byte, 2)
		binary.BigEndian.PutUint16(b, uint16(value)|0x4000)
		return b, nil
	case value < 1073741824:
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(value)|0x80000000)
		return b, nil
	case value < 1<<62:
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, value|0xc000000000000000)
		return b, nil
	default:
		return nil, errors.New("Invalid capsule integer")
	}
}
func readCapsuleInt(r io.Reader) (uint64, error) {
	var b [8]byte
	if _, err := io.ReadFull(r, b[:1]); err != nil {
		return 0, err
	}
	n := 1 << (b[0] >> 6)
	b[0] &= 63
	if _, err := io.ReadFull(r, b[1:n]); err != nil {
		return 0, io.ErrUnexpectedEOF
	}
	var v uint64
	for _, c := range b[:n] {
		v = v<<8 | uint64(c)
	}
	return v, nil
}
func encodeUDPDatagram(payload []byte) ([]byte, error) {
	if len(payload) > maxUDPDatagram {
		return nil, errors.New("UDP datagram exceeds limit")
	}
	length, _ := capsuleInt(uint64(len(payload) + 1))
	out := make([]byte, 0, len(payload)+len(length)+2)
	out = append(out, 0)
	out = append(out, length...)
	out = append(out, 0)
	out = append(out, payload...)
	return out, nil
}
func readUDPDatagram(r io.Reader) ([]byte, error) {
	for skipped := 0; skipped < 64; skipped++ {
		kind, err := readCapsuleInt(r)
		if err != nil {
			return nil, err
		}
		length, err := readCapsuleInt(r)
		if err != nil {
			return nil, io.ErrUnexpectedEOF
		}
		if length > maxUDPCapsule {
			return nil, errors.New("Capsule exceeds limit")
		}
		if kind != 0 {
			if _, err = io.CopyN(io.Discard, r, int64(length)); err != nil {
				return nil, err
			}
			continue
		}
		body := make([]byte, int(length))
		if _, err = io.ReadFull(r, body); err != nil {
			return nil, err
		}
		br := bytes.NewReader(body)
		id, err := readCapsuleInt(br)
		if err != nil {
			return nil, errors.New("Invalid datagram context")
		}
		if id != 0 {
			continue
		}
		if br.Len() > maxUDPDatagram {
			return nil, errors.New("UDP datagram exceeds limit")
		}
		return body[len(body)-br.Len():], nil
	}
	return nil, errors.New("Too many unsupported capsules")
}
func connectUDPURL(authority, destination string, port int) (*url.URL, error) {
	if _, err := h1Authority(authority); err != nil {
		return nil, err
	}
	if _, err := h1Authority(net.JoinHostPort(destination, strconv.Itoa(port))); err != nil {
		return nil, err
	}
	path := "/.well-known/masque/udp/" + destination + "/" + strconv.Itoa(port) + "/"
	encoded := "/.well-known/masque/udp/" + strings.ReplaceAll(url.PathEscape(destination), ":", "%3A") + "/" + strconv.Itoa(port) + "/"
	return &url.URL{Scheme: "https", Host: authority, Path: path, RawPath: encoded}, nil
}

type candidateUDPFlow struct {
	t              *proxyTunnel
	reader         io.ReadCloser
	writer         *io.PipeWriter
	cancel         context.CancelFunc
	stop           func() bool
	once           sync.Once
	sendMu, readMu sync.Mutex
}

func (f *candidateUDPFlow) Send(payload []byte) error {
	frame, err := encodeUDPDatagram(payload)
	if err != nil {
		return err
	}
	f.sendMu.Lock()
	defer f.sendMu.Unlock()
	n, err := f.writer.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	if err == nil {
		f.t.up.Add(int64(len(payload)))
	}
	return err
}
func (f *candidateUDPFlow) Receive() ([]byte, error) {
	f.readMu.Lock()
	defer f.readMu.Unlock()
	payload, err := readUDPDatagram(f.reader)
	if err == nil {
		f.t.down.Add(int64(len(payload)))
	}
	return payload, err
}
func (f *candidateUDPFlow) Close() error {
	f.once.Do(func() { f.stop(); f.cancel(); f.writer.Close(); f.reader.Close(); f.t.untrack(f) })
	return nil
}

// This is an internal contract supplied only after provider support is independently
// established; it is not read from user settings or inferred from HTTP/3 support.
type udpProviderContract struct{ authority, protocol, template string }

func (t *proxyTunnel) verifiedUDPFlowOpener(contract udpProviderContract) (udpFlowOpener, error) {
	authority := net.JoinHostPort(str(t.server, "host"), strconv.Itoa(int(num(t.server, "port"))))
	if contract.authority != authority || (contract.protocol != "h2" && contract.protocol != "h3") || contract.protocol != str(t.settings, "transport") || contract.template != "/.well-known/masque/udp/{target_host}/{target_port}/" {
		return nil, errors.New("Unverified UDP provider contract")
	}
	return func(ctx context.Context, host string, port int) (tunneledUDPFlow, error) {
		return t.openConnectUDP(ctx, host, port)
	}, nil
}
func (t *proxyTunnel) openConnectUDP(ctx context.Context, destination string, port int) (tunneledUDPFlow, error) {
	authority := net.JoinHostPort(str(t.server, "host"), strconv.Itoa(int(num(t.server, "port"))))
	target, err := connectUDPURL(authority, destination, port)
	if err != nil {
		return nil, err
	}
	child, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(t.ctx, cancel)
	timer := time.AfterFunc(10*time.Second, cancel)
	defer timer.Stop()
	success := false
	defer func() {
		if !success {
			stop()
			cancel()
		}
	}()
	mode := str(t.settings, "transport")
	if mode == "h3" {
		if yes(obj(t.settings, "upstream"), "enabled") {
			return nil, errors.New("HTTP/3 UDP requires direct transport to the verified edge")
		}
		flow, e := t.openH3UDP(child, target, cancel, stop, timer)
		if e != nil {
			return nil, e
		}
		success = true
		return flow, nil
	}
	if mode != "h2" {
		return nil, errors.New("UDP transport unavailable")
	}
	session, err := t.session(child)
	if err != nil {
		return nil, err
	}
	reader, writer := io.Pipe()
	defer func() {
		if !success {
			reader.Close()
			writer.Close()
		}
	}()
	req, err := http.NewRequestWithContext(child, http.MethodConnect, target.String(), reader)
	if err != nil {
		return nil, err
	}
	req.ContentLength = -1
	req.Header.Set(":protocol", "connect-udp")
	req.Header.Set("Capsule-Protocol", "?1")
	t.authorizeConnect(req)
	response, err := session.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !success {
			response.Body.Close()
		}
	}()
	if response.StatusCode/100 != 2 {
		return nil, fmt.Errorf("CONNECT-UDP rejected (%d)", response.StatusCode)
	}
	if response.Header.Get("Capsule-Protocol") != "?1" {
		return nil, errors.New("Peer did not confirm Capsule Protocol")
	}
	if !timer.Stop() || child.Err() != nil {
		return nil, context.Canceled
	}
	flow := &candidateUDPFlow{t: t, reader: response.Body, writer: writer, cancel: cancel, stop: stop}
	if !t.track(flow) {
		return nil, context.Canceled
	}
	success = true
	context.AfterFunc(child, func() { flow.Close() })
	return flow, nil
}
