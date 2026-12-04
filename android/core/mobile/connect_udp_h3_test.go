// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"bytes"
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/quic-go/http3"
)

func TestCandidateUDPOverHTTP3(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer origin.Close()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	server := &http3.Server{TLSConfig: origin.TLS, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Proto != "connect-udp" || (r.URL.Path != "/.well-known/masque/udp/127.0.0.1/5301/" && r.URL.Path != "/.well-known/masque/udp/127.0.0.1/443/") || r.Header.Get("Capsule-Protocol") != "?1" || r.Header.Get("Proxy-Authorization") != "Bearer fixture" {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Capsule-Protocol", "?1")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		for {
			p, e := readUDPDatagram(r.Body)
			if e != nil {
				return
			}
			frame, e := encodeUDPDatagram(p)
			if e != nil {
				return
			}
			if _, e = w.Write(frame); e != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	})}
	go server.Serve(pc)
	defer server.Close()
	b := NewBackend(&testHost{}, "{}")
	b.roots = x509.NewCertPool()
	b.roots.AddCert(origin.Certificate())
	p := pc.LocalAddr().(*net.UDPAddr).Port
	settings := defaults()
	settings["transport"] = "h3"
	tunnel, err := newTunnelWithUDPContract(b, settings, object{"host": "127.0.0.1", "port": p}, "fixture", context.Background(), udpProviderContract{authority: pc.LocalAddr().String(), protocol: "h3", template: "/.well-known/masque/udp/{target_host}/{target_port}/"})
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	flow, err := tunnel.udpFlowOpener(ctx, "127.0.0.1", 5301)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	for _, p := range [][]byte{[]byte("fixture"), bytes.Repeat([]byte{9}, 1400)} {
		if err = flow.Send(p); err != nil {
			t.Fatal(err)
		}
		reply, e := flow.Receive()
		if e != nil || !bytes.Equal(reply, p) {
			t.Fatal("UDP echo mismatch", e)
		}
	}
	limited := newProviderUDPTunnel(b, settings, object{"host": "127.0.0.1", "port": p}, "fixture", context.Background())
	defer limited.close()
	if _, e := limited.udpFlowOpener(ctx, "127.0.0.1", 5301); e == nil {
		t.Fatal("unlisted UDP port accepted")
	}
	runtimeFlow, e := limited.udpFlowOpener(ctx, "127.0.0.1", 443)
	if e != nil {
		t.Fatal("provider-limited H3", e)
	}
	defer runtimeFlow.Close()
	payload := []byte("provider H3 fixture")
	if e = runtimeFlow.Send(payload); e != nil {
		t.Fatal(e)
	}
	reply, e := runtimeFlow.Receive()
	if e != nil || !bytes.Equal(reply, payload) {
		t.Fatal("provider H3 echo", e)
	}
	if limited.up.Load() != int64(len(payload)) || limited.down.Load() != int64(len(payload)) {
		t.Fatal("H3 parent traffic double counted")
	}
	cancel()
	if _, e := flow.Receive(); e == nil {
		t.Fatal("flow still open")
	}
}

// Local TLS fixture confirms real QUIC datagrams, not merely a successful
// CONNECT or capsule echo. Also proves that an oversized unsent datagram
// can use capsules, and that both paths count bytes exactly once.
func TestCandidateUDPOverHTTP3Datagrams(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer origin.Close()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	datagrams := make(chan int, 4)
	capsules := make(chan int, 4)
	srv := &http3.Server{TLSConfig: origin.TLS, EnableDatagrams: true, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Proto != "connect-udp" || r.Header.Get("Proxy-Authorization") != "Bearer fixture" || r.Header.Get("Capsule-Protocol") != "?1" {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Capsule-Protocol", "?1")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		stream := w.(http3.HTTPStreamer).HTTPStream()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		defer stream.CancelRead(0)
		defer stream.CancelWrite(0)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				raw, e := stream.ReceiveDatagram(ctx)
				if e != nil {
					return
				}
				if len(raw) < 1 || raw[0] != 0 {
					continue
				}
				select {
				case datagrams <- len(raw) - 1:
				case <-ctx.Done():
					return
				}
				if stream.SendDatagram(raw) != nil {
					return
				}
			}
		}()
		for {
			p, e := readUDPDatagram(stream)
			if e != nil {
				break
			}
			select {
			case capsules <- len(p):
			case <-ctx.Done():
				break
			}
			frame, e := encodeUDPDatagram(p)
			if e != nil {
				break
			}
			if _, e = stream.Write(frame); e != nil {
				break
			}
		}
		cancel()
		<-done
	})}
	go srv.Serve(pc)
	defer srv.Close()
	b := NewBackend(&testHost{}, "{}")
	b.roots = x509.NewCertPool()
	b.roots.AddCert(origin.Certificate())
	settings := defaults()
	settings["transport"] = "h3"
	tunnel := newProviderUDPTunnel(b, settings, object{"host": "127.0.0.1", "port": pc.LocalAddr().(*net.UDPAddr).Port}, "fixture", context.Background())
	defer tunnel.close()
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	flow, e := tunnel.udpFlowOpener(ctx, "127.0.0.1", 443)
	if e != nil {
		t.Fatal(e)
	}
	defer flow.Close()
	native, ok := flow.(*h3UDPFlow)
	if !ok || !native.datagrams {
		t.Fatal("H3 datagrams not negotiated")
	}
	small := []byte("actual QUIC datagram")
	large := bytes.Repeat([]byte{7}, 4000)
	for _, p := range [][]byte{small, large} {
		if e = flow.Send(p); e != nil {
			t.Fatal(e)
		}
		got, e := flow.Receive()
		if e != nil || !bytes.Equal(got, p) {
			t.Fatal("echo mismatch", e)
		}
	}
	select {
	case n := <-datagrams:
		if n != len(small) {
			t.Fatal("wrong datagram size")
		}
	case <-ctx.Done():
		t.Fatal("no QUIC datagram received")
	}
	select {
	case n := <-capsules:
		if n != len(large) {
			t.Fatal("wrong capsule size")
		}
	case <-ctx.Done():
		t.Fatal("no oversized capsule received")
	}
	expected := int64(len(small) + len(large))
	if tunnel.up.Load() != expected || tunnel.down.Load() != expected {
		t.Fatal("traffic counted incorrectly")
	}
	cancel()
	if _, e = flow.Receive(); e == nil {
		t.Fatal("flow stayed open")
	}
}
