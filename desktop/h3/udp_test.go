// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestUDPBridge(t *testing.T) {
	for _, datagrams := range []bool{false, true} {
		t.Run(map[bool]string{false: "capsules", true: "datagrams"}[datagrams], func(t *testing.T) {
			cert, err := tls.LoadX509KeyPair("../../tests/fixtures/localhost-cert.pem", "../../tests/fixtures/localhost-test-key.pem")
			if err != nil {
				t.Fatal(err)
			}
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			pem, err := os.ReadFile("../../tests/fixtures/localhost-cert.pem")
			if err != nil || !roots.AppendCertsFromPEM(pem) {
				t.Fatal("fixture certificate")
			}
			server := &http3.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}, QUICConfig: &quic.Config{EnableDatagrams: datagrams}, EnableDatagrams: datagrams, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "CONNECT" || r.Proto != "connect-udp" || r.URL.Path != "/.well-known/masque/udp/127.0.0.1/5301/" || r.Header.Get("Proxy-Authorization") != "Bearer fixture" || r.Header.Get("Capsule-Protocol") != "?1" {
					w.WriteHeader(403)
					return
				}
				w.Header().Set("Capsule-Protocol", "?1")
				w.WriteHeader(200)
				stream := w.(http3.HTTPStreamer).HTTPStream()
				if datagrams {
					p, e := stream.ReceiveDatagram(r.Context())
					if e == nil {
						stream.SendDatagram(p)
					}
				} else {
					for i := 0; i < 2; i++ {
						p, e := readCapsulePayload(stream)
						if e != nil {
							return
						}
						b, _ := capsulePayload(p)
						if writeAll(stream, b) != nil {
							return
						}
					}
				}
				<-r.Context().Done()
			})}
			go server.Serve(pc)
			defer server.Close()
			worker := &worker{cfg: config{Host: "localhost", Edge: "127.0.0.1", Port: pc.LocalAddr().(*net.UDPAddr).Port, UDPRelay: true, Secret: "fixture-secret"}, token: "fixture", tlsConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", NextProtos: []string{"h3"}}}
			defer worker.close()
			a, b := net.Pipe()
			defer b.Close()
			b.SetDeadline(time.Now().Add(8 * time.Second))
			done := make(chan struct{})
			go func() { worker.handle(a); close(done) }()
			if err := frame(b, destination{Host: "127.0.0.1", Port: 5301, Secret: "fixture-secret", Mode: "udp"}); err != nil {
				t.Fatal(err)
			}
			response, err := readLocalDatagram(b)
			if err != nil {
				t.Fatal(err)
			}
			var ready struct{ Ok bool }
			if json.Unmarshal(response, &ready) != nil || !ready.Ok {
				t.Fatalf("relay rejected: %s", response)
			}
			packets := [][]byte{[]byte("authenticated UDP fixture")}
			if !datagrams {
				packets = append(packets, bytes.Repeat([]byte{7}, 4096))
			}
			for _, p := range packets {
				if err := writeLocalDatagram(b, p); err != nil {
					t.Fatal(err)
				}
				got, err := readLocalDatagram(b)
				if err != nil || !bytes.Equal(got, p) {
					t.Fatalf("echo mismatch: %v", err)
				}
			}
			b.Close()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("relay did not release")
			}
			if worker.udpActive.Load() != 0 {
				t.Fatal("active flow leak")
			}
		})
	}
}
func TestUDPDisabled(t *testing.T) {
	w := &worker{}
	if _, err := w.openUDP(context.Background(), "localhost", 53); err == nil {
		t.Fatal("UDP enabled without contract")
	}
}
