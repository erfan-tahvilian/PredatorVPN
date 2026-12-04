// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"bytes"
	"context"
	"crypto/x509"
	"golang.org/x/net/http2"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCandidateUDPCapsuleCodec(t *testing.T) {
	for _, n := range []uint64{0, 63, 64, 16383, 16384, 1073741824, 1<<62 - 1} {
		b, err := capsuleInt(n)
		if err != nil {
			t.Fatal(err)
		}
		v, err := readCapsuleInt(bytes.NewReader(b))
		if err != nil || v != n {
			t.Fatal(n, v, err)
		}
	}
	var buf bytes.Buffer
	buf.Write([]byte{29, 3, 1, 2, 3, 0, 2, 1, 99})
	packets := [][]byte{{}, []byte("voice fixture"), bytes.Repeat([]byte{77}, 1400), bytes.Repeat([]byte{33}, maxUDPDatagram)}
	for _, p := range packets {
		frame, err := encodeUDPDatagram(p)
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(frame)
	}
	for _, p := range packets {
		got, err := readUDPDatagram(&buf)
		if err != nil || !bytes.Equal(got, p) {
			t.Fatal(len(got), err)
		}
	}
	if _, err := readUDPDatagram(&buf); err != io.EOF {
		t.Fatal(err)
	}
	oversized, _ := capsuleInt(maxUDPCapsule + 1)
	if _, err := readUDPDatagram(bytes.NewReader(append([]byte{0}, oversized...))); err == nil {
		t.Fatal("oversized capsule")
	}
	if _, err := encodeUDPDatagram(make([]byte, maxUDPDatagram+1)); err == nil {
		t.Fatal("oversized datagram")
	}
	address, err := connectUDPURL("localhost:443", "2001:db8::1", 443)
	if err != nil || address.EscapedPath() != "/.well-known/masque/udp/2001%3Adb8%3A%3A1/443/" {
		t.Fatal(address, err)
	}
}
func TestCandidateUDPRealTLSAndEcho(t *testing.T) {
	// x/net's server-side Extended CONNECT is opt-in at process startup. Enable
	// it only in this isolated fixture subprocess, not in the application.
	if os.Getenv("PREDATOR_TEST_EXTENDED_CONNECT") != "1" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestCandidateUDPRealTLSAndEcho$", "-test.v")
		env := []string{}
		for _, v := range os.Environ() {
			if !strings.HasPrefix(v, "GODEBUG=") && !strings.HasPrefix(v, "PREDATOR_TEST_EXTENDED_CONNECT=") {
				env = append(env, v)
			}
		}
		cmd.Env = append(env, "GODEBUG=http2xconnect=1", "PREDATOR_TEST_EXTENDED_CONNECT=1")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, output)
		}
		t.Log(string(output))
		return
	}
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 65535)
		for {
			n, addr, e := echo.ReadFromUDP(b)
			if e != nil {
				return
			}
			echo.WriteToUDP(b[:n], addr)
		}
	}()
	port := echo.LocalAddr().(*net.UDPAddr).Port
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Header.Get(":protocol") != "connect-udp" || r.Header.Get("Capsule-Protocol") != "?1" || r.Header.Get("Proxy-Authorization") != "Bearer fixture" || (r.URL.Path != "/.well-known/masque/udp/127.0.0.1/"+strconv.Itoa(port)+"/" && r.URL.Path != "/.well-known/masque/udp/127.0.0.1/443/") {
			w.WriteHeader(403)
			return
		}
		udp, err := net.DialUDP("udp4", nil, echo.LocalAddr().(*net.UDPAddr))
		if err != nil {
			w.WriteHeader(502)
			return
		}
		defer udp.Close()
		w.Header().Set("Capsule-Protocol", "?1")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		reply := make([]byte, 65535)
		for {
			p, e := readUDPDatagram(r.Body)
			if e != nil {
				return
			}
			udp.SetDeadline(time.Now().Add(time.Second))
			if _, e = udp.Write(p); e != nil {
				return
			}
			n, e := udp.Read(reply)
			if e != nil {
				return
			}
			frame, e := encodeUDPDatagram(reply[:n])
			if e != nil {
				return
			}
			if _, e = w.Write(frame); e != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	}))
	proxy.EnableHTTP2 = true
	if err = http2.ConfigureServer(proxy.Config, &http2.Server{}); err != nil {
		t.Fatal(err)
	}
	proxy.StartTLS()
	defer proxy.Close()
	roots := x509.NewCertPool()
	roots.AddCert(proxy.Certificate())
	b := NewBackend(&testHost{}, "{}")
	b.roots = roots
	h, p, _ := net.SplitHostPort(proxy.Listener.Addr().String())
	n, _ := strconv.Atoi(p)
	s := defaults()
	s["transport"] = "h2"
	tunnel := newTunnel(b, s, object{"host": h, "port": n}, "fixture", context.Background())
	defer tunnel.close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	flow, err := tunnel.openConnectUDP(ctx, "127.0.0.1", port)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	samples := []*float64{}
	for _, payload := range [][]byte{[]byte("UDP fixture"), bytes.Repeat([]byte{33}, 1200), bytes.Repeat([]byte{44}, 48)} {
		started := time.Now()
		if err = flow.Send(payload); err != nil {
			t.Fatal(err)
		}
		reply, err := flow.Receive()
		if err != nil || !bytes.Equal(reply, payload) {
			t.Fatal(len(reply), err)
		}
		v := float64(time.Since(started)) / float64(time.Millisecond)
		samples = append(samples, &v)
	}
	quality, err := summarizeUDPEcho(samples)
	if err != nil || quality.Received != 3 || quality.TimeoutPercent != 0 || quality.RTTMs == nil || quality.RTTVariationMs == nil {
		t.Fatal(quality, err)
	}
	flow.Close()
	if _, err = flow.Receive(); err == nil {
		t.Fatal("closed flow still readable")
	}
	s["transport"] = "h1"
	limited := newProviderUDPTunnel(b, s, object{"host": h, "port": n}, "fixture", context.Background())
	defer limited.close()
	for _, p := range []int{80, 443, 3478, 8080, 8443, 49152, 65534} {
		if !providerUDPPort(p) {
			t.Fatal(p)
		}
	}
	for _, p := range []int{0, 53, 81, 12345, 49151, 65535, -1} {
		if providerUDPPort(p) {
			t.Fatal(p)
		}
	}
	if _, err := limited.udpFlowOpener(ctx, "127.0.0.1", 12345); err == nil {
		t.Fatal("unsupported port admitted")
	}
	approved, err := limited.udpFlowOpener(ctx, "127.0.0.1", 443)
	if err != nil {
		t.Fatal(err)
	}
	defer approved.Close()
	payload := []byte("limited UDP fixture")
	if err := approved.Send(payload); err != nil {
		t.Fatal(err)
	}
	reply, err := approved.Receive()
	if err != nil || !bytes.Equal(reply, payload) {
		t.Fatal(reply, err)
	}
	if limited.up.Load() != int64(len(payload)) || limited.down.Load() != int64(len(payload)) {
		t.Fatal("parent traffic counters")
	}
}
