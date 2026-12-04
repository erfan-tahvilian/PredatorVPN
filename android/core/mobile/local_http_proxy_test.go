// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestLocalHTTPProxyConnectAndShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	destinations := make(chan string, 1)
	p, err := startLocalHTTPProxy(ctx, 0, func(_ context.Context, address string) (net.Conn, error) {
		destinations <- address
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			buf := make([]byte, 4)
			if _, err := io.ReadFull(b, buf); err == nil {
				b.Write(buf)
			}
			<-ctx.Done()
		}()
		return a, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.listener.Addr().(*net.TCPAddr).IP.String() != "127.0.0.1" {
		t.Fatal("not loopback")
	}
	client, err := net.DialTimeout("tcp", p.listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = io.WriteString(client, "CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n\r\nping"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	status, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(status, "200 Connection Established") {
		t.Fatal(status, err)
	}
	for {
		line, e := reader.ReadString('\n')
		if e != nil {
			t.Fatal(e)
		}
		if line == "\r\n" {
			break
		}
	}
	if address := <-destinations; address != "example.invalid:443" {
		t.Fatal(address)
	}
	data := make([]byte, 4)
	if _, err = io.ReadFull(reader, data); err != nil || string(data) != "ping" {
		t.Fatal(string(data), err)
	}
	p.Close()
	if _, err = reader.ReadByte(); err == nil {
		t.Fatal("CONNECT client survived proxy shutdown")
	}
}
func TestLocalHTTPProxyHTTPAndNoDirectFallback(t *testing.T) {
	got := make(chan string, 1)
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		got <- r.Host + " " + r.URL.RequestURI() + " " + string(data) + " " + r.Header.Get("Proxy-Authorization") + " " + r.Header.Get("X-Private")
		io.WriteString(w, "fixture response")
	}))
	defer fixture.Close()
	p, err := startLocalHTTPProxy(context.Background(), 0, func(ctx context.Context, address string) (net.Conn, error) {
		if address != "example.invalid:80" {
			return nil, errors.New("fixture tunnel unavailable")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", strings.TrimPrefix(fixture.URL, "http://"))
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	transport := &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return url.Parse("http://" + p.listener.Addr().String()) }}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	req, _ := http.NewRequest("POST", "http://example.invalid/path?x=1", strings.NewReader("abc"))
	req.Header.Set("Proxy-Authorization", "fixture")
	req.Header.Set("Connection", "X-Private")
	req.Header.Set("X-Private", "fixture")
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 200 || string(data) != "fixture response" {
		t.Fatal(response.StatusCode, string(data))
	}
	if v := <-got; v != "example.invalid /path?x=1 abc  " {
		t.Fatal(v)
	}
	response, err = client.Get("http://unreachable.invalid/")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 502 {
		t.Fatal("unexpected fallback", response.StatusCode)
	}
}
func TestLocalHTTPProxyRejectsInvalidTargets(t *testing.T) {
	for _, target := range []string{"https://example.com:443", "example.com:0", "example.com:65536", "example.com", "user@example.com:443", "[bad]:443", "example.com:+80"} {
		if _, err := localProxyTarget(target); err == nil {
			t.Fatal("accepted", target)
		}
	}
	if target, err := localProxyTarget("[2001:db8::1]:443"); err != nil || target != "[2001:db8::1]:443" {
		t.Fatal(target, err)
	}
}
