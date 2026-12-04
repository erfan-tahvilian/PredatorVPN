// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"io"
	"net"
	"testing"
	"time"
)

type fixtureProxyConn struct {
	net.Conn
	remote net.Addr
}

func (c fixtureProxyConn) RemoteAddr() net.Addr { return c.remote }
func TestLANProxyAuthentication(t *testing.T) {
	settings := defaults()
	settings["bind"] = "0.0.0.0"
	if requireLANPassword(settings) == nil {
		t.Fatal("unprotected LAN access accepted")
	}
	password := "fixture LAN password"
	settings["lanProxyPassword"] = password
	if requireLANPassword(settings) != nil {
		t.Fatal("valid password rejected")
	}
	for _, tc := range []struct {
		remote                 string
		methods                []byte
		password               string
		wantMethod, wantStatus byte
		success                bool
	}{
		{"127.0.0.1", []byte{0}, "", 0, 0, true},
		{"192.0.2.1", []byte{0}, "", 255, 0, false},
		{"192.0.2.1", []byte{0, 2}, password, 2, 0, true},
		{"192.0.2.1", []byte{2}, "wrong", 2, 1, false},
	} {
		server, client := net.Pipe()
		server.SetDeadline(time.Now().Add(time.Second))
		client.SetDeadline(time.Now().Add(time.Second))
		done := make(chan error, 1)
		go func() {
			defer server.Close()
			done <- negotiateProxyAuth(fixtureProxyConn{server, &net.TCPAddr{IP: net.ParseIP(tc.remote), Port: 12345}}, tc.methods, settings)
		}()
		var response [2]byte
		if _, err := io.ReadFull(client, response[:]); err != nil || response[0] != 5 || response[1] != tc.wantMethod {
			client.Close()
			t.Fatalf("method: %v %v", response, err)
		}
		if tc.wantMethod == 2 {
			auth := append([]byte{1, 8}, []byte("predator")...)
			auth = append(auth, byte(len(tc.password)))
			auth = append(auth, []byte(tc.password)...)
			if _, err := client.Write(auth); err != nil {
				client.Close()
				t.Fatal(err)
			}
			if _, err := io.ReadFull(client, response[:]); err != nil || response[0] != 1 || response[1] != tc.wantStatus {
				client.Close()
				t.Fatalf("auth: %v %v", response, err)
			}
		}
		client.Close()
		if err := <-done; (err == nil) != tc.success {
			t.Fatal("auth result", err)
		}
	}
}
