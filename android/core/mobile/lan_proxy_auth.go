// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"strings"
	"unicode/utf8"
)

func validLANPassword(value string) bool {
	if value == "" {
		return true
	}
	if len(value) < 12 || len(value) > 255 || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}
func requireLANPassword(s object) error {
	if str(s, "bind") == "0.0.0.0" && (str(s, "lanProxyPassword") == "" || !validLANPassword(str(s, "lanProxyPassword"))) {
		return errors.New("Set a LAN proxy password or choose This device only before connecting")
	}
	return nil
}
func localProxyClient(addr net.Addr) bool {
	if a, ok := addr.(*net.TCPAddr); ok {
		return a.IP.IsLoopback()
	}
	host, _, err := net.SplitHostPort(addr.String())
	return err == nil && net.ParseIP(strings.Trim(host, "[]")).IsLoopback()
}
func negotiateProxyAuth(conn net.Conn, methods []byte, settings object) error {
	method := byte(0)
	if !localProxyClient(conn.RemoteAddr()) {
		method = 2
		if str(settings, "bind") != "0.0.0.0" || str(settings, "lanProxyPassword") == "" || !validLANPassword(str(settings, "lanProxyPassword")) {
			conn.Write([]byte{5, 255})
			return errors.New("LAN proxy access is not enabled")
		}
	}
	if !bytes.Contains(methods, []byte{method}) {
		conn.Write([]byte{5, 255})
		return errors.New("Required SOCKS authentication is unavailable")
	}
	if _, err := conn.Write([]byte{5, method}); err != nil {
		return err
	}
	if method == 0 {
		return nil
	}
	var header [2]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return err
	}
	if header[0] != 1 || header[1] == 0 {
		conn.Write([]byte{1, 1})
		return errors.New("Invalid SOCKS authentication")
	}
	username := make([]byte, int(header[1]))
	defer clear(username)
	if _, err := io.ReadFull(conn, username); err != nil {
		return err
	}
	var length [1]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return err
	}
	if length[0] == 0 {
		conn.Write([]byte{1, 1})
		return errors.New("Invalid SOCKS authentication")
	}
	password := make([]byte, int(length[0]))
	defer clear(password)
	if _, err := io.ReadFull(conn, password); err != nil {
		return err
	}
	a, b := sha256.Sum256(username), sha256.Sum256([]byte("predator"))
	c, d := sha256.Sum256(password), sha256.Sum256([]byte(str(settings, "lanProxyPassword")))
	if subtle.ConstantTimeCompare(a[:], b[:])&subtle.ConstantTimeCompare(c[:], d[:]) != 1 {
		conn.Write([]byte{1, 1})
		return errors.New("SOCKS authentication failed")
	}
	_, err := conn.Write([]byte{1, 0})
	return err
}
