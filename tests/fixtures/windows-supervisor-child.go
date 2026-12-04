// SPDX-License-Identifier: GPL-3.0-or-later
//go:build ignore

// Harmless local fixture for the actual native supervisor. Never used as an
// installed engine. No external socket, account, route, or firewall changes.
package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

func main() {
	args := os.Args[1:]
	if len(args) == 3 && args[0] == "run" && args[1] == "-c" {
		fmt.Println("INFO sing-box started")
		for {
			time.Sleep(time.Second)
		}
	}
	address := ""
	for i, s := range args {
		if s == "--bind" && i+1 < len(args) {
			address = args[i+1]
		}
	}
	if !strings.HasPrefix(address, "127.0.0.1:") || os.Getenv("RUST_LOG") != "info" {
		os.Exit(7)
	}
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		os.Exit(8)
	}
	defer listener.Close()
	fmt.Println("socks5 server listening on " + address)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			c.SetDeadline(time.Now().Add(time.Second))
			var hello [3]byte
			if _, e := io.ReadFull(c, hello[:]); e == nil && hello == [3]byte{5, 1, 0} {
				_, _ = c.Write([]byte{5, 0})
			}
		}(conn)
	}
}
