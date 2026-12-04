// SPDX-License-Identifier: GPL-3.0-or-later
//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestJobFixtureChild(t *testing.T) {
	if len(os.Args) < 5 || os.Args[2] != "--" || os.Args[3] != "--fixture-child" {
		return
	}
	if os.Args[4] == "grandchild" {
		time.Sleep(60 * time.Second)
		os.Exit(0)
	}
	if os.Args[4] != "parent" || len(os.Args) != 6 {
		os.Exit(7)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestJobFixtureChild$", "--", "--fixture-child", "grandchild")
	if err := cmd.Start(); err != nil {
		os.Exit(8)
	}
	if err := os.WriteFile(os.Args[5], []byte(strconv.Itoa(cmd.Process.Pid)), 0600); err != nil {
		os.Exit(9)
	}
	_ = cmd.Wait()
	os.Exit(0)
}
func TestNativeJobDrainsEntireProcessTree(t *testing.T) {
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	f := filepath.Join(t.TempDir(), "child.pid")
	out, _ := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
	stderr, _ := windows.GetStdHandle(windows.STD_ERROR_HANDLE)
	o, e := launch(exe, []string{"-test.run=^TestJobFixtureChild$", "--", "--fixture-child", "parent", f}, filepath.Dir(exe), out, stderr)
	if e != nil {
		t.Fatal(e)
	}
	defer o.close()
	deadline := time.Now().Add(5 * time.Second)
	var pid int
	for time.Now().Before(deadline) {
		b, e := os.ReadFile(f)
		if e == nil {
			pid, _ = strconv.Atoi(string(b))
			if pid > 0 {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if pid == 0 {
		t.Fatal("fixture grandchild not started")
	}
	h, e := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if e != nil {
		t.Fatal(e)
	}
	defer windows.CloseHandle(h)
	n, e := o.active()
	if e != nil || n < 2 {
		t.Fatalf("expected at least owned parent and grandchild, got %d: %v", n, e)
	}
	lease := make(chan struct{})
	close(lease)
	if code := supervise(o, lease); code != 0 {
		t.Fatal("job shutdown not verified", code)
	}
	if n, e := o.active(); e != nil || n != 0 {
		t.Fatal("job not empty", n, e)
	}
	for _, p := range []windows.Handle{o.process, h} {
		v, e := windows.WaitForSingleObject(p, 1000)
		if e != nil || v != windows.WAIT_OBJECT_0 {
			t.Fatal("owned process survived", v, e)
		}
	}
}
func TestJobHandleCloseKillsOwnedProcess(t *testing.T) {
	exe, _ := os.Executable()
	out, _ := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
	stderr, _ := windows.GetStdHandle(windows.STD_ERROR_HANDLE)
	o, e := launch(exe, []string{"-test.run=^TestJobFixtureChild$", "--", "--fixture-child", "grandchild"}, filepath.Dir(exe), out, stderr)
	if e != nil {
		t.Fatal(e)
	}
	defer o.close()
	if e = windows.CloseHandle(o.job); e != nil {
		t.Fatal(e)
	}
	o.job = 0
	if v, e := windows.WaitForSingleObject(o.process, 4000); e != nil || v != windows.WAIT_OBJECT_0 {
		t.Fatal("kill-on-close failed", v, e)
	}
}
func TestLeaseEndsOnPipeEOFOrUnexpectedInput(t *testing.T) {
	for _, input := range []string{"", "x"} {
		select {
		case <-leaseEnded(strings.NewReader(input)):
		case <-time.After(time.Second):
			t.Fatal("lease revocation missing")
		}
	}
}

func TestFixedCommandValidation(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(root, "predator-supervisor.exe")
	for _, f := range []string{exe, filepath.Join(root, "sing-box.exe"), filepath.Join(root, "tunnel.json"), filepath.Join(root, "aether.toml")} {
		if err := os.WriteFile(f, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "warp"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "warp", "predator-warp.exe"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	binary, args, _, err := command(exe, []string{"tun", filepath.Join(root, "tunnel.json")})
	if err != nil || filepath.Base(binary) != "sing-box.exe" || args[0] != "run" {
		t.Fatal("valid tun", err)
	}
	binary, args, _, err = command(exe, []string{"warp", "12345", filepath.Join(root, "aether.toml")})
	if err != nil || filepath.Base(binary) != "predator-warp.exe" || !strings.Contains(strings.Join(args, " "), "127.0.0.1:12345") {
		t.Fatal("valid warp", err)
	}
	if err := os.Remove(filepath.Join(root, "aether.toml")); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := command(exe, []string{"warp", "12345", filepath.Join(root, "aether.toml")}); err != nil {
		t.Fatal("initial WARP configuration should be creatable", err)
	}
	for _, args := range [][]string{{"arbitrary", filepath.Join(root, "tunnel.json")}, {"warp", "0", filepath.Join(root, "aether.toml")}, {"warp", "001", filepath.Join(root, "aether.toml")}, {"tun", "relative.json"}, {"tun", filepath.Join(root, "aether.toml")}} {
		if _, _, _, err := command(exe, args); err == nil {
			t.Fatal("accepted invalid request", fmt.Sprint(args))
		}
	}
}
