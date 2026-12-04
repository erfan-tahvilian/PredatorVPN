// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A subprocess running the test executable represents the owned local helper.
// It never connects to a provider, registers an identity, or downloads data.
func TestWarpProcessFixture(t *testing.T) {
	if os.Getenv("PREDATOR_TEST_WARP") != "1" {
		return
	}
	args := os.Args
	address, mode := "", ""
	for i, arg := range args {
		if arg == "--bind" && i+1 < len(args) {
			address = args[i+1]
		}
		if arg == "--fixture-mode" && i+1 < len(args) {
			mode = args[i+1]
		}
	}
	if !strings.HasPrefix(address, "127.0.0.1:") {
		os.Exit(2)
	}
	if mode == "exit" {
		os.Exit(3)
	}
	if mode == "silent" {
		time.Sleep(time.Minute)
		os.Exit(4)
	}
	server, err := net.Listen("tcp4", address)
	if err != nil {
		os.Exit(5)
	}
	defer server.Close()
	if mode == "wrong" {
		fmt.Println("socks5 server listening on 127.0.0.1:1")
	} else {
		fmt.Println("socks5 server listening on " + address)
	}
	conn, err := server.Accept()
	if err != nil {
		os.Exit(6)
	}
	var greeting [3]byte
	if _, err = io.ReadFull(conn, greeting[:]); err != nil || greeting != [3]byte{5, 1, 0} {
		os.Exit(7)
	}
	_, _ = conn.Write([]byte{5, 0})
	conn.Close()
	if mode == "loss" {
		time.Sleep(150 * time.Millisecond)
		fmt.Println("MASQUE tunnel closed; reconnecting")
	}
	time.Sleep(time.Minute)
}
func fakeWarpCommand(mode string) warpCommand {
	return func(ctx context.Context, _ string, args []string) *exec.Cmd {
		c := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestWarpProcessFixture$", "--", "--fixture-mode", mode}, args...)...)
		c.Env = append(os.Environ(), "PREDATOR_TEST_WARP=1")
		return c
	}
}
func TestBundledWarpProcessLifecycle(t *testing.T) {
	for _, mode := range []string{"ready", "loss", "exit", "wrong", "silent"} {
		t.Run(mode, func(t *testing.T) {
			bundle := &warpBundle{os.Args[0], t.TempDir()}
			timeout := 3 * time.Second
			if mode == "wrong" || mode == "silent" {
				timeout = 300 * time.Millisecond
			}
			p, err := startWarpProcess(context.Background(), bundle, timeout, fakeWarpCommand(mode))
			if mode == "exit" || mode == "wrong" || mode == "silent" {
				if err == nil || p != nil {
					if p != nil {
						_ = p.Close()
					}
					t.Fatal("unverified process admitted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			if !p.ready.Load() || p.port < 1 {
				t.Fatal("not ready")
			}
			if mode == "loss" {
				select {
				case <-p.lost:
				case <-time.After(3 * time.Second):
					t.Fatal("loss not detected")
				}
				if p.ready.Load() {
					t.Fatal("stale readiness")
				}
			}
			if err = p.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-p.done:
			default:
				t.Fatal("shutdown not confirmed")
			}
		})
	}
}
func TestBundledWarpManifestAdmission(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "libpredator-warp.so")
	data := []byte("fixture, never executed")
	if err := os.WriteFile(binary, data, 0700); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(data)
	sum := hex.EncodeToString(h[:])
	target := "android-arm64-v8a"
	m := warpManifest{Schema: 1, Target: target, Executable: "libpredator-warp.so", SourceCommit: warpSourceCommit, ArchiveSha256: warpAndroidArchives[target], Files: map[string]string{"libpredator-warp.so": sum, "LICENSES/aether-LICENSE.txt": sum, "LICENSES/THIRD-PARTY-NOTICES.txt": sum}}
	pins := map[string]string{}
	for name, digest := range m.Files {
		pins[name] = digest
	}
	verify := func(target string) error {
		v, _ := json.Marshal(m)
		_, err := validateWarpBundleWithPins(binary, filepath.Join(dir, "identity"), string(v), target, warpSourceCommit, warpAndroidArchives[target], pins)
		return err
	}
	if verify(target) == nil {
		t.Fatal("unapproved build admitted")
	}
	m.DistributionApproved = true
	// The production path must not accept manifest-supplied fixture hashes.
	v, _ := json.Marshal(m)
	if _, err := validateWarpBundle(binary, filepath.Join(dir, "identity"), string(v), target); err == nil {
		t.Fatal("self-approved fixture admitted by production pins")
	}
	if err := verify(target); err != nil {
		t.Fatal(err)
	}
	m.DistributionApproved = false
	m.LocalPreviewApproved = true
	preview, _ := json.Marshal(m)
	if _, err := validateWarpBundleWithPins(binary, filepath.Join(dir, "identity"), string(preview), target, warpSourceCommit, warpAndroidArchives[target], pins, true); err != nil {
		t.Fatal("reviewed local preview rejected", err)
	}
	if verify(target) == nil {
		t.Fatal("local preview admitted as a distribution build")
	}
	if _, err := validateWarpBundleWithPins(binary, filepath.Join(dir, "identity"), string(preview), target, warpSourceCommit, warpAndroidArchives[target], nil, true); err == nil {
		t.Fatal("unpinned local preview admitted")
	}
	m.DistributionApproved = true
	m.LocalPreviewApproved = false
	m.Files["LICENSES/aether-LICENSE.txt"] = strings.Repeat("0", 64)
	if verify(target) == nil {
		t.Fatal("manifest-only notice substitution admitted")
	}
	m.Files["LICENSES/aether-LICENSE.txt"] = sum
	if verify("android-x86") == nil {
		t.Fatal("unlisted architecture admitted")
	}
	if err := os.WriteFile(binary, []byte("different"), 0700); err != nil {
		t.Fatal(err)
	}
	if verify(target) == nil {
		t.Fatal("modified file admitted")
	}
}
func TestBundledWarpFallbackAdmission(t *testing.T) {
	s := defaults()
	ctx := context.Background()
	e := &net.OpError{Op: "dial", Err: context.DeadlineExceeded}
	if mayTryBundledWarp(s, []error{e}, ctx) {
		t.Fatal("default enabled")
	}
	s["warpMode"] = "auto"
	if !mayTryBundledWarp(s, []error{e}, ctx) {
		t.Fatal("network failure excluded")
	}
	for _, bad := range []error{context.Canceled, errors.New("certificate invalid"), errors.New("quota exhausted"), errors.New("Exit mismatch"), &net.OpError{Op: "listen", Err: errors.New("port occupied")}, errors.New("unknown"), &edgeConnectError{status: 500}, &net.OpError{Op: "dial", Err: &edgeConnectError{status: 403}}} {
		if mayTryBundledWarp(s, []error{e, bad}, ctx) {
			t.Fatal("unexpected fallback", bad)
		}
	}
	s["transport"] = "h3"
	if mayTryBundledWarp(s, []error{e}, ctx) {
		t.Fatal("forced H3 changed")
	}
}

func TestWarpReadinessCannotBeRestoredAfterLoss(t *testing.T) {
	p := &warpProcess{lost: make(chan struct{})}
	if !p.markReady() || !p.ready.Load() {
		t.Fatal("first readiness rejected")
	}
	p.markLost()
	if p.markReady() || p.ready.Load() {
		t.Fatal("stale readiness resurrected")
	}
	t.Setenv("RUST_LOG", "off")
	t.Setenv("RUST_LOG_STYLE", "always")
	env := strings.Join(warpEnvironment(os.Args[0]), "\n")
	if !strings.Contains(env, "RUST_LOG=info\n") || strings.Contains(env, "RUST_LOG=off") || !strings.Contains(env, "RUST_LOG_STYLE=never") {
		t.Fatal("ambient log configuration admitted")
	}
}
