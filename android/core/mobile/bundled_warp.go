// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"bufio"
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
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The manifest comes from the signed application's bundled assets, not public
// IPC or stored preferences. Staging alone does not qualify distribution.
type warpBundle struct {
	executable, identity string
}
type warpManifest struct {
	Schema                                          int
	Target, Executable, SourceCommit, ArchiveSha256 string
	Files                                           map[string]string
	DistributionApproved, LocalPreviewApproved      bool
}

func warpAndroidTarget(arch string) string {
	switch arch {
	case "arm64":
		return "android-arm64-v8a"
	case "arm":
		return "android-armeabi-v7a"
	case "amd64":
		return "android-x86_64"
	case "386":
		return "android-x86"
	}
	return ""
}
func validateWarpBundle(binary, identity, manifest, target string) (*warpBundle, error) {
	var m warpManifest
	if json.Unmarshal([]byte(manifest), &m) == nil && m.LocalPreviewApproved && !m.DistributionApproved {
		return validateWarpBundleWithPins(binary, identity, manifest, target, warpSourceCommit, warpAndroidArchives[target], warpAndroidPreviewFiles[target], true)
	}
	return validateWarpBundleWithPins(binary, identity, manifest, target, warpSourceCommit, warpAndroidArchives[target], warpAndroidQualifiedFiles[target])
}

func validateWarpBundleWithPins(binary, identity, manifest, target, commit, archive string, pinned map[string]string, preview ...bool) (*warpBundle, error) {
	if !filepath.IsAbs(binary) || !filepath.IsAbs(identity) || filepath.Base(binary) != "libpredator-warp.so" || len(manifest) > 32768 {
		return nil, errors.New("Invalid bundled WARP paths")
	}
	var m warpManifest
	local := len(preview) == 1 && preview[0]
	if json.Unmarshal([]byte(manifest), &m) != nil || m.Schema != 1 || m.Target != target || m.Executable != "libpredator-warp.so" ||
		m.SourceCommit != commit || (local && (!m.LocalPreviewApproved || m.DistributionApproved)) || (!local && (!m.DistributionApproved || m.LocalPreviewApproved)) ||
		archive == "" || m.ArchiveSha256 != archive {
		return nil, errors.New("Bundled WARP engine is not qualified")
	}
	if len(pinned) == 0 || len(m.Files) != len(pinned) {
		return nil, errors.New("Bundled WARP reviewed inventory is absent or differs")
	}
	for name, digest := range pinned {
		if m.Files[name] != digest {
			return nil, errors.New("Bundled WARP reviewed digest differs")
		}
	}
	for _, name := range []string{"libpredator-warp.so", "LICENSES/aether-LICENSE.txt", "LICENSES/THIRD-PARTY-NOTICES.txt"} {
		h, err := hex.DecodeString(m.Files[name])
		if err != nil || len(h) != 32 {
			return nil, errors.New("Bundled WARP inventory is incomplete")
		}
	}
	info, err := os.Lstat(binary)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 64*1024*1024 {
		return nil, errors.New("Invalid bundled WARP executable")
	}
	f, err := os.Open(binary)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, io.LimitReader(f, 64*1024*1024+1)); err != nil {
		return nil, err
	}
	if hex.EncodeToString(h.Sum(nil)) != m.Files["libpredator-warp.so"] {
		return nil, errors.New("Bundled WARP digest mismatch")
	}
	return &warpBundle{binary, identity}, nil
}

// Called by the native application with its own nativeLibraryDir and assets.
// Never dispatch this via Backend.Call. Unqualified or absent helpers are inert.
func (b *Backend) SetBundledWarp(binary, identity, manifest string) bool {
	if runtime.GOOS != "android" {
		return false
	}
	bundle, err := validateWarpBundle(binary, identity, manifest, warpAndroidTarget(runtime.GOARCH))
	if err != nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.connection != "disconnected" {
		return false
	}
	b.warpBundle = bundle
	return true
}

type warpProcess struct {
	cancel     context.CancelFunc
	done, lost chan struct{}
	lostOnce   sync.Once
	stateMu    sync.Mutex
	failed     bool
	ready      atomic.Bool
	port       int
}

func (p *warpProcess) markLost() {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	p.failed = true
	p.ready.Store(false)
	p.lostOnce.Do(func() { close(p.lost) })
}

func (p *warpProcess) markReady() bool {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	if p.failed {
		return false
	}
	p.ready.Store(true)
	return true
}
func (p *warpProcess) Close() error {
	p.markLost()
	p.cancel()
	select {
	case <-p.done:
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("Bundled WARP shutdown unconfirmed")
	}
}
func warpEnvironment(binary string) []string {
	env := []string{}
	for _, v := range os.Environ() {
		name, _, _ := strings.Cut(v, "=")
		name = strings.ToUpper(name)
		if strings.HasPrefix(name, "AETHER_") || name == "LD_PRELOAD" || name == "LD_LIBRARY_PATH" || name == "HTTP_PROXY" || name == "HTTPS_PROXY" || name == "ALL_PROXY" || name == "NO_PROXY" || name == "NO_COLOR" || name == "RUST_LOG" || name == "RUST_LOG_STYLE" {
			continue
		}
		env = append(env, v)
	}
	return append(env, "NO_COLOR=1", "RUST_LOG=info", "RUST_LOG_STYLE=never", "LD_LIBRARY_PATH="+filepath.Dir(binary))
}
func localWarpGreeting(ctx context.Context, address string) error {
	c, err := (&net.Dialer{Timeout: 1500 * time.Millisecond}).DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	if _, err = c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var answer [2]byte
	if _, err = io.ReadFull(c, answer[:]); err != nil {
		return err
	}
	if answer != [2]byte{5, 0} {
		return errors.New("Invalid bundled WARP SOCKS greeting")
	}
	return ctx.Err()
}

type warpCommand func(context.Context, string, []string) *exec.Cmd

func startWarpProcess(parent context.Context, bundle *warpBundle, limit time.Duration, command warpCommand) (*warpProcess, error) {
	if bundle == nil || limit <= 0 || limit > 130*time.Second {
		return nil, errors.New("Invalid WARP startup")
	}
	if parent.Err() != nil {
		return nil, parent.Err()
	}
	if err := os.MkdirAll(bundle.identity, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(bundle.identity)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("Invalid WARP identity directory")
	}
	// A loopback-only random port and the child's exact ready message are both
	// required; the provider's nested TLS/exit verification remains mandatory.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	address := fmt.Sprintf("127.0.0.1:%d", port)
	ctx, cancel := context.WithCancel(parent)
	p := &warpProcess{cancel: cancel, done: make(chan struct{}), lost: make(chan struct{}), port: port}
	args := []string{"--masque", "--h2", "--tls-verify", "--quick-reconnect", "--bind", address, "--config", filepath.Join(bundle.identity, "aether.toml")}
	cmd := command(ctx, bundle.executable, args)
	cmd.Dir = bundle.identity
	if cmd.Env == nil {
		cmd.Env = warpEnvironment(bundle.executable)
	}
	configureWarpChild(cmd)
	reader, writer, err := os.Pipe()
	if err != nil {
		cancel()
		return nil, err
	}
	cmd.Stdout = writer
	cmd.Stderr = writer
	if err = cmd.Start(); err != nil {
		cancel()
		reader.Close()
		writer.Close()
		return nil, errors.New("Bundled WARP could not start")
	}
	writer.Close()
	announced := make(chan struct{})
	var announceOnce sync.Once
	go func() {
		defer reader.Close()
		scanner := bufio.NewScanner(reader)
		scanner.Buffer(make([]byte, 4096), 131072)
		readySeen := false
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if strings.HasSuffix(line, "socks5 server listening on "+address) {
				readySeen = true
				announceOnce.Do(func() { close(announced) })
			}
			lower := strings.ToLower(line)
			if readySeen && (strings.Contains(lower, "tunnel ended") || strings.Contains(lower, "tunnel closed") || strings.Contains(lower, "reconnecting")) {
				p.markLost()
				cancel()
				return
			}
		}
		// EOF also invalidates the readiness channel even if the child has
		// not yet exited. A silent live child must not retain ready status.
		p.markLost()
		cancel()
	}()
	go func() { _ = cmd.Wait(); p.markLost(); close(p.done) }()
	bounded, stop := context.WithTimeout(ctx, limit)
	defer stop()
	fail := func() (*warpProcess, error) {
		err := p.Close()
		if err != nil {
			return p, err
		}
		return nil, errors.New("Bundled WARP did not establish its local tunnel")
	}
	select {
	case <-announced:
	case <-p.lost:
		return fail()
	case <-bounded.Done():
		return fail()
	}
	if err = localWarpGreeting(bounded, address); err != nil {
		return fail()
	}
	if !p.markReady() {
		return fail()
	}
	select {
	case <-p.lost:
		return fail()
	default:
	}
	if bounded.Err() != nil {
		return fail()
	}
	return p, nil
}
func warpNetworkFailure(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if list, ok := err.(interface{ Unwrap() []error }); ok {
		all := list.Unwrap()
		if len(all) == 0 {
			return false
		}
		for _, e := range all {
			if !warpNetworkFailure(e) {
				return false
			}
		}
		return true
	}
	var rejected *h1ConnectError
	var edge *edgeConnectError
	if errors.As(err, &rejected) || errors.As(err, &edge) {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, word := range []string{"certificate", "authentication", "quota", "proxy pass", "connect rejected", "exit mismatch", "(401)", "(403)", "(429)", "forbidden", "canceled", "cancelled"} {
		if strings.Contains(msg, word) {
			return false
		}
	}
	if errors.Is(err, errH2Negotiation) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var network *net.OpError
	if errors.As(err, &network) {
		return network.Op != "listen" && network.Op != "bind"
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return true
	}
	return strings.Contains(msg, "timeout: no recent network activity")
}
func mayTryBundledWarp(settings object, failures []error, ctx context.Context) bool {
	if ctx.Err() != nil || str(settings, "warpMode") != "auto" || str(settings, "transport") == "h3" ||
		yes(obj(settings, "upstream"), "enabled") || yes(settings, "subscriptionsEnabled") ||
		str(settings, "edge") != "" || str(settings, "doh") == "off" || len(failures) == 0 {
		return false
	}
	for _, err := range failures {
		if !warpNetworkFailure(err) {
			return false
		}
	}
	return true
}
func warpSettings(settings object, p *warpProcess) object {
	route := copyObject(settings)
	mode := "h2"
	if str(settings, "transport") == "h1" {
		mode = "h1"
	}
	route["transport"] = mode
	route["upstream"] = object{"enabled": true, "type": "socks5", "host": "127.0.0.1", "port": p.port, "username": "", "password": ""}
	return route
}

func (b *Backend) beginBundledWarp(ctx context.Context, epoch uint64) (*warpProcess, error) {
	b.mu.Lock()
	bundle := b.warpBundle
	if bundle == nil {
		b.mu.Unlock()
		return nil, nil
	}
	if b.epoch != epoch || ctx.Err() != nil || b.warpStarting || b.warpOwned != nil {
		b.mu.Unlock()
		return nil, context.Canceled
	}
	b.warpStarting = true
	b.mu.Unlock()
	p, err := startWarpProcess(ctx, bundle, 130*time.Second, func(ctx context.Context, binary string, args []string) *exec.Cmd {
		return exec.CommandContext(ctx, binary, args...)
	})
	b.mu.Lock()
	b.warpStarting = false
	if p != nil {
		b.warpOwned = p
	}
	stale := b.epoch != epoch || ctx.Err() != nil
	b.mu.Unlock()
	if stale {
		if p != nil {
			_ = p.Close()
		}
		return nil, context.Canceled
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}
