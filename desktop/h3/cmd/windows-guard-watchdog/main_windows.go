// SPDX-License-Identifier: GPL-3.0-or-later
//go:build windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// These are embedded by the candidate builder. Missing pins cannot start a
// service. No environment variable or command line can override them.
var journalSHA256, wfpSHA256 string

const serviceName = "PredatorVPNGuard"
const maximumHelper = 16 * 1024 * 1024

var trustedSIDs = map[string]bool{
	"S-1-5-18": true, "S-1-5-32-544": true,
	"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": true, // TrustedInstaller
}

func safeACL(sd *windows.SECURITY_DESCRIPTOR, driveRoot bool) bool {
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !trustedSIDs[owner.String()] {
		return false
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount > 128 {
		return false
	}
	// At the drive root, creating new siblings is not authority over the
	// existing protected path. Never allow deletion, ACL or attribute changes.
	dangerous := uint32(windows.GENERIC_ALL | windows.GENERIC_WRITE | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.FILE_WRITE_ATTRIBUTES | windows.FILE_WRITE_EA | 0x40)
	if !driveRoot {
		dangerous |= windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil || ace == nil {
			return false
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() || (!trustedSIDs[sid.String()] && uint32(ace.Mask)&dangerous != 0) {
			return false
		}
	}
	return true
}

type lockedPath struct{ h windows.Handle }

func (p lockedPath) close() { windows.CloseHandle(p.h) }
func lockPath(path string, directory bool) (lockedPath, error) {
	var zero lockedPath
	u, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return zero, e
	}
	access := uint32(windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES)
	if !directory {
		access |= windows.GENERIC_READ
	}
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if directory {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	// Keep the handle open while the service operates; deny write/delete sharing.
	// No executable is launched from an unchecked user-writable location.
	share := uint32(windows.FILE_SHARE_READ)
	if directory {
		share |= windows.FILE_SHARE_WRITE
	}
	h, e := windows.CreateFile(u, access, share, nil, windows.OPEN_EXISTING, flags, 0)
	if e != nil {
		return zero, e
	}
	p := lockedPath{h}
	ok := false
	defer func() {
		if !ok {
			p.close()
		}
	}()
	var info windows.ByHandleFileInformation
	if e = windows.GetFileInformationByHandle(h, &info); e != nil {
		return zero, e
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory || !directory && info.NumberOfLinks != 1 {
		return zero, errors.New("unsafe service file identity")
	}
	sd, e := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil || !safeACL(sd, filepath.Dir(path) == path) {
		return zero, errors.New("unsafe service file ACL")
	}
	ok = true
	return p, nil
}
func verifyPin(path, pin string) (lockedPath, error) {
	var zero lockedPath
	decoded, e := hex.DecodeString(pin)
	if e != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != pin {
		return zero, errors.New("missing embedded service pin")
	}
	lock, e := lockPath(path, false)
	if e != nil {
		return zero, e
	}
	ok := false
	defer func() {
		if !ok {
			lock.close()
		}
	}()
	// Duplicate the read handle so hashing cannot close the anti-replacement lock.
	var copy windows.Handle
	if e = windows.DuplicateHandle(windows.CurrentProcess(), lock.h, windows.CurrentProcess(), &copy, 0, false, windows.DUPLICATE_SAME_ACCESS); e != nil {
		return zero, e
	}
	f := os.NewFile(uintptr(copy), "guard helper")
	if f == nil {
		windows.CloseHandle(copy)
		return zero, errors.New("helper read handle unavailable")
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, maximumHelper+1))
	f.Close()
	if e != nil || n == 0 || n > maximumHelper || !bytes.Equal(h.Sum(nil), decoded) {
		return zero, errors.New("guard helper digest mismatch")
	}
	ok = true
	return lock, nil
}

type helperNative struct {
	root, journal, wfp, systemDir string
	locks                         []lockedPath
}

func (n *helperNative) close() {
	for i := len(n.locks) - 1; i >= 0; i-- {
		n.locks[i].close()
	}
	n.locks = nil
}
func openNative() (*helperNative, error) {
	exe, e := os.Executable()
	if e != nil {
		return nil, e
	}
	if !filepath.IsAbs(exe) || filepath.Clean(exe) != exe || !strings.EqualFold(filepath.Base(exe), "predator-guard-watchdog.exe") {
		return nil, errors.New("unexpected service image")
	}
	engine := filepath.Dir(exe)
	resources := filepath.Dir(engine)
	root := filepath.Dir(resources)
	if !strings.EqualFold(filepath.Base(engine), "engine") || !strings.EqualFold(filepath.Base(resources), "resources") || len(filepath.VolumeName(root)) != 2 {
		return nil, errors.New("unexpected installed service layout")
	}
	sys, e := windows.GetSystemDirectory()
	if e != nil {
		return nil, e
	}
	n := &helperNative{root: root, journal: filepath.Join(engine, "guard-journal.exe"), wfp: filepath.Join(engine, "guard-worker.exe"), systemDir: sys}
	ok := false
	defer func() {
		if !ok {
			n.close()
		}
	}()
	// Hold each directory against renaming; check all ancestors' ACLs.
	dirs := []string{}
	for p := engine; ; p = filepath.Dir(p) {
		dirs = append(dirs, p)
		if filepath.Dir(p) == p {
			break
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		h, e := lockPath(dirs[i], true)
		if e != nil {
			return nil, e
		}
		n.locks = append(n.locks, h)
	}
	for _, item := range []struct{ path, pin string }{{n.journal, journalSHA256}, {n.wfp, wfpSHA256}} {
		h, e := verifyPin(item.path, item.pin)
		if e != nil {
			return nil, e
		}
		n.locks = append(n.locks, h)
	}
	// Lock the service image as well as native WFP application identities.
	for _, p := range []string{exe, filepath.Join(root, "Predator VPN.exe"), filepath.Join(engine, "fox-h3.exe")} {
		h, e := lockPath(p, false)
		if e != nil {
			return nil, e
		}
		n.locks = append(n.locks, h)
	}
	ok = true
	return n, nil
}
func (n *helperNative) command(ctx context.Context, file string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, file, args...)
	cmd.Dir = n.systemDir
	// No caller-controlled DLL search path, shell or profile environment.
	cmd.Env = []string{"SystemRoot=" + filepath.Dir(n.systemDir), "WINDIR=" + filepath.Dir(n.systemDir), "PATH=" + n.systemDir}
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd
}

type boundedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.limit {
		return 0, errors.New("native response exceeds bound")
	}
	return b.Buffer.Write(p)
}
func (n *helperNative) run(ctx context.Context, file string, input []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	cmd := n.command(ctx, file, args...)
	cmd.Stdin = bytes.NewReader(input)
	out := &boundedBuffer{limit: maxRecord}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	if e := cmd.Run(); e != nil {
		return nil, errors.New("native operation unconfirmed")
	}
	return out.Bytes(), nil
}

// The service owns the same protected global mutex directly, on one
// locked OS thread, rather than delegating ownership to a child process.
func exactSessionACL(sd *windows.SECURITY_DESCRIPTOR) bool {
	owner, _, e := sd.Owner()
	if e != nil || owner == nil || (owner.String() != "S-1-5-18" && owner.String() != "S-1-5-32-544") {
		return false
	}
	c, _, e := sd.Control()
	if e != nil || c&windows.SE_DACL_PROTECTED == 0 {
		return false
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil || acl.AceCount != 2 {
		return false
	}
	seen := map[string]bool{}
	for i := uint32(0); i < 2; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil || ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags != 0 || uint32(ace.Mask) != windows.MUTEX_ALL_ACCESS {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() {
			return false
		}
		k := sid.String()
		if (k != "S-1-5-18" && k != "S-1-5-32-544") || seen[k] {
			return false
		}
		seen[k] = true
	}
	return len(seen) == 2
}
func (n *helperNative) acquire(ctx context.Context) (bool, func() error, error) {
	if e := ctx.Err(); e != nil {
		return false, nil, e
	}
	runtime.LockOSThread()
	success := false
	defer func() {
		if !success {
			runtime.UnlockOSThread()
		}
	}()
	sd, e := windows.SecurityDescriptorFromString("O:BAG:BAD:P(A;;0x001f0001;;;SY)(A;;0x001f0001;;;BA)")
	if e != nil {
		return false, nil, e
	}
	name, _ := windows.UTF16PtrFromString("Global\\PredatorVPN.Guard.Session.v1")
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	h, e := windows.CreateMutexEx(&sa, name, 0, windows.MUTEX_ALL_ACCESS)
	if e != nil {
		return false, nil, e
	}
	ok := false
	defer func() {
		if !ok {
			windows.CloseHandle(h)
		}
	}()
	actual, e := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil || !exactSessionACL(actual) {
		return false, nil, errors.New("untrusted guard session mutex")
	}
	wait, e := windows.WaitForSingleObject(h, 0)
	if e != nil {
		return false, nil, e
	}
	if wait == uint32(windows.WAIT_TIMEOUT) {
		return false, nil, nil
	}
	if wait != windows.WAIT_OBJECT_0 && wait != windows.WAIT_ABANDONED {
		return false, nil, errors.New("session mutex wait failed")
	}
	ok = true
	success = true
	return true, func() error {
		defer runtime.UnlockOSThread()
		e := windows.ReleaseMutex(h)
		return errors.Join(e, windows.CloseHandle(h))
	}, nil
}
func (n *helperNative) load(ctx context.Context) ([]byte, error) {
	return n.run(ctx, n.journal, nil, "load")
}
func (n *helperNative) cas(ctx context.Context, old, next []byte) error {
	b, e := n.run(ctx, n.journal, frame(old, next), "cas")
	if e != nil || string(b) != "OK" {
		return errors.New("journal CAS unconfirmed")
	}
	return nil
}
func (n *helperNative) owners(ctx context.Context) ([]string, error) {
	b, e := n.run(ctx, n.wfp, nil, "inspect-owned")
	if e != nil {
		return nil, e
	}
	scanner := bufio.NewScanner(bytes.NewReader(b))
	if !scanner.Scan() || scanner.Text() != "PredatorGuardOwners1" {
		return nil, errors.New("invalid native inventory")
	}
	list := []string{}
	for scanner.Scan() {
		v := scanner.Text()
		if !ownerRE.MatchString(v) || len(list) >= 16 || len(list) > 0 && list[len(list)-1] >= v {
			return nil, errors.New("invalid native owner")
		}
		list = append(list, v)
	}
	return list, scanner.Err()
}
func (n *helperNative) phase(ctx context.Context, p *policy) (string, error) {
	b, e := n.run(ctx, n.wfp, nil, nativeArgs("lab-phase", n.root, p)...)
	return strings.TrimSpace(string(b)), e
}
func (n *helperNative) verifyBootstrap(ctx context.Context, p *policy) (bool, error) {
	b, e := n.run(ctx, n.wfp, nil, nativeArgs("lab-verify-bootstrap", n.root, p)...)
	return strings.TrimSpace(string(b)) == "Requested policy matches; protection not certified", e
}
func (n *helperNative) downgrade(ctx context.Context, p *policy) error {
	_, e := n.run(ctx, n.wfp, nil, nativeArgs("lab-recover-bootstrap", n.root, p)...)
	return e
}

type handler struct{}

func (handler) Execute(args []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending, WaitHint: 10000}
	if len(args) != 1 || args[0] != serviceName {
		return true, 1
	}
	native, e := openNative()
	if e != nil {
		return true, 2
	}
	defer native.close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			// No network access or user IPC; only recorded-policy recovery.
			_, _ = recoverIdle(ctx, native)
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
		}
	}()
	running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	status <- running
	for req := range requests {
		switch req.Cmd {
		case svc.Interrogate:
			status <- running
		case svc.Stop, svc.Shutdown:
			status <- svc.Status{State: svc.StopPending, WaitHint: 25000}
			cancel()
			<-done
			return false, 0
		}
	}
	cancel()
	<-done
	return false, 0
}
func main() {
	if len(os.Args) == 2 && os.Args[1] == "--self-test" {
		fmt.Println("Predator guard watchdog candidate; service registration and WFP activation not performed")
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--check-unprovisioned" {
		if e := checkUnprovisioned(); e != nil {
			fmt.Fprintln(os.Stderr, "Guard maintenance state not confirmed:", e)
			os.Exit(1)
		}
		fmt.Println("PredatorGuardUnprovisioned1")
		return
	}
	if len(os.Args) == 2 && (os.Args[1] == "--register-isolated" || os.Args[1] == "--unregister-isolated") {
		if e := maintainService(os.Args[1] == "--unregister-isolated"); e != nil {
			fmt.Fprintln(os.Stderr, "Guard service maintenance not confirmed:", e)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 1 {
		os.Exit(2)
	}
	isService, e := svc.IsWindowsService()
	if e != nil || !isService {
		os.Exit(2)
	}
	if e = svc.Run(serviceName, handler{}); e != nil {
		os.Exit(1)
	}
}
