// SPDX-License-Identifier: GPL-3.0-or-later
//go:build windows

// An app-owned Windows process supervisor. The Windows 10+ Job List
// attribute assigns the child to its private job atomically at creation;
// there is no interval in which a suspended child can escape on crash.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	jobListAttribute = 0x0002000d
	exitChild        = 20
	exitStartup      = 21
	exitUncertain    = 22
)

var errUncertain = errors.New("owned process cleanup unconfirmed")

type accounting struct {
	TotalUserTime, TotalKernelTime, ThisPeriodTotalUserTime, ThisPeriodTotalKernelTime int64
	TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses     uint32
}
type owned struct {
	job, process windows.Handle
	pid          uint32
}

func (o *owned) close() {
	if o.process != 0 {
		windows.CloseHandle(o.process)
		o.process = 0
	}
	if o.job != 0 {
		windows.CloseHandle(o.job)
		o.job = 0
	}
}
func (o *owned) active() (uint32, error) {
	var a accounting
	err := windows.QueryInformationJobObject(o.job, windows.JobObjectBasicAccountingInformation, uintptr(unsafe.Pointer(&a)), uint32(unsafe.Sizeof(a)), nil)
	return a.ActiveProcesses, err
}
func (o *owned) drain() error {
	n, err := o.active()
	if err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	if err = windows.TerminateJobObject(o.job, exitChild); err != nil {
		if count, e := o.active(); e == nil && count == 0 {
			return nil
		}
		return err
	}
	deadline := time.Now().Add(4 * time.Second)
	for {
		n, err = o.active()
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("owned process tree shutdown unconfirmed")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
func duplicate(h windows.Handle) (windows.Handle, error) {
	var d windows.Handle
	if h == 0 || h == windows.InvalidHandle {
		return 0, errors.New("invalid standard handle")
	}
	err := windows.DuplicateHandle(windows.CurrentProcess(), h, windows.CurrentProcess(), &d, 0, true, windows.DUPLICATE_SAME_ACCESS)
	return d, err
}
func launch(binary string, args []string, cwd string, stdout, stderr windows.Handle) (*owned, error) {
	o := &owned{}
	var err error
	o.job, err = windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			o.close()
		}
	}()
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(o.job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return nil, err
	}
	// A child never inherits the controlling pipe or the job handle itself.
	nul, err := os.Open("NUL")
	if err != nil {
		return nil, err
	}
	defer nul.Close()
	original := []windows.Handle{windows.Handle(nul.Fd()), stdout, stderr}
	handles := make([]windows.Handle, 3)
	for i, h := range original {
		handles[i], err = duplicate(h)
		if err != nil {
			return nil, err
		}
		defer windows.CloseHandle(handles[i])
	}
	attrs, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return nil, err
	}
	defer attrs.Delete()
	if err = attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), uintptr(len(handles))*unsafe.Sizeof(handles[0])); err != nil {
		return nil, err
	}
	jobs := [1]windows.Handle{o.job}
	if err = attrs.Update(jobListAttribute, unsafe.Pointer(&jobs[0]), unsafe.Sizeof(jobs)); err != nil {
		return nil, err
	}
	app, err := windows.UTF16PtrFromString(binary)
	if err != nil {
		return nil, err
	}
	command, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(append([]string{binary}, args...)))
	if err != nil {
		return nil, err
	}
	dir, err := windows.UTF16PtrFromString(cwd)
	if err != nil {
		return nil, err
	}
	si := windows.StartupInfoEx{StartupInfo: windows.StartupInfo{Flags: windows.STARTF_USESTDHANDLES, StdInput: handles[0], StdOutput: handles[1], StdErr: handles[2]}, ProcThreadAttributeList: attrs.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	err = windows.CreateProcess(app, command, nil, nil, true, windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_SUSPENDED|windows.CREATE_NO_WINDOW, nil, dir, &si.StartupInfo, &pi)
	runtime.KeepAlive(handles)
	runtime.KeepAlive(jobs)
	runtime.KeepAlive(nul)
	if err != nil {
		return nil, err
	}
	o.process = pi.Process
	o.pid = pi.ProcessId
	defer windows.CloseHandle(pi.Thread)
	n, e := o.active()
	if e != nil || n != 1 {
		if e := o.drain(); e != nil {
			return nil, errUncertain
		}
		return nil, errors.New("job assignment not confirmed")
	}
	if _, err = windows.ResumeThread(pi.Thread); err != nil {
		if e := o.drain(); e != nil {
			return nil, errUncertain
		}
		return nil, err
	}
	success = true
	return o, nil
}
func safePath(path string, allowMissing bool) bool {
	volume := filepath.VolumeName(path)
	if !filepath.IsAbs(path) || len(volume) != 2 || volume[1] != ':' || strings.ContainsAny(path[2:], ":\r\n\x00") || filepath.Clean(path) != path {
		return false
	}
	for p := path; ; p = filepath.Dir(p) {
		u, e := windows.UTF16PtrFromString(p)
		if e != nil {
			return false
		}
		a, e := windows.GetFileAttributes(u)
		if e != nil {
			if p == path && allowMissing && errors.Is(e, windows.ERROR_FILE_NOT_FOUND) {
				continue
			}
			return false
		}
		if a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return false
		}
		if (p == path) == (a&windows.FILE_ATTRIBUTE_DIRECTORY != 0) {
			return false
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	return true
}
func regular(path string) bool { return safePath(path, false) }
func command(exe string, args []string) (string, []string, string, error) {
	bad := errors.New("invalid owned engine request")
	if len(args) < 2 || !regular(exe) {
		return "", nil, "", bad
	}
	root := filepath.Dir(exe)
	config := args[len(args)-1]
	if !safePath(config, args[0] == "warp") {
		return "", nil, "", bad
	}
	switch args[0] {
	case "tun":
		if len(args) != 2 || !strings.EqualFold(filepath.Base(config), "tunnel.json") {
			return "", nil, "", bad
		}
		binary := filepath.Join(root, "sing-box.exe")
		if !regular(binary) {
			return "", nil, "", bad
		}
		return binary, []string{"run", "-c", config}, root, nil
	case "warp":
		if len(args) != 3 || !strings.EqualFold(filepath.Base(config), "aether.toml") {
			return "", nil, "", bad
		}
		n, e := strconv.Atoi(args[1])
		if e != nil || n < 1 || n > 65535 || strconv.Itoa(n) != args[1] {
			return "", nil, "", bad
		}
		binary := filepath.Join(root, "warp", "predator-warp.exe")
		if !regular(binary) {
			return "", nil, "", bad
		}
		return binary, []string{"--masque", "--h2", "--tls-verify", "--quick-reconnect", "--bind", "127.0.0.1:" + args[1], "--config", config}, filepath.Dir(config), nil
	default:
		return "", nil, "", bad
	}
}

// Read exactly zero bytes of control data. EOF (including a broken Windows
// pipe) or any unexpected data revokes the parent's lifetime lease.
func leaseEnded(r io.Reader) <-chan struct{} {
	done := make(chan struct{})
	go func() { defer close(done); var b [1]byte; _, _ = r.Read(b[:]) }()
	return done
}
func supervise(o *owned, lease <-chan struct{}) int {
	code := exitChild
	for {
		select {
		case <-lease:
			code = 0
			goto stop
		default:
		}
		state, err := windows.WaitForSingleObject(o.process, 50)
		if err != nil {
			code = exitUncertain
			break
		}
		if state == windows.WAIT_OBJECT_0 {
			break
		}
		if state != uint32(windows.WAIT_TIMEOUT) {
			code = exitUncertain
			break
		}
	}
stop:
	if err := o.drain(); err != nil {
		return exitUncertain
	}
	return code
}
func run() int {
	exe, err := os.Executable()
	if err != nil {
		return exitStartup
	}
	binary, args, cwd, err := command(exe, os.Args[1:])
	if err != nil {
		return exitStartup
	}
	lease := leaseEnded(os.Stdin)
	select {
	case <-lease:
		return 0
	default:
	}
	out, err := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
	if err != nil {
		return exitStartup
	}
	stderr, err := windows.GetStdHandle(windows.STD_ERROR_HANDLE)
	if err != nil {
		return exitStartup
	}
	o, err := launch(binary, args, cwd, out, stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Predator supervisor: native job startup failed")
		if errors.Is(err, errUncertain) {
			return exitUncertain
		}
		return exitStartup
	}
	defer o.close()
	return supervise(o, lease)
}
func main() { os.Exit(run()) }
