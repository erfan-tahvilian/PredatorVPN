// SPDX-License-Identifier: GPL-3.0-or-later
//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

const leaseName = "session.lease"

var errBusy = errors.New("native guard session busy")

// Only a trusted root-owned, private journal directory can contain the
// lock file. Never unlink a lock file: its inode is the synchronization
// identity even after the former owner exits.
func secureDirectory(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("invalid journal directory")
	}
	for _, p := range []string{filepath.Dir(dir), dir} {
		info, e := os.Lstat(p)
		if e != nil {
			return e
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || st.Uid != 0 || info.Mode().Perm()&0077 != 0 {
			return errors.New("unsafe journal directory")
		}
	}
	return nil
}
func acquire(dir string, timeout time.Duration) (*os.File, error) {
	if e := secureDirectory(dir); e != nil {
		return nil, e
	}
	path := filepath.Join(dir, leaseName)
	fd, e := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		syscall.Close(fd)
		return nil, errors.New("invalid lease handle")
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
		}
	}()
	info, e := f.Stat()
	if e != nil {
		return nil, e
	}
	st, valid := info.Sys().(*syscall.Stat_t)
	if !valid || !info.Mode().IsRegular() || st.Uid != 0 || st.Nlink != 1 || info.Mode().Perm() != 0600 || info.Size() != 0 {
		return nil, errors.New("unsafe lease file")
	}
	current, e := os.Lstat(path)
	if e != nil || !os.SameFile(info, current) {
		return nil, errors.New("lease identity changed")
	}
	deadline := time.Now().Add(timeout)
	for {
		e = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if e == nil {
			break
		}
		if !errors.Is(e, syscall.EWOULDBLOCK) && !errors.Is(e, syscall.EAGAIN) && !errors.Is(e, syscall.EINTR) {
			return nil, e
		}
		if !time.Now().Before(deadline) {
			return nil, errBusy
		}
		time.Sleep(25 * time.Millisecond)
	}
	current, e = os.Lstat(path)
	if e != nil || !os.SameFile(info, current) {
		return nil, errors.New("lease identity changed")
	}
	ok = true
	return f, nil
}
func hold(f *os.File, input io.Reader, output io.Writer) error {
	defer f.Close()
	if _, e := io.WriteString(output, "READY\n"); e != nil {
		return e
	}
	var b [1]byte
	// The pipe carries no commands. Unexpected input or EOF releases the
	// lease; termination by the OS also closes the non-inherited descriptor.
	n, e := input.Read(b[:])
	if n == 0 && errors.Is(e, io.EOF) {
		return nil
	}
	return errors.New("lease pipe closed unexpectedly")
}
func run() int {
	if os.Geteuid() != 0 || len(os.Args) != 2 {
		return 2
	}
	timeout := 5 * time.Second
	switch os.Args[1] {
	case "lease":
	case "lease-try":
		timeout = 0
	default:
		return 2
	}
	dir := "/var/lib/predatorvpn/guard"
	if runtime.GOOS == "darwin" {
		dir = "/var/db/com.predatorvpn/guard"
	}
	f, e := acquire(dir, timeout)
	if errors.Is(e, errBusy) {
		return 3
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, "Native guard lease unavailable")
		return 1
	}
	if e = hold(f, os.Stdin, os.Stdout); e != nil {
		return 1
	}
	return 0
}
func main() { os.Exit(run()) }
