// SPDX-License-Identifier: GPL-3.0-or-later
//go:build linux || darwin

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func privateDir(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned fixture requires root")
	}
	p := t.TempDir()
	if e := os.Chmod(p, 0700); e != nil {
		t.Fatal(e)
	}
	d := filepath.Join(p, "guard")
	if e := os.Mkdir(d, 0700); e != nil {
		t.Fatal(e)
	}
	return d
}
func TestNativeLeaseExcludesIndependentOpenAndReleasesOnClose(t *testing.T) {
	d := privateDir(t)
	a, e := acquire(d, 0)
	if e != nil {
		t.Fatal(e)
	}
	if b, e := acquire(d, 0); !errors.Is(e, errBusy) {
		if b != nil {
			b.Close()
		}
		a.Close()
		t.Fatal("concurrent lease", e)
	}
	var out bytes.Buffer
	if e = hold(a, strings.NewReader(""), &out); e != nil || out.String() != "READY\n" {
		t.Fatal(e, out.String())
	}
	b, e := acquire(d, 0)
	if e != nil {
		t.Fatal(e)
	}
	b.Close()
	if _, e = os.Stat(filepath.Join(d, leaseName)); e != nil {
		t.Fatal("lease inode removed", e)
	}
}
func TestNativeLeaseRejectsUnsafeFile(t *testing.T) {
	d := privateDir(t)
	p := filepath.Join(d, leaseName)
	other := filepath.Join(d, "other")
	if e := os.WriteFile(other, nil, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(other, p); e != nil {
		t.Fatal(e)
	}
	if f, e := acquire(d, 0); e == nil {
		f.Close()
		t.Fatal("symlink accepted")
	}
	os.Remove(p)
	if e := os.Link(other, p); e != nil {
		t.Fatal(e)
	}
	if f, e := acquire(d, 0); e == nil {
		f.Close()
		t.Fatal("hardlink accepted")
	}
	os.Remove(p)
	if e := os.WriteFile(p, []byte("foreign"), 0600); e != nil {
		t.Fatal(e)
	}
	if f, e := acquire(d, 0); e == nil {
		f.Close()
		t.Fatal("nonempty lock accepted")
	}
}
func TestUnexpectedPipeInputReleasesLease(t *testing.T) {
	d := privateDir(t)
	a, e := acquire(d, 0)
	if e != nil {
		t.Fatal(e)
	}
	if e = hold(a, strings.NewReader("x"), &bytes.Buffer{}); e == nil {
		t.Fatal("unexpected input accepted")
	}
	b, e := acquire(d, 0)
	if e != nil {
		t.Fatal(e)
	}
	b.Close()
}
