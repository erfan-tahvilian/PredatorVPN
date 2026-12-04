// SPDX-License-Identifier: GPL-3.0-or-later
//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Isolated acceptance commands only. An installer may not call these until
// the independent platform qualification has been completed. Never replace
// an unknown service or remove a retained firewall during maintenance.
func maintenanceClear(ctx context.Context, n native) error {
	raw, e := n.load(ctx)
	if e != nil {
		return e
	}
	r, e := decode(raw)
	if e != nil || r.Current != nil || r.Pending != nil {
		return errors.New("retained guard requires explicit recovery or disable")
	}
	owners, e := n.owners(ctx)
	if e != nil || len(owners) != 0 {
		return errors.New("native ownership not empty")
	}
	return nil
}
func serviceACL(sd *windows.SECURITY_DESCRIPTOR) bool {
	owner, _, e := sd.Owner()
	if e != nil || owner == nil || !trustedSIDs[owner.String()] {
		return false
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil || acl.AceCount > 128 {
		return false
	}
	const dangerous = windows.SERVICE_CHANGE_CONFIG | windows.SERVICE_STOP | windows.SERVICE_PAUSE_CONTINUE | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil || ace == nil {
			return false
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() || !trustedSIDs[sid.String()] && uint32(ace.Mask)&dangerous != 0 {
			return false
		}
	}
	return true
}
func verifyService(s *mgr.Service, exe string, startType uint32) error {
	c, e := s.Config()
	if e != nil {
		return e
	}
	if !strings.EqualFold(c.BinaryPathName, syscall.EscapeArg(exe)) || c.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS || c.StartType != startType || !strings.EqualFold(c.ServiceStartName, "LocalSystem") || len(c.Dependencies) != 1 || !strings.EqualFold(c.Dependencies[0], "BFE") {
		return errors.New("unknown service configuration")
	}
	sd, e := windows.GetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil || !serviceACL(sd) {
		return errors.New("unsafe service ACL")
	}
	return nil
}
func waitState(ctx context.Context, s *mgr.Service, want svc.State) error {
	for {
		status, e := s.Query()
		if e != nil {
			return e
		}
		if status.State == want {
			return nil
		}
		if want == svc.Running && status.State == svc.Stopped {
			return errors.New("service failed to start")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
}
func clearEmptyJournal(ctx context.Context, n *helperNative) error {
	if e := maintenanceClear(ctx, n); e != nil {
		return e
	}
	out, e := n.run(ctx, n.journal, nil, "clear-empty")
	if e != nil || strings.TrimSpace(string(out)) != "PredatorGuardJournalEmpty1" {
		return errors.New("empty journal cleanup not confirmed")
	}
	raw, e := n.load(ctx)
	if e != nil || len(raw) != 0 {
		return errors.New("empty journal removal unconfirmed")
	}
	return maintenanceClear(ctx, n)
}
func maintainService(remove bool) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("elevation required")
	}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	n, e := openNative()
	if e != nil {
		return e
	}
	defer n.close()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	held, release, e := n.acquire(ctx)
	if e != nil {
		return e
	}
	if !held {
		return errors.New("live guard controller; exit application first")
	}
	defer release()
	if e = maintenanceClear(ctx, n); e != nil {
		return e
	}
	m, e := mgr.Connect()
	if e != nil {
		return e
	}
	defer m.Disconnect()
	s, e := m.OpenService(serviceName)
	if remove {
		if errors.Is(e, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return clearEmptyJournal(ctx, n)
		}
		if e != nil {
			return e
		}
		defer s.Close()
		if e = verifyService(s, exe, mgr.StartAutomatic); e != nil {
			return e
		}
		status, e := s.Query()
		if e != nil {
			return e
		}
		if status.State != svc.Stopped && status.State != svc.StopPending {
			if _, e = s.Control(svc.Stop); e != nil {
				return e
			}
		}
		if e = waitState(ctx, s, svc.Stopped); e != nil {
			return e
		}
		if e = maintenanceClear(ctx, n); e != nil {
			return e
		}
		if e = s.Delete(); e != nil {
			return e
		}
		return clearEmptyJournal(ctx, n)
	}
	if e == nil {
		s.Close()
		return errors.New("existing service will not be overwritten")
	}
	if !errors.Is(e, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return e
	}
	s, e = m.CreateService(serviceName, exe, mgr.Config{DisplayName: "Predator VPN Guard", ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, StartType: mgr.StartManual, ErrorControl: mgr.ErrorNormal, ServiceStartName: "LocalSystem", Dependencies: []string{"BFE"}})
	if e != nil {
		return e
	}
	defer s.Close()
	// Never start an unverified service. A failed setup is left stopped for
	// explicit administrative inspection; no existing rules are removed.
	sd, e := windows.SecurityDescriptorFromString("O:BAG:BAD:P(A;;0x000f01ff;;;SY)(A;;0x000f01ff;;;BA)(A;;0x00020005;;;BU)")
	if e != nil {
		return e
	}
	owner, _, e := sd.Owner()
	if e != nil {
		return e
	}
	acl, _, e := sd.DACL()
	if e != nil {
		return e
	}
	if e = windows.SetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, acl, nil); e != nil {
		return e
	}
	if e = verifyService(s, exe, mgr.StartManual); e != nil {
		return e
	}
	c, e := s.Config()
	if e != nil {
		return e
	}
	c.StartType = mgr.StartAutomatic
	if e = s.UpdateConfig(c); e != nil {
		return e
	}
	if e = verifyService(s, exe, mgr.StartAutomatic); e != nil {
		return e
	}
	if e = s.Start(); e != nil {
		return e
	}
	return waitState(ctx, s, svc.Running)
}

// The installer/GUI can distinguish a clean unprovisioned host from an
// unavailable or foreign service. A missing service alone is not proof of
// absence of persistent WFP rules.
func checkUnprovisioned() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("elevation required")
	}
	n, e := openNative()
	if e != nil {
		return e
	}
	defer n.close()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	held, release, e := n.acquire(ctx)
	if e != nil {
		return e
	}
	if !held {
		return errors.New("live guard controller")
	}
	defer release()
	if e = maintenanceClear(ctx, n); e != nil {
		return e
	}
	m, e := mgr.Connect()
	if e != nil {
		return e
	}
	defer m.Disconnect()
	s, e := m.OpenService(serviceName)
	if e == nil {
		s.Close()
		return errors.New("guard service exists")
	}
	if !errors.Is(e, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return e
	}
	return nil
}
