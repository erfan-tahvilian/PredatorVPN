//go:build android

// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"os/exec"
	"syscall"
)

// Terminate the app-owned helper if its creating process/thread disappears.
func configureWarpChild(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
