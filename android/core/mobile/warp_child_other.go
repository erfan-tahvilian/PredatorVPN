//go:build !android

// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import "os/exec"

// Loopback process fixtures on non-Android hosts.
func configureWarpChild(cmd *exec.Cmd) {}
