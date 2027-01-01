//go:build windows

package main

import (
	"errors"
	"os/exec"
	"syscall"
)

const (
	winCreateNewProcessGroup = 0x00000200
	winCreateNoWindow        = 0x08000000

	winErrAccessDenied     = syscall.Errno(5)
	winErrSharingViolation = syscall.Errno(32)
	winWSAEAddrInUse       = syscall.Errno(10048)
)

func detachBackgroundDaemon(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: winCreateNewProcessGroup | winCreateNoWindow,
	}
}

func isOSAddrInUseError(err error) bool {
	return errors.Is(err, winWSAEAddrInUse)
}

func isOSTransientExecStartError(err error) bool {
	return errors.Is(err, winErrSharingViolation) || errors.Is(err, winErrAccessDenied)
}
