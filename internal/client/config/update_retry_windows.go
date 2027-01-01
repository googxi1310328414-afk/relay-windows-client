//go:build windows

package config

import (
	"errors"
	"syscall"
)

const (
	winErrAccessDenied     = syscall.Errno(5)
	winErrSharingViolation = syscall.Errno(32)
)

// IsTransientFileLockError reports whether err is a transient Windows file-lock
// error (such as Defender / AV briefly scanning a newly written executable).
func IsTransientFileLockError(err error) bool {
	return errors.Is(err, winErrSharingViolation) || errors.Is(err, winErrAccessDenied)
}
