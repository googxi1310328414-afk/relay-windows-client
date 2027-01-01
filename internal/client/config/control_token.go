package config

import (
	"errors"
	"os"
	"path/filepath"
)

// Publish and compare-and-remove share a lock across processes. A late
// shutdown must not remove a successor's freshly published credential.
func (p Paths) PublishControlToken(token string) error {
	dir := p.DaemonDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return withConfigLock(filepath.Join(dir, ".control.lock"), func() error {
		return saveConfigJSON(dir, filepath.Base(p.ControlTokenPath()), []byte(token))
	})
}

func (p Paths) RetireControlToken(token string) error {
	return withConfigLock(filepath.Join(p.DaemonDir(), ".control.lock"), func() error {
		current, err := os.ReadFile(p.ControlTokenPath())
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if string(current) != token {
			return nil
		}
		return os.Remove(p.ControlTokenPath())
	})
}
