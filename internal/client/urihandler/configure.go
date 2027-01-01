package urihandler

import (
	"chatgpt-relay/internal/client/config"
	"errors"
	"os"
)

// Configure records the user's opt-in so a later tray start can distinguish
// a missing handler from an intentional uninstall.
func Configure(paths config.Paths, exe, action string) error {
	switch action {
	case "install", "install-force":
		var err error
		if action == "install-force" {
			err = InstallForce(exe)
		} else {
			err = Install(exe)
			if errors.Is(err, ErrConflict) {
				err = InstallIfStale(exe)
			}
		}
		if err != nil {
			return err
		}
		if err := os.MkdirAll(paths.ConfigDir(), 0700); err != nil {
			return err
		}
		f, err := os.OpenFile(paths.URIOptInPath(), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if os.IsExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		return f.Close()
	case "uninstall":
		if err := Uninstall(); err != nil {
			return err
		}
		return DisableAutoRegistration(paths)
	default:
		return errors.New("expected install or uninstall")
	}
}

func DisableAutoRegistration(paths config.Paths) error {
	err := os.Remove(paths.URIOptInPath())
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
