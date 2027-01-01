//go:build windows

package autostart

import (
	"errors"
	"os"
	"sync"

	"golang.org/x/sys/windows/registry"
)

type windowsRunKeyStore struct{}

func (windowsRunKeyStore) get(name string) (string, bool, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, RunKeyPath, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	defer key.Close()
	val, typ, err := key.GetStringValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		if errors.Is(err, registry.ErrUnexpectedType) {
			return "", false, nil
		}
		return "", false, err
	}
	if typ != registry.SZ && typ != registry.EXPAND_SZ {
		return "", false, nil
	}
	return val, true, nil
}

func (windowsRunKeyStore) set(name, value string) error {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, RunKeyPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	return key.SetStringValue(name, value)
}

func (windowsRunKeyStore) del(name string) error {
	key, err := registry.OpenKey(registry.CURRENT_USER, RunKeyPath, registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer key.Close()
	err = key.DeleteValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}

var (
	storeMu      sync.Mutex
	defaultStore runKeyStore = windowsRunKeyStore{}
)

// Enabled reports whether HKCU\...\Run\ChatGPTRelayTray is configured for the sibling relay-tray.exe.
// Refuses host registry access when CHATGPT_RELAY_REGISTRY_TEST=1.
func Enabled(clientExe string) (bool, error) {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return false, ErrUnsupported
	}
	storeMu.Lock()
	defer storeMu.Unlock()
	return enabledWithStore(defaultStore, clientExe)
}

// Set enables or disables user-scope login auto-start for the sibling relay-tray.exe.
// Refuses host registry access when CHATGPT_RELAY_REGISTRY_TEST=1.
func Set(clientExe string, enabled bool) error {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return ErrUnsupported
	}
	storeMu.Lock()
	defer storeMu.Unlock()
	return setWithStore(defaultStore, clientExe, enabled, true)
}
