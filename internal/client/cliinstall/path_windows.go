//go:build windows

package cliinstall

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type winPathStore interface {
	readPath() (value string, expand bool, err error)
	writePath(value string, expand bool) error
	broadcastEnvChange()
}

type hkcuPathStore struct{}

var (
	user32DLL              = windows.NewLazySystemDLL("user32.dll")
	procSendMessageTimeout = user32DLL.NewProc("SendMessageTimeoutW")
)

const (
	hwndBroadcast   = 0xffff
	wmSettingChange = 0x001a
	smtoAbortIfHung = 0x0002
)

func (hkcuPathStore) readPath() (string, bool, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, "Environment", registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	defer key.Close()
	val, typ, err := key.GetStringValue("Path")
	if errors.Is(err, registry.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, typ == registry.EXPAND_SZ, nil
}

func (hkcuPathStore) writePath(value string, expand bool) error {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, "Environment", registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	if expand || strings.Contains(value, "%") {
		return key.SetExpandStringValue("Path", value)
	}
	return key.SetStringValue("Path", value)
}

func (hkcuPathStore) broadcastEnvChange() {
	envPtr, err := windows.UTF16PtrFromString("Environment")
	if err != nil {
		return
	}
	var result uintptr
	_, _, _ = procSendMessageTimeout.Call(
		uintptr(hwndBroadcast),
		uintptr(wmSettingChange),
		0,
		uintptr(unsafe.Pointer(envPtr)),
		uintptr(smtoAbortIfHung),
		1000,
		uintptr(unsafe.Pointer(&result)),
	)
}

var (
	pathStoreMu sync.Mutex
	activePath  winPathStore = hkcuPathStore{}
)

func normalizeWinPathEntry(p string) string {
	trimmed := strings.TrimSpace(strings.Trim(p, `"`))
	if trimmed == "" {
		return ""
	}
	expanded := trimmed
	if strings.Contains(trimmed, "%") {
		if ex, err := registry.ExpandString(trimmed); err == nil && strings.TrimSpace(ex) != "" {
			expanded = ex
		}
	}
	cleaned := filepath.Clean(expanded)
	return strings.TrimRight(strings.ToLower(cleaned), `\`)
}

func splitWinPath(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ";")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func winPathContainsEntry(raw, targetDir string) bool {
	want := normalizeWinPathEntry(targetDir)
	if want == "" {
		return false
	}
	for _, entry := range splitWinPath(raw) {
		if normalizeWinPathEntry(entry) == want {
			return true
		}
	}
	return false
}

func addWinPathEntry(raw, targetDir string) (string, bool) {
	if winPathContainsEntry(raw, targetDir) {
		return raw, false
	}
	cleanTarget := filepath.Clean(strings.TrimSpace(targetDir))
	entries := splitWinPath(raw)
	entries = append(entries, cleanTarget)
	return strings.Join(entries, ";"), true
}

func removeWinPathEntry(raw, targetDir string) (string, bool) {
	want := normalizeWinPathEntry(targetDir)
	if want == "" {
		return raw, false
	}
	entries := splitWinPath(raw)
	kept := make([]string, 0, len(entries))
	removed := false
	for _, entry := range entries {
		if normalizeWinPathEntry(entry) == want {
			removed = true
			continue
		}
		kept = append(kept, entry)
	}
	if !removed {
		return raw, false
	}
	return strings.Join(kept, ";"), true
}

func ensureUserPathContains(dir string) error {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" || testing.Testing() {
		return ErrUnsupported
	}
	pathStoreMu.Lock()
	defer pathStoreMu.Unlock()
	return ensureUserPathWithStore(activePath, dir)
}

func ensureUserPathWithStore(store winPathStore, dir string) error {
	raw, expand, err := store.readPath()
	if err != nil {
		return err
	}
	updated, changed := addWinPathEntry(raw, dir)
	if !changed {
		return nil
	}
	if err := store.writePath(updated, expand); err != nil {
		return err
	}
	store.broadcastEnvChange()
	return nil
}

func removeUserPathEntry(dir string) error {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" || testing.Testing() {
		return ErrUnsupported
	}
	pathStoreMu.Lock()
	defer pathStoreMu.Unlock()
	return removeUserPathWithStore(activePath, dir)
}

func removeUserPathWithStore(store winPathStore, dir string) error {
	raw, expand, err := store.readPath()
	if err != nil {
		return err
	}
	updated, changed := removeWinPathEntry(raw, dir)
	if !changed {
		return nil
	}
	if err := store.writePath(updated, expand); err != nil {
		return err
	}
	store.broadcastEnvChange()
	return nil
}

func userPathContains(dir string) (bool, error) {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" || testing.Testing() {
		return false, ErrUnsupported
	}
	pathStoreMu.Lock()
	defer pathStoreMu.Unlock()
	raw, _, err := activePath.readPath()
	if err != nil {
		return false, err
	}
	if winPathContainsEntry(raw, dir) {
		return true, nil
	}
	// Also check process PATH in case the user configured it via system/session PATH.
	return winPathContainsEntry(os.Getenv("PATH"), dir), nil
}
