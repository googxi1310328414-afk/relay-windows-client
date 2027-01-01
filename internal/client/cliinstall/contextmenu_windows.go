//go:build windows

package cliinstall

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"chatgpt-relay/internal/client/config"
	"golang.org/x/sys/windows/registry"
)

const (
	dirBgShellKey = `Software\Classes\Directory\Background\shell\ChatGPTRelayCodex`
	dirShellKey   = `Software\Classes\Directory\shell\ChatGPTRelayCodex`
)

type ctxMenuStore interface {
	writeKey(path string, values map[string]string) error
	readKey(path string) (map[string]string, bool, error)
	deleteKey(path string) error
}

type hkcuCtxMenuStore struct{}

func (hkcuCtxMenuStore) writeKey(path string, values map[string]string) error {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	for k, v := range values {
		if err := key.SetStringValue(k, v); err != nil {
			return err
		}
	}
	return nil
}

func (hkcuCtxMenuStore) readKey(path string) (map[string]string, bool, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer key.Close()
	names, err := key.ReadValueNames(-1)
	if err != nil {
		return nil, false, err
	}
	out := make(map[string]string, len(names))
	for _, n := range names {
		v, typ, err := key.GetStringValue(n)
		if err != nil || (typ != registry.SZ && typ != registry.EXPAND_SZ) {
			continue
		}
		out[n] = v
	}
	return out, true, nil
}

func (hkcuCtxMenuStore) deleteKey(path string) error {
	err := registry.DeleteKey(registry.CURRENT_USER, path)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}

var (
	ctxMenuMu    sync.Mutex
	activeCtxReg ctxMenuStore = hkcuCtxMenuStore{}
)

func validateWinExeForRegistry(exe string) (string, error) {
	clean := filepath.Clean(strings.TrimSpace(exe))
	volume := filepath.VolumeName(clean)
	if !utf8.ValidString(clean) || !filepath.IsAbs(clean) || len(volume) != 2 ||
		!unicode.IsLetter(rune(volume[0])) || !strings.EqualFold(filepath.Ext(clean), ".exe") ||
		strings.ContainsAny(clean[len(volume):], `"%:<>|?*`) ||
		strings.ContainsFunc(clean, unicode.IsControl) {
		return "", errors.New("cliinstall: expected a local .exe executable path for Explorer context menu")
	}
	return clean, nil
}

func buildContextMenuCommand(rcodexExe, relayClientExe string) (command string, icon string, err error) {
	rcodexExe = config.StripOldBackupSuffix(rcodexExe)
	relayClientExe = config.StripOldBackupSuffix(relayClientExe)
	// Use "%V\." instead of "%V" so Windows Explorer drive roots like D:\ expand to
	// "D:\\." rather than "D:\" (where \" would escape the closing quote in CommandLineToArgvW).
	// Prefer native rcodex.exe when available; otherwise fall back to relay-client.exe codex.
	if strings.EqualFold(filepath.Ext(strings.TrimSpace(rcodexExe)), ".exe") {
		if clean, verr := validateWinExeForRegistry(rcodexExe); verr == nil {
			if info, serr := os.Stat(clean); serr == nil && !info.IsDir() {
				return `"` + clean + `" --pause-on-error --dir "%V\."`, `"` + clean + `",0`, nil
			}
		}
	}
	cleanClient, verr := validateWinExeForRegistry(relayClientExe)
	if verr != nil {
		return "", "", verr
	}
	if info, serr := os.Stat(cleanClient); serr != nil || info.IsDir() {
		return "", "", errors.New("cliinstall: relay-client.exe not found for Explorer context menu")
	}
	return `"` + cleanClient + `" codex --pause-on-error --dir "%V\."`, `"` + cleanClient + `",0`, nil
}

// InstallContextMenu registers "在此处打开 Codex CLI (Relay)" in Windows Explorer
// folder and folder-background context menus under HKCU (no administrator rights required).
func InstallContextMenu(rcodexExe, relayClientExe string) error {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return ErrUnsupported
	}
	command, icon, err := buildContextMenuCommand(rcodexExe, relayClientExe)
	if err != nil {
		return err
	}
	ctxMenuMu.Lock()
	defer ctxMenuMu.Unlock()
	return installContextMenuWithStore(activeCtxReg, command, icon)
}

func installContextMenuWithStore(store ctxMenuStore, command, icon string) error {
	roots := []string{dirBgShellKey, dirShellKey}
	for _, root := range roots {
		if err := store.writeKey(root, map[string]string{
			"":     contextMenuLabel,
			"Icon": icon,
		}); err != nil {
			return err
		}
		if err := store.writeKey(root+`\command`, map[string]string{
			"": command,
		}); err != nil {
			return err
		}
	}
	return nil
}

// UninstallContextMenu removes the ChatGPT Relay Codex CLI entries from Windows Explorer.
func UninstallContextMenu() error {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return ErrUnsupported
	}
	ctxMenuMu.Lock()
	defer ctxMenuMu.Unlock()
	return uninstallContextMenuWithStore(activeCtxReg)
}

func uninstallContextMenuWithStore(store ctxMenuStore) error {
	var errs []error
	for _, root := range []string{dirBgShellKey, dirShellKey} {
		if err := store.deleteKey(root + `\command`); err != nil {
			errs = append(errs, err)
		}
		if err := store.deleteKey(root); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ContextMenuStatus reports whether both Explorer folder context menu keys are present.
func ContextMenuStatus() (bool, error) {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return false, ErrUnsupported
	}
	ctxMenuMu.Lock()
	defer ctxMenuMu.Unlock()
	return contextMenuStatusWithStore(activeCtxReg)
}

func contextMenuStatusWithStore(store ctxMenuStore) (bool, error) {
	for _, root := range []string{dirBgShellKey, dirShellKey} {
		vals, ok, err := store.readKey(root + `\command`)
		if err != nil {
			return false, err
		}
		if !ok || strings.TrimSpace(vals[""]) == "" {
			return false, nil
		}
	}
	return true, nil
}
