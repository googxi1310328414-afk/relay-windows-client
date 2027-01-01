package autostart

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// RunKeyPath is the per-user Windows login Run registry key (zero admin required).
	RunKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`
	// ValueName is the single named value managed by ChatGPT Relay in HKCU\...\Run.
	ValueName = "ChatGPTRelayTray"
)

var (
	// ErrUnsupported is returned on non-Windows platforms or when registry isolation is active.
	ErrUnsupported = errors.New("autostart: unsupported on this platform")
	// ErrTrayBinaryMissing is returned when sibling relay-tray.exe cannot be found next to the client binary.
	ErrTrayBinaryMissing = errors.New("autostart: sibling relay-tray.exe not found")
	// ErrInvalidPath is returned when an executable path is not a safe absolute local Windows executable.
	ErrInvalidPath = errors.New("autostart: expected an absolute local Windows executable path")
)

type runKeyStore interface {
	get(name string) (value string, ok bool, err error)
	set(name, value string) error
	del(name string) error
}

// validateWindowsExePath ensures p is a clean absolute local Windows .exe path
// without UNC/device prefixes, control chars, quotes, or shell metacharacters.
func validateWindowsExePath(p string) (string, error) {
	if !utf8.ValidString(p) || strings.TrimSpace(p) != p || len(p) < 7 || len(p) > 4096 {
		return "", ErrInvalidPath
	}
	if strings.IndexFunc(p, unicode.IsControl) != -1 {
		return "", ErrInvalidPath
	}
	if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//") {
		return "", ErrInvalidPath
	}
	// Require explicit drive letter (e.g. C:\...) so validation works identically on every OS.
	if !unicode.IsLetter(rune(p[0])) || p[1] != ':' || (p[2] != '\\' && p[2] != '/') {
		return "", ErrInvalidPath
	}
	rest := strings.ReplaceAll(p[3:], "/", `\`)
	if rest == "" || strings.HasPrefix(rest, `\`) || strings.ContainsAny(rest, `"%:<>|?*`) {
		return "", ErrInvalidPath
	}
	parts := strings.Split(rest, `\`)
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", ErrInvalidPath
		}
	}
	if !strings.EqualFold(filepath.Ext(parts[len(parts)-1]), ".exe") {
		return "", ErrInvalidPath
	}
	return p[:2] + `\` + strings.Join(parts, `\`), nil
}

// SiblingTrayBinary resolves the sibling relay-tray.exe path alongside clientExe.
func SiblingTrayBinary(clientExe string) (string, error) {
	clean, err := validateWindowsExePath(clientExe)
	if err != nil {
		return "", err
	}
	idx := strings.LastIndexByte(clean, '\\')
	if idx < 2 {
		return "", ErrInvalidPath
	}
	trayPath := clean[:idx+1] + "relay-tray.exe"
	return validateWindowsExePath(trayPath)
}

// FormatRunCommand builds the quoted HKCU\...\Run value pointing to trayExe.
func FormatRunCommand(trayExe string) (string, error) {
	clean, err := validateWindowsExePath(trayExe)
	if err != nil {
		return "", err
	}
	return `"` + clean + `"`, nil
}

func enabledWithStore(store runKeyStore, clientExe string) (bool, error) {
	trayPath, err := SiblingTrayBinary(clientExe)
	if err != nil {
		return false, err
	}
	want, err := FormatRunCommand(trayPath)
	if err != nil {
		return false, err
	}
	got, ok, err := store.get(ValueName)
	if err != nil || !ok {
		return false, err
	}
	return strings.EqualFold(strings.TrimSpace(got), want), nil
}

func setWithStore(store runKeyStore, clientExe string, enabled bool, checkFile bool) error {
	trayPath, err := SiblingTrayBinary(clientExe)
	if err != nil {
		return err
	}
	if !enabled {
		return store.del(ValueName)
	}
	if checkFile {
		info, statErr := os.Lstat(trayPath)
		if statErr != nil || !info.Mode().IsRegular() {
			return ErrTrayBinaryMissing
		}
	}
	cmd, err := FormatRunCommand(trayPath)
	if err != nil {
		return err
	}
	return store.set(ValueName, cmd)
}
