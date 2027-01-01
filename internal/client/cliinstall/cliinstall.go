// Package cliinstall manages global `rcodex` CLI shortcut installation (matching
// ReSub/gcodex's ~/.recodex/bin + PATH ergonomics) and Windows Explorer folder
// context menu integration under HKCU.
package cliinstall

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/protocol/wire"
)

const (
	CommandName       = "rcodex"
	ClaudeCommandName = "rclaude"

	contextMenuLabel = "在此处打开 Codex CLI (Relay)"
)

var ErrUnsupported = errors.New("cliinstall: unsupported on this platform or isolated test environment")

// LauncherConfig records where the active relay-client binary lives so the
// globally installed ~/.chatgpt-relay/bin/rcodex executable can always locate it.
type LauncherConfig struct {
	RelayClientPath string `json:"relay_client_path"`
	InstalledAt     string `json:"installed_at"`
	Version         string `json:"version"`
}

// InstallOptions controls optional integrations during Install.
type InstallOptions struct {
	SkipPath    bool // Skip modifying user PATH / shell RC files
	ContextMenu bool // Also install Windows Explorer folder right-click menu (HKCU)
}

// StatusInfo reports the live installation state of the global `rcodex` command.
type StatusInfo struct {
	Name                 string `json:"name"`
	Installed            bool   `json:"installed"`
	PathConfigured       bool   `json:"path_configured"`
	BinDir               string `json:"bin_dir"`
	BinPath              string `json:"bin_path"`
	RelayClientPath      string `json:"relay_client_path,omitempty"`
	ContextMenuSupported bool   `json:"context_menu_supported"`
	ContextMenuInstalled bool   `json:"context_menu_installed"`
}

// BinaryFilename returns "rcodex.exe" on Windows and "rcodex" elsewhere.
func BinaryFilename() string {
	if runtime.GOOS == "windows" {
		return CommandName + ".exe"
	}
	return CommandName
}

// ClaudeBinaryFilename returns "rclaude.exe" on Windows and "rclaude" elsewhere.
func ClaudeBinaryFilename() string {
	if runtime.GOOS == "windows" {
		return ClaudeCommandName + ".exe"
	}
	return ClaudeCommandName
}

// LoadLauncherConfig reads ~/.chatgpt-relay/config/cli-launcher.json.
func LoadLauncherConfig(paths config.Paths) (*LauncherConfig, error) {
	raw, err := os.ReadFile(paths.CLILauncherConfigPath())
	if err != nil {
		return nil, err
	}
	var cfg LauncherConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func saveLauncherConfig(paths config.Paths, relayClientExe string) error {
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return err
	}
	cfg := LauncherConfig{
		RelayClientPath: relayClientExe,
		InstalledAt:     time.Now().UTC().Format(time.RFC3339),
		Version:         wire.Version,
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(paths.ConfigDir(), ".cli-launcher-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(tmpPath, 0o600)
	}
	if err := os.Rename(tmpPath, paths.CLILauncherConfigPath()); err != nil {
		if runtime.GOOS == "windows" {
			_ = os.Remove(paths.CLILauncherConfigPath())
			if err2 := os.Rename(tmpPath, paths.CLILauncherConfigPath()); err2 != nil {
				return err2
			}
		} else {
			return err
		}
	}
	cleanup = false
	return nil
}

func cleanClientExecutable(relayClientExe string) (string, error) {
	trimmed := strings.TrimSpace(relayClientExe)
	if trimmed == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("cliinstall: resolve relay-client executable: %w", err)
		}
		trimmed = exe
	}
	trimmed = config.StripOldBackupSuffix(trimmed)
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("cliinstall: resolve absolute path: %w", err)
	}
	clean := filepath.Clean(abs)
	if strings.ContainsFunc(clean, unicode.IsControl) {
		return "", errors.New("cliinstall: executable path contains control characters")
	}
	info, err := os.Stat(clean)
	if err != nil || info.IsDir() {
		return "", fmt.Errorf("cliinstall: relay-client executable not found at %s", clean)
	}
	return clean, nil
}

// Install places the `rcodex` shortcut into ~/.chatgpt-relay/bin, persists the
// relay-client pointer, adds ~/.chatgpt-relay/bin to user PATH (unless SkipPath),
// and optionally registers the Windows Explorer folder context menu.
func Install(paths config.Paths, relayClientExe string, opts InstallOptions) (StatusInfo, error) {
	exe, err := cleanClientExecutable(relayClientExe)
	if err != nil {
		return StatusInfo{}, err
	}
	binDir := paths.CLIBinDir()
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return StatusInfo{}, fmt.Errorf("cliinstall: create bin directory: %w", err)
	}
	if err := saveLauncherConfig(paths, exe); err != nil {
		return StatusInfo{}, fmt.Errorf("cliinstall: save launcher config: %w", err)
	}

	installedBin, err := installCommandArtifacts(binDir, exe)
	if err != nil {
		return StatusInfo{}, err
	}

	if !opts.SkipPath && os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" {
		if err := ensureUserPathContains(binDir); err != nil && !errors.Is(err, ErrUnsupported) {
			return StatusInfo{}, fmt.Errorf("cliinstall: configure user PATH: %w", err)
		}
	}

	if opts.ContextMenu && runtime.GOOS == "windows" && os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" {
		if err := InstallContextMenu(installedBin, exe); err != nil && !errors.Is(err, ErrUnsupported) {
			return StatusInfo{}, fmt.Errorf("cliinstall: install Explorer context menu: %w", err)
		}
	}

	return Status(paths, exe), nil
}

// SyncIfInstalled refreshes cli-launcher.json and the ~/.chatgpt-relay/bin/rcodex
// binary copy if the global shortcut is already installed (e.g. after auto-update).
func SyncIfInstalled(paths config.Paths, relayClientExe string) error {
	if _, err := os.Stat(paths.CLILauncherConfigPath()); err != nil {
		if !hasInstalledCommand(paths.CLIBinDir()) {
			return nil
		}
	}
	exe, err := cleanClientExecutable(relayClientExe)
	if err != nil {
		return err
	}
	if err := saveLauncherConfig(paths, exe); err != nil {
		return err
	}
	installedBin, err := installCommandArtifacts(paths.CLIBinDir(), exe)
	if err != nil {
		return err
	}
	if runtime.GOOS == "windows" && os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" {
		if cm, err := ContextMenuStatus(); err == nil && cm {
			_ = InstallContextMenu(installedBin, exe)
		}
	}
	return nil
}

// Uninstall removes ~/.chatgpt-relay/bin/rcodex*, launcher config, user PATH entry,
// and Windows Explorer folder context menu (if installed).
func Uninstall(paths config.Paths) error {
	binDir := paths.CLIBinDir()
	var errs []error
	for _, name := range []string{
		CommandName,
		CommandName + ".exe",
		CommandName + ".exe.old",
		CommandName + ".cmd",
		CommandName + ".ps1",
		ClaudeCommandName,
		ClaudeCommandName + ".exe",
		ClaudeCommandName + ".exe.old",
		ClaudeCommandName + ".cmd",
		ClaudeCommandName + ".ps1",
		"relay-client",
		"relay-client.cmd",
	} {
		p := filepath.Join(binDir, name)
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if err := os.Remove(paths.CLILauncherConfigPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" {
		if err := removeUserPathEntry(binDir); err != nil && !errors.Is(err, ErrUnsupported) {
			errs = append(errs, err)
		}
		if runtime.GOOS == "windows" {
			if err := UninstallContextMenu(); err != nil && !errors.Is(err, ErrUnsupported) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// Status reports the current installation status of the global `rcodex` shortcut.
func Status(paths config.Paths, relayClientExe string) StatusInfo {
	binDir := paths.CLIBinDir()
	binPath := installedCommandPath(binDir)
	installed := binPath != ""
	if !installed {
		binPath = filepath.Join(binDir, BinaryFilename())
	}
	clientPath := ""
	if cfg, err := LoadLauncherConfig(paths); err == nil && strings.TrimSpace(cfg.RelayClientPath) != "" {
		clientPath = cfg.RelayClientPath
	} else if strings.TrimSpace(relayClientExe) != "" {
		clientPath = config.StripOldBackupSuffix(relayClientExe)
	}

	pathConfigured := false
	ctxInstalled := false
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" {
		pathConfigured, _ = userPathContains(binDir)
		if runtime.GOOS == "windows" {
			ctxInstalled, _ = ContextMenuStatus()
		}
	}
	return StatusInfo{
		Name:                 CommandName,
		Installed:            installed,
		PathConfigured:       pathConfigured,
		BinDir:               binDir,
		BinPath:              binPath,
		RelayClientPath:      clientPath,
		ContextMenuSupported: runtime.GOOS == "windows",
		ContextMenuInstalled: ctxInstalled,
	}
}

func hasInstalledCommand(binDir string) bool {
	return installedCommandPath(binDir) != ""
}

func installedCommandPath(binDir string) string {
	candidates := []string{filepath.Join(binDir, CommandName)}
	if runtime.GOOS == "windows" {
		candidates = []string{
			filepath.Join(binDir, CommandName+".exe"),
			filepath.Join(binDir, CommandName+".cmd"),
		}
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

func installCommandArtifacts(binDir, relayClientExe string) (string, error) {
	sibling := filepath.Join(filepath.Dir(relayClientExe), BinaryFilename())
	dstBin := filepath.Join(binDir, BinaryFilename())

	if info, err := os.Lstat(sibling); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
		if err := copyBinaryAtomic(sibling, dstBin); err != nil {
			return "", fmt.Errorf("cliinstall: install %s: %w", BinaryFilename(), err)
		}
		// Remove stale fallback .cmd wrapper when native rcodex.exe is installed.
		if runtime.GOOS == "windows" {
			_ = os.Remove(filepath.Join(binDir, CommandName+".cmd"))
			_ = os.Remove(filepath.Join(binDir, CommandName+".ps1"))
			_ = writeWindowsRelayClientWrapper(binDir, relayClientExe)
		} else {
			_ = writeUnixRelayClientWrapper(binDir, relayClientExe)
		}
		_ = installClaudeCommandArtifact(binDir, relayClientExe)
		return dstBin, nil
	}

	// Fallback when sibling rcodex binary is absent (e.g. partial dev build).
	if runtime.GOOS == "windows" {
		if strings.ContainsAny(relayClientExe, "\"%\r\n&|<>^") {
			return "", errors.New("cliinstall: relay-client path contains unsafe cmd.exe characters; build rcodex.exe alongside relay-client.exe")
		}
		cmdPath := filepath.Join(binDir, CommandName+".cmd")
		script := fmt.Sprintf("@echo off\r\nchcp 65001 >nul 2>nul\r\n\"%s\" codex %%*\r\n", relayClientExe)
		if err := writeFileAtomic(cmdPath, []byte(script), 0o755); err != nil {
			return "", fmt.Errorf("cliinstall: write %s: %w", cmdPath, err)
		}
		// Remove any stale native rcodex.exe that would otherwise shadow rcodex.cmd on PATHEXT.
		_ = os.Remove(dstBin)
		_ = writeWindowsRelayClientWrapper(binDir, relayClientExe)
		_ = installClaudeCommandArtifact(binDir, relayClientExe)
		return cmdPath, nil
	}

	shPath := filepath.Join(binDir, CommandName)
	script := fmt.Sprintf("#!/bin/sh\nexec %s codex \"$@\"\n", posixSingleQuote(relayClientExe))
	if err := writeFileAtomic(shPath, []byte(script), 0o755); err != nil {
		return "", fmt.Errorf("cliinstall: write %s: %w", shPath, err)
	}
	_ = writeUnixRelayClientWrapper(binDir, relayClientExe)
	_ = installClaudeCommandArtifact(binDir, relayClientExe)
	return shPath, nil
}

func installClaudeCommandArtifact(binDir, relayClientExe string) error {
	sibling := filepath.Join(filepath.Dir(relayClientExe), ClaudeBinaryFilename())
	dstBin := filepath.Join(binDir, ClaudeBinaryFilename())
	if info, err := os.Lstat(sibling); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
		if err := copyBinaryAtomic(sibling, dstBin); err != nil {
			return err
		}
		if runtime.GOOS == "windows" {
			_ = os.Remove(filepath.Join(binDir, ClaudeCommandName+".cmd"))
			_ = os.Remove(filepath.Join(binDir, ClaudeCommandName+".ps1"))
		}
		return nil
	}
	if runtime.GOOS == "windows" {
		if strings.ContainsAny(relayClientExe, "\"%\r\n&|<>^") {
			return nil
		}
		cmdPath := filepath.Join(binDir, ClaudeCommandName+".cmd")
		script := fmt.Sprintf("@echo off\r\nchcp 65001 >nul 2>nul\r\n\"%s\" claude %%*\r\n", relayClientExe)
		if err := writeFileAtomic(cmdPath, []byte(script), 0o755); err != nil {
			return err
		}
		_ = os.Remove(dstBin)
		return nil
	}
	shPath := filepath.Join(binDir, ClaudeCommandName)
	script := fmt.Sprintf("#!/bin/sh\nexec %s claude \"$@\"\n", posixSingleQuote(relayClientExe))
	return writeFileAtomic(shPath, []byte(script), 0o755)
}

func writeWindowsRelayClientWrapper(binDir, relayClientExe string) error {
	if strings.ContainsAny(relayClientExe, "\"%\r\n&|<>^") {
		return nil
	}
	dst := filepath.Join(binDir, "relay-client.cmd")
	if samePath(dst, relayClientExe) {
		return nil
	}
	script := fmt.Sprintf("@echo off\r\nchcp 65001 >nul 2>nul\r\n\"%s\" %%*\r\n", relayClientExe)
	return writeFileAtomic(dst, []byte(script), 0o755)
}

func writeUnixRelayClientWrapper(binDir, relayClientExe string) error {
	dst := filepath.Join(binDir, "relay-client")
	if samePath(dst, relayClientExe) {
		return nil
	}
	script := fmt.Sprintf("#!/bin/sh\nexec %s \"$@\"\n", posixSingleQuote(relayClientExe))
	return writeFileAtomic(dst, []byte(script), 0o755)
}

func posixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func samePath(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func copyBinaryAtomic(src, dst string) error {
	if samePath(src, dst) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	staged, err := os.CreateTemp(filepath.Dir(dst), ".rcodex-install-*")
	if err != nil {
		return err
	}
	stagedPath := staged.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(stagedPath)
		}
	}()
	if _, err := io.Copy(staged, in); err != nil {
		_ = staged.Close()
		return err
	}
	if err := staged.Sync(); err != nil {
		_ = staged.Close()
		return err
	}
	if runtime.GOOS != "windows" {
		if err := staged.Chmod(0o755); err != nil {
			_ = staged.Close()
			return err
		}
	}
	if err := staged.Close(); err != nil {
		return err
	}
	if _, _, err := config.ReplaceBinaryAtomic(dst, stagedPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func writeFileAtomic(dst string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".cli-shim-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if runtime.GOOS != "windows" {
		_ = tmp.Chmod(perm)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		if runtime.GOOS == "windows" {
			_ = os.Remove(dst)
			if err2 := os.Rename(tmpPath, dst); err2 != nil {
				return err2
			}
		} else {
			return err
		}
	}
	cleanup = false
	return nil
}
