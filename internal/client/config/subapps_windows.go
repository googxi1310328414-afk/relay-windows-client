//go:build windows

package config

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// ioReparseTagAppExecLink is the official NTFS reparse tag used by Windows MSIX
// <uap3:AppExecutionAlias> stubs in %LOCALAPPDATA%\Microsoft\WindowsApps.
const ioReparseTagAppExecLink = 0x8000001B

func isTrustedOpenAIWindowsAppsSubdir(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" || strings.Contains(low, "primaryruntime") {
		return false
	}
	return strings.HasPrefix(low, "openai.codex_") ||
		strings.HasPrefix(low, "openai.codexbeta_") ||
		strings.HasPrefix(low, "openai.chatgpt-desktop_") ||
		strings.HasPrefix(low, "openai.chatgpt_") ||
		strings.HasPrefix(low, "claude_") ||
		strings.HasPrefix(low, "anthropic.claude_")
}

// isTrustedWindowsAppExecutionAlias reports whether path is an official MSIX
// AppExecutionAlias (IO_REPARSE_TAG_APPEXECLINK) residing directly inside
// %LOCALAPPDATA%\Microsoft\WindowsApps or an OpenAI package-family subdirectory
// (%LOCALAPPDATA%\Microsoft\WindowsApps\OpenAI.*). Generic symlinks, junctions,
// and aliases outside WindowsApps are rejected.
func isTrustedWindowsAppExecutionAlias(path string) bool {
	localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	if localAppData == "" {
		return false
	}
	windowsAppsDir := filepath.Clean(filepath.Join(localAppData, "Microsoft", "WindowsApps"))
	cleaned := filepath.Clean(path)
	parent := filepath.Dir(cleaned)
	inRoot := strings.EqualFold(parent, windowsAppsDir)
	inOpenAISubdir := !inRoot &&
		strings.EqualFold(filepath.Dir(parent), windowsAppsDir) &&
		isTrustedOpenAIWindowsAppsSubdir(filepath.Base(parent))
	if !inRoot && !inOpenAISubdir {
		return false
	}
	if !strings.HasSuffix(strings.ToLower(filepath.Base(cleaned)), ".exe") {
		return false
	}
	ptr, err := windows.UTF16PtrFromString(cleaned)
	if err != nil {
		return false
	}
	var fd windows.Win32finddata
	h, err := windows.FindFirstFile(ptr, &fd)
	if err != nil {
		return false
	}
	_ = windows.FindClose(h)
	if fd.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		return false
	}
	return fd.Reserved0 == ioReparseTagAppExecLink
}
