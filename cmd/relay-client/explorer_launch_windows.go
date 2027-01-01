//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"chatgpt-relay/internal/client/config"
)

var (
	explorerKernel32          = syscall.NewLazyDLL("kernel32.dll")
	explorerShell32           = syscall.NewLazyDLL("shell32.dll")
	explorerUser32            = syscall.NewLazyDLL("user32.dll")
	procGetConsoleProcessList = explorerKernel32.NewProc("GetConsoleProcessList")
	procClientShellExecuteW   = explorerShell32.NewProc("ShellExecuteW")
	procClientMessageBoxW     = explorerUser32.NewProc("MessageBoxW")
)

const (
	winSWShowNormal  = 1
	winMBOK          = 0x00000000
	winMBIconWarning = 0x00000030
)

func isWindowsProcessElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func openPlatformBrowser(targetURL string) error {
	cleanURL, err := validateClientBrowserURL(targetURL)
	if err != nil {
		return err
	}
	if isClientBrowserLaunchSuppressed() {
		return nil
	}
	verbPtr, err := syscall.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	urlPtr, err := syscall.UTF16PtrFromString(cleanURL)
	if err != nil {
		return err
	}
	r1, _, callErr := procClientShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(urlPtr)),
		0,
		0,
		uintptr(winSWShowNormal),
	)
	if r1 <= 32 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return fmt.Errorf("ShellExecuteW open failed (code=%d): %w", r1, callErr)
		}
		return fmt.Errorf("ShellExecuteW open failed (code=%d)", r1)
	}
	return nil
}

func showClientMessageBox(title, body string) {
	if isClientBrowserLaunchSuppressed() {
		return
	}
	tPtr, _ := syscall.UTF16PtrFromString(title)
	bPtr, _ := syscall.UTF16PtrFromString(body)
	_, _, _ = procClientMessageBoxW.Call(0, uintptr(unsafe.Pointer(bPtr)), uintptr(unsafe.Pointer(tPtr)), uintptr(winMBOK|winMBIconWarning))
}

// isLikelyUnextractedZipRun detects running relay-client.exe directly from Windows Explorer's
// temporary ZIP preview folder where sibling executables and relay-bootstrap.json were not extracted.
func isLikelyUnextractedZipRun(exePath string) bool {
	if stringsTrimEmpty(exePath) {
		return false
	}
	dir := filepath.Dir(exePath)
	hasSibling := func(name string) bool {
		info, err := os.Stat(filepath.Join(dir, name))
		return err == nil && !info.IsDir()
	}
	if hasSibling("relay-tray.exe") || hasSibling("relay-net-helper.exe") || hasSibling(config.BootstrapProfileName) {
		return false
	}
	low := strings.ToLower(filepath.Clean(dir))
	tempDir := strings.ToLower(filepath.Clean(os.TempDir()))
	if tempDir != "" && strings.HasPrefix(low, tempDir) {
		return true
	}
	return strings.Contains(low, ".zip")
}

// isDirectExplorerLaunch returns true when relay-client.exe was double-clicked
// directly from Windows Explorer (allocated a dedicated console owned solely by
// this process) rather than invoked from an existing terminal, script, or test.
func isDirectExplorerLaunch() bool {
	if isClientBrowserLaunchSuppressed() {
		return false
	}
	var pids [4]uint32
	n, _, _ := procGetConsoleProcessList.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))
	return n == 1
}

func launchSiblingTray(paths config.Paths, clientExe string, extraArgs ...string) (bool, error) {
	if stringsTrimEmpty(clientExe) {
		exe, err := os.Executable()
		if err != nil {
			return false, err
		}
		clientExe = config.StripOldBackupSuffix(exe)
	}
	trayBin := filepath.Join(filepath.Dir(clientExe), "relay-tray.exe")
	info, err := os.Stat(trayBin)
	if err != nil || info.IsDir() {
		return false, nil
	}
	cmd := exec.Command(trayBin, extraArgs...)
	cmd.Dir = filepath.Dir(trayBin)
	cmd.Env = replaceEnvVar(os.Environ(), "CHATGPT_RELAY_HOME", paths.Home)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x00000200} // CREATE_NEW_PROCESS_GROUP
	if err := cmd.Start(); err != nil {
		return false, err
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return true, nil
}

func stringsTrimEmpty(s string) bool {
	for _, r := range s {
		if r != ' ' && r != '\t' && r != '\r' && r != '\n' {
			return false
		}
	}
	return true
}

func handleExplorerNoArgsLaunch(paths config.Paths) (bool, error) {
	if !isDirectExplorerLaunch() {
		return false, nil
	}
	exe, _ := os.Executable()
	exe = config.StripOldBackupSuffix(exe)
	if launched, err := launchSiblingTray(paths, exe); err == nil && launched {
		return true, nil
	}
	b, berr := paths.LoadBinding()
	if berr == nil && b != nil && b.DeviceID != "" {
		if err := cmdUI(paths, nil); err != nil {
			fmt.Fprintf(os.Stderr, "\n打开本地控制中心失败：%v\n窗口将在 6 秒后关闭...\n", err)
			time.Sleep(6 * time.Second)
			return true, err
		}
		return true, nil
	}
	if isLikelyUnextractedZipRun(exe) {
		showClientMessageBox(
			"ChatGPT Relay · 请先解压压缩包",
			"未在当前目录找到同套组件（relay-tray.exe / relay-bootstrap.json）。\n\n请勿直接在 ZIP 压缩包预览窗口中双击运行。\n请先右键点击 ZIP 文件选择「全部解压缩」，再打开解压文件夹中的 relay-tray.exe。",
		)
		return true, nil
	}
	if _, _, perr := config.DiscoverBootstrapProfile(paths, ""); perr == nil {
		if err := cmdSetup(paths, nil); err != nil {
			fmt.Fprintf(os.Stderr, "\n一键初始化未完成：%v\n窗口将在 8 秒后关闭...\n", err)
			time.Sleep(8 * time.Second)
			return true, err
		}
		return true, nil
	}
	if err := cmdUI(paths, []string{"--tab", "setup"}); err != nil {
		fmt.Fprintf(os.Stderr, "\n打开配置向导失败：%v\n请先确保已将全部文件解压到同一文件夹。\n窗口将在 8 秒后关闭...\n", err)
		time.Sleep(8 * time.Second)
		return true, err
	}
	return true, nil
}
