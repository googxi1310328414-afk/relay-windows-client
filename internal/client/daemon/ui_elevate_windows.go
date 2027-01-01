//go:build windows

package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"chatgpt-relay/internal/client/catrust"
	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/nethelper"
)

const (
	swShowNormal         = 1
	seErrAccessDenied    = 5
	winErrorCancelled    = syscall.Errno(1223)
	seeMaskNoCloseProc   = 0x00000040
	seeMaskFlagNoUI      = 0x00000400
	seeMaskNoAsync       = 0x00000100
)

var (
	shell32DLL                = syscall.NewLazyDLL("shell32.dll")
	procShellExecuteW         = shell32DLL.NewProc("ShellExecuteW")
	procShellExecuteExW       = shell32DLL.NewProc("ShellExecuteExW")
	daemonGetLoopbackStatusFn = nethelper.GetLoopbackStatus
)

type shellExecuteInfoW struct {
	cbSize         uint32
	fMask          uint32
	hwnd           uintptr
	lpVerb         *uint16
	lpFile         *uint16
	lpParameters   *uint16
	lpDirectory    *uint16
	nShow          int32
	hInstApp       uintptr
	lpIDList       uintptr
	lpClass        *uint16
	hkeyClass      uintptr
	dwHotKey       uint32
	hIconOrMonitor uintptr
	hProcess       windows.Handle
}

func init() {
	runElevatedPowerShellFn = runElevatedPowerShell
	runElevatedPowerShellWaitFn = runElevatedPowerShellAndWait
}

func isCurrentProcessElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func openVerifiedURLInOSBrowser(targetURL string) error {
	cleanURL, err := validateLocalApprovalBrowserURL(targetURL)
	if err != nil {
		return err
	}
	if isBrowserLaunchSuppressed() {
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
	r1, _, callErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(urlPtr)),
		0,
		0,
		uintptr(swShowNormal),
	)
	if r1 <= 32 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return fmt.Errorf("ShellExecuteW open failed (code=%d): %w", r1, callErr)
		}
		return fmt.Errorf("ShellExecuteW open failed (code=%d)", r1)
	}
	return nil
}

func runElevatedPowerShellAndWait(ctx context.Context, workDir, encodedCommand string) error {
	if testing.Testing() || os.Getenv("CHATGPT_RELAY_NO_UAC") == "1" {
		return errors.New("elevated UAC execution suppressed in test mode")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if isCurrentProcessElevated() {
		cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodedCommand)
		cmd.Dir = workDir
		hideDaemonChildWindow(cmd)
		return cmd.Run()
	}
	verbPtr, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	filePtr, err := syscall.UTF16PtrFromString("powershell.exe")
	if err != nil {
		return err
	}
	params := "-NoProfile -ExecutionPolicy Bypass -EncodedCommand " + encodedCommand
	paramsPtr, err := syscall.UTF16PtrFromString(params)
	if err != nil {
		return err
	}
	dirPtr, err := syscall.UTF16PtrFromString(workDir)
	if err != nil {
		return err
	}
	sei := shellExecuteInfoW{
		cbSize:       uint32(unsafe.Sizeof(shellExecuteInfoW{})),
		fMask:        seeMaskNoCloseProc | seeMaskNoAsync,
		lpVerb:       verbPtr,
		lpFile:       filePtr,
		lpParameters: paramsPtr,
		lpDirectory:  dirPtr,
		nShow:        swShowNormal,
	}
	r1, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
	if r1 == 0 {
		if errors.Is(callErr, winErrorCancelled) || errors.Is(callErr, syscall.Errno(seErrAccessDenied)) {
			return fmt.Errorf("%w: %w", errUACCancelled, callErr)
		}
		if callErr != nil && callErr != syscall.Errno(0) {
			return fmt.Errorf("ShellExecuteExW runas failed: %w", callErr)
		}
		return errors.New("ShellExecuteExW runas failed")
	}
	if sei.hProcess == 0 {
		return nil
	}
	defer windows.CloseHandle(sei.hProcess)
	for {
		event, werr := windows.WaitForSingleObject(sei.hProcess, 250)
		if werr != nil {
			return fmt.Errorf("wait elevated setup: %w", werr)
		}
		if event == windows.WAIT_OBJECT_0 {
			var exitCode uint32
			if gerr := windows.GetExitCodeProcess(sei.hProcess, &exitCode); gerr == nil && exitCode != 0 {
				return fmt.Errorf("elevated setup exited with code %d", exitCode)
			}
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

func isWindowsAutoSetupElevatedReady(paths config.Paths) bool {
	caSt := catrust.CheckTrustStatus(paths.LocalCACertPath())
	if !caSt.MachineTrusted {
		return false
	}
	if orgPath := paths.OrgCACertPath(); orgPath != "" {
		if _, err := os.Stat(orgPath); err == nil {
			if orgSt := catrust.CheckTrustStatus(orgPath); !orgSt.MachineTrusted {
				return false
			}
		}
	}
	if svcSt, err := daemonQueryWinServiceFn(); err == nil && svcSt.Installed &&
		(strings.Contains(strings.ToLower(svcSt.BinaryPath), "--auto-enable=true") ||
			nethelper.IsServiceBinaryMissing(svcSt.BinaryPath)) {
		return false
	}
	if lb, err := daemonGetLoopbackStatusFn(); err == nil && len(lb.MissingPFNs) > 0 {
		return false
	}
	hc := nethelper.NewControlClient("", config.DefaultNetHelperAddr, paths.NetHelperTokenPath())
	hc.Timeout = 2500 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	st, err := hc.Status(ctx)
	return err == nil && st != nil && st.WatchdogEnabled
}

func launchElevatedAutoSetup(ctx context.Context, paths config.Paths) error {
	relayHome := strings.TrimSpace(paths.Home)
	if relayHome == "" {
		if def, err := config.DefaultPaths(); err == nil {
			relayHome = def.Home
		}
	}
	if relayHome != "" {
		if abs, err := filepath.Abs(relayHome); err == nil {
			relayHome = abs
		}
	}
	clientBin, err := os.Executable()
	if err != nil {
		return &uiElevateError{
			status:  500,
			code:    "executable_unavailable",
			message: "无法定位当前客户端程序路径。",
		}
	}
	clientBin = stripOldBackupSuffix(clientBin)
	if abs, err := filepath.Abs(clientBin); err == nil {
		clientBin = abs
	}
	if hasPathControlChar(relayHome) || hasPathControlChar(clientBin) {
		return &uiElevateError{
			status:  400,
			code:    "invalid_binary_path",
			message: "客户端路径包含非法控制字符，无法发起管理员安装。",
		}
	}

	helperBin := filepath.Join(filepath.Dir(clientBin), "relay-net-helper.exe")
	info, statErr := os.Lstat(helperBin)
	if statErr != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return &uiElevateError{
			status:  400,
			code:    "helper_binary_missing",
			message: "未在客户端同目录找到 relay-net-helper.exe，请下载完整客户端压缩包后重试。",
		}
	}

	script, err := buildElevatedAutoInstallScript(relayHome, clientBin, helperBin)
	if err != nil {
		return &uiElevateError{
			status:  400,
			code:    "invalid_binary_path",
			message: "客户端或数据目录路径无效，无法发起管理员安装。",
		}
	}
	encoded := encodePowerShellUTF16LE(script)
	runner := runElevatedPowerShellWaitFn
	if runner == nil {
		runner = runElevatedPowerShellAndWait
	}
	if err := runner(ctx, filepath.Dir(clientBin), encoded); err != nil {
		if errors.Is(err, errUACCancelled) || errors.Is(err, winErrorCancelled) {
			return errUACCancelled
		}
		return err
	}
	return nil
}

func runElevatedPowerShell(workDir, encodedCommand string) error {
	if testing.Testing() || os.Getenv("CHATGPT_RELAY_NO_UAC") == "1" {
		return errors.New("elevated UAC execution suppressed in test mode")
	}
	verbPtr, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	filePtr, err := syscall.UTF16PtrFromString("powershell.exe")
	if err != nil {
		return err
	}
	params := "-NoProfile -ExecutionPolicy Bypass -EncodedCommand " + encodedCommand
	paramsPtr, err := syscall.UTF16PtrFromString(params)
	if err != nil {
		return err
	}
	dirPtr, err := syscall.UTF16PtrFromString(workDir)
	if err != nil {
		return err
	}
	r1, _, callErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(filePtr)),
		uintptr(unsafe.Pointer(paramsPtr)),
		uintptr(unsafe.Pointer(dirPtr)),
		uintptr(swShowNormal),
	)
	if r1 <= 32 {
		if errors.Is(callErr, winErrorCancelled) || r1 == seErrAccessDenied {
			if callErr != nil && callErr != syscall.Errno(0) {
				return fmt.Errorf("%w (code=%d): %w", errUACCancelled, r1, callErr)
			}
			return fmt.Errorf("%w (code=%d)", errUACCancelled, r1)
		}
		if callErr != nil && callErr != syscall.Errno(0) {
			return fmt.Errorf("ShellExecuteW runas failed (code=%d): %w", r1, callErr)
		}
		return fmt.Errorf("ShellExecuteW runas failed (code=%d)", r1)
	}
	return nil
}

func launchElevatedServiceInstall(paths config.Paths) error {
	relayHome := strings.TrimSpace(paths.Home)
	if relayHome == "" {
		if def, err := config.DefaultPaths(); err == nil {
			relayHome = def.Home
		}
	}
	if relayHome != "" {
		if abs, err := filepath.Abs(relayHome); err == nil {
			relayHome = abs
		}
	}
	clientBin, err := os.Executable()
	if err != nil {
		return &uiElevateError{
			status:  500,
			code:    "executable_unavailable",
			message: "无法定位当前客户端程序路径。",
		}
	}
	if abs, err := filepath.Abs(clientBin); err == nil {
		clientBin = abs
	}
	if hasPathControlChar(relayHome) || hasPathControlChar(clientBin) {
		return &uiElevateError{
			status:  400,
			code:    "invalid_binary_path",
			message: "客户端路径包含非法控制字符，无法发起管理员安装。",
		}
	}

	helperBin := filepath.Join(filepath.Dir(clientBin), "relay-net-helper.exe")
	info, statErr := os.Lstat(helperBin)
	if statErr != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return &uiElevateError{
			status:  400,
			code:    "helper_binary_missing",
			message: "未在客户端同目录找到 relay-net-helper.exe，请下载完整客户端压缩包后重试。",
		}
	}

	script, err := buildElevatedInstallScript(relayHome, clientBin, helperBin)
	if err != nil {
		return &uiElevateError{
			status:  400,
			code:    "invalid_binary_path",
			message: "客户端或数据目录路径无效，无法发起管理员安装。",
		}
	}
	encoded := encodePowerShellUTF16LE(script)
	if err := runElevatedPowerShellFn(filepath.Dir(clientBin), encoded); err != nil {
		return classifyElevateError(err)
	}
	return nil
}
