//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"chatgpt-relay/internal/client/autostart"
	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/client/launcher"
	"chatgpt-relay/internal/protocol/wire"
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	procGetModuleHandleW         = kernel32.NewProc("GetModuleHandleW")
	procRegisterClassExW         = user32.NewProc("RegisterClassExW")
	procCreateWindowExW          = user32.NewProc("CreateWindowExW")
	procDestroyWindow            = user32.NewProc("DestroyWindow")
	procDefWindowProcW           = user32.NewProc("DefWindowProcW")
	procGetMessageW              = user32.NewProc("GetMessageW")
	procTranslateMessage         = user32.NewProc("TranslateMessage")
	procDispatchMessageW         = user32.NewProc("DispatchMessageW")
	procPostMessageW             = user32.NewProc("PostMessageW")
	procPostQuitMessage          = user32.NewProc("PostQuitMessage")
	procRegisterWindowMessageW   = user32.NewProc("RegisterWindowMessageW")
	procSetTimer                 = user32.NewProc("SetTimer")
	procKillTimer                = user32.NewProc("KillTimer")
	procCreatePopupMenu          = user32.NewProc("CreatePopupMenu")
	procAppendMenuW              = user32.NewProc("AppendMenuW")
	procSetMenuDefaultItem       = user32.NewProc("SetMenuDefaultItem")
	procTrackPopupMenu           = user32.NewProc("TrackPopupMenu")
	procDestroyMenu              = user32.NewProc("DestroyMenu")
	procSetForegroundWindow      = user32.NewProc("SetForegroundWindow")
	procGetCursorPos             = user32.NewProc("GetCursorPos")
	procCreateIconFromResourceEx = user32.NewProc("CreateIconFromResourceEx")
	procDestroyIcon              = user32.NewProc("DestroyIcon")
	procMessageBoxW              = user32.NewProc("MessageBoxW")
	procShellNotifyIconW         = shell32.NewProc("Shell_NotifyIconW")
	procShellExecuteW            = shell32.NewProc("ShellExecuteW")
)

const (
	wmNull            = 0x0000
	wmDestroy         = 0x0002
	wmClose           = 0x0010
	wmQueryEndSession = 0x0011
	wmEndSession      = 0x0016
	wmCommand         = 0x0111
	wmTimer           = 0x0113
	wmLButtonDblClk   = 0x0203
	wmRButtonUp       = 0x0205
	wmContextMenu     = 0x007B
	wmApp             = 0x8000
	wmTrayIcon        = wmApp + 1
	wmStatusUpdated   = wmApp + 2
	wmRequestExit     = wmApp + 3
	wmActionDone      = wmApp + 4
	wmUpdateNotice    = wmApp + 5
	wmRelaunchSelf    = wmApp + 6
	csDblClks         = 0x0008

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004
	nifInfo    = 0x00000010

	niifInfo    = 0x00000001
	niifWarning = 0x00000002

	mfString    = 0x00000000
	mfGrayed    = 0x00000001
	mfDisabled  = 0x00000002
	mfChecked   = 0x00000008
	mfSeparator = 0x00000800

	tpmLeftAlign   = 0x0000
	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020

	mbOK          = 0x00000000
	mbIconWarning = 0x00000030

	swShowNormal      = 1
	seErrAccessDenied = 5
	winErrorCancelled = syscall.Errno(1223)

	trayIconID          = 1
	statusTimerID       = 1
	statusPollMillis    = 5000
	updateCheckTimerID  = 2
	updateFirstDelayMs  = 15000
	updatePeriodicDelay = 30 * 60 * 1000 // 30 minutes

	idMenuPanel               = 1000
	idMenuLogin               = 1001
	idMenuLaunchDesktop       = 1002
	idMenuLaunchWeb           = 1004
	idMenuNetwork             = 1005
	idMenuDoctor              = 1006
	idMenuUpdate              = 1007
	idMenuPortal              = 1008
	idMenuSafeExit            = 1009
	idMenuLaunchCLI           = 1010
	idStartup                 = 1012
	idMenuInstallFix          = 1013
	idMenuAutostart           = 1014
	idMenuLaunchCLIDir        = 1015
	idMenuLaunchSkydive       = 1016
	idMenuLaunchClaudeDesktop = 1017
	idMenuLaunchClaudeCLI     = 1018
)

var (
	errTrayUACCancelled = errors.New("uac cancelled")
	// Overridable in unit tests so tests never trigger UAC or touch host registry.
	runTrayElevatedPowerShellFn = runTrayElevatedPowerShell
	trayAutostartEnabledFn      = autostart.Enabled
	trayAutostartSetFn          = autostart.Set
	trayPickDirectoryFn         = launcher.PickDirectory
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type point struct {
	x int32
	y int32
}

type msg struct {
	hWnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

// notifyIconDataW matches Win32 NOTIFYICONDATAW (Vista+, 976 bytes on amd64).
type notifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uTimeoutOrVer    uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         [16]byte
	hBalloonIcon     uintptr
}

type winTrayApp struct {
	ctrl                *TrayController
	hwnd                uintptr
	exePath             string
	instanceMutexMu     sync.Mutex
	instanceMutex       windows.Handle
	msgTaskbarCreated   uint32
	icons               map[HealthState]uintptr
	exiting             atomic.Bool
	polling             atomic.Bool
	updateChecking      atomic.Bool
	autoRelaunchStarted atomic.Bool
	updateNoticeMu      sync.Mutex
	notifiedUpdateVer   string
	pendingUpdateNotice string
	ctx                 context.Context
	cancel              context.CancelFunc
	action              chan trayFeedback
	workers             sync.WaitGroup
	exitOnce            sync.Once
}

var (
	activeTrayMu sync.Mutex
	activeTray   *winTrayApp
)

func hideChildWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
}

func trayClientBinaryExists(ctrl *TrayController) bool {
	if ctrl == nil || strings.TrimSpace(ctrl.ClientBin) == "" {
		return false
	}
	bin := strings.TrimSpace(ctrl.ClientBin)
	if info, err := os.Stat(bin); err == nil && !info.IsDir() {
		return true
	}
	if !filepath.IsAbs(bin) {
		if _, err := exec.LookPath(bin); err == nil {
			return true
		}
	}
	return false
}

func showTrayMessageBox(title, body string, flags uint32) {
	tPtr, _ := syscall.UTF16PtrFromString(title)
	bPtr, _ := syscall.UTF16PtrFromString(body)
	_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(bPtr)), uintptr(unsafe.Pointer(tPtr)), uintptr(flags))
}

func trayInstanceMutexName(home string) string {
	norm := strings.ToLower(filepath.Clean(strings.TrimSpace(home)))
	sum := sha256.Sum256([]byte(norm))
	return `Local\ChatGPTRelayTray-` + hex.EncodeToString(sum[:8])
}

func acquireTrayInstanceMutex(home string, waitTimeout time.Duration) (windows.Handle, bool, error) {
	namePtr, err := windows.UTF16PtrFromString(trayInstanceMutexName(home))
	if err != nil {
		return 0, false, err
	}
	deadline := time.Now().Add(waitTimeout)
	for {
		h, createErr := windows.CreateMutex(nil, false, namePtr)
		if createErr == nil {
			return h, true, nil
		}
		if errors.Is(createErr, windows.ERROR_ALREADY_EXISTS) {
			if h != 0 {
				_ = windows.CloseHandle(h)
			}
			if waitTimeout <= 0 || !time.Now().Before(deadline) {
				return 0, false, nil
			}
			time.Sleep(120 * time.Millisecond)
			continue
		}
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		return 0, false, createErr
	}
}

func (a *winTrayApp) releaseInstanceMutex() {
	a.instanceMutexMu.Lock()
	h := a.instanceMutex
	a.instanceMutex = 0
	a.instanceMutexMu.Unlock()
	if h != 0 {
		_ = windows.CloseHandle(h)
	}
}

func runTray(ctrl *TrayController, silentIfRunning bool) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var instMutex windows.Handle
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" {
		if !trayClientBinaryExists(ctrl) {
			showTrayMessageBox(
				"ChatGPT Relay · 请先解压压缩包",
				"未找到同目录的 relay-client.exe。\n\n如果你刚下载了 ZIP 压缩包，请勿直接在压缩包预览窗口中双击运行。\n请先右键点击 ZIP 文件选择「全部解压缩」，再打开解压文件夹中的 relay-tray.exe。",
				mbOK|mbIconWarning,
			)
			return nil
		}
		if h, acquired, merr := acquireTrayInstanceMutex(ctrl.Paths.Home, 1200*time.Millisecond); merr == nil {
			if !acquired {
				if silentIfRunning {
					return nil
				}
				// Another tray instance is already running for this Relay home:
				// bring the Local Control Center to the user instead of spawning a duplicate icon.
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				tab := ""
				if b, berr := ctrl.Paths.LoadBinding(); berr != nil || b == nil || b.DeviceID == "" {
					tab = "setup"
				}
				_ = ctrl.OpenPanel(ctx, tab)
				return nil
			}
			instMutex = h
		}
	}

	app := &winTrayApp{
		ctrl:          ctrl,
		exePath:       resolveTraySelfExe(),
		instanceMutex: instMutex,
		icons:         make(map[HealthState]uintptr, 3),
	}
	defer app.releaseInstanceMutex()
	config.CleanupStaleBackups(app.exePath)
	for _, st := range []HealthState{StateOffline, StateDegraded, StateHealthy} {
		hIcon, err := createStatusHICON(st)
		if err != nil {
			app.destroyIcons()
			return fmt.Errorf("create %s tray icon: %w", st, err)
		}
		app.icons[st] = hIcon
	}
	defer app.destroyIcons()

	app.ctx, app.cancel = context.WithCancel(context.Background())
	defer app.cancel()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, _ := syscall.UTF16PtrFromString("ChatGPTRelayTrayWindow")
	windowTitle, _ := syscall.UTF16PtrFromString("ChatGPT Relay Tray")
	taskbarMsgName, _ := syscall.UTF16PtrFromString("TaskbarCreated")
	rMsg, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(taskbarMsgName)))
	app.msgTaskbarCreated = uint32(rMsg)

	activeTrayMu.Lock()
	activeTray = app
	activeTrayMu.Unlock()
	defer func() {
		activeTrayMu.Lock()
		if activeTray == app {
			activeTray = nil
		}
		activeTrayMu.Unlock()
	}()

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		style:         csDblClks,
		lpfnWndProc:   syscall.NewCallback(trayWndProc),
		hInstance:     hInst,
		lpszClassName: className,
	}
	atom, _, regErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	if atom == 0 {
		return fmt.Errorf("RegisterClassExW: %v", regErr)
	}

	hwnd, _, createErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(windowTitle)),
		0, 0, 0, 0, 0,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW: %v", createErr)
	}
	app.hwnd = hwnd

	if err := app.addTrayIcon(); err != nil {
		_, _, _ = procDestroyWindow.Call(hwnd)
		return err
	}
	defer app.deleteTrayIcon()

	_, _, _ = procSetTimer.Call(hwnd, statusTimerID, statusPollMillis, 0)
	defer procKillTimer.Call(hwnd, statusTimerID)
	_, _, _ = procSetTimer.Call(hwnd, updateCheckTimerID, updateFirstDelayMs, 0)
	defer procKillTimer.Call(hwnd, updateCheckTimerID)

	// Listen for Ctrl+C / SIGTERM so console launches also trigger safe NRPT rollback.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		select {
		case <-sigCh:
			_, _, _ = procPostMessageW.Call(hwnd, wmRequestExit, 0, 0)
		case <-app.ctx.Done():
		}
	}()

	app.handleCommand(idStartup)
	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

func (a *winTrayApp) destroyIcons() {
	for k, h := range a.icons {
		if h != 0 {
			_, _, _ = procDestroyIcon.Call(h)
			delete(a.icons, k)
		}
	}
}

func (a *winTrayApp) buildNID(flags uint32) notifyIconDataW {
	st := a.ctrl.CurrentStatus()
	hIcon := a.icons[st.State]
	if hIcon == 0 {
		hIcon = a.icons[StateOffline]
	}
	nid := notifyIconDataW{
		cbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:             a.hwnd,
		uID:              trayIconID,
		uFlags:           flags,
		uCallbackMessage: wmTrayIcon,
		hIcon:            hIcon,
	}
	copyUTF16(nid.szTip[:], st.Tooltip())
	return nid
}

func (a *winTrayApp) addTrayIcon() error {
	nid := a.buildNID(nifMessage | nifIcon | nifTip)
	ok, _, err := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
	if ok == 0 {
		return fmt.Errorf("Shell_NotifyIconW(NIM_ADD): %v", err)
	}
	return nil
}

func (a *winTrayApp) updateTrayIcon() {
	nid := a.buildNID(nifIcon | nifTip)
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (a *winTrayApp) deleteTrayIcon() {
	nid := notifyIconDataW{
		cbSize: uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:   a.hwnd,
		uID:    trayIconID,
	}
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func (a *winTrayApp) notifyBalloon(title, body string, infoFlags uint32) {
	nid := a.buildNID(nifInfo)
	nid.dwInfoFlags = infoFlags
	copyUTF16(nid.szInfoTitle[:], title)
	copyUTF16(nid.szInfo[:], body)
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (a *winTrayApp) triggerAsyncPoll() {
	if !a.polling.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer a.polling.Store(false)
		st := a.ctrl.RefreshStatus()
		if !a.exiting.Load() {
			_, _, _ = procPostMessageW.Call(a.hwnd, wmStatusUpdated, 0, 0)
			if st.DaemonRunning && st.DaemonVersion != "" && config.CompareVersions(st.DaemonVersion, wire.Version) > 0 {
				if a.autoRelaunchStarted.CompareAndSwap(false, true) {
					exe := a.exePath
					if exe == "" {
						exe = resolveTraySelfExe()
					}
					if diskVer := probeTrayBinaryVersion(exe); diskVer != "" && config.CompareVersions(diskVer, wire.Version) > 0 {
						_, _, _ = procPostMessageW.Call(a.hwnd, wmRelaunchSelf, 0, 0)
					} else {
						// Reset guard so a transient AV scan lock on the newly replaced binary can retry on the next tick.
						a.autoRelaunchStarted.Store(false)
					}
				}
			}
		}
	}()
}

func (a *winTrayApp) isAutostartEnabled() bool {
	exe, err := trayAutostartTargetExe(a.ctrl)
	if err != nil {
		return false
	}
	on, err := trayAutostartEnabledFn(exe)
	return err == nil && on
}

func (a *winTrayApp) showContextMenu() {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	autostartOn := a.isAutostartEnabled()
	claudeBound := a.ctrl != nil && a.ctrl.CurrentStatus().ClaudeBindingActive
	appendItem := func(id uint16, title string) {
		flags := uint32(mfString)
		if id == 0 {
			flags = mfSeparator
		} else if a.action != nil && id != idMenuSafeExit {
			flags = mfDisabled | mfGrayed
		}
		if id == idMenuAutostart && autostartOn {
			flags |= mfChecked
		}
		appendMenuItem(hMenu, flags, uintptr(id), title)
	}
	for _, item := range trayMenu {
		appendItem(item.id, item.title)
		if claudeBound && item.id == idMenuLaunchCLIDir {
			appendItem(idMenuLaunchClaudeDesktop, "启动 Claude Desktop（隔离）")
			appendItem(idMenuLaunchClaudeCLI, "启动 Claude CLI 终端（隔离）")
		}
	}
	_, _, _ = procSetMenuDefaultItem.Call(hMenu, idMenuPanel, 0)

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(a.hwnd)
	_, _, _ = procTrackPopupMenu.Call(
		hMenu,
		tpmBottomAlign|tpmLeftAlign|tpmRightButton,
		uintptr(pt.x),
		uintptr(pt.y),
		0,
		a.hwnd,
		0,
	)
	_, _, _ = procPostMessageW.Call(a.hwnd, wmNull, 0, 0)
}

var trayMenu = []struct {
	id    uint16
	title string
}{
	{idMenuPanel, "打开本地控制面板"},
	{idMenuLogin, "初始化与登录…"},
	{},
	{idMenuLaunchDesktop, "启动 ChatGPT / Codex 桌面端（含 Dot）"},
	{idMenuLaunchSkydive, "启动 Windows Skydive（受管语音/控屏）"},
	{idMenuLaunchWeb, "启动 ChatGPT Web 端"},
	{idMenuLaunchCLI, "启动 Codex CLI 终端"},
	{idMenuLaunchCLIDir, "在指定目录启动 Codex CLI…"},
	{},
	{idMenuNetwork, "网络与代理设置…"},
	{idMenuAutostart, "开机自动启动"},
	{idMenuInstallFix, "安装/修复证书与透明捕获服务 (管理员)…"},
	{idMenuDoctor, "设备自检…"},
	{idMenuPortal, "用户中心"},
	{idMenuUpdate, "检查并自动更新"},
	{},
	{idMenuSafeExit, "安全退出并回滚网络设置"},
}

type trayFeedback struct {
	message      string
	kind         uint32
	relaunchSelf bool
}

// Only the message thread touches the menu, icons and notification area.
// Startup, browser launch and local commands run off-thread.
func (a *winTrayApp) handleCommand(id uint16) {
	if a.exiting.Load() {
		return
	}
	if id == idMenuSafeExit {
		a.beginSafeExit()
		return
	}
	if a.action != nil {
		a.notifyBalloon("ChatGPT Relay", "正在处理上一项操作，请稍后重试。", niifInfo)
		return
	}
	result := make(chan trayFeedback, 1)
	a.action = result
	a.workers.Add(1)
	go func() {
		defer a.workers.Done()
		timeout := 30 * time.Second
		if id == idMenuUpdate {
			timeout = 2 * time.Minute
		} else if id == idMenuLaunchCLIDir {
			timeout = 5 * time.Minute
		} else if id == idMenuLaunchSkydive {
			timeout = 60 * time.Second
		}
		ctx, cancel := context.WithTimeout(a.ctx, timeout)
		defer cancel()
		msg, relaunch, err := a.execute(ctx, id)
		if err != nil {
			result <- trayFeedback{message: err.Error(), kind: niifWarning}
		} else {
			result <- trayFeedback{message: msg, kind: niifInfo, relaunchSelf: relaunch}
		}
		_, _, _ = procPostMessageW.Call(a.hwnd, wmActionDone, 0, 0)
	}()
}

func (a *winTrayApp) triggerBackgroundUpdateCheck() {
	if a.exiting.Load() || !a.updateChecking.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer a.updateChecking.Store(false)
		ctx, cancel := context.WithTimeout(a.ctx, 15*time.Second)
		defer cancel()
		latest, avail, err := a.ctrl.CheckUpdateVersion(ctx)
		if err != nil || !avail || latest == "" || a.exiting.Load() {
			return
		}
		a.updateNoticeMu.Lock()
		if a.notifiedUpdateVer == latest {
			a.updateNoticeMu.Unlock()
			return
		}
		a.notifiedUpdateVer = latest
		a.pendingUpdateNotice = "发现新版本 v" + latest + "，右键托盘点击「检查并自动更新」即可升级。"
		a.updateNoticeMu.Unlock()
		_, _, _ = procPostMessageW.Call(a.hwnd, wmUpdateNotice, 0, 0)
	}()
}

func resolveTraySelfExe() string {
	exe, err := os.Executable()
	if err != nil || strings.TrimSpace(exe) == "" {
		return ""
	}
	return config.StripOldBackupSuffix(exe)
}

func probeTrayBinaryVersion(exe string) string {
	if strings.TrimSpace(exe) == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-version")
	hideChildWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	// Format: "relay-tray 1.1.7 (windows/amd64)"
	fields := strings.Fields(string(out))
	if len(fields) >= 2 && strings.EqualFold(fields[0], "relay-tray") {
		return strings.TrimPrefix(strings.TrimSpace(fields[1]), "v")
	}
	return ""
}

func (a *winTrayApp) relaunchUpdatedTray() error {
	exe := strings.TrimSpace(a.exePath)
	if exe == "" {
		exe = resolveTraySelfExe()
	}
	if exe == "" {
		return errors.New("tray executable path unavailable")
	}
	// Release single-instance mutex so the newly spawned updated tray acquires ownership cleanly.
	a.releaseInstanceMutex()
	env := os.Environ()
	if a.ctrl != nil && strings.TrimSpace(a.ctrl.Paths.Home) != "" {
		env = withTrayEnvOverride(env, "CHATGPT_RELAY_HOME", a.ctrl.Paths.Home)
	}
	workDir := filepath.Dir(exe)
	var lastErr error
	for attempt := 0; attempt < 10; attempt++ {
		cmd := exec.Command(exe)
		cmd.Dir = workDir
		cmd.Env = env
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x00000200} // CREATE_NEW_PROCESS_GROUP
		lastErr = cmd.Start()
		if lastErr == nil {
			if cmd.Process != nil {
				_ = cmd.Process.Release()
			}
			return nil
		}
		if !config.IsTransientFileLockError(lastErr) {
			break
		}
		time.Sleep(time.Duration(150+attempt*50) * time.Millisecond)
	}
	return lastErr
}

func (a *winTrayApp) execute(ctx context.Context, id uint16) (string, bool, error) {
	switch id {
	case idStartup:
		return "", false, a.ctrl.Startup(ctx)
	case idMenuPanel:
		return "", false, a.ctrl.OpenPanel(ctx, "")
	case idMenuLogin:
		return "", false, a.ctrl.OpenPanel(ctx, "setup")
	case idMenuDoctor:
		return "", false, a.ctrl.OpenPanel(ctx, "doctor")
	case idMenuNetwork:
		return "", false, a.ctrl.OpenPanel(ctx, "network")
	case idMenuAutostart:
		msg, err := toggleTrayAutostart(a.ctrl)
		return msg, false, err
	case idMenuInstallFix:
		if err := runElevatedTrayInstall(a.ctrl); err != nil {
			if errors.Is(err, errTrayUACCancelled) {
				return "已取消管理员授权。", false, nil
			}
			return "", false, err
		}
		return "已发起管理员权限证书与透明捕获服务安装。", false, nil
	case idMenuLaunchDesktop:
		return "已启动 ChatGPT / Codex 桌面端（含 Dot）。", false, a.ctrl.Launch(ctx, "desktop")
	case idMenuLaunchSkydive:
		return "已通过中继启动 Windows Skydive。", false, a.ctrl.Launch(ctx, "skydive")
	case idMenuLaunchCLI:
		return "已打开 Codex CLI 终端。", false, a.ctrl.Launch(ctx, "cli")
	case idMenuLaunchCLIDir:
		initDir := ""
		if apps, err := (config.SubAppStore{Paths: a.ctrl.Paths}).Load(); err == nil {
			initDir = strings.TrimSpace(apps.CLIWorkDir)
			if initDir == "" {
				for _, recent := range apps.CLIRecentDirs {
					if info, serr := os.Stat(recent); serr == nil && info.IsDir() {
						initDir = recent
						break
					}
				}
			}
		}
		dir, cancelled, err := trayPickDirectoryFn("选择 Codex CLI 启动目录", initDir)
		if err != nil {
			if errors.Is(err, launcher.ErrFolderPickerBusy) {
				return "目录选择窗口已打开，请先完成或取消当前选择。", false, nil
			}
			return "", false, errors.New("未能打开目录选择器，请在本地控制面板设置默认工作目录或在终端运行 rcodex。")
		}
		if cancelled || strings.TrimSpace(dir) == "" {
			return "", false, nil
		}
		if err := a.ctrl.LaunchInDir(ctx, "cli", dir); err != nil {
			return "", false, err
		}
		label := filepath.Base(dir)
		if label == "" || label == `\` || label == "/" || label == "." {
			label = dir
		}
		return "已在目录「" + label + "」打开 Codex CLI 终端。", false, nil
	case idMenuLaunchWeb:
		return "已启动 ChatGPT Web 端。", false, a.ctrl.Launch(ctx, "web")
	case idMenuLaunchClaudeDesktop:
		return "已启动 Claude Desktop（隔离配置）。", false, a.ctrl.Launch(ctx, "claude-desktop")
	case idMenuLaunchClaudeCLI:
		return "已打开 Claude CLI 终端（隔离配置）。", false, a.ctrl.Launch(ctx, "claude-cli")
	case idMenuUpdate:
		return a.ctrl.AutoUpdate(ctx)
	case idMenuPortal:
		portal, err := a.ctrl.PortalURL()
		if err != nil {
			return "", false, err
		}
		return "", false, openPortal(portal)
	default:
		return "", false, nil
	}
}

func (a *winTrayApp) beginSafeExit() {
	a.exitOnce.Do(func() {
		a.exiting.Store(true)
		a.cancel()
		go func() {
			a.workers.Wait()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			a.ctrl.SafeShutdown(ctx)
			_, _, _ = procPostMessageW.Call(a.hwnd, wmClose, 0, 0)
		}()
	})
}

func trayWndProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	activeTrayMu.Lock()
	app := activeTray
	activeTrayMu.Unlock()

	if app != nil && app.msgTaskbarCreated != 0 && message == app.msgTaskbarCreated {
		_ = app.addTrayIcon()
		return 0
	}

	switch message {
	case wmTrayIcon:
		if app != nil {
			evt := uint32(lParam & 0xFFFF)
			if evt == wmRButtonUp || evt == wmContextMenu {
				app.showContextMenu()
			} else if evt == wmLButtonDblClk {
				app.handleCommand(idMenuPanel)
			}
		}
		return 0
	case wmCommand:
		if app != nil {
			id := uint16(wParam & 0xFFFF)
			if id == idMenuLaunchClaudeDesktop || id == idMenuLaunchClaudeCLI {
				app.handleCommand(id)
				return 0
			}
			for _, item := range trayMenu {
				if item.id != 0 && item.id == id {
					app.handleCommand(id)
					break
				}
			}
		}
		return 0
	case wmTimer:
		if app != nil {
			switch wParam {
			case statusTimerID:
				app.triggerAsyncPoll()
			case updateCheckTimerID:
				_, _, _ = procSetTimer.Call(hwnd, updateCheckTimerID, updatePeriodicDelay, 0)
				app.triggerBackgroundUpdateCheck()
			}
		}
		return 0
	case wmUpdateNotice:
		if app != nil && !app.exiting.Load() {
			app.updateNoticeMu.Lock()
			msg := app.pendingUpdateNotice
			app.pendingUpdateNotice = ""
			app.updateNoticeMu.Unlock()
			if msg != "" {
				app.notifyBalloon("ChatGPT Relay 更新提醒", msg, niifInfo)
			}
		}
		return 0
	case wmStatusUpdated:
		if app != nil {
			app.updateTrayIcon()
		}
		return 0
	case wmRelaunchSelf:
		if app != nil && !app.exiting.Load() {
			if err := app.relaunchUpdatedTray(); err != nil {
				app.autoRelaunchStarted.Store(false)
				app.notifyBalloon("ChatGPT Relay", "新版本托盘程序启动失败，请手动重新打开 relay-tray.exe。", niifWarning)
				return 0
			}
			app.exiting.Store(true)
			app.cancel()
			_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
		}
		return 0
	case wmActionDone:
		if app != nil {
			select {
			case result := <-app.action:
				app.action = nil
				if !app.exiting.Load() {
					if result.message != "" {
						app.notifyBalloon("ChatGPT Relay", result.message, result.kind)
					}
					if result.relaunchSelf {
						if err := app.relaunchUpdatedTray(); err != nil {
							app.autoRelaunchStarted.Store(false)
							app.notifyBalloon("ChatGPT Relay", "新版本已安装，但自动重启托盘失败，请手动重新打开 relay-tray.exe。", niifWarning)
							app.triggerAsyncPoll()
							return 0
						}
						app.exiting.Store(true)
						app.cancel()
						_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
						return 0
					}
					app.triggerAsyncPoll()
				}
			default:
			}
		}
		return 0
	case wmRequestExit:
		if app != nil {
			app.beginSafeExit()
		}
		return 0
	case wmQueryEndSession:
		if app != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			app.ctrl.SafeShutdown(ctx)
			cancel()
		}
		return 1
	case wmEndSession:
		if wParam != 0 {
			_, _, _ = procPostQuitMessage.Call(0)
		}
		return 0
	case wmClose:
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	default:
		ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
		return ret
	}
}

func appendMenuItem(hMenu uintptr, flags uint32, id uintptr, text string) {
	var ptr *uint16
	if text != "" {
		ptr, _ = syscall.UTF16PtrFromString(text)
	}
	_, _, _ = procAppendMenuW.Call(hMenu, uintptr(flags), id, uintptr(unsafe.Pointer(ptr)))
}

func openPortal(target string) error {
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" ||
		u.Path != "/portal" || u.RawPath != "" || u.EscapedPath() != "/portal" {
		return fmt.Errorf("门户地址格式不正确。")
	}
	host, err := config.BootstrapHost("https://" + u.Host)
	if err != nil {
		return fmt.Errorf("门户地址格式不正确。")
	}
	if config.IsLoopbackOrUnspecifiedHost(host) && !config.AllowLoopbackBrowserLaunch() {
		return fmt.Errorf("已阻止自动打开本机回环测试门户地址。")
	}
	if config.IsBrowserLaunchSuppressed() {
		return nil
	}
	verb, _ := syscall.UTF16PtrFromString("open")
	portal, err := syscall.UTF16PtrFromString(u.String())
	if err != nil {
		return fmt.Errorf("门户地址格式不正确。")
	}
	ret, _, _ := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(portal)), 0, 0, swShowNormal)
	if ret <= 32 {
		return fmt.Errorf("浏览器未能打开用户中心。")
	}
	return nil
}

func hasTrayPathControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func trayAutostartTargetExe(ctrl *TrayController) (string, error) {
	if ctrl != nil {
		if bin := strings.TrimSpace(ctrl.ClientBin); bin != "" && filepath.IsAbs(bin) {
			return filepath.Clean(bin), nil
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return "", errors.New("无法定位当前程序路径。")
	}
	if abs, err := filepath.Abs(exe); err == nil {
		exe = abs
	}
	return filepath.Clean(exe), nil
}

func toggleTrayAutostart(ctrl *TrayController) (string, error) {
	exe, err := trayAutostartTargetExe(ctrl)
	if err != nil {
		return "", err
	}
	currentlyOn, err := trayAutostartEnabledFn(exe)
	if err != nil {
		if errors.Is(err, autostart.ErrUnsupported) {
			return "", errors.New("当前环境不支持开机自动启动设置。")
		}
		return "", errors.New("无法读取开机自动启动状态。")
	}
	next := !currentlyOn
	if err := trayAutostartSetFn(exe, next); err != nil {
		switch {
		case errors.Is(err, autostart.ErrUnsupported):
			return "", errors.New("当前环境不支持开机自动启动设置。")
		case errors.Is(err, autostart.ErrTrayBinaryMissing):
			return "", errors.New("未找到同目录的 relay-tray.exe，请下载完整客户端压缩包后重试。")
		default:
			return "", errors.New("更新开机自动启动失败，请检查当前用户权限。")
		}
	}
	if next {
		return "已开启开机自动启动。", nil
	}
	return "已关闭开机自动启动。", nil
}

func buildElevatedTrayInstallScript(relayHome, clientBin, helperBin string) (string, error) {
	for _, p := range []string{relayHome, clientBin, helperBin} {
		if strings.TrimSpace(p) == "" || !filepath.IsAbs(p) || hasTrayPathControlChar(p) {
			return "", errors.New("invalid path for elevated service installation")
		}
	}
	escPS := func(s string) string { return strings.ReplaceAll(s, "'", "''") }
	resultPath := filepath.Join(relayHome, "daemon", "install-service-result.json")
	return fmt.Sprintf(
		"$ErrorActionPreference='Continue'; try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch {}; $env:CHATGPT_RELAY_HOME='%s'; $resFile='%s'; "+
			"$steps = New-Object System.Collections.Generic.List[object]; $allOk = $true; "+
			"function Invoke-Step([string]$id,[string]$name,[scriptblock]$fn,[bool]$required=$true){ "+
			"Write-Host (\"==> \" + $name); $global:LASTEXITCODE = 0; $errMsg = ''; "+
			"try { $out = & $fn 2>&1; $cmdOk = $?; $code = $global:LASTEXITCODE; if ($null -eq $code) { $code = 0 }; "+
			"if (-not $cmdOk -and $code -eq 0) { $code = 1 }; "+
			"$txt = ($out | Out-String).Trim(); if ($txt) { Write-Host $txt }; "+
			"if ($code -ne 0) { if ($required) { $script:allOk = $false }; if ($txt.Length -gt 240) { $errMsg = $txt.Substring(0,240) } else { $errMsg = $txt }; "+
			"if ($required) { Write-Host (\"[失败] \" + $name + \" (退出码 \" + $code + \")\") -ForegroundColor Red } else { Write-Host (\"[提示] \" + $name + \" 存在待处理项 (退出码 \" + $code + \")\") -ForegroundColor Yellow } } "+
			"else { Write-Host (\"[成功] \" + $name) -ForegroundColor Green }; "+
			"$steps.Add([pscustomobject]@{id=$id;name=$name;ok=($code -eq 0);exit_code=[int]$code;error=$errMsg}) } "+
			"catch { if ($required) { $script:allOk = $false }; $em = $_.Exception.Message; Write-Host (\"[失败] \" + $name + \": \" + $em) -ForegroundColor Red; $steps.Add([pscustomobject]@{id=$id;name=$name;ok=$false;exit_code=1;error=$em}) } }; "+
			"Invoke-Step 'cert' '安装系统受信任根证书' { & '%s' cert install --machine } $true; "+
			"Invoke-Step 'loopback' '开启 Windows 应用本地回环权限' { & '%s' loopback enable } $true; "+
			"Invoke-Step 'service_install' '安装网络助手服务' { & '%s' service install } $true; "+
			"Invoke-Step 'service_start' '启动网络助手服务' { & '%s' service start } $true; "+
			"Invoke-Step 'doctor' '执行环境体检与自动修复' { & '%s' doctor --fix } $false; "+
			"$dir = Split-Path -Parent $resFile; if ($dir -and !(Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }; "+
			"$payload = [pscustomobject]@{ok=$allOk;completed_at=(Get-Date).ToUniversalTime().ToString('o');steps=$steps}; "+
			"$json = $payload | ConvertTo-Json -Depth 4 -Compress; [System.IO.File]::WriteAllText($resFile, $json, [System.Text.UTF8Encoding]::new($false)); "+
			"Write-Host ''; if ($allOk) { Write-Host '核心管理员初始化步骤已完成，请返回本地控制中心刷新状态。' -ForegroundColor Green } else { Write-Host '部分核心步骤执行失败，详情已回传至本地控制中心。' -ForegroundColor Yellow }; "+
			"Write-Host ''; Read-Host '按回车键关闭窗口'",
		escPS(relayHome),
		escPS(resultPath),
		escPS(clientBin),
		escPS(helperBin),
		escPS(helperBin),
		escPS(helperBin),
		escPS(clientBin),
	), nil
}

func encodeTrayPowerShellUTF16LE(script string) string {
	u16 := utf16.Encode([]rune(script))
	raw := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(raw[i*2:], v)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func runTrayElevatedPowerShell(workDir, encodedCommand string) error {
	if testing.Testing() || os.Getenv("CHATGPT_RELAY_NO_UAC") == "1" {
		return errors.New("elevated UAC execution suppressed in test mode")
	}
	verb, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	target, err := syscall.UTF16PtrFromString("powershell.exe")
	if err != nil {
		return err
	}
	params, err := syscall.UTF16PtrFromString("-NoProfile -ExecutionPolicy Bypass -EncodedCommand " + encodedCommand)
	if err != nil {
		return err
	}
	dirPtr, err := syscall.UTF16PtrFromString(workDir)
	if err != nil {
		return err
	}
	ret, _, callErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(target)),
		uintptr(unsafe.Pointer(params)),
		uintptr(unsafe.Pointer(dirPtr)),
		swShowNormal,
	)
	if ret <= 32 {
		if errors.Is(callErr, winErrorCancelled) || ret == seErrAccessDenied {
			if callErr != nil && callErr != syscall.Errno(0) {
				return fmt.Errorf("%w (code=%d): %w", errTrayUACCancelled, ret, callErr)
			}
			return fmt.Errorf("%w (code=%d)", errTrayUACCancelled, ret)
		}
		if callErr != nil && callErr != syscall.Errno(0) {
			return fmt.Errorf("ShellExecuteW runas failed (code=%d): %w", ret, callErr)
		}
		return fmt.Errorf("ShellExecuteW runas failed (code=%d)", ret)
	}
	return nil
}

func runElevatedTrayInstall(ctrl *TrayController) error {
	if ctrl == nil {
		return errors.New("托盘控制器未初始化。")
	}
	relayHome := strings.TrimSpace(ctrl.Paths.Home)
	if relayHome == "" {
		if def, err := config.DefaultPaths(); err == nil {
			relayHome = def.Home
		}
	}
	clientBin := strings.TrimSpace(ctrl.ClientBin)
	helperBin := strings.TrimSpace(ctrl.HelperBin)
	if hasTrayPathControlChar(relayHome) || hasTrayPathControlChar(clientBin) || hasTrayPathControlChar(helperBin) {
		return errors.New("客户端路径包含非法控制字符，无法发起管理员安装。")
	}
	if !filepath.IsAbs(relayHome) || !filepath.IsAbs(clientBin) || !filepath.IsAbs(helperBin) {
		return errors.New("客户端或数据目录路径必须为绝对路径，无法发起管理员安装。")
	}
	relayHome = filepath.Clean(relayHome)
	clientBin = filepath.Clean(clientBin)
	helperBin = filepath.Clean(helperBin)

	info, statErr := os.Stat(helperBin)
	if statErr != nil || info.IsDir() {
		return errors.New("未在同目录找到 relay-net-helper.exe，请下载完整客户端压缩包后重试。")
	}

	script, err := buildElevatedTrayInstallScript(relayHome, clientBin, helperBin)
	if err != nil {
		return errors.New("提权参数构建失败，请检查客户端路径。")
	}
	encoded := encodeTrayPowerShellUTF16LE(script)
	if err := runTrayElevatedPowerShellFn(filepath.Dir(clientBin), encoded); err != nil {
		if errors.Is(err, errTrayUACCancelled) || errors.Is(err, winErrorCancelled) {
			return errTrayUACCancelled
		}
		return errors.New("未能获取管理员权限，请确认 UAC 提示或重试。")
	}
	return nil
}

func copyUTF16(dst []uint16, s string) {
	if len(dst) == 0 {
		return
	}
	u16, err := syscall.UTF16FromString(s)
	if err != nil {
		u16 = []uint16{0}
	}
	if len(u16) > len(dst) {
		n := len(dst) - 1
		if n > 0 && u16[n-1] >= 0xD800 && u16[n-1] <= 0xDBFF {
			n--
		}
		u16 = append(u16[:n], 0)
	}
	copy(dst, u16)
}
