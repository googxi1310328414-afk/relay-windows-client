package daemon

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/client/launcher"
	"chatgpt-relay/internal/nethelper"
	"chatgpt-relay/internal/protocol/wire"
)

type desktopAuthNotice struct {
	owner string
	until time.Time
}

var (
	scanDesktopConflicts = launcher.ScanDesktopConflicts
	startNetworkService  = nethelper.StartWindowsService
	helperExecutable     = os.Executable
)

func (s *Server) recentCodexBlock() bool {
	notice := s.desktopBlock.Load()
	return notice != nil && time.Now().Before(notice.until) && notice.owner == s.updateScope()
}

func (s *Server) desktopState(result map[string]any) {
	if s.cfg.Isolated {
		return
	}
	list, samePort, err := scanDesktopConflicts(s.Addrs().ProxyAddr)
	if list == nil {
		list = []launcher.DesktopInstanceInfo{}
	}
	result["desktop_conflict"] = list
	result["desktop_scan_incomplete"] = err != nil
	result["desktop_session_unconfirmed"] = err == nil && samePort && !launcher.HasActiveDesktopAuthLease(s.cfg.Paths.CodexAuthBackupDir())
	result["codex_auth_blocked"] = s.recentCodexBlock()
	result["helper_repairing"] = s.repairingHelper.Load()
}

var (
	errHelperAdmin  = errors.New("网络助手需要管理员授权，请在本地控制台选择「安装/修复证书与服务」")
	errHelperRepair = errors.New("未能从已绑定的主服务器恢复同版本网络助手，请检查网络并更新 Relay 后重试")
	errHelperBusy   = errors.New("客户端正在更新或修复，请稍后重试")
)

// The only downloadable target is the companion alongside this executable.
// Never take a destination, URL, command or arguments from the UI or the server.
func (s *Server) restoreMissingHelper(ctx context.Context, owner, path string) error {
	b, _ := s.currentAuth()
	if b == nil || owner == "" || owner != s.updateScope() || !strings.HasPrefix(b.ServerURL, "https://") {
		return errHelperRepair
	}
	if _, err := config.BootstrapHost(b.ServerURL); err != nil {
		return errHelperRepair
	}
	pem, _ := os.ReadFile(s.cfg.Paths.OrgCACertPath())
	res, err := checkAndUpdateFn(ctx, config.UpdateOptions{
		ServerURL: b.ServerURL, OrgCAPEM: pem, UpstreamProxy: b.UpstreamProxy,
		RepairNetHelper: true, TargetBinary: path, BeforeInstall: func() error {
			if ctx.Err() != nil || owner != s.updateScope() {
				return errHelperRepair
			}
			if info, e := os.Lstat(path); !os.IsNotExist(e) && (e != nil || !info.Mode().IsRegular() || info.Size() != 0) {
				return errHelperBusy
			}
			return nil
		},
	})
	if err != nil || res == nil || !res.Updated {
		return errHelperRepair
	}
	return nil
}

// Recover only a previously installed standby service. A new installation,
// changed service path or admin consent always uses the existing local UI.
func (s *Server) recoverNetworkHelper(ctx context.Context, install bool) error {
	owner := s.updateScope()
	b, _ := s.currentAuth()
	if runtime.GOOS != "windows" || owner == "" || b == nil || strings.HasPrefix(b.DeviceID, wire.ClaudeOnlyDevicePrefix) {
		return errHelperAdmin
	}
	if !s.repairingHelper.CompareAndSwap(false, true) {
		return errHelperBusy
	}
	defer s.repairingHelper.Store(false)
	if !s.uiSettingsMu.TryLock() {
		return errHelperBusy
	}
	defer s.uiSettingsMu.Unlock()
	if owner != s.updateScope() || ctx.Err() != nil {
		return errHelperBusy
	}
	exe, err := helperExecutable()
	if err != nil || !filepath.IsAbs(exe) {
		return errHelperAdmin
	}
	path := filepath.Join(filepath.Dir(exe), "relay-net-helper.exe")
	if !install {
		st, e := daemonQueryWinServiceFn()
		if e != nil || !st.Installed {
			return errHelperAdmin
		}
		if st.Running || st.State == "start_pending" {
			// Startup is asynchronous. Do not start a second copy or
			// replace a running binary if the pipe is merely delayed.
			return s.waitNetworkHelper(ctx)
		}
		flags := strings.ToLower(st.BinaryPath)
		if st.State != "stopped" || !strings.EqualFold(nethelper.ExtractServiceExecutablePath(st.BinaryPath), path) ||
			!strings.Contains(flags, " run --service ") || strings.Count(flags, "--auto-enable") != 1 ||
			!strings.Contains(flags+" ", " --auto-enable=false ") {
			return errHelperAdmin
		}
	}
	info, e := os.Lstat(path)
	switch {
	case os.IsNotExist(e), e == nil && info.Mode().IsRegular() && info.Size() == 0:
		if err := s.restoreMissingHelper(ctx, owner, path); err != nil {
			return err
		}
	case e != nil || !info.Mode().IsRegular():
		return errHelperAdmin
	}
	if install {
		return nil
	}
	if ctx.Err() != nil || owner != s.updateScope() {
		return errHelperBusy
	}
	start, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := startNetworkService(start); err != nil {
		return errHelperAdmin
	}
	return s.waitNetworkHelper(start)
}

func (s *Server) waitNetworkHelper(ctx context.Context) error {
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for {
		if _, err := s.helperClient().Status(probe); err == nil {
			return nil
		}
		select {
		case <-probe.Done():
			return errHelperAdmin
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func (s *Server) helperForCapture(ctx context.Context) (*nethelper.ControlClient, *nethelper.HelperStatus, error) {
	c := s.helperMutateClient()
	status, err := s.helperClient().Status(ctx)
	if err != nil && runtime.GOOS == "windows" {
		if err = s.recoverNetworkHelper(ctx, false); err == nil {
			status, err = c.Status(ctx)
		}
	}
	if err != nil && !errors.Is(err, errHelperBusy) && !errors.Is(err, errHelperRepair) {
		err = errHelperAdmin
	}
	return c, status, err
}

// Keep the full state and fast desktop poll consistent. Orphaned OS rules
// need cleanup but do not imply that either listener is operational.
func (s *Server) captureState(ctx context.Context, fields map[string]any) {
	st, err := s.helperClient().Status(ctx)
	active, _, checkErr := daemonCheckOSDNSCaptureFn()
	reachable := err == nil && st != nil
	fields["helper_reachable"] = reachable
	listening := reachable && st.Enabled
	verified := checkErr == nil && active && listening
	fields["capture_active"] = verified
	fields["capture_cleanup_needed"] = !verified && (active || listening)
	fields["capture_tls_listen"] = ""
	fields["capture_helper_upgrade"] = false
	if reachable {
		if !st.WatchdogEnabled {
			fields["helper_needs_upgrade"] = true
		}
		fields["capture_helper_upgrade"] = runtime.GOOS == "windows" && st.TLSListen == nethelper.DefaultTLSListener && !st.TLSLoopbackFallback
		if st.Enabled {
			fields["capture_tls_listen"] = st.TLSListen
		}
	}
}

func (s *Server) enableCapture(ctx context.Context) error {
	if s.isShuttingDown() {
		return &nethelper.CaptureError{Code: "capture_target_unavailable"}
	}
	c, st, err := s.helperForCapture(ctx)
	if err != nil {
		return err
	}
	if target := s.Addrs().TransparentAddr; target == "" || !sameLoopbackAddr(st.TransparentAddr, target) {
		return &nethelper.CaptureError{Code: "capture_target_unavailable"}
	}
	if !st.Enabled {
		if err := c.Enable(ctx); err != nil {
			var failure *nethelper.CaptureError
			if errors.As(err, &failure) {
				return failure
			}
			return &nethelper.CaptureError{Code: "capture_enable_failed"}
		}
		st, err = c.Status(ctx)
		if err != nil || st == nil || !st.Enabled {
			return &nethelper.CaptureError{Code: "capture_enable_failed"}
		}
	}
	if runtime.GOOS == "windows" {
		if active, _, err := daemonCheckOSDNSCaptureFn(); err != nil || !active {
			return &nethelper.CaptureError{Code: "capture_enable_failed"}
		}
	}
	return nil
}

func writeHelperProblem(w http.ResponseWriter, err error) {
	var failure *nethelper.CaptureError
	if errors.As(err, &failure) {
		writeLocalAPIError(w, http.StatusConflict, failure.Code, failure.Error())
		return
	}
	code := "helper_unavailable"
	if errors.Is(err, errHelperBusy) {
		code = "helper_busy"
	}
	if errors.Is(err, errHelperRepair) {
		code = "helper_repair_failed"
	}
	writeLocalAPIError(w, http.StatusServiceUnavailable, code, err.Error())
}

func (s *Server) monitorNetworkHelper(ctx context.Context) {
	timer := time.NewTimer(8 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if !s.isShuttingDown() && s.managedState().Policy.Relay && s.idleForUpdate() {
			if _, err := s.helperClient().Status(ctx); err != nil && ctx.Err() == nil && !s.isShuttingDown() {
				_ = s.recoverNetworkHelper(ctx, false)
			}
		}
		timer.Reset(5 * time.Minute)
	}
}
