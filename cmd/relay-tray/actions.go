package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/client/launcher"
	"chatgpt-relay/internal/nethelper"
	"chatgpt-relay/internal/protocol/wire"
)

// HealthState drives the system tray status badge icon.
type HealthState string

const (
	StateOffline  HealthState = "offline"  // Not enrolled
	StateDegraded HealthState = "degraded" // Enrolled, local daemon stopped
	StateHealthy  HealthState = "healthy"  // Enrolled and local daemon running
)

// TrayStatus captures live local relay health for the icon tooltip and menu header.
type TrayStatus struct {
	State               HealthState
	Enrolled            bool
	ClaudeBindingActive bool
	EmployeeEmail       string
	EmployeeName        string
	ServerURL           string
	DaemonAPIAddr       string
	DaemonRunning       bool
	DaemonVersion       string
	HelperActive        bool
	Summary             string
}

// Tooltip returns a concise <= 120-character tooltip string safe for Win32 NOTIFYICONDATAW.
func (s TrayStatus) Tooltip() string {
	var msg string
	switch s.State {
	case StateHealthy:
		mode := "本地服务"
		if s.HelperActive {
			mode = "透明模式"
		}
		msg = "ChatGPT Relay · 已连接（" + mode + "）"
	case StateDegraded:
		msg = "ChatGPT Relay · 已登录，本地服务未启动"
	default:
		msg = "ChatGPT Relay · 未登录，双击打开控制面板"
	}
	if s.EmployeeEmail != "" {
		msg += " · " + s.EmployeeEmail
	}
	if len(msg) > 120 {
		end := 117
		for !utf8.RuneStart(msg[end]) {
			end--
		}
		return msg[:end] + "..."
	}
	return msg
}

// TrayController coordinates status checks, client actions, and safe shutdown.
type TrayController struct {
	Paths            config.Paths
	ServerURL        string
	OrgCAFingerprint string
	ClientBin        string
	HelperBin        string
	NetHelperAddr    string
	NetHelperPipe    string
	DisablePipe      bool
	HTTPClient       *http.Client

	bootstrapError           error
	runClient                func(context.Context, ...string) (string, error)
	terminateManagedDesktop  func(proxyAddr string) (int, error)
	terminateTransparentDesk func() (int, error)
	terminateManagedSkydive  func(daemonDir, proxyAddr string) (int, error)
	terminateManagedWeb      func(profileDir, proxyAddr string) (int, error)
	reconcileSkydiveEnv      func(daemonDir, proxyAddr, localHTTPSAddr, caBundlePath string) (bool, error)
	hasOrphanedSkydiveEnv    func(daemonDir, proxyAddr, localHTTPSAddr, caBundlePath string) bool
	checkOSDNSCapture        func() (bool, []string, error)
	restoreCodexAuth         func(codexHome, backupDir string) (bool, error)
	mu                       sync.Mutex
	status                   TrayStatus
}

// NewTrayController creates a controller resolving sibling relay-client / relay-net-helper binaries.
func NewTrayController(paths config.Paths, serverURL, clientBin, helperBin string) *TrayController {
	c := &TrayController{
		Paths:         paths,
		ServerURL:     strings.TrimRight(strings.TrimSpace(serverURL), "/"),
		ClientBin:     resolveBinary(clientBin, "relay-client"),
		HelperBin:     resolveBinary(helperBin, "relay-net-helper"),
		NetHelperAddr: config.DefaultNetHelperAddr,
		HTTPClient: &http.Client{
			Timeout:       1200 * time.Millisecond,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	c.runClient = c.RunClientCommand
	p, _, err := config.DiscoverBootstrapProfile(paths, "")
	if err == nil && (c.ServerURL == "" || c.ServerURL == p.ServerURL) {
		c.ServerURL = p.ServerURL
		c.OrgCAFingerprint = p.OrgCAFingerprint
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		c.bootstrapError = err
	}
	return c
}

func resolveBinary(explicit, baseName string) string {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit)
	}
	exeName := baseName
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(exeName), ".exe") {
		exeName += ".exe"
	}
	if self, err := os.Executable(); err == nil {
		sibling := filepath.Join(filepath.Dir(self), exeName)
		if info, statErr := os.Stat(sibling); statErr == nil && !info.IsDir() {
			return sibling
		}
	}
	if found, err := exec.LookPath(exeName); err == nil {
		return found
	}
	return exeName
}

// RefreshStatus inspects binding.json, the local daemon, and relay-net-helper.
func (c *TrayController) RefreshStatus() TrayStatus {
	st := TrayStatus{
		State:         StateOffline,
		ServerURL:     c.ServerURL,
		DaemonAPIAddr: config.DefaultAPIAddr,
		Summary:       "未登录",
	}

	b, err := c.Paths.LoadBinding()
	if err == nil && b != nil && strings.TrimSpace(b.DeviceID) != "" {
		st.Enrolled = true
		st.ClaudeBindingActive = b.ClaudeBindingActive
		st.EmployeeEmail = b.EmployeeEmail
		st.EmployeeName = b.EmployeeName
		if strings.TrimSpace(b.ServerURL) != "" {
			st.ServerURL = strings.TrimRight(strings.TrimSpace(b.ServerURL), "/")
		}
		if strings.TrimSpace(b.DaemonAPIAddr) != "" {
			st.DaemonAPIAddr = b.DaemonAPIAddr
		}
	}

	st.DaemonRunning, st.DaemonVersion = c.probeDaemonInfo(st.DaemonAPIAddr)
	st.HelperActive = c.probeNetHelperActive()
	if !st.DaemonRunning && runtime.GOOS == "windows" && os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" && strings.TrimSpace(c.Paths.Home) != "" {
		proxyAddr := config.DefaultProxyAddr
		httpsAddr := config.DefaultLocalHTTPSAddr
		if b != nil {
			if strings.TrimSpace(b.DaemonProxyAddr) != "" {
				proxyAddr = b.DaemonProxyAddr
			}
			if strings.TrimSpace(b.LocalHTTPSAddr) != "" {
				httpsAddr = b.LocalHTTPSAddr
			}
		}
		_, _ = launcher.ReconcileDeadOwnerSkydiveEnv(c.Paths.DaemonDir(), proxyAddr, httpsAddr, c.Paths.MergedCABundlePath())
	}

	name := firstNonEmpty(st.EmployeeName, st.EmployeeEmail, "已登录")
	switch {
	case !st.Enrolled:
		st.State = StateOffline
	case st.DaemonRunning:
		st.State = StateHealthy
		st.Summary = name + " · 已连接"
	default:
		st.State = StateDegraded
		st.Summary = name + " · 本地服务未启动"
	}

	c.mu.Lock()
	c.status = st
	c.mu.Unlock()
	return st
}

// CurrentStatus returns the most recently polled TrayStatus.
func (c *TrayController) CurrentStatus() TrayStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.status.State == "" {
		return TrayStatus{State: StateOffline, Summary: "正在启动…"}
	}
	return c.status
}

func localDaemonAddr(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	n, portErr := strconv.ParseUint(port, 10, 16)
	return err == nil && portErr == nil && n != 0 && (host == "localhost" || net.ParseIP(host).IsLoopback())
}

func (c *TrayController) probeDaemonHealth(apiAddr string) bool {
	ok, _ := c.probeDaemonInfo(apiAddr)
	return ok
}

func (c *TrayController) probeDaemonInfo(apiAddr string) (bool, string) {
	if !localDaemonAddr(apiAddr) {
		return false, ""
	}
	resp, err := c.HTTPClient.Get("http://" + apiAddr + "/healthz")
	if err != nil {
		return false, ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, ""
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var payload struct {
		Version string `json:"version"`
	}
	_ = json.Unmarshal(raw, &payload)
	return true, strings.TrimSpace(payload.Version)
}

func (c *TrayController) helperClient() *nethelper.ControlClient {
	addr := strings.TrimSpace(c.NetHelperAddr)
	if addr == "" {
		addr = config.DefaultNetHelperAddr
	}
	hc := nethelper.NewControlClient(c.NetHelperPipe, addr, c.Paths.NetHelperTokenPath())
	hc.DisablePipe = c.DisablePipe
	hc.Timeout = 1500 * time.Millisecond
	return hc
}

func (c *TrayController) helperMutateClient() *nethelper.ControlClient {
	hc := c.helperClient()
	// Windows NRPT removal via PowerShell/WMI routinely takes 2-5+ seconds.
	hc.Timeout = 15 * time.Second
	return hc
}

func (c *TrayController) probeNetHelperActive() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	st, err := c.helperClient().Status(ctx)
	if err != nil {
		return false
	}
	return st.Enabled
}

// EffectiveServerURL uses the enrolled gateway before --server or the profile.
func (c *TrayController) EffectiveServerURL() string {
	if b, err := c.Paths.LoadBinding(); err == nil && strings.TrimSpace(b.ServerURL) != "" {
		return strings.TrimRight(strings.TrimSpace(b.ServerURL), "/")
	}
	return c.ServerURL
}

// PortalURL returns the employee self-service portal URL.
func (c *TrayController) PortalURL() (string, error) {
	srv := c.EffectiveServerURL()
	if _, err := config.BootstrapHost(srv); err != nil {
		return "", errors.New("请先在控制面板配置网关。")
	}
	return srv + "/portal", nil
}

func withTrayEnvOverride(base []string, key, val string) []string {
	out := make([]string, 0, len(base)+1)
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if ok && ((runtime.GOOS == "windows" && strings.EqualFold(k, key)) || k == key) {
			continue
		}
		out = append(out, entry)
	}
	return append(out, key+"="+val)
}

// RunClientCommand passes individual arguments and never presents the child
// output directly to the user: it may contain a one-time URL.
func (c *TrayController) RunClientCommand(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, c.ClientBin, args...)
	cmd.Env = withTrayEnvOverride(os.Environ(), "CHATGPT_RELAY_HOME", c.Paths.Home)
	hideChildWindow(cmd)
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

// Startup only opens a setup confirmation for an unregistered profile. The
// relay-client UI command handles token minting and browser navigation.
func (c *TrayController) Startup(ctx context.Context) error {
	b, err := c.Paths.LoadBinding()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("无法读取设备配置，请打开控制面板检查。")
	}
	if b == nil || b.DeviceID == "" {
		if c.bootstrapError != nil {
			return errors.New("预配置档不可用，请在控制面板检查接入信息。")
		}
		return c.OpenPanel(ctx, "setup")
	}
	if _, err := c.runClient(ctx, "ui", "--ensure-only"); err != nil {
		return errors.New("本地服务启动失败，请打开控制面板重试。")
	}
	if runtime.GOOS != "windows" {
		return nil
	}
	// A missing marker (including explicit uninstall or --no-uri-handler)
	// must not silently opt the user back in on the next launch.
	marker, err := os.Lstat(c.Paths.URIOptInPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !marker.Mode().IsRegular() {
		return errors.New("无法读取唤起偏好，请在控制面板确认。")
	}
	status, err := c.runClient(ctx, "uri-handler", "status")
	if err == nil && status == "installed" {
		return nil
	}
	if err == nil && (status == "not-installed" || status == "stale") {
		if _, err := c.runClient(ctx, "uri-handler", "install"); err == nil {
			return nil
		}
	}
	return errors.New("无法确认客户端唤起设置，请在控制面板检查。")
}

func (c *TrayController) OpenPanel(ctx context.Context, tab string) error {
	args := []string{"ui"}
	switch tab {
	case "":
	case "overview", "setup", "doctor", "network", "subapps", "mcp", "maintenance":
		args = append(args, "--tab", tab)
	default:
		return errors.New("未知的控制面板页面。")
	}
	if tab == "setup" && c.OrgCAFingerprint != "" && c.EffectiveServerURL() == c.ServerURL {
		args = append(args, "--server", c.ServerURL, "--ca-fingerprint", c.OrgCAFingerprint)
	}
	if _, err := c.runClient(ctx, args...); err != nil {
		return errors.New("未能打开控制面板，请检查客户端文件并重试。")
	}
	return nil
}

func (c *TrayController) Launch(ctx context.Context, target string) error {
	switch target {
	case "desktop", "chatgpt", "codex", "skydive", "antigravity", "claude-cli", "claude-desktop", "fingerprint-browser", "cli", "web":
		if _, err := c.runClient(ctx, "launch", "--target", target); err != nil {
			// Only show fixed guidance. Raw child errors can include private URLs.
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				msg := strings.TrimSpace(string(exit.Stderr))
				switch {
				case msg == "error: 请先在本地控制台选择本机 GPT 订阅":
					return errors.New("请先打开本地控制面板，在概览中选择这台电脑使用的 GPT 订阅，再启动桌面端。")
				case strings.HasPrefix(msg, "error: central server rejected this device"), strings.HasPrefix(msg, "error: central server reports this device's 1:1 upstream account binding is inactive"):
					return errors.New("设备授权或订阅绑定不可用，请先在用户中心核对设备和订阅状态。")
				}
			}
			return errors.New("启动失败，请在控制面板检查应用路径或是否已有未托管窗口运行。")
		}
		return nil
	default:
		return errors.New("未知应用。")
	}
}

// LaunchInDir launches Codex CLI or Claude CLI inside a validated local working directory.
func (c *TrayController) LaunchInDir(ctx context.Context, target, dir string) error {
	if target != "cli" && target != "claude-cli" {
		return errors.New("仅 Codex CLI 或 Claude CLI 支持指定启动目录。")
	}
	normDir := config.NormalizeWorkDirInput(dir)
	if err := config.ValidateWorkDir(normDir); err != nil {
		return errors.New("工作目录无效，请选择本地已存在的文件夹。")
	}
	cleanDir := filepath.Clean(normDir)
	if _, err := c.runClient(ctx, "launch", "--target", target, "--dir", cleanDir); err != nil {
		return errors.New("在指定目录启动 CLI 失败，请在控制面板检查配置与登录状态。")
	}
	return nil
}

func (c *TrayController) CheckUpdate(ctx context.Context) (string, error) {
	latest, avail, err := c.CheckUpdateVersion(ctx)
	if err != nil {
		return "", errors.New("无法检查更新，请确认网关连接后重试。")
	}
	if avail {
		if latest != "" {
			return "发现新版本 v" + latest + "，请在托盘或控制面板确认自动更新。", nil
		}
		return "发现新版本，请在控制面板查看并确认更新。", nil
	}
	return "当前客户端已是最新版本。", nil
}

// CheckUpdateVersion checks whether a newer release is published on the central server
// and returns the discovered version string (if parseable) without leaking raw errors.
func (c *TrayController) CheckUpdateVersion(ctx context.Context) (string, bool, error) {
	out, err := c.runClient(ctx, "update", "--check")
	if err != nil {
		return "", false, err
	}
	switch {
	case strings.HasPrefix(out, "Update available:"):
		return parseUpdateAvailableVersion(out), true, nil
	case strings.HasPrefix(out, "Already up to date"):
		return "", false, nil
	default:
		return "", false, errors.New("unexpected update check output")
	}
}

// AutoUpdate checks for a newer release and, when available, automatically downloads,
// verifies SHA-256, replaces the client + tray binaries, and restarts the local daemon.
// It returns (message, relaunchTray, error).
func (c *TrayController) AutoUpdate(ctx context.Context) (string, bool, error) {
	latest, avail, err := c.CheckUpdateVersion(ctx)
	if err != nil {
		return "", false, errors.New("无法检查更新，请确认网关连接后重试。")
	}
	if !avail {
		return "当前客户端已是最新版本（v" + wire.Version + "）。", false, nil
	}
	out, err := c.runClient(ctx, "update")
	if err != nil || !strings.Contains(out, "Updated successfully:") {
		return "", false, errors.New("自动下载或安装更新失败，请打开控制面板查看详情或手动更新。")
	}
	// Stop the old daemon cleanly and wait until its port is released before
	// starting the updated relay-client binary on the same ports.
	apiAddr := config.DefaultAPIAddr
	if b, berr := c.Paths.LoadBinding(); berr == nil && strings.TrimSpace(b.DaemonAPIAddr) != "" {
		apiAddr = b.DaemonAPIAddr
	}
	_ = c.stopDaemonWithQuery(ctx, true)
	deadline := time.Now().Add(6 * time.Second)
waitStop:
	for time.Now().Before(deadline) {
		if !c.probeDaemonHealth(apiAddr) {
			break
		}
		select {
		case <-ctx.Done():
			break waitStop
		case <-time.After(150 * time.Millisecond):
		}
	}
	if _, startErr := c.runClient(ctx, "ui", "--ensure-only"); startErr != nil {
		// Retry once briefly in case the old daemon's secondary ports were still closing.
		select {
		case <-ctx.Done():
			return "", false, errors.New("更新已安装，但重启本地服务超时，请从托盘打开控制面板重试。")
		case <-time.After(500 * time.Millisecond):
		}
		if _, retryErr := c.runClient(ctx, "ui", "--ensure-only"); retryErr != nil {
			return "", false, errors.New("新版本文件已安装，但未能自动重启本地服务，请手动重启客户端。")
		}
	}
	if latest != "" {
		return "已自动更新至 v" + latest + "，正在重新启动托盘与本地服务。", true, nil
	}
	return "已自动更新至最新版本，正在重新启动托盘与本地服务。", true, nil
}

func parseUpdateAvailableVersion(out string) string {
	// Format: "Update available: 1.0.0 -> 1.1.0 (asset=..., sha256=...)"
	line := strings.SplitN(out, "\n", 2)[0]
	idx := strings.Index(line, "->")
	if idx < 0 {
		return ""
	}
	rest := strings.TrimSpace(line[idx+2:])
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return ""
	}
	ver := strings.TrimPrefix(strings.TrimSpace(fields[0]), "v")
	if ver == "" || strings.ContainsAny(ver, "/\\\r\n\t ") {
		return ""
	}
	return ver
}

// SafeShutdown stops the local daemon, terminates relay-managed Desktop instances,
// restores ~/.codex/auth.json, and rolls back transparent NRPT capture via relay-net-helper
// so official OpenAI/ChatGPT login works immediately after exiting.
func (c *TrayController) SafeShutdown(ctx context.Context) []string {
	var warnings []string

	b, _ := c.Paths.LoadBinding()
	proxyAddr := config.DefaultProxyAddr
	apiAddr := config.DefaultAPIAddr
	if b != nil {
		if strings.TrimSpace(b.DaemonProxyAddr) != "" {
			proxyAddr = b.DaemonProxyAddr
		}
		if strings.TrimSpace(b.DaemonAPIAddr) != "" {
			apiAddr = b.DaemonAPIAddr
		}
	}

	// 1. Stop local daemon FIRST via control token and wait up to 15s for exit (and its
	//    atomic cleanupHostOnStop) so its 1s background lease watchdog cannot race with
	//    subsequent external fallback cleanup steps.
	if err := c.stopDaemon(ctx); err != nil {
		warnings = append(warnings, "daemon stop: "+err.Error())
	} else {
		waitDeadline := time.Now().Add(15 * time.Second)
		daemonExited := false
		for time.Now().Before(waitDeadline) {
			if !c.probeDaemonHealth(apiAddr) {
				daemonExited = true
				break
			}
			select {
			case <-ctx.Done():
				waitDeadline = time.Time{}
			case <-time.After(100 * time.Millisecond):
			}
		}
		if !daemonExited && c.probeDaemonHealth(apiAddr) {
			warnings = append(warnings, "daemon stop: local daemon did not exit within 15s")
		}
	}

	// 2. Fallback verification/rollback of transparent NRPT capture via authenticated local
	//    net-helper control endpoint (with fallback cleanup for stale OS DNS/NRPT rules).
	if err := c.disableNetHelper(ctx); err != nil {
		warnings = append(warnings, "net-helper rollback: "+err.Error())
	}

	// 3. Fallback termination of any remaining relay-managed ChatGPT/Codex Desktop (proxy +
	//    transparent-leased), managed Skydive (plus snapshotted child codex.exe), and isolated
	//    managed Web browser windows so single-instance locks / dead proxies cannot persist.
	var skydiveChildPIDs []int
	if strings.TrimSpace(c.Paths.Home) != "" {
		skydiveChildPIDs = launcher.SnapshotManagedSkydiveChildPIDs(c.Paths.DaemonDir(), proxyAddr)
	}
	termFn := c.terminateManagedDesktop
	if termFn == nil {
		termFn = launcher.TerminateManagedDesktopInstancesForProxy
	}
	if _, err := termFn(proxyAddr); err != nil {
		warnings = append(warnings, "managed desktop stop: "+err.Error())
	}
	if strings.TrimSpace(c.Paths.Home) != "" {
		skyTermFn := c.terminateManagedSkydive
		if skyTermFn == nil {
			skyTermFn = launcher.TerminateManagedSkydiveInstances
		}
		if _, err := skyTermFn(c.Paths.DaemonDir(), proxyAddr); err != nil {
			warnings = append(warnings, "managed skydive stop: "+err.Error())
		}
		launcher.TerminatePIDs(skydiveChildPIDs)
	}
	if launcher.HasActiveTransparentDesktopLease(c.Paths.CodexAuthBackupDir()) {
		transpTermFn := c.terminateTransparentDesk
		if transpTermFn == nil {
			transpTermFn = launcher.TerminateTransparentDesktopInstances
		}
		if _, err := transpTermFn(); err != nil {
			warnings = append(warnings, "transparent desktop stop: "+err.Error())
		}
	}
	webTermFn := c.terminateManagedWeb
	if webTermFn == nil {
		webTermFn = launcher.TerminateManagedWebBrowserInstances
	}
	managedWebDir := c.Paths.ManagedBrowserProfileDir(b)
	if managedWebDir != "" {
		if _, err := webTermFn(managedWebDir, proxyAddr); err != nil {
			warnings = append(warnings, "managed web browser stop: "+err.Error())
		}
	}
	legacyWebDir := c.Paths.BrowserProfileDir()
	if legacyWebDir != "" && !strings.EqualFold(filepath.Clean(legacyWebDir), filepath.Clean(managedWebDir)) {
		if _, err := webTermFn(legacyWebDir, proxyAddr); err != nil {
			warnings = append(warnings, "managed web browser stop: "+err.Error())
		}
	}

	// 4. Restore any managed ~/.codex/auth.json backup (or remove orphaned relay dummy auth)
	//    and reconcile any leftover Windows Skydive HKCU\Environment backup or orphaned keys.
	if strings.TrimSpace(c.Paths.Home) != "" && os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" {
		httpsAddr := config.DefaultLocalHTTPSAddr
		if b != nil && strings.TrimSpace(b.LocalHTTPSAddr) != "" {
			httpsAddr = b.LocalHTTPSAddr
		}
		reconcileEnvFn := c.reconcileSkydiveEnv
		if reconcileEnvFn == nil {
			reconcileEnvFn = launcher.ForceReconcileSkydiveEnvOnShutdown
		}
		if _, err := reconcileEnvFn(
			c.Paths.DaemonDir(),
			proxyAddr,
			httpsAddr,
			c.Paths.MergedCABundlePath(),
		); err != nil {
			warnings = append(warnings, "skydive env restore: "+err.Error())
		}
		launcher.ClearManagedSkydiveState(c.Paths.DaemonDir())
		hasOrphanedFn := c.hasOrphanedSkydiveEnv
		if hasOrphanedFn == nil {
			hasOrphanedFn = launcher.HasOrphanedSkydiveEnv
		}
		if hasOrphanedFn(c.Paths.DaemonDir(), proxyAddr, httpsAddr, c.Paths.MergedCABundlePath()) {
			warnings = append(warnings, "skydive env restore: 检测到 HKCU\\Environment 仍残留中继代理变量，请运行 relay-client stop 或重新打开控制中心修复。")
		}
	}
	restoreFn := c.restoreCodexAuth
	if restoreFn == nil {
		restoreFn = launcher.RestoreManagedCodexAuthWithFallback
	}
	if _, err := restoreFn(c.resolveFallbackCodexHome(), c.Paths.CodexAuthBackupDir()); err != nil {
		warnings = append(warnings, "codex auth restore: "+err.Error())
	}

	return warnings
}

func (c *TrayController) resolveFallbackCodexHome() string {
	if home := strings.TrimSpace(os.Getenv("CODEX_HOME")); home != "" && filepath.IsAbs(home) {
		return filepath.Clean(home)
	}
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return ""
	}
	if def, err := config.DefaultPaths(); err == nil && filepath.Clean(c.Paths.Home) == filepath.Clean(def.Home) {
		if shared, serr := config.SharedCodexHome(); serr == nil {
			return shared
		}
	}
	return ""
}

func (c *TrayController) stopDaemon(ctx context.Context) error {
	return c.stopDaemonWithQuery(ctx, false)
}

func (c *TrayController) stopDaemonWithQuery(ctx context.Context, restart bool) error {
	apiAddr := config.DefaultAPIAddr
	if b, err := c.Paths.LoadBinding(); err == nil && strings.TrimSpace(b.DaemonAPIAddr) != "" {
		apiAddr = b.DaemonAPIAddr
	}
	if !c.probeDaemonHealth(apiAddr) {
		return nil
	}
	tokBytes, err := os.ReadFile(c.Paths.ControlTokenPath())
	if err != nil {
		return err
	}
	endpoint := "http://" + apiAddr + "/__relay/shutdown"
	if restart {
		endpoint += "?restart=1"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set(wire.HeaderLocalControl, strings.TrimSpace(string(tokBytes)))
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *TrayController) disableNetHelper(ctx context.Context) error {
	checkOSDNS := c.checkOSDNSCapture
	if checkOSDNS == nil {
		checkOSDNS = nethelper.CheckOSDNSCaptureStatus
	}
	runCleanupFallback := func(reason string) error {
		cmd := exec.CommandContext(ctx, c.HelperBin, "cleanup")
		cmd.Env = withTrayEnvOverride(os.Environ(), "CHATGPT_RELAY_HOME", c.Paths.Home)
		hideChildWindow(cmd)
		if out, cerr := cmd.CombinedOutput(); cerr != nil {
			if reason != "" {
				return fmt.Errorf("%s; cleanup failed: %v (%s)", reason, cerr, strings.TrimSpace(string(out)))
			}
			return fmt.Errorf("%v (%s)", cerr, strings.TrimSpace(string(out)))
		}
		if stillActive, _, _ := checkOSDNS(); stillActive {
			return errors.New("OS DNS/NRPT capture rules remain active after cleanup")
		}
		return nil
	}

	if err := c.helperMutateClient().Disable(ctx); err != nil {
		// Helper not running or pipe/HTTP unavailable: check OS DNS capture state AND both
		// user and LocalSystem service NRPT journals before falling back to `cleanup`.
		nrptActive, _, _ := checkOSDNS()
		needCleanup := nrptActive
		if !needCleanup {
			for _, dir := range []string{c.Paths.NetHelperDir(), nethelper.DefaultServiceStateDir()} {
				if strings.TrimSpace(dir) == "" {
					continue
				}
				if _, statErr := os.Stat(filepath.Join(dir, "nrpt-journal.json")); statErr == nil {
					needCleanup = true
					break
				}
			}
		}
		if needCleanup {
			return runCleanupFallback("")
		}
		return nil
	}
	if stillActive, _, _ := checkOSDNS(); stillActive {
		// Catch legacy <=1.1.9 helpers that returned 200 OK no-op on /disable when !s.enabled.
		return runCleanupFallback("OS DNS/NRPT capture rules remained active after nethelper disable")
	}
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
