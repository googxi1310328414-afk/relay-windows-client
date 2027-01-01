package daemon

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf16"

	"chatgpt-relay/internal/client/autostart"
	"chatgpt-relay/internal/client/catrust"
	"chatgpt-relay/internal/client/cliinstall"
	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/client/launcher"
	"chatgpt-relay/internal/client/localnet"
	"chatgpt-relay/internal/client/urihandler"
	"chatgpt-relay/internal/nethelper"
	"chatgpt-relay/internal/protocol/wire"
)

type uiLogin struct {
	Status            string `json:"status"`
	URL               string `json:"url,omitempty"`
	UserCode          string `json:"user_code,omitempty"`
	ServerURL         string `json:"server_url,omitempty"`
	OrgCAFingerprint  string `json:"org_ca_fingerprint,omitempty"`
	Message           string `json:"message,omitempty"`
	BrowserOpenFailed bool   `json:"browser_open_failed,omitempty"`
}

type uiElevateError struct {
	status  int
	code    string
	message string
}

var (
	uiPickDirectoryFn       = launcher.PickDirectory
	uiLaunchManagedSubAppFn = launcher.LaunchManagedSubApp
	uiCLIInstallFn          = cliinstall.Install
	uiCLIUninstallFn        = cliinstall.Uninstall
	uiCLIStatusFn           = cliinstall.Status
	uiCLICtxInstallFn       = cliinstall.InstallContextMenu
	uiCLICtxUninstallFn     = cliinstall.UninstallContextMenu
)

func (e *uiElevateError) Error() string { return e.message }

var (
	errUACCancelled = errors.New("uac cancelled")
	// Overridable in tests so unit tests never pop a real UAC dialog or spawn real processes.
	runElevatedPowerShellFn         func(workDir, encodedCommand string) error
	launchElevatedServiceInstallFn  = launchElevatedServiceInstall
	checkAndUpdateFn                = config.CheckAndUpdate
	relaunchDaemonAfterUpdateFn     = relaunchDaemonAfterUpdate
	relaunchDaemonAfterUpdateSpecFn = relaunchDaemonAfterUpdateWithSpec
	startRelaunchCmdFn              = func(cmd *exec.Cmd) error { return cmd.Start() }
	relaunchRetryBackoff            = 150 * time.Millisecond
	postUpdateRestartDelay          = 350 * time.Millisecond
)

const updateAutoCheckTTL = 10 * time.Minute

type daemonRelaunchSpec struct {
	TargetBin              string
	HomeDir                string
	APIAddr                string
	ProxyAddr              string
	ClaudeProxyAddr        string
	ClaudeDesktopProxyAddr string
	LocalHTTPSAddr         string
	TransparentAddr        string
	UpstreamProxy          string
	AllowOpenAIAPI         bool
	ClaudeStrictEgress     bool
	DenyUnmanaged          bool
}

func relaunchDaemonAfterUpdate(targetBin, homeDir string) error {
	return relaunchDaemonAfterUpdateWithSpec(daemonRelaunchSpec{
		TargetBin: targetBin,
		HomeDir:   homeDir,
	})
}

func stripOldBackupSuffix(p string) string {
	return config.StripOldBackupSuffix(p)
}

func withEnvOverride(base []string, key, val string) []string {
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

func validBoundAddr(addr string) bool {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return false
	}
	_, port, err := net.SplitHostPort(addr)
	return err == nil && port != "" && port != "0"
}

func buildDaemonRelaunchArgs(spec daemonRelaunchSpec) []string {
	args := []string{"daemon", "--wait-restart"}
	if validBoundAddr(spec.APIAddr) {
		args = append(args, "--api", spec.APIAddr)
	}
	if validBoundAddr(spec.ProxyAddr) {
		args = append(args, "--proxy", spec.ProxyAddr)
	}
	if validBoundAddr(spec.ClaudeProxyAddr) {
		args = append(args, "--claude-proxy", spec.ClaudeProxyAddr)
	}
	if validBoundAddr(spec.ClaudeDesktopProxyAddr) {
		args = append(args, "--claude-desktop-proxy", spec.ClaudeDesktopProxyAddr)
	}
	if validBoundAddr(spec.LocalHTTPSAddr) {
		args = append(args, "--https", spec.LocalHTTPSAddr)
	}
	if validBoundAddr(spec.TransparentAddr) {
		args = append(args, "--transparent", spec.TransparentAddr)
	}
	if p := strings.TrimSpace(spec.UpstreamProxy); p != "" {
		args = append(args, "--upstream-proxy", p)
	}
	if spec.AllowOpenAIAPI {
		args = append(args, "--allow-openai-api")
	}
	if spec.DenyUnmanaged {
		args = append(args, "--deny-unmanaged")
	}
	if spec.ClaudeStrictEgress {
		args = append(args, "--claude-strict-egress")
	}
	return args
}

func (s *Server) buildRelaunchSpec(targetBin string) daemonRelaunchSpec {
	addrs := s.Addrs()
	pick := func(bound, configured string) string {
		if validBoundAddr(bound) {
			return bound
		}
		if validBoundAddr(configured) {
			return configured
		}
		return ""
	}
	return daemonRelaunchSpec{
		TargetBin:              stripOldBackupSuffix(strings.TrimSpace(targetBin)),
		HomeDir:                s.cfg.Paths.Home,
		APIAddr:                pick(addrs.APIAddr, s.cfg.APIAddr),
		ProxyAddr:              pick(addrs.ProxyAddr, s.cfg.ProxyAddr),
		ClaudeProxyAddr:        pick(addrs.ClaudeProxyAddr, s.cfg.ClaudeProxyAddr),
		ClaudeDesktopProxyAddr: pick(addrs.ClaudeDesktopProxyAddr, s.cfg.ClaudeDesktopProxyAddr),
		LocalHTTPSAddr:         pick(addrs.LocalHTTPSAddr, s.cfg.LocalHTTPSAddr),
		TransparentAddr:        pick(addrs.TransparentAddr, s.cfg.TransparentAddr),
		UpstreamProxy:          strings.TrimSpace(s.cfg.UpstreamProxy),
		AllowOpenAIAPI:         s.cfg.EgressPolicy.AllowOpenAIAPIMITM,
		ClaudeStrictEgress:     s.cfg.ClaudeStrictEgress,
		DenyUnmanaged:          s.cfg.EgressPolicy.DenyUnmanaged,
	}
}

func relaunchDaemonAfterUpdateWithSpec(spec daemonRelaunchSpec) error {
	targetBin := stripOldBackupSuffix(strings.TrimSpace(spec.TargetBin))
	if targetBin == "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		targetBin = stripOldBackupSuffix(exe)
	}
	args := buildDaemonRelaunchArgs(spec)
	env := os.Environ()
	if strings.TrimSpace(spec.HomeDir) != "" {
		env = withEnvOverride(env, "CHATGPT_RELAY_HOME", spec.HomeDir)
	}
	workDir := filepath.Dir(targetBin)
	var cmd *exec.Cmd
	var err error
	for attempt := 0; attempt < 10; attempt++ {
		cmd = exec.Command(targetBin, args...)
		cmd.Dir = workDir
		cmd.Env = env
		cmd.Stdin = nil
		cmd.Stdout = nil
		cmd.Stderr = nil
		hideDaemonChildWindow(cmd)
		err = startRelaunchCmdFn(cmd)
		if err == nil || !config.IsTransientFileLockError(err) {
			break
		}
		time.Sleep(relaunchRetryBackoff * time.Duration(attempt+1))
	}
	if err != nil {
		if strings.TrimSpace(spec.HomeDir) != "" {
			paths := config.Paths{Home: spec.HomeDir}
			_ = os.MkdirAll(paths.DaemonDir(), 0o700)
			msg := fmt.Sprintf("%s relaunch %s failed: %v\n", time.Now().UTC().Format(time.RFC3339), targetBin, err)
			_ = os.WriteFile(paths.RelaunchErrorLogPath(), []byte(msg), 0o600)
		}
		return err
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	if strings.TrimSpace(spec.HomeDir) != "" {
		_ = os.Remove(config.Paths{Home: spec.HomeDir}.RelaunchErrorLogPath())
	}
	return nil
}

func classifyUpdateError(err error) (int, string, string) {
	if err == nil {
		return 200, "", ""
	}
	low := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, os.ErrPermission) || config.IsTransientFileLockError(err) || strings.Contains(low, "access is denied") || strings.Contains(low, "permission denied"):
		return 500, "update_permission_denied", "无法替换客户端程序文件（目录权限不足或文件被占用），请确认写入权限后重试。"
	case strings.Contains(low, "no matching release asset") || strings.Contains(low, "not listed in checksums.txt"):
		return 404, "update_asset_missing", "服务端尚未发布适用于当前系统的安装包。"
	case strings.Contains(low, "invalid version"):
		return 502, "update_version_invalid", "网关返回的客户端版本号无效，请联系管理员检查发布目录。"
	case strings.Contains(low, "fetch checksums.txt"):
		return 502, "update_network_failed", "无法读取发布包校验清单，请检查网关连接或发布目录。"
	case strings.Contains(low, "checksum mismatch") || strings.Contains(low, "checksums.txt"):
		return 502, "update_checksum_failed", "发布包完整性校验（SHA-256）未通过，已中止更新。"
	case strings.Contains(low, "latest.txt") || strings.Contains(low, "download") || strings.Contains(low, "timeout") || strings.Contains(low, "dial"):
		return 502, "update_network_failed", "无法从组织网关拉取更新信息，请检查网络或企业代理设置后重试。"
	default:
		return 500, "update_failed", "检查或安装更新失败，请检查客户端目录权限及网关连接后重试。"
	}
}

// A manual check supersedes any automatic request already in flight.
func (s *Server) beginUpdate(server string, manual bool) uint64 {
	u := &s.ui
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.updateServer != server {
		u.updateServer = server
		u.updateResult, u.updateError, u.updateChecking = nil, "", false
		u.updateCheckedAt, u.updateRetryAt = time.Time{}, time.Time{}
	}
	if !manual && (u.updateChecking || time.Now().Before(u.updateRetryAt) || (u.updateResult != nil && time.Since(u.updateCheckedAt) < updateAutoCheckTTL)) {
		return 0
	}
	u.updateSequence++
	u.updateChecking = true
	return u.updateSequence
}

func (s *Server) finishUpdate(seq uint64, res *config.UpdateResult, err error) {
	u := &s.ui
	u.mu.Lock()
	defer u.mu.Unlock()
	if seq != u.updateSequence {
		return
	}
	u.updateChecking = false
	if err != nil {
		_, _, u.updateError = classifyUpdateError(err)
		u.updateResult = nil
		u.updateRetryAt = time.Now().Add(30 * time.Second)
		return
	}
	cp := *res
	cp.UpdateAvailable = cp.UpdateAvailable && !cp.Updated
	u.updateResult, u.updateCheckedAt = &cp, time.Now().UTC()
	u.updateError, u.updateRetryAt = "", time.Time{}
}

func (s *Server) maybeCheckUpdateAsync(b *config.Binding) {
	if s.cfg.Isolated || b == nil {
		return
	}
	srvURL := strings.TrimSpace(b.ServerURL)
	if srvURL == "" {
		return
	}
	if _, err := config.BootstrapHost(srvURL); err != nil {
		return
	}
	seq := s.beginUpdate(srvURL, false)
	if seq == 0 {
		return
	}

	proxy := b.UpstreamProxy
	orgCAPath := s.cfg.Paths.OrgCACertPath()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		pem, _ := os.ReadFile(orgCAPath)
		res, err := checkAndUpdateFn(ctx, config.UpdateOptions{
			ServerURL:     srvURL,
			OrgCAPEM:      pem,
			UpstreamProxy: proxy,
			CheckOnly:     true,
		})
		s.finishUpdate(seq, res, err)
	}()
}

func classifyElevateError(err error) *uiElevateError {
	if errors.Is(err, errUACCancelled) || errors.Is(err, syscall.Errno(1223)) {
		return &uiElevateError{
			status:  409,
			code:    "uac_cancelled",
			message: "已取消管理员授权。",
		}
	}
	return &uiElevateError{
		status:  500,
		code:    "elevation_failed",
		message: "未能发起管理员授权窗口，请确认 UAC 提示或手动以管理员身份运行安装命令。",
	}
}

func hasPathControlChar(s string) bool {
	return strings.ContainsFunc(s, unicode.IsControl)
}

func normalizeUIWorkDirInput(raw string) string {
	if raw == "" || hasPathControlChar(raw) {
		return raw
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	isTildePrefix := s == "~" || strings.HasPrefix(s, "~/") || (runtime.GOOS == "windows" && strings.HasPrefix(s, `~\`))
	if isTildePrefix {
		if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			cleanHome := filepath.Clean(strings.TrimSpace(home))
			if s == "~" {
				s = cleanHome
			} else {
				rest := s[2:]
				if rest == "" {
					s = cleanHome
				} else {
					// Preserve uncleaned segments (e.g. `~/../other`, `~/./a`, `~//a`) so ValidateWorkDir rejects them.
					s = strings.TrimRight(cleanHome, `/\`) + string(os.PathSeparator) + filepath.FromSlash(rest)
				}
			}
		}
	}
	return config.NormalizeWorkDirInput(s)
}

type installServiceStepResult struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	OK       bool   `json:"ok"`
	ExitCode int    `json:"exit_code"`
	Error    string `json:"error,omitempty"`
}

type installServiceResult struct {
	OK          bool                       `json:"ok"`
	CompletedAt string                     `json:"completed_at"`
	Steps       []installServiceStepResult `json:"steps"`
}

func readInstallServiceResult(paths config.Paths) *installServiceResult {
	if paths.Home == "" {
		return nil
	}
	raw, err := os.ReadFile(paths.InstallServiceResultPath())
	if err != nil || len(raw) == 0 || len(raw) > 64*1024 {
		return nil
	}
	// Strip UTF-8 BOM if PowerShell wrote one.
	raw = []byte(strings.TrimPrefix(string(raw), "\ufeff"))
	var res installServiceResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil
	}
	return &res
}

func buildElevatedInstallScript(relayHome, clientBin, helperBin string) (string, error) {
	for _, p := range []string{relayHome, clientBin, helperBin} {
		if strings.TrimSpace(p) == "" || !filepath.IsAbs(p) || hasPathControlChar(p) {
			return "", errors.New("invalid path for elevated service installation")
		}
	}
	esc := func(s string) string {
		return strings.ReplaceAll(s, "'", "''")
	}
	resultPath := filepath.Join(relayHome, "daemon", "install-service-result.json")
	script := fmt.Sprintf(
		"$ErrorActionPreference='Continue'; try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch {}; $env:CHATGPT_RELAY_HOME='%s'; $resFile='%s'; "+
			"$steps = New-Object System.Collections.Generic.List[object]; $allOk = $true; "+
			"function Invoke-Step([string]$id,[string]$name,[scriptblock]$fn,[bool]$required=$true){ "+
			"Write-Host (\"==> \" + $name); $global:LASTEXITCODE = 0; $errMsg = ''; "+
			"try { $out = & $fn 2>&1; $cmdOk = $?; $code = $global:LASTEXITCODE; if ($null -eq $code) { $code = 0 }; "+
			"if (-not $cmdOk -and $code -eq 0) { $code = 1 }; "+
			"$txt = ($out | Out-String).Trim(); if ($txt) { Write-Host $txt }; "+
			"if ($code -ne 0) { if ($required) { $script:allOk = $false }; if ($txt.Length -gt 1200) { $errMsg = $txt.Substring(0,1200) } else { $errMsg = $txt }; "+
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
		esc(relayHome), esc(resultPath), esc(clientBin), esc(helperBin), esc(helperBin), esc(helperBin), esc(clientBin),
	)
	return script, nil
}

func encodePowerShellUTF16LE(script string) string {
	u16 := utf16.Encode([]rune(script))
	raw := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(raw[i*2:], v)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func (s *Server) startUILogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ServerURL    string `json:"server_url"`
		Fingerprint  string `json:"org_ca_fingerprint"`
		AutoFinalize bool   `json:"auto_finalize,omitempty"`
		OpenBrowser  bool   `json:"open_browser,omitempty"`
	}
	if !readUIJSON(w, r, &in) {
		return
	}
	p, err := config.NewBootstrapProfile(in.ServerURL, in.Fingerprint)
	if err != nil {
		writeLocalAPIError(w, 400, "invalid_profile", "请核对 HTTPS 网关地址和 64 位指纹")
		return
	}
	p.PreferRelayOrigin()
	if b, _ := s.currentAuth(); b != nil {
		if b.MatchesGateway(p.ServerURL, p.OrgCAFingerprint) {
			if in.AutoFinalize && !s.cfg.Isolated {
				s.startAutoSetupFinalize(b)
			}
			writeLocalJSON(w, 200, uiLogin{Status: "approved"})
			return
		}
		writeLocalAPIError(w, 409, "already_registered", "设备已绑定。更换网关需要在本机确认并使用 setup --relogin。")
		return
	}
	if s.cfg.StartLogin == nil {
		writeLocalAPIError(w, 503, "unavailable", "此进程未配置登录服务")
		return
	}
	// A broken binding must not be silently replaced by a browser request.
	if _, err := os.Lstat(s.cfg.Paths.BindingPath()); !os.IsNotExist(err) {
		writeLocalAPIError(w, 409, "binding_exists", "已存在本机绑定，请先检查配置。")
		return
	}
	u := &s.ui
	u.mu.Lock()
	if u.login.Status == "pending" {
		u.mu.Unlock()
		writeLocalAPIError(w, 409, "busy", "已有待审批的请求，请先完成审批或点击「取消并重试」。")
		return
	}
	u.loginSeq++
	seq := u.loginSeq
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	pending := uiLogin{
		Status:           "pending",
		ServerURL:        p.ServerURL,
		OrgCAFingerprint: p.OrgCAFingerprint,
	}
	u.login = pending
	u.loginCancel = cancel
	u.mu.Unlock()

	readyCh := make(chan struct{})
	doneCh := make(chan struct{})
	signalReady := func() {
		select {
		case <-readyCh:
		default:
			close(readyCh)
		}
	}
	go func() {
		defer close(doneCh)
		defer cancel()
		go func() {
			select {
			case <-s.Done():
				cancel()
			case <-ctx.Done():
			}
		}()
		browserOpened := false
		err := s.cfg.StartLogin(ctx, p, s.Addrs(), func(link string) {
			if strings.HasPrefix(link, p.PortalURL+"/authorize#state=") || strings.HasPrefix(link, p.PortalURL+"/authorize?state=") {
				state, _, _ := wire.ExtractCLIAuthLookupInput(link)
				code := wire.CLIAuthUserCodeFromState(state)
				shouldOpen := false
				u.mu.Lock()
				if u.loginSeq == seq && u.login.Status == "pending" {
					u.login.URL = link
					u.login.UserCode = code
					if in.OpenBrowser && !s.cfg.Isolated && !browserOpened {
						browserOpened = true
						shouldOpen = true
					}
				}
				u.mu.Unlock()
				if shouldOpen {
					openDone := make(chan struct{})
					go func(target string, expectedSeq uint64) {
						defer close(openDone)
						if openErr := autoSetupOpenBrowserFn(target); openErr != nil {
							u.mu.Lock()
							if u.loginSeq == expectedSeq && u.login.Status == "pending" {
								u.login.BrowserOpenFailed = true
							}
							u.mu.Unlock()
						}
					}(link, seq)
					openTimer := time.NewTimer(75 * time.Millisecond)
					select {
					case <-openDone:
					case <-openTimer.C:
					case <-ctx.Done():
					}
					openTimer.Stop()
				}
				signalReady()
			}
		})
		if err == nil {
			s.uiSettingsMu.Lock()
			err = s.ReloadBinding()
			s.uiSettingsMu.Unlock()
			if err == nil {
				// Device credentials are already saved. Sync passive/cached quota
				// without ?refresh=1 so automated post-enrollment sync never fires
				// live upstream Claude probes while still hydrating ChatGPT & DB windows.
				quotaCtx, stop := context.WithTimeout(ctx, 2*time.Second)
				_, _ = s.uiSyncQuota(quotaCtx)
				stop()
			}
		}
		result := uiLogin{Status: "approved"}
		if err != nil {
			if errors.Is(err, context.Canceled) {
				u.mu.Lock()
				if u.loginSeq == seq {
					u.login = uiLogin{Status: "idle"}
					u.loginCancel = nil
				}
				u.mu.Unlock()
				signalReady()
				return
			}
			result = uiLogin{
				Status:           "failed",
				ServerURL:        p.ServerURL,
				OrgCAFingerprint: p.OrgCAFingerprint,
				Message:          classifyUILoginError(err),
			}
		} else {
			if config.SaveBootstrapProfile(s.cfg.Paths, p) != nil {
				result.Message = "设备已绑定，但未能保存接入配置档。"
			}
			if in.AutoFinalize && !s.cfg.Isolated {
				if bound, _ := s.currentAuth(); bound != nil {
					s.startAutoSetupFinalize(bound)
				}
			}
		}
		u.mu.Lock()
		if u.loginSeq == seq {
			u.login = result
			u.loginCancel = nil
		}
		u.mu.Unlock()
		signalReady()
	}()

	// Wait briefly so the initial 202 response already carries the approval URL & 8-char code.
	timer := time.NewTimer(2500 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-readyCh:
	case <-doneCh:
	case <-r.Context().Done():
	case <-timer.C:
	}
	u.mu.Lock()
	cur := u.login
	u.mu.Unlock()
	if cur.Status == "approved" {
		writeLocalJSON(w, 200, cur)
		return
	}
	writeLocalJSON(w, 202, cur)
}

func classifyUILoginError(err error) string {
	if err == nil {
		return ""
	}
	lower := strings.ToLower(err.Error())
	// Before the approval URL exists, a transport deadline is not an
	// expired approval. Never include the underlying URL or socket in the UI.
	var stage string
	switch {
	case strings.HasPrefix(lower, "download org root ca"):
		stage = "下载组织根证书"
	case strings.HasPrefix(lower, "start browser login failed:"), strings.HasPrefix(lower, "enroll request failed:"):
		stage = "发起设备登录"
	}
	// A host name containing "certificate" says nothing about TLS errors.
	var requestErr *url.Error
	if errors.As(err, &requestErr) {
		err = requestErr.Err
		lower = strings.ToLower(err.Error())
	}
	if strings.Contains(lower, "fingerprint") || strings.Contains(lower, "certificate") || strings.Contains(lower, "x509") {
		return "证书指纹或 TLS 校验未通过，请重新下载预配置档后重试。"
	}
	if stage != "" {
		var netErr net.Error
		switch {
		case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout():
			return stage + "超时，请检查网络和代理设置后重试。"
		case isTransientDaemonGatewayErr(nil, err) || localnet.IsConnectionClose(err):
			network := ""
			var op *net.OpError
			if errors.As(err, &op) {
				if addr, ok := op.Addr.(*net.TCPAddr); ok && addr != nil && addr.IP.To16() != nil && addr.IP.To4() == nil {
					network = " IPv6 "
				}
			}
			return stage + "时" + network + "连接中断，请检查代理设置或可能冲突的软件后重试。"
		case strings.Contains(lower, "(http "):
			return stage + "失败，网关响应异常，请核对网关地址后重试。"
		default:
			return stage + "失败，请检查网关地址、网络和代理设置后重试。"
		}
	}
	switch {
	case strings.Contains(lower, "denied"):
		return "该设备登录请求已在用户中心被拒绝，请重新发起。"
	case strings.Contains(lower, "already consumed"):
		return "这次审批结果已被领取。请检查当前设备是否已接入，仍未接入时请发起新的登录请求。"
	case strings.Contains(lower, "expired") || errors.Is(err, context.DeadlineExceeded):
		return "审批请求已过期，请点击「核对并登录」重新发起。"
	case strings.Contains(lower, "device_limit") || strings.Contains(lower, "device limit"):
		return "设备数量已达上限，请在用户中心「我的设备」解绑旧设备后重试。"
	default:
		return "接入未完成，请核对网关、证书指纹和审批状态后重试。"
	}
}

func (s *Server) cancelUILogin(w http.ResponseWriter, r *http.Request) {
	u := &s.ui
	u.mu.Lock()
	cancel := u.loginCancel
	u.loginCancel = nil
	u.loginSeq++
	u.login = uiLogin{Status: "idle"}
	u.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	writeLocalJSON(w, 200, uiLogin{Status: "idle"})
}

func (s *Server) uiHelper() *nethelper.ControlClient {
	c := nethelper.NewControlClient("", config.DefaultNetHelperAddr, s.cfg.Paths.NetHelperTokenPath())
	c.Timeout = 900 * time.Millisecond
	return c
}

func (s *Server) uiHelperMutate() *nethelper.ControlClient {
	c := nethelper.NewControlClient("", config.DefaultNetHelperAddr, s.cfg.Paths.NetHelperTokenPath())
	c.Timeout = 15 * time.Second
	return c
}

func hashUIApps(apps config.SubAppConfig) (string, error) {
	hashed := apps
	hashed.CLIRecentDirs = nil
	raw, err := json.Marshal(hashed)
	if err != nil {
		return "", err
	}
	return wire.Hash256(string(raw)), nil
}

// Hash the validated user-editable settings with store defaults applied, independent of JSON
// formatting and runtime-recorded cli_recent_dirs MRU history (so direct `rcodex <dir>` or
// Explorer launches never cause spurious apps_conflict errors in an open Local UI tab).
func loadUIApps(store config.SubAppStore) (config.SubAppConfig, string, error) {
	apps, err := store.Load()
	if err != nil {
		return config.SubAppConfig{}, "", err
	}
	rev, err := hashUIApps(apps)
	if err != nil {
		return config.SubAppConfig{}, "", err
	}
	return apps, rev, nil
}

var errUIAppsConflict = errors.New("子应用设置已更改或无法读取。请刷新状态并核对后再保存。")

func (s *Server) saveUIApps(store config.SubAppStore, apps config.SubAppConfig, revisions []string) (string, error) {
	rev, _, err := s.saveUIAppsResult(store, apps, revisions)
	return rev, err
}

func (s *Server) saveUIAppsResult(store config.SubAppStore, apps config.SubAppConfig, revisions []string) (string, []string, error) {
	s.uiSettingsMu.Lock()
	defer s.uiSettingsMu.Unlock()
	if len(revisions) == 0 {
		if err := apps.Validate(); err != nil {
			return "", nil, err
		}
	}
	savedApps, err := store.Update(func(existing config.SubAppConfig, loadErr error) (config.SubAppConfig, error) {
		if len(revisions) > 0 {
			if loadErr != nil || len(revisions) != 1 {
				return config.SubAppConfig{}, errUIAppsConflict
			}
			current, herr := hashUIApps(existing)
			if herr != nil || revisions[0] != current {
				return config.SubAppConfig{}, errUIAppsConflict
			}
		}
		if err := apps.Validate(); err != nil {
			return config.SubAppConfig{}, err
		}
		// Preserve runtime MRU cli_recent_dirs recorded externally (e.g. via `rcodex <dir>`,
		// Explorer right-click, or Tray) so saving preferences in Local UI never clobbers MRU history.
		next := apps
		if loadErr == nil && len(existing.CLIRecentDirs) > 0 {
			next.CLIRecentDirs = existing.CLIRecentDirs
		}
		return next, nil
	})
	if err != nil {
		if len(revisions) > 0 && !errors.As(err, new(config.SubAppValidationError)) && !errors.Is(err, errUIAppsConflict) {
			if _, loadErr := store.Load(); loadErr != nil {
				return "", nil, errUIAppsConflict
			}
		}
		return "", nil, err
	}
	saved, err := hashUIApps(savedApps)
	if err != nil {
		return "", nil, errUIAppsConflict
	}
	return saved, savedApps.CLIRecentDirs, nil
}

func (s *Server) uiUpdateStatus(b *config.Binding) map[string]any {
	s.maybeCheckUpdateAsync(b)
	u := &s.ui
	u.mu.Lock()
	defer u.mu.Unlock()
	out := map[string]any{"latest_version": "", "update_available": false, "update_info": nil, "update_error": "", "update_checking": false}
	if b == nil {
		return out
	}
	if u.updateServer == strings.TrimSpace(b.ServerURL) {
		out["update_checking"], out["update_error"] = u.updateChecking, u.updateError
		if u.updateChecking || u.updateError != "" {
			return out
		}
		if result := u.updateResult; result != nil && time.Since(u.updateCheckedAt) < updateAutoCheckTTL {
			out["latest_version"], out["update_available"] = result.LatestVersion, result.UpdateAvailable
			out["update_info"] = map[string]any{
				"current_version": result.CurrentVersion, "latest_version": result.LatestVersion,
				"update_available": result.UpdateAvailable, "updated": result.Updated, "asset_name": result.AssetName,
				"checked_at": u.updateCheckedAt.Format(time.RFC3339),
				"expires_at": u.updateCheckedAt.Add(updateAutoCheckTTL).Format(time.RFC3339),
			}
			return out
		}
	}
	if latest := config.ReleaseVersion(b.LatestClientVersion); latest != "" {
		out["latest_version"], out["update_available"] = latest, config.CompareVersions(latest, wire.Version) > 0
	}
	return out
}

func (s *Server) uiState(ctx context.Context, session uiSession) map[string]any {
	paths := s.cfg.Paths
	s.ui.mu.Lock()
	login := s.ui.login
	s.ui.mu.Unlock()
	if login.Status == "" {
		login.Status = "idle"
	}
	b, _ := s.currentAuth()
	result := map[string]any{
		"csrf": session.csrf, "version": wire.Version, "os": runtime.GOOS, "registered": b != nil,
		"addrs": s.Addrs(), "login": login, "profile": nil, "profile_source": "",
		"browser_profile":             paths.BrowserProfileDir(),
		"fingerprint_browser_profile": paths.FingerprintBrowserProfileDir(),
		"antigravity_profile":         paths.AntigravityProfileDir(),
		"claude_cli_profile":          paths.ClaudeCLIProfileDir(),
		"claude_desktop_profile":      paths.ClaudeDesktopProfileDir(),
		"adspower":                    launcher.AdsPowerStatus{APIURL: launcher.DefaultAdsPowerAPIURL},
		"ca_bundle":                   paths.MergedCABundlePath(),
		"ca_extra":                    paths.LocalCACertPath(),
		"upstream_proxy":              s.uiProxyDisplay(), "uri_installed": false, "capture_active": false,
		"allow_dots": nil, "allow_third_party_oauth": nil, "web_single_device": nil,
		"quota": nil, "available_models": []wire.ModelOption{}, "models_updated_at": "",
		"install_service_result":    readInstallServiceResult(paths),
		"auto_setup":                s.currentAutoSetupState(),
		"desktop_conflict":          []launcher.DesktopInstanceInfo{},
		"skydive_available":         false,
		"ca_trusted_user":           nil,
		"ca_trusted_machine":        nil,
		"helper_legacy_auto_enable": false,
		"helper_needs_upgrade":      false,
		"runtime":                   s.runtimeStats(),
	}
	if b != nil && !s.cfg.Isolated {
		result["managed_updates"] = s.managedState()
	}
	for key, value := range s.uiUpdateStatus(b) {
		result[key] = value
	}
	if b != nil {
		result["device_id"] = b.DeviceID
		result["employee_name"] = b.EmployeeName
		result["employee_email"] = b.EmployeeEmail
		result["subscription"] = b.Subscription
		result["gpt_selection"] = b.GPTSelection
		result["browser_profile"] = paths.ManagedBrowserProfileDir(b)
		result["plan_type"] = b.PlanType
		result["default_model"] = b.DefaultModel
		result["antigravity_binding_active"] = b.AntigravityBindingActive
		result["antigravity_account_active"] = b.AntigravityAccountActive
		result["antigravity_plan_type"] = b.AntigravityPlanType
		result["claude_binding_active"] = b.ClaudeBindingActive
		result["claude_account_active"] = b.ClaudeAccountActive
		result["claude_plan_type"] = b.ClaudePlanType
		result["claude_subscription"] = b.ClaudeSubscription
		result["claude_account_epoch"] = b.ClaudeAccountEpoch
		result["claude_egress_timezone"] = launcher.EffectiveClaudeTimezone(b)
		addrsNow := s.Addrs()
		effectiveTZ := launcher.EffectiveClaudeTimezone(b)
		result["claude_geo_hardening"] = map[string]any{
			"strict_desktop_proxy_addr": addrsNow.ClaudeDesktopProxyAddr,
			"egress_timezone":           effectiveTZ,
			"account_epoch":             b.ClaudeAccountEpoch,
			"local_blocked_risk_count":  s.claudeBlockedRiskCount.Load(),
			"strict_egress_enforced":    addrsNow.ClaudeDesktopProxyAddr != "",
			"local_appdata_isolated":    runtime.GOOS == "windows",
			"full_epoch_purge":          true,
			"worker_tz_guard":           true,
		}
		if len(b.AvailableModels) > 0 {
			result["available_models"] = b.AvailableModels
		}
		result["models_updated_at"] = b.ModelsUpdatedAt
		result["quota"] = b.Quota
		if host, err := config.BootstrapHost(b.ServerURL); err == nil {
			result["server_url"] = b.ServerURL
			result["server_domain"] = host
		}
		if perm := b.Permissions; perm != nil {
			result["allow_dots"] = perm.AllowDots
			result["allow_third_party_oauth"] = perm.AllowThirdPartyOAuth
			result["web_single_device"] = perm.WebSingleDevice
		}
	}
	oneClickReady := false
	localProfile, _, localErr := config.DiscoverBootstrapProfile(paths, "")
	if session.profile != nil {
		sessCopy := *session.profile
		sessCopy.PreferRelayOrigin()
		result["profile"], result["profile_source"] = &sessCopy, "uri"
		if b == nil && !s.cfg.Isolated && localErr == nil &&
			sessCopy.ServerURL == localProfile.ServerURL &&
			strings.EqualFold(sessCopy.OrgCAFingerprint, localProfile.OrgCAFingerprint) {
			oneClickReady = true
		}
	} else if b != nil {
		if p, err := config.NewBootstrapProfile(b.ServerURL, b.OrgCAFingerprint); err == nil {
			result["profile"], result["profile_source"] = p, "binding"
		}
	} else if localErr == nil {
		result["profile"], result["profile_source"] = localProfile, "file"
		if !s.cfg.Isolated {
			oneClickReady = true
		}
	}
	result["one_click_ready"] = oneClickReady
	apps, revision, err := loadUIApps(config.SubAppStore{Paths: paths})
	if err != nil {
		result["apps_error"] = "无法读取子应用配置，请检查 subapps.json。"
	}
	result["apps"] = apps
	result["apps_revision"] = revision
	result["detected"] = map[string]string{}
	result["presets"] = []launcher.SubAppPreset{}
	result["autostart_enabled"] = false
	result["cli_command"] = cliinstall.StatusInfo{
		Name:                 cliinstall.CommandName,
		BinDir:               paths.CLIBinDir(),
		BinPath:              filepath.Join(paths.CLIBinDir(), cliinstall.BinaryFilename()),
		ContextMenuSupported: runtime.GOOS == "windows",
	}
	result["host_actions"] = !s.cfg.Isolated
	if !s.cfg.Isolated {
		exe, _ := os.Executable()
		exe = stripOldBackupSuffix(exe)
		installed, statusErr := urihandler.Status(exe)
		result["uri_installed"] = installed
		result["uri_conflict"] = errors.Is(statusErr, urihandler.ErrConflict)
		if enabled, aerr := autostart.Enabled(exe); aerr == nil {
			result["autostart_enabled"] = enabled
		}
		result["cli_command"] = uiCLIStatusFn(paths, exe)
		legacyAutoEnable := false
		helperBinaryMissing := false
		if runtime.GOOS == "windows" {
			if svcSt, serr := daemonQueryWinServiceFn(); serr == nil && svcSt.Installed {
				if strings.Contains(strings.ToLower(svcSt.BinaryPath), "--auto-enable=true") {
					legacyAutoEnable = true
				}
				if nethelper.IsServiceBinaryMissing(svcSt.BinaryPath) {
					helperBinaryMissing = true
				}
			}
		}
		result["helper_legacy_auto_enable"] = legacyAutoEnable
		result["helper_binary_missing"] = helperBinaryMissing
		result["helper_needs_upgrade"] = legacyAutoEnable || helperBinaryMissing
		s.captureState(ctx, result)
		caSt := catrust.CheckTrustStatus(paths.LocalCACertPath())
		result["ca_trusted_user"] = caSt.UserTrusted
		result["ca_trusted_machine"] = caSt.MachineTrusted
		s.desktopState(result)
		if b != nil {
			det := launcher.DetectSubApps(paths, apps)
			if det["desktop"] == "" {
				if det["chatgpt"] != "" {
					det["desktop"] = det["chatgpt"]
				} else if det["codex"] != "" {
					det["desktop"] = det["codex"]
				}
			}
			det["antigravity"] = launcher.DetectAntigravityApp(apps)
			det["claude-cli"] = launcher.DetectClaudeCLIApp(apps)
			det["claude-desktop"] = launcher.DetectClaudeDesktopApp(apps)
			det["fingerprint-browser"] = launcher.DetectFingerprintBrowser(apps)
			result["detected"] = det
			result["presets"] = launcher.DetectSubAppPresets()
			result["adspower"] = launcher.ProbeAdsPowerLocalAPI(ctx, apps.AdsPowerAPIURL)
			result["skydive_available"] = runtime.GOOS == "windows" && launcher.DiscoverWindowsSkydiveAlias() != ""
		}
	}
	return result
}

func (s *Server) uiCodexHome() (string, error) {
	if home := os.Getenv("CODEX_HOME"); home != "" && filepath.IsAbs(home) {
		return filepath.Clean(home), nil
	}
	if s.cfg.Isolated {
		return "", errors.New("isolated Codex home is required")
	}
	return config.SharedCodexHome()
}

func (s *Server) handleUIAPI(w http.ResponseWriter, r *http.Request, session uiSession) {
	const prefix = "/__relay/ui/api/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		w.WriteHeader(404)
		return
	}
	route := strings.TrimPrefix(r.URL.Path, prefix)
	if route == "state" || route == "mcp" || route == "apps/presets" || route == "usage" || route == "usage-records" || route == "request-logs" || route == "codex-resets" {
		if r.Method != "GET" {
			w.WriteHeader(405)
			return
		}
		if route == "state" {
			// This authenticated read is local only. It never polls the
			// gateway or consumes the one-time enrollment a second time.
			if r.URL.Query().Get("view") == "login" {
				s.ui.mu.Lock()
				login := s.ui.login
				s.ui.mu.Unlock()
				if login.Status == "" {
					login.Status = "idle"
				}
				b, _ := s.currentAuth()
				writeLocalJSON(w, http.StatusOK, map[string]any{"login": login, "registered": b != nil})
				return
			}
			if r.URL.Query().Get("view") == "auto-setup" {
				writeLocalJSON(w, http.StatusOK, map[string]any{"auto_setup": s.currentAutoSetupState()})
				return
			}
			if r.URL.Query().Get("view") == "desktop" {
				fields := map[string]any{}
				if b, _ := s.currentAuth(); b != nil && !s.cfg.Isolated {
					s.desktopState(fields)
					s.captureState(r.Context(), fields)
				}
				writeLocalJSON(w, 200, fields)
				return
			}
			if r.URL.Query().Get("view") == "managed-updates" {
				writeLocalJSON(w, 200, s.managedState())
				return
			}
			if r.URL.Query().Get("view") == "update" {
				b, _ := s.currentAuth()
				writeLocalJSON(w, 200, s.uiUpdateStatus(b))
				return
			}
			writeLocalJSON(w, 200, s.uiState(r.Context(), session))
			return
		}
		if route == "codex-resets" {
			s.serveUIResetFeed(w, r)
			return
		}
		if route == "usage-records" || route == "request-logs" {
			s.serveUIRecords(w, r, route == "usage-records")
			return
		}
		if route == "usage" {
			days := r.URL.Query().Get("days")
			if days != "1" && days != "7" && days != "30" {
				writeLocalAPIError(w, 400, "bad_range", "统计窗口仅支持 1、7 或 30 天。")
				return
			}
			boot, _, err := s.readUIBootstrap(r.Context(), "usage_days="+days)
			if errors.Is(err, errDeviceScope) {
				writeLocalAPIError(w, 403, "device_scope_invalid", err.Error())
				return
			}
			if errors.Is(err, errUsageUnavailable) {
				writeLocalAPIError(w, 409, "usage_unavailable", err.Error())
				return
			}
			if err != nil || boot.Usage == nil {
				writeLocalAPIError(w, 502, "usage_unavailable", "无法读取本机用量，请检查网关版本与连接。")
				return
			}
			writeLocalJSON(w, 200, boot.Usage)
			return
		}
		if b, _ := s.currentAuth(); b == nil {
			writeLocalAPIError(w, 409, "not_registered", "请先接入网关")
			return
		}
		if route == "apps/presets" {
			if s.cfg.Isolated {
				writeLocalJSON(w, 200, map[string]any{
					"presets":  []launcher.SubAppPreset{},
					"detected": map[string]string{},
				})
				return
			}
			apps, _ := (config.SubAppStore{Paths: s.cfg.Paths}).Load()
			det := launcher.DetectSubApps(s.cfg.Paths, apps)
			if det["desktop"] == "" {
				if det["chatgpt"] != "" {
					det["desktop"] = det["chatgpt"]
				} else if det["codex"] != "" {
					det["desktop"] = det["codex"]
				}
			}
			det["antigravity"] = launcher.DetectAntigravityApp(apps)
			det["claude-cli"] = launcher.DetectClaudeCLIApp(apps)
			det["claude-desktop"] = launcher.DetectClaudeDesktopApp(apps)
			det["fingerprint-browser"] = launcher.DetectFingerprintBrowser(apps)
			writeLocalJSON(w, 200, map[string]any{
				"presets":  launcher.DetectSubAppPresets(),
				"detected": det,
				"adspower": launcher.ProbeAdsPowerLocalAPI(r.Context(), apps.AdsPowerAPIURL),
			})
			return
		}
		home, err := s.uiCodexHome()
		if err == nil {
			if info, readErr := config.InspectCodex(home); readErr == nil {
				writeLocalJSON(w, 200, info)
				return
			}
		}
		writeLocalAPIError(w, 409, "invalid_config", "无法读取 Codex 配置，请检查文件内容和权限。")
		return
	}
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	if s.isShuttingDown() && route != "shutdown" {
		writeLocalAPIError(w, http.StatusServiceUnavailable, "daemon_shutting_down", "本地服务正在安全停止，请稍后再试。")
		return
	}
	if route == "setup" {
		s.startUILogin(w, r)
		return
	}
	if route == "setup/cancel" {
		s.cancelUILogin(w, r)
		return
	}
	paths := s.cfg.Paths
	b, _ := s.currentAuth()
	if b == nil && route != "shutdown" && route != "protocol" {
		writeLocalAPIError(w, 409, "not_registered", "请先接入网关")
		return
	}
	if s.cfg.Isolated && (route == "update-policy" || route == "managed-updates" || route == "protocol" || route == "launch" || route == "update" || route == "capture/enable" || route == "capture/disable" || route == "install-service" || route == "auto-finalize" || route == "autostart" || route == "cli-shortcut" || route == "pick-dir") {
		writeLocalAPIError(w, 403, "isolated", "隔离模式已关闭主机操作")
		return
	}
	var err error
	var out any = map[string]bool{"ok": true}
	switch route {
	case "ping", "doctor", "repair", "capture/enable", "capture/disable", "install-service", "auto-finalize", "shutdown", "quota/refresh":
		if !readUIJSON(w, r, &struct{}{}) {
			return
		}
	}
	store := config.SubAppStore{Paths: paths}
	switch route {
	case "apps":
		var apps config.SubAppConfig
		if !readUIJSON(w, r, &apps) {
			return
		}
		apps.CLIWorkDir = normalizeUIWorkDirInput(apps.CLIWorkDir)
		if apps.CLIWorkDir != "" && config.ValidateWorkDir(apps.CLIWorkDir) == nil {
			apps.CLIWorkDir = filepath.Clean(apps.CLIWorkDir)
		}
		apps.ClaudeCLIWorkDir = normalizeUIWorkDirInput(apps.ClaudeCLIWorkDir)
		if apps.ClaudeCLIWorkDir != "" && config.ValidateWorkDir(apps.ClaudeCLIWorkDir) == nil {
			apps.ClaudeCLIWorkDir = filepath.Clean(apps.ClaudeCLIWorkDir)
		}
		revision, recentDirs, err := s.saveUIAppsResult(store, apps, r.Header.Values("X-Relay-Apps-Revision"))
		if errors.Is(err, errUIAppsConflict) {
			writeLocalAPIError(w, http.StatusConflict, "apps_conflict", errUIAppsConflict.Error())
			return
		}
		if err != nil {
			message := "无法写入子应用配置，请检查配置目录的写入权限和磁盘空间。"
			var validation config.SubAppValidationError
			if errors.As(err, &validation) {
				message = validation.Error() + "。"
			}
			writeLocalAPIError(w, 400, "invalid_apps", message)
			return
		}
		if recentDirs == nil {
			recentDirs = []string{}
		}
		out = map[string]any{
			"ok":                  true,
			"apps_revision":       revision,
			"cli_work_dir":        apps.CLIWorkDir,
			"claude_cli_work_dir": apps.ClaudeCLIWorkDir,
			"cli_recent_dirs":     recentDirs,
		}
	case "gpt/options":
		if !readUIJSON(w, r, &struct{}{}) {
			return
		}
		out, err = s.uiGPTOptions(r.Context())
	case "gpt/switch":
		var cmd wire.GPTSwitchRequest
		if !readUIJSON(w, r, &cmd) {
			return
		}
		s.uiSwitchGPT(w, r, b, cmd)
		return
	case "launch":
		if s.isShuttingDown() {
			writeLocalAPIError(w, http.StatusServiceUnavailable, "daemon_shutting_down", "本地服务正在安全停止，请稍后再试。")
			return
		}
		var in struct {
			Target  string `json:"target"`
			Restart bool   `json:"restart,omitempty"`
			WorkDir string `json:"work_dir,omitempty"`
		}
		if !readUIJSON(w, r, &in) {
			return
		}
		if gptLaunchTarget(in.Target) {
			s.gptSwitchMu.Lock()
			defer s.gptSwitchMu.Unlock()
			b, _ = s.currentAuth()
			if b == nil || b.GPTSelection != nil && b.GPTSelection.Required {
				writeLocalAPIError(w, 409, "gpt_selection_required", "请先在本地控制台选择这台电脑要使用的 GPT 订阅。")
				return
			}
		}
		workDir := normalizeUIWorkDirInput(in.WorkDir)
		if workDir != "" {
			if in.Target != "cli" && in.Target != "claude-cli" {
				writeLocalAPIError(w, 400, "invalid_work_dir", "仅 Codex CLI 与 Claude CLI 支持按指定目录启动。")
				return
			}
			if derr := config.ValidateWorkDir(workDir); derr != nil {
				writeLocalAPIError(w, 400, "invalid_work_dir", "CLI 工作目录无效，"+derr.Error()+"。")
				return
			}
			workDir = filepath.Clean(workDir)
		}
		apps, e := store.Load()
		if e != nil {
			err = e
			break
		}
		// Approval can complete before the first subscription sync. Recheck
		// a missing selection under the existing launch lock, without
		// requesting a live quota refresh or launching the application twice.
		if apps.Mode != "native" && (in.Target == "desktop" || in.Target == "chatgpt" || in.Target == "codex") && b.GPTSelection == nil && b.SigningKeyID != "" {
			ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
			_, checkErr := s.gptOptionsLocked(ctx)
			cancel()
			if errors.Is(checkErr, errDeviceScope) {
				writeLocalAPIError(w, 403, "device_scope_invalid", errDeviceScope.Error())
				return
			}
			if checkErr != nil {
				writeLocalAPIError(w, 502, "desktop_binding_unavailable", "暂时无法核对桌面端订阅，请检查网关连接后重试。")
				return
			}
			b, _ = s.currentAuth()
			if b == nil || b.GPTSelection != nil && b.GPTSelection.Required {
				writeLocalAPIError(w, 409, "gpt_selection_required", "请先在本地控制台选择这台电脑要使用的 GPT 订阅。")
				return
			}
		}
		code, lerr := s.launchUIClient(r.Context(), b, apps, in.Target, workDir, in.Restart)
		if lerr != nil {
			if code != "" {
				status := 409
				if code == "ca_bundle_failed" {
					status = 500
				} else if code == "daemon_shutting_down" {
					status = http.StatusServiceUnavailable
				}
				writeLocalAPIError(w, status, code, lerr.Error())
				return
			}
			var conflict *launcher.DesktopConflictError
			if errors.As(lerr, &conflict) {
				writeLocalJSON(w, http.StatusConflict, map[string]any{
					"error": map[string]any{
						"code":    "desktop_instance_conflict",
						"message": conflict.Error(),
					},
					"instances": conflict.Instances,
				})
				return
			}
			var captureErr *nethelper.CaptureError
			if errors.As(lerr, &captureErr) || errors.Is(lerr, errHelperAdmin) || errors.Is(lerr, errHelperBusy) || errors.Is(lerr, errHelperRepair) {
				writeHelperProblem(w, lerr)
				return
			}
			writeLocalAPIError(w, 400, "launch_failed", lerr.Error())
			return
		}
		if in.Target == "cli" {
			usedDir := workDir
			if usedDir == "" {
				if savedDir := config.NormalizeWorkDirInput(apps.CLIWorkDir); savedDir != "" && config.ValidateWorkDir(savedDir) == nil {
					usedDir = filepath.Clean(savedDir)
				}
			}
			if usedDir != "" {
				s.uiSettingsMu.Lock()
				if recentDirs, rerr := store.RecordCLIRecentDir(usedDir); rerr == nil {
					if _, rev, lerr := loadUIApps(store); lerr == nil {
						out = map[string]any{
							"ok":              true,
							"work_dir":        usedDir,
							"cli_recent_dirs": recentDirs,
							"apps_revision":   rev,
						}
					}
				}
				s.uiSettingsMu.Unlock()
			}
		} else if in.Target == "claude-cli" {
			usedDir := workDir
			if usedDir == "" {
				if savedDir := config.NormalizeWorkDirInput(apps.ClaudeCLIWorkDir); savedDir != "" && config.ValidateWorkDir(savedDir) == nil {
					usedDir = filepath.Clean(savedDir)
				}
			}
			if usedDir != "" {
				out = map[string]any{
					"ok":       true,
					"work_dir": usedDir,
				}
			}
		}
	case "cli-shortcut":
		var in struct {
			Action string `json:"action"`
		}
		if !readUIJSON(w, r, &in) {
			return
		}
		exe, e := os.Executable()
		if e != nil {
			writeLocalAPIError(w, 500, "executable_unavailable", "无法定位当前客户端程序路径。")
			return
		}
		exe = stripOldBackupSuffix(exe)
		switch in.Action {
		case "install":
			if _, ierr := uiCLIInstallFn(paths, exe, cliinstall.InstallOptions{}); ierr != nil {
				writeLocalAPIError(w, 500, "cli_shortcut_failed", "安装全局 rcodex 命令失败，请检查目录与用户环境变量权限。")
				return
			}
		case "uninstall":
			if uerr := uiCLIUninstallFn(paths); uerr != nil {
				writeLocalAPIError(w, 500, "cli_shortcut_failed", "卸载全局 rcodex 命令失败。")
				return
			}
		case "context-menu-install":
			if runtime.GOOS != "windows" {
				writeLocalAPIError(w, 400, "unsupported_platform", "仅 Windows 支持文件夹右键菜单。")
				return
			}
			st := uiCLIStatusFn(paths, exe)
			rcodexBin := st.BinPath
			if !st.Installed {
				rcodexBin = filepath.Join(filepath.Dir(exe), cliinstall.BinaryFilename())
			}
			if cerr := uiCLICtxInstallFn(rcodexBin, exe); cerr != nil {
				writeLocalAPIError(w, 500, "context_menu_failed", "安装文件夹右键菜单失败，请检查当前用户注册表权限。")
				return
			}
		case "context-menu-uninstall":
			if runtime.GOOS != "windows" {
				writeLocalAPIError(w, 400, "unsupported_platform", "仅 Windows 支持文件夹右键菜单。")
				return
			}
			if cerr := uiCLICtxUninstallFn(); cerr != nil {
				writeLocalAPIError(w, 500, "context_menu_failed", "卸载文件夹右键菜单失败。")
				return
			}
		default:
			writeLocalAPIError(w, 400, "invalid_action", "不支持的 CLI 快捷命令操作。")
			return
		}
		out = map[string]any{
			"ok":          true,
			"cli_command": uiCLIStatusFn(paths, exe),
		}
	case "pick-dir":
		var in struct {
			Title      string `json:"title,omitempty"`
			InitialDir string `json:"initial_dir,omitempty"`
		}
		if !readUIJSON(w, r, &in) {
			return
		}
		title := strings.TrimSpace(in.Title)
		if title == "" || len(title) > 120 {
			title = "选择 Codex CLI 工作目录"
		}
		initDir := normalizeUIWorkDirInput(in.InitialDir)
		if initDir != "" {
			if config.ValidateWorkDir(initDir) != nil {
				initDir = ""
			} else {
				initDir = filepath.Clean(initDir)
			}
		}
		selected, cancelled, perr := uiPickDirectoryFn(title, initDir)
		if perr != nil {
			if errors.Is(perr, launcher.ErrFolderPickerBusy) {
				writeLocalAPIError(w, http.StatusConflict, "picker_busy", "目录选择窗口已打开，请先完成或取消当前选择。")
				return
			}
			if errors.Is(perr, launcher.ErrFolderPickerUnsupported) {
				writeLocalAPIError(w, 400, "unsupported_platform", "当前平台不支持原生目录选择器，请手动输入本地绝对路径。")
				return
			}
			writeLocalAPIError(w, 500, "pick_dir_failed", "未能打开目录选择窗口，请手动输入路径。")
			return
		}
		out = map[string]any{
			"ok":        true,
			"cancelled": cancelled,
			"path":      selected,
		}
	case "xaa/preview", "xaa/apply":
		var in struct {
			Enabled  *bool  `json:"enabled"`
			Revision string `json:"revision"`
		}
		if !readUIJSON(w, r, &in) {
			return
		}
		if in.Enabled == nil {
			writeLocalAPIError(w, 400, "invalid_xaa", "请提供目标状态")
			return
		}
		home, e := s.uiCodexHome()
		if e != nil {
			err = e
			break
		}
		if route == "xaa/preview" {
			out, err = config.PreviewXAA(home, *in.Enabled)
		} else {
			var backup string
			backup, err = config.ApplyXAA(home, paths.CodexAuthBackupDir(), *in.Enabled, in.Revision)
			out = map[string]string{"backup": backup}
		}
		if err != nil {
			writeLocalAPIError(w, 409, "config_changed", "配置已变化或无法安全修改，请重新预览并检查文件权限。")
			return
		}
	case "network":
		var in struct {
			Proxy *string `json:"upstream_proxy"`
		}
		if !readUIJSON(w, r, &in) {
			return
		}
		if in.Proxy == nil {
			writeLocalAPIError(w, 400, "invalid_proxy", "请输入代理地址或选择直连")
			return
		}
		if err = s.saveUIProxy(*in.Proxy); err != nil {
			writeLocalAPIError(w, 400, "invalid_proxy", err.Error())
			return
		}
	case "ping":
		code, ms, e := s.uiPing(r.Context())
		if e != nil {
			err = e
			break
		}
		out = map[string]any{"latency_ms": ms, "status": code}
	case "claude/reset-profile":
		if paths.Home == "" {
			writeLocalAPIError(w, 400, "missing_relay_home", "无法定位 Relay 本地隔离目录。")
			return
		}
		if rerr := launcher.ResetClaudeIsolatedProfiles(paths); rerr != nil {
			writeLocalAPIError(w, 500, "claude_profile_reset_failed", "重置 Claude 隔离环境失败（请先完全关闭正在运行的 Claude Desktop / Claude CLI 后重试）："+rerr.Error())
			return
		}
		out = map[string]any{"ok": true}
	case "quota/refresh":
		res, e := s.uiRefreshQuota(r.Context())
		if e != nil {
			writeLocalAPIError(w, 502, "quota_refresh_failed", e.Error())
			return
		}
		out = res
	case "doctor", "repair":
		out, err = s.uiDoctor(r.Context(), route == "repair")
	case "protocol":
		var in struct {
			Action string `json:"action"`
			Force  bool   `json:"force,omitempty"`
		}
		if !readUIJSON(w, r, &in) {
			return
		}
		exe, e := os.Executable()
		if e != nil {
			err = e
			break
		}
		action := in.Action
		if action == "install" && in.Force {
			action = "install-force"
		}
		err = urihandler.Configure(paths, exe, action)
	case "update-policy":
		var p updatePolicy
		if !readUIJSON(w, r, &p) {
			return
		}
		if err := s.saveUpdatePolicy(p); err != nil {
			writeLocalAPIError(w, 409, "update_policy", "请等待检查完成，或检查配置目录权限")
			return
		}
		out = s.managedState()
	case "managed-updates":
		var in struct {
			Target string `json:"target"`
		}
		if !readUIJSON(w, r, &in) {
			return
		}
		if !s.startManagedUpdates(in.Target, false) {
			writeLocalAPIError(w, 409, "update_busy", "更新正在进行或此渠道不可用")
			return
		}
		out = s.managedState()
	case "update":
		var in struct {
			Apply   bool `json:"apply"`
			Restart bool `json:"restart"`
		}
		if !readUIJSON(w, r, &in) {
			return
		}
		if _, e := config.BootstrapHost(b.ServerURL); e != nil {
			err = e
			break
		}
		pem, _ := os.ReadFile(paths.OrgCACertPath())
		s.uiSettingsMu.Lock()
		seq := s.beginUpdate(strings.TrimSpace(b.ServerURL), true)
		res, uerr := checkAndUpdateFn(r.Context(), config.UpdateOptions{
			ServerURL:     b.ServerURL,
			OrgCAPEM:      pem,
			UpstreamProxy: b.UpstreamProxy,
			CheckOnly:     !in.Apply,
		})
		s.finishUpdate(seq, res, uerr)
		s.uiSettingsMu.Unlock()
		if uerr != nil {
			status, code, msg := classifyUpdateError(uerr)
			writeLocalAPIError(w, status, code, msg)
			return
		}
		if res != nil && res.Updated && !s.cfg.Isolated {
			_ = cliinstall.SyncIfInstalled(paths, res.TargetBinary)
		}
		restarting := in.Apply && in.Restart && res != nil && res.Updated && !s.cfg.Isolated
		relaunchToken := ""
		if restarting && paths.Home != "" && strings.TrimSpace(r.Host) != "" {
			if tok, terr := wire.RandomHex(32); terr == nil {
				if werr := writeUIRelaunchTicket(paths, tok, r.Host, ticketTTL); werr == nil {
					relaunchToken = tok
				}
			}
		}
		out = map[string]any{
			"current_version":  res.CurrentVersion,
			"expires_at":       time.Now().UTC().Add(updateAutoCheckTTL).Format(time.RFC3339),
			"latest_version":   res.LatestVersion,
			"update_available": res.UpdateAvailable,
			"updated":          res.Updated,
			"asset_name":       res.AssetName,
			"sha256":           res.SHA256,
			"target_binary":    res.TargetBinary,
			"backup_path":      res.BackupPath,
			"updated_binaries": res.UpdatedBinaries,
			"skipped_binaries": res.SkippedBinaries,
			"restart_required": res.RestartRequired,
			"restarting":       restarting,
			"previous_pid":     os.Getpid(),
		}
		if relaunchToken != "" {
			out.(map[string]any)["relaunch_token"] = relaunchToken
		}
		if restarting {
			spec := s.buildRelaunchSpec(res.TargetBinary)
			useLegacyHook := reflect.ValueOf(relaunchDaemonAfterUpdateFn).Pointer() != reflect.ValueOf(relaunchDaemonAfterUpdate).Pointer()
			legacyFn := relaunchDaemonAfterUpdateFn
			specFn := relaunchDaemonAfterUpdateSpecFn
			s.setPostCloseHook(func() {
				var rerr error
				if useLegacyHook {
					rerr = legacyFn(spec.TargetBin, spec.HomeDir)
				} else {
					rerr = specFn(spec)
				}
				// If hot-restart relaunch fails, immediately roll back any preserved
				// Windows Skydive HKCU\Environment lease so the host is never left poisoned.
				if rerr != nil && !s.cfg.Isolated && os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" && paths.Home != "" {
					_, _ = s.reconcileSkydiveEnvForShutdown(s.Addrs())
					launcher.ClearManagedSkydiveState(paths.DaemonDir())
				}
			})
			go func() {
				time.Sleep(postUpdateRestartDelay)
				_ = s.Close()
			}()
		}
	case "mcp/preview", "mcp/apply":
		var in struct {
			Action    string   `json:"action"`
			Name      string   `json:"name"`
			Transport string   `json:"transport"`
			URL       string   `json:"url"`
			Command   string   `json:"command"`
			Args      []string `json:"args"`
			Revision  string   `json:"revision"`
		}
		if !readUIJSON(w, r, &in) {
			return
		}
		home, e := s.uiCodexHome()
		if e != nil {
			err = e
			break
		}
		spec := config.MCPServerSpec{
			Name:      in.Name,
			Transport: in.Transport,
			URL:       in.URL,
			Command:   in.Command,
			Args:      in.Args,
		}
		if route == "mcp/preview" {
			out, err = config.PreviewMCPServerMutation(home, in.Action, spec)
		} else {
			var backup string
			backup, err = config.ApplyMCPServerMutation(home, paths.CodexAuthBackupDir(), in.Action, spec, in.Revision)
			out = map[string]string{"backup": backup}
		}
		if err != nil {
			switch {
			case errors.Is(err, config.ErrInvalidMCPServer):
				writeLocalAPIError(w, 400, "invalid_mcp", "MCP 服务配置无效：请核对名称（字母/数字/_/-）、HTTPS 或本机回环地址，以及命令与参数，切勿填写密钥或令牌。")
			case errors.Is(err, config.ErrMCPServerExists):
				writeLocalAPIError(w, 409, "mcp_exists", "已存在同名 MCP 服务，请更换名称或先移除原有条目。")
			case errors.Is(err, config.ErrMCPServerNotFound):
				writeLocalAPIError(w, 404, "mcp_not_found", "未找到指定的 MCP 服务，请先重新读取配置。")
			default:
				writeLocalAPIError(w, 409, "config_changed", "配置已变化或无法安全修改，请重新预览并检查文件权限。")
			}
			return
		}
	case "autostart":
		var in struct {
			Enabled *bool `json:"enabled"`
		}
		if !readUIJSON(w, r, &in) {
			return
		}
		if in.Enabled == nil {
			writeLocalAPIError(w, 400, "invalid_autostart", "请提供开机自启目标状态。")
			return
		}
		if runtime.GOOS != "windows" {
			writeLocalAPIError(w, 400, "unsupported_platform", "仅 Windows 支持开机自动启动托盘设置。")
			return
		}
		exe, e := os.Executable()
		if e != nil {
			writeLocalAPIError(w, 500, "executable_unavailable", "无法定位当前客户端程序路径。")
			return
		}
		if e := autostart.Set(exe, *in.Enabled); e != nil {
			switch {
			case errors.Is(e, autostart.ErrUnsupported):
				writeLocalAPIError(w, 400, "unsupported_platform", "当前环境不支持开机自启注册表写入。")
			case errors.Is(e, autostart.ErrTrayBinaryMissing):
				writeLocalAPIError(w, 400, "tray_binary_missing", "未在客户端同目录找到 relay-tray.exe，请下载完整客户端压缩包后重试。")
			default:
				writeLocalAPIError(w, 500, "autostart_failed", "更新开机自启设置失败，请检查当前用户权限。")
			}
			return
		}
		out = map[string]any{"ok": true, "enabled": *in.Enabled}
	case "auto-finalize":
		st := s.startAutoSetupFinalize(b)
		writeLocalJSON(w, http.StatusAccepted, map[string]any{
			"ok":         true,
			"auto_setup": st,
		})
		return
	case "install-service":
		e := launchElevatedServiceInstallFn(paths)
		var ee *uiElevateError
		if errors.As(e, &ee) && ee.code == "helper_binary_missing" && runtime.GOOS == "windows" {
			if repairErr := s.recoverNetworkHelper(r.Context(), true); repairErr != nil {
				writeHelperProblem(w, repairErr)
				return
			}
			e = launchElevatedServiceInstallFn(paths)
		}
		if e != nil {
			if errors.As(e, &ee) {
				writeLocalAPIError(w, ee.status, ee.code, ee.message)
				return
			}
			writeLocalAPIError(w, 500, "elevation_failed", "未能发起管理员授权窗口。")
			return
		}
		out = map[string]any{
			"ok":      true,
			"message": "已发起管理员权限安装，请在弹出的授权窗口中确认。",
		}
	case "capture/enable":
		if s.isShuttingDown() {
			writeLocalAPIError(w, http.StatusServiceUnavailable, "daemon_shutting_down", "本地服务正在安全停止，请稍后再试。")
			return
		}
		if !s.cfg.Isolated {
			if e := s.enableCapture(r.Context()); e != nil {
				writeHelperProblem(w, e)
				return
			}
			// Prepare managed ChatGPT subscription auth (~/.codex/auth.json & config.toml)
			// under a "capture" lease so users opening ChatGPT / Codex Desktop directly from
			// Start Menu or Taskbar while transparent capture is active never fall back to
			// an old API-key login.
			if codexHome := s.resolveFallbackCodexHome(); codexHome != "" && b != nil && paths.Home != "" {
				_, _ = launcher.PrepareManagedCodexAuthWithLease(codexHome, paths.CodexAuthBackupDir(), b, "capture", "transparent", os.Getpid())
				_ = launcher.PromoteCachedCodexModelContextWindows(codexHome)
			}
		}
	case "capture/disable":
		if !s.cfg.Isolated {
			c := s.helperMutateClient()
			nrptActive, _, _ := daemonCheckOSDNSCaptureFn()
			if status, e := c.Status(r.Context()); e == nil {
				if status.Enabled || nrptActive {
					err = c.Disable(r.Context())
					stillActive, _, _ := daemonCheckOSDNSCaptureFn()
					if err != nil || stillActive {
						s.tryDirectOSDNSCleanup()
						stillActive, _, _ = daemonCheckOSDNSCaptureFn()
						if stillActive {
							if err == nil {
								err = errors.New("OS DNS/NRPT rules remain active after disable")
							}
						} else {
							err = nil
						}
					}
				}
			} else if nrptActive {
				s.tryDirectOSDNSCleanup()
				if stillActive, _, _ := daemonCheckOSDNSCaptureFn(); stillActive {
					err = errors.New("OS DNS/NRPT rules remain active after cleanup")
				}
			} else {
				err = e
			}
			if err == nil && s.resolveFallbackCodexHome() != "" && paths.Home != "" {
				_, _, _ = launcher.ReleaseAuthLeasesByOwner(paths.CodexAuthBackupDir(), "capture")
			}
		}
	case "shutdown":
		if !s.cfg.Isolated {
			s.stopLeaseWatchdog()
			summary := s.cleanupHostOnStop(context.WithoutCancel(r.Context()))
			resp := map[string]any{
				"ok":                   true,
				"closed_desktop_count": summary.ClosedDesktops,
				"auth_restored":        summary.AuthRestored,
				"capture_disabled":     summary.CaptureDisabled,
				"env_restored":         summary.EnvRestored,
			}
			if summary.Warning != "" {
				resp["warning"] = summary.Warning
			}
			out = resp
		}
		go func() {
			time.Sleep(50 * time.Millisecond)
			_ = s.Close()
		}()
	default:
		w.WriteHeader(404)
		return
	}
	if err != nil {
		writeLocalAPIError(w, 500, "operation_failed", "本机操作未完成，请检查配置、权限及服务状态。")
		return
	}
	writeLocalJSON(w, 200, out)
}

func (s *Server) launchUIClient(ctx context.Context, b *config.Binding, apps config.SubAppConfig, target, workDir string, restart bool) (string, error) {
	if s.isShuttingDown() {
		return "daemon_shutting_down", errors.New("本地服务正在安全停止，请稍后再试。")
	}
	paths := s.cfg.Paths
	addrs := s.Addrs()
	bLaunch := *b
	if addrs.APIAddr != "" {
		bLaunch.DaemonAPIAddr = addrs.APIAddr
	}
	if addrs.ProxyAddr != "" {
		bLaunch.DaemonProxyAddr = addrs.ProxyAddr
	}
	if addrs.ClaudeProxyAddr != "" {
		bLaunch.ClaudeProxyAddr = addrs.ClaudeProxyAddr
	}
	if addrs.ClaudeDesktopProxyAddr != "" {
		bLaunch.ClaudeDesktopProxyAddr = addrs.ClaudeDesktopProxyAddr
	}
	if addrs.LocalHTTPSAddr != "" {
		bLaunch.LocalHTTPSAddr = addrs.LocalHTTPSAddr
	}
	if addrs.TransparentAddr != "" {
		bLaunch.TransparentAddr = addrs.TransparentAddr
	}
	if runtime.GOOS == "windows" && apps.Mode != "native" && (target == "desktop" || target == "chatgpt" || target == "codex") {
		instances, samePort, scanErr := scanDesktopConflicts(bLaunch.DaemonProxyAddr)
		if scanErr != nil {
			return "desktop_scan_failed", errors.New("未能完整检查现有窗口，请重新检测后再启动。")
		}
		for _, inst := range instances {
			if inst.Managed {
				return "desktop_other_proxy", errors.New("现有 ChatGPT / Codex 窗口仍连接其他代理端口，请保存工作并退出后再试。")
			}
		}
		if samePort && !launcher.HasActiveDesktopAuthLease(paths.CodexAuthBackupDir()) {
			return "desktop_reopen_required", errors.New("运行中的 ChatGPT 未能确认本地登录状态。请保存工作并完全退出旧窗口，再从这里启动。")
		}
	}
	pems := [][]byte{}
	if s.localCA != nil && len(s.localCA.CertPEM) > 0 {
		pems = append(pems, s.localCA.CertPEM)
	}
	if orgPEM, rerr := os.ReadFile(paths.OrgCACertPath()); rerr == nil && len(orgPEM) > 0 {
		pems = append(pems, orgPEM)
	}
	bundles, berr := catrust.WriteCABundles(paths.CADir(), pems...)
	if berr != nil {
		return "ca_bundle_failed", errors.New("无法准备本地证书包，请先执行一次修复。")
	}
	exe, _ := os.Executable()
	exe = stripOldBackupSuffix(exe)
	activateSkydiveLease := runtime.GOOS == "windows" && apps.Mode != "native" &&
		(target == "skydive" || ((target == "desktop" || target == "chatgpt" || target == "codex") && apps.ShouldUnlockWindowsSkydive()))
	if activateSkydiveLease {
		s.activateDesktopSkydiveEnvLease(target == "skydive")
		if s.isShuttingDown() {
			_, _ = s.reconcileSkydiveEnvForShutdown(addrs)
			return "daemon_shutting_down", errors.New("本地服务正在安全停止，请稍后再试。")
		}
	}
	lerr := uiLaunchManagedSubAppFn(ctx, launcher.ManagedSubAppOptions{
		Paths:            paths,
		Binding:          &bLaunch,
		Config:           apps,
		Bundles:          bundles,
		Target:           target,
		ClientBin:        exe,
		WorkDir:          workDir,
		RestartUnmanaged: restart,
		EnsureNetHelper:  s.enableCapture,
	})
	if lerr != nil && activateSkydiveLease {
		s.clearSkydiveLeaseGraceAndReconcile()
	}
	return "", lerr
}
