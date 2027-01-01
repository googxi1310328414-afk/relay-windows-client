package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"chatgpt-relay/internal/client/autostart"
	"chatgpt-relay/internal/client/catrust"
	"chatgpt-relay/internal/client/cliinstall"
	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/client/doctor"
	"chatgpt-relay/internal/client/urihandler"
	"chatgpt-relay/internal/pki"
)

// AutoSetupStep tracks one stage of the one-click post-enrollment setup pipeline.
type AutoSetupStep struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"` // "pending", "running", "ok", "fallback", "skipped", "failed"
	Detail string `json:"detail,omitempty"`
}

// AutoSetupState represents the real-time progress of the automatic local host configuration.
type AutoSetupState struct {
	Status      string          `json:"status"` // "idle", "running", "done", "partial", "failed"
	StartedAt   string          `json:"started_at,omitempty"`
	CompletedAt string          `json:"completed_at,omitempty"`
	Summary     string          `json:"summary,omitempty"`
	Steps       []AutoSetupStep `json:"steps,omitempty"`
}

var (
	runElevatedPowerShellWaitFn func(ctx context.Context, workDir, encodedCommand string) error
	autoSetupOpenBrowserFn      = openLocalSystemBrowser
	autoSetupExecutableFn       = os.Executable
	autoSetupURIStatusFn        = urihandler.Status
	autoSetupURIConfigureFn     = urihandler.Configure
	autoSetupAutostartEnabledFn = autostart.Enabled
	autoSetupAutostartSetFn     = autostart.Set
	autoSetupCheckTrustFn       = catrust.CheckTrustStatus
	autoSetupInstallUserCAFn    = installUserScopeCAs
	autoSetupElevatedReadyFn    = isWindowsAutoSetupElevatedReady
	autoSetupRunElevatedFn      = launchElevatedAutoSetup
	autoSetupDoctorRunFn        = doctor.Run
)

func cloneAutoSetupState(st AutoSetupState) AutoSetupState {
	if st.Status == "" {
		st.Status = "idle"
	}
	if len(st.Steps) > 0 {
		cp := make([]AutoSetupStep, len(st.Steps))
		copy(cp, st.Steps)
		st.Steps = cp
	}
	return st
}

// buildElevatedAutoInstallScript builds the non-blocking Windows elevated setup script
// used by the one-click auto-finalize pipeline. Unlike the manual diagnostic script,
// it closes automatically once all required steps pass instead of blocking on Read-Host.
func buildElevatedAutoInstallScript(relayHome, clientBin, helperBin string) (string, error) {
	for _, p := range []string{relayHome, clientBin, helperBin} {
		if strings.TrimSpace(p) == "" || !filepath.IsAbs(p) || hasPathControlChar(p) {
			return "", errors.New("invalid path for elevated auto setup")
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
			"Write-Host ''; if ($allOk) { Write-Host '系统根证书与网络助手初始化已完成，窗口即将自动关闭…' -ForegroundColor Green; Start-Sleep -Milliseconds 1200; exit 0 } "+
			"else { Write-Host '部分核心步骤未完成，详情已回传至本地控制中心。' -ForegroundColor Yellow; Start-Sleep -Milliseconds 2500; exit 1 }",
		esc(relayHome), esc(resultPath), esc(clientBin), esc(helperBin), esc(helperBin), esc(helperBin), esc(clientBin),
	)
	return script, nil
}

func isBrowserLaunchSuppressed() bool {
	return config.IsBrowserLaunchSuppressed()
}

func validateLocalApprovalBrowserURL(targetURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" ||
		u.Path != "/portal/authorize" || u.RawPath != "" || u.EscapedPath() != "/portal/authorize" {
		return "", errors.New("refused to open unverified approval URL")
	}
	host, err := config.BootstrapHost("https://" + u.Host)
	if err != nil {
		return "", errors.New("refused to open unverified approval URL")
	}
	if config.IsLoopbackOrUnspecifiedHost(host) && !config.AllowLoopbackBrowserLaunch() {
		return "", errors.New("refused to auto-open loopback approval URL in system browser")
	}
	return u.String(), nil
}

// openLocalSystemBrowser opens only a verified HTTPS portal approval URL in the OS browser.
func openLocalSystemBrowser(targetURL string) error {
	cleanURL, err := validateLocalApprovalBrowserURL(targetURL)
	if err != nil {
		return err
	}
	if isBrowserLaunchSuppressed() {
		return nil
	}
	return openVerifiedURLInOSBrowser(cleanURL)
}

func installUserScopeCAs(paths config.Paths) error {
	localCA, err := pki.LoadOrGenerateCA(paths.CADir(), "ChatGPT Relay Local Device CA", "ChatGPT Relay Local")
	if err != nil {
		return err
	}
	pems := [][]byte{localCA.CertPEM}
	localSt := autoSetupCheckTrustFn(paths.LocalCACertPath())
	if !localSt.UserTrusted && !localSt.MachineTrusted {
		if err := catrust.InstallCert(paths.LocalCACertPath(), false); err != nil {
			return err
		}
	}
	if orgPEM, rerr := os.ReadFile(paths.OrgCACertPath()); rerr == nil && len(orgPEM) > 0 {
		pems = append(pems, orgPEM)
		orgSt := autoSetupCheckTrustFn(paths.OrgCACertPath())
		if !orgSt.UserTrusted && !orgSt.MachineTrusted {
			if err := catrust.InstallCert(paths.OrgCACertPath(), false); err != nil {
				return err
			}
		}
	}
	_, err = catrust.WriteCABundles(paths.CADir(), pems...)
	return err
}

func (s *Server) currentAutoSetupState() AutoSetupState {
	s.ui.mu.Lock()
	defer s.ui.mu.Unlock()
	return cloneAutoSetupState(s.ui.autoSetup)
}

func (s *Server) updateAutoSetupStep(seq uint64, id, status, detail string) {
	s.ui.mu.Lock()
	defer s.ui.mu.Unlock()
	if s.ui.autoSetupSeq != seq {
		return
	}
	for i := range s.ui.autoSetup.Steps {
		if s.ui.autoSetup.Steps[i].ID == id {
			s.ui.autoSetup.Steps[i].Status = status
			s.ui.autoSetup.Steps[i].Detail = detail
			break
		}
	}
}

func (s *Server) finishAutoSetupState(seq uint64, status, summary string) {
	s.ui.mu.Lock()
	defer s.ui.mu.Unlock()
	if s.ui.autoSetupSeq != seq {
		return
	}
	s.ui.autoSetup.Status = status
	s.ui.autoSetup.Summary = summary
	s.ui.autoSetup.CompletedAt = time.Now().UTC().Format(time.RFC3339)
	s.ui.autoSetupCancel = nil
}

func buildInitialAutoSetupSteps(goos string) []AutoSetupStep {
	steps := []AutoSetupStep{
		{ID: "ca_bundles", Name: "准备本地 CA 证书包", Status: "pending"},
	}
	if goos == "windows" {
		steps = append(steps, AutoSetupStep{ID: "uri_handler", Name: "注册门户快捷唤起协议", Status: "pending"})
	}
	steps = append(steps, AutoSetupStep{ID: "cli_shortcut", Name: "安装全局 rcodex / rclaude 命令", Status: "pending"})
	if goos == "windows" {
		steps = append(steps, AutoSetupStep{ID: "autostart", Name: "开启开机自启托盘", Status: "pending"})
		steps = append(steps, AutoSetupStep{ID: "system_trust", Name: "系统根证书与网络助手授权", Status: "pending"})
	} else if goos == "darwin" {
		steps = append(steps, AutoSetupStep{ID: "system_trust", Name: "配置本机钥匙串根证书信任", Status: "pending"})
	} else {
		steps = append(steps, AutoSetupStep{ID: "system_trust", Name: "配置本机证书信任", Status: "pending"})
	}
	steps = append(steps, AutoSetupStep{ID: "doctor", Name: "执行环境自检与自动修复", Status: "pending"})
	return steps
}

// startAutoSetupFinalize launches the single-flight post-enrollment host configuration pipeline.
// It is strictly a no-op in isolated mode and never probes Claude upstream accounts.
func (s *Server) startAutoSetupFinalize(b *config.Binding) AutoSetupState {
	if s.cfg.Isolated || b == nil {
		return AutoSetupState{Status: "idle"}
	}
	u := &s.ui
	u.mu.Lock()
	if u.autoSetup.Status == "running" {
		snap := cloneAutoSetupState(u.autoSetup)
		u.mu.Unlock()
		return snap
	}
	u.autoSetupSeq++
	seq := u.autoSetupSeq
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	u.autoSetupCancel = cancel
	u.autoSetup = AutoSetupState{
		Status:    "running",
		StartedAt: time.Now().UTC().Format(time.RFC3339),
		Summary:   "正在自动完成本机初始化配置，仅在需要系统权限时请求你确认授权…",
		Steps:     buildInitialAutoSetupSteps(runtime.GOOS),
	}
	snap := cloneAutoSetupState(u.autoSetup)
	u.mu.Unlock()

	go func() {
		defer cancel()
		go func() {
			select {
			case <-s.Done():
				cancel()
			case <-ctx.Done():
			}
		}()
		s.runAutoSetupFinalize(ctx, seq)
	}()
	return snap
}

func (s *Server) runAutoSetupFinalize(ctx context.Context, seq uint64) {
	paths := s.cfg.Paths
	testRegistryIsolated := os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1"
	exe, exeErr := autoSetupExecutableFn()
	if exeErr == nil {
		exe = stripOldBackupSuffix(exe)
		if abs, err := filepath.Abs(exe); err == nil {
			exe = abs
		}
	}

	// Step 1: Ensure Local Device CA + Org Root CA PEM bundles exist.
	s.updateAutoSetupStep(seq, "ca_bundles", "running", "正在生成 NODE_EXTRA_CA_CERTS 与 SSL_CERT_FILE 证书包…")
	{
		var pems [][]byte
		if s.localCA != nil && len(s.localCA.CertPEM) > 0 {
			pems = append(pems, s.localCA.CertPEM)
		} else if localCA, lerr := pki.LoadOrGenerateCA(paths.CADir(), "ChatGPT Relay Local Device CA", "ChatGPT Relay Local"); lerr == nil {
			pems = append(pems, localCA.CertPEM)
		}
		if orgPEM, rerr := os.ReadFile(paths.OrgCACertPath()); rerr == nil && len(orgPEM) > 0 {
			pems = append(pems, orgPEM)
		}
		if len(pems) == 0 {
			s.updateAutoSetupStep(seq, "ca_bundles", "failed", "未能读取本机 CA 证书，请尝试重新修复。")
		} else if _, berr := catrust.WriteCABundles(paths.CADir(), pems...); berr != nil {
			s.updateAutoSetupStep(seq, "ca_bundles", "failed", "写入 CA 证书包失败，请检查用户目录权限。")
		} else {
			s.updateAutoSetupStep(seq, "ca_bundles", "ok", "已生成本地合并证书包（支持 Node / Python / Rust / CLI）。")
		}
	}
	if ctx.Err() != nil {
		s.finishAutoSetupState(seq, "failed", "自动初始化已中断。")
		return
	}

	// Step 2 (Windows): Register chatgpt-relay:// URI handler unless conflicted or disabled.
	if runtime.GOOS == "windows" {
		s.updateAutoSetupStep(seq, "uri_handler", "running", "正在检查并注册 chatgpt-relay:// 快捷唤起协议…")
		if testRegistryIsolated {
			s.updateAutoSetupStep(seq, "uri_handler", "skipped", "测试隔离环境已跳过协议注册表写入。")
		} else if exeErr != nil || exe == "" {
			s.updateAutoSetupStep(seq, "uri_handler", "skipped", "未定位到客户端路径，跳过协议注册。")
		} else if installed, stErr := autoSetupURIStatusFn(exe); stErr == nil && installed {
			s.updateAutoSetupStep(seq, "uri_handler", "ok", "门户快捷唤起协议已注册。")
		} else if errors.Is(stErr, urihandler.ErrConflict) && !urihandler.IsStale(exe) {
			s.updateAutoSetupStep(seq, "uri_handler", "skipped", "协议已被其他安装目录占用，保留原设置。")
		} else if cerr := autoSetupURIConfigureFn(paths, exe, "install"); cerr != nil {
			s.updateAutoSetupStep(seq, "uri_handler", "fallback", "协议注册未完成，不影响直接使用，可在维护页补充。")
		} else {
			s.updateAutoSetupStep(seq, "uri_handler", "ok", "已注册 chatgpt-relay:// 门户快捷唤起协议。")
		}
	}
	if ctx.Err() != nil {
		s.finishAutoSetupState(seq, "failed", "自动初始化已中断。")
		return
	}

	// Step 3: Install global rcodex / rclaude CLI shortcuts into ~/.chatgpt-relay/bin and PATH.
	s.updateAutoSetupStep(seq, "cli_shortcut", "running", "正在配置全局 rcodex 与 rclaude 命令…")
	if exeErr != nil || exe == "" {
		s.updateAutoSetupStep(seq, "cli_shortcut", "skipped", "未定位到客户端路径，跳过全局命令安装。")
	} else if st, cerr := uiCLIInstallFn(paths, exe, cliinstall.InstallOptions{}); cerr != nil {
		s.updateAutoSetupStep(seq, "cli_shortcut", "fallback", "全局命令自动安装未完成，可在「子应用 → Codex CLI」一键重试。")
	} else if st.PathConfigured || testRegistryIsolated {
		s.updateAutoSetupStep(seq, "cli_shortcut", "ok", "已安装全局 rcodex / rclaude 命令并加入 PATH。")
	} else {
		s.updateAutoSetupStep(seq, "cli_shortcut", "ok", "已安装 rcodex / rclaude 到 "+st.BinDir+"。")
	}
	if ctx.Err() != nil {
		s.finishAutoSetupState(seq, "failed", "自动初始化已中断。")
		return
	}

	// Step 4 (Windows): Enable current-user login autostart for sibling relay-tray.exe.
	if runtime.GOOS == "windows" {
		s.updateAutoSetupStep(seq, "autostart", "running", "正在配置 Windows 托盘开机自动启动…")
		if testRegistryIsolated {
			s.updateAutoSetupStep(seq, "autostart", "skipped", "测试隔离环境已跳过开机自启注册表写入。")
		} else if exeErr != nil || exe == "" {
			s.updateAutoSetupStep(seq, "autostart", "skipped", "未定位到客户端路径，跳过开机自启设置。")
		} else if enabled, aerr := autoSetupAutostartEnabledFn(exe); aerr == nil && enabled {
			s.updateAutoSetupStep(seq, "autostart", "ok", "开机自动启动托盘已开启。")
		} else if serr := autoSetupAutostartSetFn(exe, true); serr != nil {
			if errors.Is(serr, autostart.ErrTrayBinaryMissing) {
				s.updateAutoSetupStep(seq, "autostart", "skipped", "同目录未找到 relay-tray.exe，跳过托盘自启设置。")
			} else {
				s.updateAutoSetupStep(seq, "autostart", "fallback", "开机自启未开启，可在维护页随时切换。")
			}
		} else {
			s.updateAutoSetupStep(seq, "autostart", "ok", "已开启当前用户登录自动启动托盘。")
		}
	}
	if ctx.Err() != nil {
		s.finishAutoSetupState(seq, "failed", "自动初始化已中断。")
		return
	}

	// Step 5: System CA trust & Windows net-helper service (single OS privilege prompt when needed).
	s.runAutoSetupSystemTrust(ctx, seq, paths, testRegistryIsolated)
	if ctx.Err() != nil {
		s.finishAutoSetupState(seq, "failed", "自动初始化已中断。")
		return
	}

	// Step 6: Run doctor --fix and refresh passive/cached quota & model catalog.
	s.updateAutoSetupStep(seq, "doctor", "running", "正在执行环境体检、自动修复并同步额度…")
	gwClient, _ := s.currentGateway()
	docCtx, docCancel := context.WithTimeout(ctx, 12*time.Second)
	report, docErr := autoSetupDoctorRunFn(docCtx, doctor.Options{
		Paths:          paths,
		HTTPClient:     gwClient,
		UpstreamProxy:  s.cfg.UpstreamProxy,
		Fix:            !testRegistryIsolated,
		SkipHostChecks: testRegistryIsolated,
		Timeout:        3 * time.Second,
	})
	docCancel()
	if docErr != nil || report == nil {
		s.updateAutoSetupStep(seq, "doctor", "fallback", "环境体检暂不可用，可稍后在「网络自检」页查看。")
	} else if report.Summary.Fail > 0 {
		s.updateAutoSetupStep(seq, "doctor", "fallback",
			fmt.Sprintf("自检完成：%d 通过，%d 提示，%d 待处理（可在「网络自检」查看处理建议）。",
				report.Summary.Pass, report.Summary.Warn, report.Summary.Fail))
	} else {
		s.updateAutoSetupStep(seq, "doctor", "ok",
			fmt.Sprintf("自检通过：%d 项通过，%d 项提示。", report.Summary.Pass, report.Summary.Warn))
	}

	// Passive/cached quota sync only (never triggers live upstream Claude probes).
	qCtx, qCancel := context.WithTimeout(ctx, 3*time.Second)
	_, _ = s.uiSyncQuota(qCtx)
	qCancel()

	// Summarize final state.
	s.ui.mu.Lock()
	var failedCount, fallbackCount int
	for _, st := range s.ui.autoSetup.Steps {
		switch st.Status {
		case "failed":
			failedCount++
		case "fallback":
			fallbackCount++
		}
	}
	s.ui.mu.Unlock()

	switch {
	case failedCount > 0:
		s.finishAutoSetupState(seq, "partial", "初始化已完成大部分步骤，仍有少量待处理项，请查看下方提示或点击重试。")
	case fallbackCount > 0:
		s.finishAutoSetupState(seq, "partial", "核心初始化已完成，应用已可直接启动；可选系统权限项已自动降级，需要时可一键补充。")
	default:
		s.finishAutoSetupState(seq, "done", "一键初始化已全部完成，现在即可直接启动桌面端、Web 端或命令行工具！")
	}
}

func (s *Server) runAutoSetupSystemTrust(ctx context.Context, seq uint64, paths config.Paths, testRegistryIsolated bool) {
	if runtime.GOOS == "windows" {
		if testRegistryIsolated || os.Getenv("CHATGPT_RELAY_NO_UAC") == "1" {
			s.updateAutoSetupStep(seq, "system_trust", "skipped", "测试隔离模式已跳过系统级证书与服务授权。")
			return
		}
		if autoSetupElevatedReadyFn(paths) {
			s.updateAutoSetupStep(seq, "system_trust", "ok", "系统根证书与网络助手服务已就绪，无需重复授权。")
			return
		}
		s.updateAutoSetupStep(seq, "system_trust", "running", "请在弹出的 Windows 管理员授权窗口点击「是」，完成后将自动继续…")
		elevStarted := time.Now().UTC().Add(-2 * time.Second)
		err := autoSetupRunElevatedFn(ctx, paths)
		if ctx.Err() != nil {
			return
		}
		var ee *uiElevateError
		if errors.As(err, &ee) && ee.code == "helper_binary_missing" {
			if repairErr := s.recoverNetworkHelper(ctx, true); repairErr == nil {
				if ctx.Err() != nil {
					return
				}
				err = autoSetupRunElevatedFn(ctx, paths)
			}
		}
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			if res := readInstallServiceResult(paths); res != nil {
				if completedAt, perr := time.Parse(time.RFC3339Nano, res.CompletedAt); perr == nil && !completedAt.Before(elevStarted) && !res.OK {
					err = errors.New("部分管理员初始化步骤未通过")
				}
			}
		}
		if err == nil {
			s.updateAutoSetupStep(seq, "system_trust", "ok", "已完成系统根证书、MSIX 回环豁免与网络助手服务配置。")
			return
		}
		// Graceful fallback: install into CurrentUser\Root so proxy mode, Web, and CLIs work immediately.
		caSt := autoSetupCheckTrustFn(paths.LocalCACertPath())
		orgReady := true
		if orgPath := paths.OrgCACertPath(); orgPath != "" {
			if _, statErr := os.Stat(orgPath); statErr == nil {
				orgSt := autoSetupCheckTrustFn(orgPath)
				orgReady = orgSt.UserTrusted || orgSt.MachineTrusted
			}
		}
		userReady := (caSt.UserTrusted || caSt.MachineTrusted) && orgReady
		if !userReady {
			s.updateAutoSetupStep(seq, "system_trust", "running", "已跳过管理员授权，正在配置当前用户级根证书信任（如弹出系统证书确认框请点击「是」）…")
			if uerr := autoSetupInstallUserCAFn(paths); uerr == nil {
				userReady = true
			}
		}
		if userReady {
			if errors.Is(err, errUACCancelled) {
				s.updateAutoSetupStep(seq, "system_trust", "fallback", "已跳过管理员授权，并自动完成当前用户级根证书信任（代理模式、Web、Codex / Claude CLI 均可直接使用；如需微软商店版透明捕获可稍后补充授权）。")
			} else {
				s.updateAutoSetupStep(seq, "system_trust", "fallback", "管理员服务安装未完全成功，已回退为当前用户级根证书信任；详情见下方结果，可稍后重试。")
			}
			return
		}
		if errors.Is(err, errUACCancelled) {
			s.updateAutoSetupStep(seq, "system_trust", "failed", "已取消管理员授权且用户级证书信任未完成，请点击「一键补齐本机配置」重试。")
		} else {
			s.updateAutoSetupStep(seq, "system_trust", "failed", "系统根证书与网络助手安装失败，请查看下方详情或点击重试。")
		}
		return
	}

	// macOS / Linux
	if testRegistryIsolated {
		s.updateAutoSetupStep(seq, "system_trust", "skipped", "测试隔离模式已跳过系统证书库配置。")
		return
	}
	caSt := autoSetupCheckTrustFn(paths.LocalCACertPath())
	orgOK := true
	if orgPath := paths.OrgCACertPath(); orgPath != "" {
		if _, err := os.Stat(orgPath); err == nil {
			orgSt := autoSetupCheckTrustFn(orgPath)
			orgOK = orgSt.UserTrusted || orgSt.MachineTrusted
		}
	}
	if (caSt.UserTrusted || caSt.MachineTrusted) && orgOK {
		s.updateAutoSetupStep(seq, "system_trust", "ok", "本机已信任 Relay 本地与组织根证书。")
		return
	}
	if runtime.GOOS == "darwin" {
		s.updateAutoSetupStep(seq, "system_trust", "running", "请在弹出的 macOS 钥匙串授权窗口确认信任 Relay 证书…")
	} else {
		s.updateAutoSetupStep(seq, "system_trust", "running", "正在配置当前用户 NSS 证书库信任…")
	}
	if err := autoSetupInstallUserCAFn(paths); err != nil {
		if runtime.GOOS == "darwin" {
			s.updateAutoSetupStep(seq, "system_trust", "fallback", "钥匙串授权未完成；命令行工具已通过证书包可用，浏览器/桌面端可稍后重试或运行 relay-client cert install。")
		} else {
			s.updateAutoSetupStep(seq, "system_trust", "fallback", "未写入用户 NSS 证书库（可能未安装 certutil）；CLI 与受管应用已通过合并证书包可用。")
		}
		return
	}
	s.updateAutoSetupStep(seq, "system_trust", "ok", "已配置本机根证书信任。")
}
