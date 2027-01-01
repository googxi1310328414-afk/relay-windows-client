package doctor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"chatgpt-relay/internal/client/catrust"
	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/client/launcher"
	"chatgpt-relay/internal/client/localnet"
	"chatgpt-relay/internal/nethelper"
	"chatgpt-relay/internal/pki"
	"chatgpt-relay/internal/protocol/wire"
)

var (
	doctorQueryWinServiceFn          = nethelper.QueryWindowsServiceStatus
	doctorStartWinServiceFn          = nethelper.StartWindowsService
	doctorCheckOSDNSCaptureFn        = nethelper.CheckOSDNSCaptureStatus
	doctorDisableOSDNSCaptureFn      = nethelper.DisableOSDNSCapture
	doctorInspectDesktopInstancesFn  = launcher.ScanDesktopInstances
	doctorTerminateUnmanagedDeskFn   = launcher.TerminateUnmanagedDesktopInstances
	doctorTerminateManagedDeskFn     = launcher.TerminateManagedDesktopInstances
	doctorTerminateTransparentDeskFn = launcher.TerminateTransparentDesktopInstances
	doctorHasPendingCodexAuthFn      = launcher.HasPendingManagedCodexAuth
	doctorRestoreCodexAuthFn         = launcher.RestoreManagedCodexAuthWithFallback
	doctorHasPendingSkydiveEnvFn     = launcher.HasPendingSkydiveEnvBackup
	doctorHasOrphanedSkydiveEnvFn    = launcher.HasOrphanedSkydiveEnv
	doctorReconcileSkydiveEnvFn      = launcher.ReconcileSkydiveEnvBackup
	doctorReconcileOrphanedSkydiveFn = launcher.ReconcileOrphanedSkydiveEnv
	doctorFindUnmanagedSkydivePIDsFn = launcher.FindUnmanagedSkydivePIDs
	doctorDiscoverWinAliasFn         = launcher.DiscoverWindowsDesktopAlias
	doctorProbeTCPBindFn             = probeLocalTCPBind
	doctorProbeUDPBindFn             = probeLocalUDPBind
	doctorCheckTrustStatusFn         = catrust.CheckTrustStatus
	doctorInstallCertFn              = catrust.InstallCert
	doctorWriteCABundlesFn           = catrust.WriteCABundles
)

func probeLocalTCPBind(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	_ = ln.Close()
	return nil
}

func probeLocalUDPBind(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	_ = pc.Close()
	return nil
}

func isWinExcludedPortErr(err error) bool {
	if err == nil {
		return false
	}
	// Match WSAEACCES without depending on the language of the host.
	if runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10013)) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "access permissions") ||
		strings.Contains(low, "wsaeacces") ||
		strings.Contains(low, "10013") ||
		strings.Contains(low, "forbidden by its access permissions")
}

// Status represents the severity outcome of an individual diagnostic check.
type Status string

const (
	StatusOK   Status = "ok"
	StatusWarn Status = "warn"
	StatusFail Status = "fail"
	StatusSkip Status = "skip"
)

// CheckResult holds the structured output and optional auto-fix status of one diagnostic check.
type CheckResult struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Status      Status         `json:"status"`
	Detail      string         `json:"detail"`
	Fixable     bool           `json:"fixable,omitempty"`
	Fixed       bool           `json:"fixed,omitempty"`
	FixAction   string         `json:"fix_action,omitempty"`
	FixError    string         `json:"fix_error,omitempty"`
	Remediation string         `json:"remediation,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

// Summary aggregates check counts across a diagnostic Report.
type Summary struct {
	Pass  int `json:"pass"`
	Warn  int `json:"warn"`
	Fail  int `json:"fail"`
	Skip  int `json:"skip"`
	Fixed int `json:"fixed"`
}

// Report is the full structured output of doctor.Run.
type Report struct {
	Timestamp time.Time     `json:"timestamp"`
	OS        string        `json:"os"`
	Arch      string        `json:"arch"`
	Version   string        `json:"version"`
	OK        bool          `json:"ok"`
	Summary   Summary       `json:"summary"`
	Checks    []CheckResult `json:"checks"`
}

// Options configures doctor.Run.
type Options struct {
	Paths         config.Paths
	NetHelperAddr string // Defaults to config.DefaultNetHelperAddr
	NetHelperPipe string // Defaults to nethelper.ControlPipeName on Windows
	UpstreamProxy string // Optional override; falls back to Binding.UpstreamProxy & env
	Fix           bool   // Attempt structured auto-fix actions on fixable checks
	Timeout       time.Duration
	// Optional overrides for deterministic unit testing:
	HTTPClient         *http.Client
	Now                func() time.Time
	OAuthCallbackPorts []int // Defaults to [1455, 1457]
	SkipHostChecks     bool  // Skips host OS registry/service probes when unit testing pure checks
}

// Run executes the full employee endpoint diagnostic suite (and structured --fix actions when requested).
func Run(ctx context.Context, opts Options) (*Report, error) {
	if opts.Paths.Home == "" {
		p, err := config.DefaultPaths()
		if err != nil {
			return nil, fmt.Errorf("doctor: resolve default paths: %w", err)
		}
		opts.Paths = p
	}
	if opts.NetHelperAddr == "" {
		opts.NetHelperAddr = config.DefaultNetHelperAddr
	}
	if opts.NetHelperPipe == "" && runtime.GOOS == "windows" {
		opts.NetHelperPipe = nethelper.ControlPipeName
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 8 * time.Second
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if len(opts.OAuthCallbackPorts) == 0 {
		opts.OAuthCallbackPorts = []int{1455, 1457}
	}

	binding, bindErr := opts.Paths.LoadBinding()
	helperClient := nethelper.NewControlClient(opts.NetHelperPipe, opts.NetHelperAddr, opts.Paths.NetHelperTokenPath())
	helperClient.Timeout = opts.Timeout
	if opts.Fix && helperClient.Timeout < 15*time.Second {
		// Mutating Windows NRPT / CA / CheckNetIsolation operations via helper IPC can take >5s.
		helperClient.Timeout = 15 * time.Second
	}

	report := &Report{
		Timestamp: opts.Now(),
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		Version:   wire.Version,
	}

	add := func(res CheckResult) {
		report.Checks = append(report.Checks, res)
		switch res.Status {
		case StatusOK:
			report.Summary.Pass++
		case StatusWarn:
			report.Summary.Warn++
		case StatusFail:
			report.Summary.Fail++
		case StatusSkip:
			report.Summary.Skip++
		}
		if res.Fixed {
			report.Summary.Fixed++
		}
	}

	if !opts.SkipHostChecks {
		add(checkCATrust(ctx, opts, helperClient))
		add(checkFirefoxEnterpriseRoots(opts.Fix))
		add(checkSecureDNSDoH(opts.Fix))
	}
	daemonRes := checkDaemonPorts(ctx, binding)
	daemonRunning, _ := daemonRes.Metadata["api_healthy"].(bool)
	add(daemonRes)
	if !opts.SkipHostChecks {
		add(checkNetHelperAndNRPT(ctx, opts, helperClient, daemonRunning))
		add(checkMSIXLoopback(ctx, opts, helperClient))
		add(checkCodexProtocolRegistration())
		add(checkSystemProxyAndVPN(opts.Paths, daemonRunning, binding))
		add(checkDesktopSingleInstance(opts.Fix, daemonRunning, opts.Paths.CodexAuthBackupDir()))
		add(checkCodexAuthState(opts, daemonRunning))
		add(checkSkydiveEnvState(opts, daemonRunning, binding))
		add(checkWebSessionBridge(opts.Paths, binding))
		add(checkClaudeClients(opts.Paths, binding))
	}
	add(checkOAuthCallbackPorts(opts.OAuthCallbackPorts))
	add(checkLocalnetProxy(ctx, opts, binding))
	add(checkCentralServerHealth(ctx, opts, binding, bindErr))

	report.OK = report.Summary.Fail == 0
	return report, nil
}

// FormatReport renders a clean human-readable diagnostic report for CLI and tray output.
func FormatReport(r *Report) string {
	if r == nil {
		return ""
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "ChatGPT Relay Doctor v%s (%s/%s)\n", r.Version, r.OS, r.Arch)
	fmt.Fprintf(&sb, "Summary: %d passed, %d warnings, %d failed, %d skipped", r.Summary.Pass, r.Summary.Warn, r.Summary.Fail, r.Summary.Skip)
	if r.Summary.Fixed > 0 {
		fmt.Fprintf(&sb, ", %d fixed", r.Summary.Fixed)
	}
	sb.WriteString("\n\n")
	for _, c := range r.Checks {
		tag := "[OK]  "
		switch c.Status {
		case StatusWarn:
			tag = "[WARN]"
		case StatusFail:
			tag = "[FAIL]"
		case StatusSkip:
			tag = "[SKIP]"
		}
		fmt.Fprintf(&sb, "%s %-30s %s\n", tag, c.Name, c.Detail)
		if c.Fixed && c.FixAction != "" {
			fmt.Fprintf(&sb, "       Fixed: %s\n", c.FixAction)
		}
		if c.FixError != "" {
			fmt.Fprintf(&sb, "       Fix error: %s\n", c.FixError)
		}
		if c.Remediation != "" && c.Status != StatusOK && c.Status != StatusSkip {
			fmt.Fprintf(&sb, "       Hint: %s\n", c.Remediation)
		}
	}
	return sb.String()
}

func checkCATrust(ctx context.Context, opts Options, helperClient *nethelper.ControlClient) CheckResult {
	res := CheckResult{
		ID:      "ca_trust",
		Name:    "OS CA Trust (User & Machine)",
		Fixable: true,
	}

	localPath := opts.Paths.LocalCACertPath()
	localCA, err := pki.LoadOrGenerateCA(opts.Paths.CADir(), "ChatGPT Relay Local Device CA", "ChatGPT Relay Local")
	if err != nil {
		res.Status = StatusFail
		res.Detail = fmt.Sprintf("unable to load/generate Local Device CA: %v", err)
		res.Remediation = "Run `relay-client cert install` after fixing permissions on " + opts.Paths.CADir()
		return res
	}

	localSt := doctorCheckTrustStatusFn(localPath)
	orgPath := opts.Paths.OrgCACertPath()
	orgSt := doctorCheckTrustStatusFn(orgPath)

	needMachineFix := runtime.GOOS == "windows" && (!localSt.MachineTrusted || (orgSt.Exists && !orgSt.MachineTrusted))
	// Only require user-scope install when a certificate is NOT already trusted at machine scope.
	// On Windows, LocalMachine\Root is inherited by all users/browsers/MSIX silently; calling
	// `certutil -user -addstore Root` when LocalMachine\Root is already trusted triggers redundant
	// interactive Windows Security Warning modal dialogs (and on macOS triggers redundant Keychain prompts).
	needUserFix := (!localSt.UserTrusted && !localSt.MachineTrusted) ||
		(orgSt.Exists && !orgSt.UserTrusted && !orgSt.MachineTrusted)

	if opts.Fix && (needUserFix || needMachineFix) {
		var actions []string
		var errs []string
		pems := [][]byte{localCA.CertPEM}
		if orgPEM, rerr := os.ReadFile(orgPath); rerr == nil && len(orgPEM) > 0 {
			pems = append(pems, orgPEM)
		}
		if needMachineFix {
			installMachine := func(label, certPath string, pemBytes []byte) bool {
				if err := doctorInstallCertFn(certPath, true); err == nil {
					actions = append(actions, "installed "+label+" to LocalMachine\\Root")
					return true
				}
				if helperClient != nil && len(pemBytes) > 0 {
					if herr := helperClient.InstallMachineCA(ctx, pemBytes); herr == nil {
						actions = append(actions, "installed "+label+" to LocalMachine\\Root via relay-net-helper")
						return true
					}
				}
				errs = append(errs, "LocalMachine\\Root "+label+" requires Administrator or running relay-net-helper service")
				return false
			}
			if !localSt.MachineTrusted {
				if installMachine("Local CA", localPath, localCA.CertPEM) {
					localSt.MachineTrusted = true
				}
			}
			if orgSt.Exists && !orgSt.MachineTrusted {
				if orgPEM, rerr := os.ReadFile(orgPath); rerr == nil {
					if installMachine("Org CA", orgPath, orgPEM) {
						orgSt.MachineTrusted = true
					}
				}
			}
		}
		// Only fall back to CurrentUser\Root (or macOS login keychain / Linux NSS) for certificates
		// that remain untrusted at machine scope.
		if !localSt.UserTrusted && !localSt.MachineTrusted {
			if ierr := doctorInstallCertFn(localPath, false); ierr != nil {
				errs = append(errs, "user Local CA: "+ierr.Error())
			} else {
				actions = append(actions, "installed Local CA to CurrentUser\\Root")
			}
		}
		if orgSt.Exists && !orgSt.UserTrusted && !orgSt.MachineTrusted {
			if ierr := doctorInstallCertFn(orgPath, false); ierr != nil {
				errs = append(errs, "user Org CA: "+ierr.Error())
			} else {
				actions = append(actions, "installed Org CA to CurrentUser\\Root")
			}
		}
		if _, berr := doctorWriteCABundlesFn(opts.Paths.CADir(), pems...); berr != nil {
			errs = append(errs, "rebuild CA bundles: "+berr.Error())
		} else {
			actions = append(actions, "rebuilt ca-extra.pem & ca-bundle.pem")
		}
		if len(actions) > 0 {
			res.Fixed = true
			res.FixAction = strings.Join(actions, "; ")
		}
		if len(errs) > 0 {
			res.FixError = strings.Join(errs, "; ")
		}
		// Re-check after fix
		localSt = doctorCheckTrustStatusFn(localPath)
		orgSt = doctorCheckTrustStatusFn(orgPath)
	}

	res.Metadata = map[string]any{
		"local_ca": localSt,
		"org_ca":   orgSt,
	}

	if runtime.GOOS == "windows" {
		switch {
		case localSt.MachineTrusted && (!orgSt.Exists || orgSt.MachineTrusted):
			res.Status = StatusOK
			if localSt.UserTrusted && (!orgSt.Exists || orgSt.UserTrusted) {
				res.Detail = "Local CA trusted in both LocalMachine\\Root and CurrentUser\\Root"
			} else {
				res.Detail = "Local CA trusted in LocalMachine\\Root"
			}
		case localSt.MachineTrusted || localSt.UserTrusted:
			res.Status = StatusWarn
			if !localSt.MachineTrusted {
				res.Detail = "Local CA trusted in CurrentUser\\Root only; LocalMachine\\Root missing (needed for MSIX OpenAI.Codex / CodexSandboxService)"
				res.Remediation = "Run `relay-client cert install --machine` as Administrator or run `relay-client doctor --fix` with relay-net-helper service active"
			} else {
				res.Detail = "Local CA trusted in LocalMachine\\Root (Org CA missing from LocalMachine\\Root)"
				res.Remediation = "Run `relay-client cert install --machine` as Administrator"
			}
		default:
			res.Status = StatusFail
			res.Detail = "Local Device CA is NOT trusted in Windows Root store"
			res.Remediation = "Run `relay-client cert install --machine` (Administrator) or `relay-client cert install`"
		}
		return res
	}

	if localSt.UserTrusted || localSt.MachineTrusted {
		res.Status = StatusOK
		res.Detail = "Local Device CA trusted in OS root store"
	} else {
		res.Status = StatusFail
		res.Detail = "Local Device CA is NOT trusted in OS root store"
		res.Remediation = "Run `relay-client cert install`"
	}
	return res
}

func checkFirefoxEnterpriseRoots(fix bool) CheckResult {
	res := CheckResult{
		ID:      "firefox_enterprise_roots",
		Name:    "Firefox Enterprise Roots",
		Fixable: true,
	}
	st := catrust.CheckFirefoxEnterpriseRoots()
	if !st.Installed {
		res.Status = StatusSkip
		res.Fixable = false
		res.Detail = "Mozilla Firefox not detected"
		return res
	}
	if !st.ImportEnterpriseRoots && fix {
		if err := catrust.EnableFirefoxEnterpriseRoots(); err != nil {
			res.FixError = err.Error()
		} else {
			res.Fixed = true
			res.FixAction = "enabled Firefox ImportEnterpriseRoots policy"
			st = catrust.CheckFirefoxEnterpriseRoots()
		}
	}
	res.Metadata = map[string]any{"firefox": st}
	if st.ImportEnterpriseRoots {
		res.Status = StatusOK
		res.Detail = fmt.Sprintf("ImportEnterpriseRoots enabled (%s: %s)", st.Source, st.PolicyPath)
	} else {
		res.Status = StatusWarn
		res.Detail = "Firefox installed without ImportEnterpriseRoots policy (external browser OAuth in Firefox may hit TLS warning)"
		res.Remediation = "Run `relay-client doctor --fix` as Administrator to enable HKLM\\SOFTWARE\\Policies\\Mozilla\\Firefox\\Certificates\\ImportEnterpriseRoots=1"
	}
	return res
}

func checkDaemonPorts(ctx context.Context, b *config.Binding) CheckResult {
	apiAddr := config.DefaultAPIAddr
	proxyAddr := config.DefaultProxyAddr
	claudeProxyAddr := ""
	httpsAddr := config.DefaultLocalHTTPSAddr
	transpAddr := config.DefaultTransparentAddr
	if b != nil {
		b.FillDefaults()
		apiAddr = b.DaemonAPIAddr
		proxyAddr = b.DaemonProxyAddr
		claudeProxyAddr = strings.TrimSpace(b.ClaudeProxyAddr)
		httpsAddr = b.LocalHTTPSAddr
		transpAddr = b.TransparentAddr
	}

	res := CheckResult{
		ID:   "daemon_ports",
		Name: "Local Daemon Ports",
	}

	// Probe /healthz on API port first
	apiHealthy := false
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+apiAddr+"/healthz", nil)
	if resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req); err == nil {
		apiHealthy = resp.StatusCode == http.StatusOK
		if apiHealthy {
			var doc struct {
				ClaudeProxyAddr string `json:"claude_proxy_addr"`
			}
			if raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 4096)); rerr == nil && json.Unmarshal(raw, &doc) == nil {
				if cp := strings.TrimSpace(doc.ClaudeProxyAddr); cp != "" {
					claudeProxyAddr = cp
				}
			}
		}
		_ = resp.Body.Close()
	}

	ports := []struct {
		label string
		addr  string
	}{
		{"api", apiAddr},
		{"proxy", proxyAddr},
		{"local_https", httpsAddr},
		{"transparent", transpAddr},
	}
	if claudeProxyAddr != "" && claudeProxyAddr != proxyAddr {
		ports = append(ports, struct {
			label string
			addr  string
		}{"claude_proxy", claudeProxyAddr})
	}

	listening := make(map[string]bool, len(ports))
	bindErrors := make(map[string]string)
	var upList, downList, conflictList, blockedList, excludedList []string
	for _, p := range ports {
		conn, err := net.DialTimeout("tcp", p.addr, 500*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			listening[p.label] = true
			upList = append(upList, p.label+"="+p.addr)
		} else {
			listening[p.label] = false
			downList = append(downList, p.label+"="+p.addr)
			if !apiHealthy {
				if berr := doctorProbeTCPBindFn(p.addr); berr != nil {
					bindErrors[p.label] = berr.Error()
					blockedList = append(blockedList, p.label+"="+p.addr)
					if isWinExcludedPortErr(berr) {
						excludedList = append(excludedList, p.label+"="+p.addr)
					}
				}
			}
		}
	}

	res.Metadata = map[string]any{
		"api_healthy": apiHealthy,
		"listening":   listening,
	}
	if len(bindErrors) > 0 {
		res.Metadata["bind_errors"] = bindErrors
	}
	if len(excludedList) > 0 {
		res.Metadata["excluded_ports"] = excludedList
	}

	if apiHealthy && len(downList) == 0 {
		res.Status = StatusOK
		res.Detail = fmt.Sprintf("all %d daemon listeners active (%s)", len(ports), strings.Join(upList, ", "))
		return res
	}
	if apiHealthy && len(downList) > 0 {
		res.Status = StatusFail
		res.Detail = fmt.Sprintf("daemon API healthy but missing listeners: %s", strings.Join(downList, ", "))
		res.Remediation = "Restart local daemon with `relay-client stop` then relaunch"
		return res
	}
	if len(upList) > 0 {
		conflictList = upList
		res.Status = StatusFail
		res.Detail = fmt.Sprintf("daemon is not running, but daemon port(s) are occupied by another process: %s", strings.Join(conflictList, ", "))
		res.Remediation = "Stop the conflicting process or change daemon listen addresses"
		return res
	}
	if len(excludedList) > 0 {
		res.Status = StatusFail
		res.Detail = fmt.Sprintf("daemon is stopped and port(s) are blocked by Windows excluded port range (WSAEACCES): %s", strings.Join(excludedList, ", "))
		res.Remediation = "Check `netsh interface ipv4 show excludedportrange protocol=tcp`, or configure non-excluded ports (daemon_api_addr / daemon_proxy_addr / local_https_addr / transparent_addr) in binding.json"
		return res
	}
	if len(blockedList) > 0 {
		res.Status = StatusFail
		res.Detail = fmt.Sprintf("daemon is stopped and port(s) failed bind test: %s", strings.Join(blockedList, ", "))
		res.Remediation = "Check local firewall/port reservations or configure alternate ports in binding.json"
		return res
	}
	res.Status = StatusWarn
	res.Detail = "local daemon is stopped (all 4 ports are free and ready)"
	res.Remediation = "Start daemon with `relay-client daemon` or launch via `relay-client desktop` / `relay-client codex`"
	return res
}

func isTransparentModeWanted(paths config.Paths) bool {
	subCfg, err := (config.SubAppStore{Paths: paths}).Load()
	if err != nil {
		return false
	}
	// Only treat transparent OS DNS/NRPT capture as explicitly wanted when the user
	// explicitly configured mode="transparent". In default "auto" mode, doctor --fix
	// must NEVER silently enable system-wide NRPT (e.g. on Desktop-less Web/CLI hosts);
	// transparent mode is activated on demand only when launching a Desktop app that needs it.
	return strings.EqualFold(strings.TrimSpace(subCfg.Mode), "transparent")
}

func cleanupOrphanedOSDNS(ctx context.Context, opts Options, helperClient *nethelper.ControlClient, ipcErr error) error {
	if ipcErr == nil && helperClient != nil {
		if err := helperClient.Disable(ctx); err == nil {
			if stillActive, _, _ := doctorCheckOSDNSCaptureFn(); !stillActive {
				return nil
			}
		}
	}
	var firstErr error
	dirs := []string{opts.Paths.NetHelperDir()}
	if svcDir := nethelper.DefaultServiceStateDir(); svcDir != "" && svcDir != opts.Paths.NetHelperDir() {
		dirs = append(dirs, svcDir)
	}
	for _, d := range dirs {
		if err := doctorDisableOSDNSCaptureFn(filepath.Join(d, "nrpt-journal.json")); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if stillActive, _, _ := doctorCheckOSDNSCaptureFn(); stillActive {
		if firstErr != nil {
			return firstErr
		}
		return fmt.Errorf("OS DNS/NRPT capture rules remain active after cleanup")
	}
	return nil
}

// Use only numeric loopback endpoints reported by the helper. In particular,
// a wildcard UDP listener in Windows need not prevent a loopback bind.
func checkStandbyListeners(st *nethelper.HelperStatus, res *CheckResult) {
	dns, tls := st.DNSListen, st.TLSListen
	if dns == "" {
		dns = "127.0.0.1:53"
	}
	if tls == "" {
		tls = nethelper.DefaultTLSListener
	}
	for _, addr := range []string{dns, tls} {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil || !ap.Addr().IsLoopback() || ap.Port() == 0 {
			res.Status = StatusWarn
			res.Detail += " 网络助手未报告有效的本机监听地址。"
			res.Remediation = "请检查网络助手的 DNS 和 TLS 监听配置。"
			return
		}
	}
	issue := func(key, address string, err error) {
		reason := "无法绑定"
		if nethelper.IsAddressInUse(err) {
			reason = "已被占用"
		} else if isWinExcludedPortErr(err) {
			reason = "被系统拒绝绑定"
		}
		res.Metadata[key] = reason
		res.Detail += " " + address + " " + reason + "。"
	}
	if err := doctorProbeUDPBindFn(dns); err != nil {
		// A standby UDP conflict is advisory while transparent mode is off.
		issue("dns_53_bind_error", "UDP "+dns, err)
	}
	if err := doctorProbeTCPBindFn(dns); err != nil {
		issue("dns_tcp_bind_error", "TCP "+dns, err)
		res.Status = StatusWarn
	}
	if res.Metadata["dns_53_bind_error"] != nil || res.Metadata["dns_tcp_bind_error"] != nil {
		res.Remediation = "请检查本机 DNS 端口占用情况，再启用透明捕获。"
	}
	err := doctorProbeTCPBindFn(tls)
	if err == nil {
		return
	}
	issue("tls_bind_error", "TCP "+tls, err)
	if tls == nethelper.DefaultTLSListener && nethelper.IsAddressInUse(err) {
		if !st.TLSLoopbackFallback {
			res.Status = StatusWarn
			res.Remediation += "请升级并重启网络助手服务，以支持备用回环地址。"
			return
		}
		altErr := doctorProbeTCPBindFn(nethelper.AlternateTLSListener)
		if altErr == nil {
			res.Detail += " 备用地址 " + nethelper.AlternateTLSListener + " 可用。"
			return
		}
		issue("tls_alternate_bind_error", "TCP "+nethelper.AlternateTLSListener, altErr)
	}
	res.Status = StatusWarn
	res.Remediation += "请检查本机 HTTPS 监听冲突或端口保留设置，暂时可使用代理模式。"
}

func checkNetHelperAndNRPT(ctx context.Context, opts Options, helperClient *nethelper.ControlClient, daemonRunning bool) CheckResult {
	res := CheckResult{
		ID:      "nethelper_service_nrpt",
		Name:    "NetHelper Service & NRPT",
		Fixable: true,
	}

	transparentWanted := isTransparentModeWanted(opts.Paths)
	svcSt, _ := doctorQueryWinServiceFn()
	helperSt, ipcErr := helperClient.Status(ctx)
	nrptActive, nrptDomains, _ := doctorCheckOSDNSCaptureFn()

	if opts.Fix {
		var actions []string
		var errs []string

		if !daemonRunning {
			// When local daemon is stopped, NEVER enable OS DNS/NRPT capture; instead,
			// clean up any orphaned capture rules that would block official OpenAI login.
			if nrptActive || (ipcErr == nil && helperSt != nil && helperSt.Enabled) {
				if cerr := cleanupOrphanedOSDNS(ctx, opts, helperClient, ipcErr); cerr != nil {
					errs = append(errs, "disable orphaned capture: "+cerr.Error())
				} else {
					actions = append(actions, "disabled orphaned transparent DNS/NRPT capture while local daemon is stopped")
				}
				helperSt, ipcErr = helperClient.Status(ctx)
				nrptActive, nrptDomains, _ = doctorCheckOSDNSCaptureFn()
			}
		} else {
			if runtime.GOOS == "windows" && svcSt.Installed && !svcSt.Running {
				if err := doctorStartWinServiceFn(ctx); err != nil {
					errs = append(errs, "start service: "+err.Error())
				} else {
					actions = append(actions, "started Windows service "+nethelper.WindowsServiceName)
					svcSt, _ = doctorQueryWinServiceFn()
					helperSt, ipcErr = helperClient.Status(ctx)
					nrptActive, nrptDomains, _ = doctorCheckOSDNSCaptureFn()
				}
			}
			if transparentWanted {
				if ipcErr == nil && (helperSt == nil || !helperSt.Enabled) {
					// A successful control response alone does not confirm that
					// both the listeners and the system DNS rules are active.
					enableErr := helperClient.Enable(ctx)
					helperSt, ipcErr = helperClient.Status(ctx)
					var dnsErr error
					nrptActive, nrptDomains, dnsErr = doctorCheckOSDNSCaptureFn()
					switch {
					case enableErr != nil:
						var failure *nethelper.CaptureError
						if !errors.As(enableErr, &failure) {
							failure = &nethelper.CaptureError{Code: "capture_enable_failed"}
						}
						errs = append(errs, failure.Error())
					case ipcErr != nil || helperSt == nil || !helperSt.Enabled:
						errs = append(errs, "启用请求已返回，但网络助手未确认透明捕获已开启。")
					case dnsErr != nil || !nrptActive:
						errs = append(errs, "网络助手已启动，但未能确认系统 DNS 规则生效。")
					default:
						actions = append(actions, "已验证网络助手和系统 DNS 规则均已启用。")
					}
				}
			} else if nrptActive && (ipcErr != nil || helperSt == nil || !helperSt.Enabled) {
				// Clean up orphaned OS DNS/NRPT rules when transparent capture is not active.
				if cerr := cleanupOrphanedOSDNS(ctx, opts, helperClient, ipcErr); cerr != nil {
					errs = append(errs, "clean orphaned NRPT: "+cerr.Error())
				} else {
					actions = append(actions, "cleaned up orphaned OS DNS/NRPT capture rules")
					nrptActive, nrptDomains, _ = doctorCheckOSDNSCaptureFn()
				}
			}
		}

		if daemonRunning && transparentWanted && len(errs) == 0 &&
			(ipcErr != nil || helperSt == nil || !helperSt.Enabled || !nrptActive) {
			errs = append(errs, "网络助手未能确认透明捕获和系统 DNS 规则均已启用。")
		}
		if len(actions) > 0 {
			res.Fixed = len(errs) == 0
			res.FixAction = strings.Join(actions, "; ")
		}
		if len(errs) > 0 {
			res.FixError = strings.Join(errs, "; ")
		}
	}

	legacyAutoEnable := runtime.GOOS == "windows" && svcSt.Installed && strings.Contains(strings.ToLower(svcSt.BinaryPath), "--auto-enable=true")
	serviceBinaryMissing := runtime.GOOS == "windows" && svcSt.Installed && nethelper.IsServiceBinaryMissing(svcSt.BinaryPath)
	outdatedHelper := ipcErr == nil && helperSt != nil && !helperSt.WatchdogEnabled
	res.Metadata = map[string]any{
		"windows_service":         svcSt,
		"helper_status":           helperSt,
		"nrpt_active":             nrptActive,
		"nrpt_domains":            nrptDomains,
		"daemon_running":          daemonRunning,
		"transparent_wanted":      transparentWanted,
		"legacy_auto_enable":      legacyAutoEnable,
		"service_binary_missing":  serviceBinaryMissing,
		"helper_watchdog_enabled": helperSt != nil && helperSt.WatchdogEnabled,
		"outdated_helper":         outdatedHelper,
	}

	// Highest priority: orphaned capture rules while local daemon is stopped block official OpenAI login!
	if !daemonRunning && (nrptActive || (ipcErr == nil && helperSt != nil && helperSt.Enabled)) {
		res.Status = StatusFail
		res.Detail = fmt.Sprintf("本地服务已停止，但系统仍残留透明捕获 DNS/NRPT 规则（%d 个域名区），会阻断官方 OpenAI / ChatGPT 账号登录", len(nrptDomains))
		res.Remediation = "运行 `relay-client stop`、`relay-client doctor --fix` 或以管理员身份运行 `relay-net-helper cleanup` 清理残留规则"
		return res
	}
	if nrptActive && (ipcErr != nil || helperSt == nil || !helperSt.Enabled) {
		res.Status = StatusFail
		res.Detail = fmt.Sprintf("检测到 %d 条残留的 OS DNS/NRPT 规则，但网络助手未启用透明捕获，会阻断官方 OpenAI 账号登录", len(nrptDomains))
		res.Remediation = "运行 `relay-client stop` 或以管理员身份运行 `relay-net-helper cleanup` 清理残留规则"
		return res
	}

	if res.FixError != "" {
		res.Detail = "网络助手修复未完成。"
		if runtime.GOOS == "windows" && ipcErr == nil && helperSt != nil && !helperSt.Enabled {
			checkStandbyListeners(helperSt, &res)
		}
		res.Status = StatusFail
		if res.Remediation == "" {
			res.Remediation = "请核对网络助手服务和系统 DNS 规则后重新自检。"
		}
		return res
	}

	if ipcErr == nil && helperSt != nil {
		if legacyAutoEnable {
			res.Status = StatusWarn
			res.Detail = "检测到旧版网络助手服务仍配置了 --auto-enable=true，开机或停止本地服务后可能自动开启系统级 DNS 拦截并影响官方 OpenAI 登录"
			res.Remediation = "请点击「管理员一键安装」或以管理员身份运行 `relay-net-helper service install` 更新为安全待机模式"
			return res
		}
		if outdatedHelper {
			res.Status = StatusWarn
			res.Detail = "当前运行中的网络助手服务版本较旧（缺少守护进程离线自动回滚看门狗），停止或异常退出本地服务后可能残留系统 DNS 拦截"
			res.Remediation = "请点击「管理员一键安装」或以管理员身份运行 `relay-net-helper service install` 升级运行中的服务"
			return res
		}
		if serviceBinaryMissing {
			res.Status = StatusWarn
			res.Detail = fmt.Sprintf("检测到 ChatGPTRelayNetHelper 服务指向的旧路径已不存在（%s），移动客户端目录后重启将无法拉起服务", nethelper.ExtractServiceExecutablePath(svcSt.BinaryPath))
			res.Remediation = "请点击「管理员一键安装」或以管理员身份在当前目录重新运行 `relay-net-helper service install` 与 `relay-net-helper service start`"
			return res
		}
		if helperSt.Enabled && nrptActive {
			res.Status = StatusOK
			res.Detail = fmt.Sprintf("透明捕获已开启，系统 DNS 规则已生效（%d 个域名区）。", len(nrptDomains))
			if helperSt.TLSListen == nethelper.AlternateTLSListener {
				res.Detail += " 当前使用备用地址 " + nethelper.AlternateTLSListener + "。"
			}
			return res
		}
		if helperSt.Enabled {
			res.Status = StatusWarn
			res.Detail = "网络助手已启用，但未检测到系统 DNS 规则。"
			res.Remediation = "Re-enable nethelper with Administrator/root privileges or run `relay-client doctor --fix`"
			return res
		}
		res.Status = StatusOK
		res.Detail = "网络助手待机，透明捕获未开启。"
		if runtime.GOOS == "windows" {
			checkStandbyListeners(helperSt, &res)
		}
		if transparentWanted && daemonRunning {
			res.Status = StatusWarn
			if res.Remediation == "" {
				res.Remediation = "请在本地控制台启用透明捕获，或运行网络自检修复。"
			}
		}
		return res
	}

	if runtime.GOOS == "windows" {
		helperCtrlAddr := strings.TrimSpace(opts.NetHelperAddr)
		if helperCtrlAddr == "" {
			helperCtrlAddr = config.DefaultNetHelperAddr
		}
		var extraNotes []string
		if berr := doctorProbeTCPBindFn(helperCtrlAddr); berr != nil {
			res.Metadata["helper_control_bind_error"] = berr.Error()
			if isWinExcludedPortErr(berr) {
				extraNotes = append(extraNotes, fmt.Sprintf("control port %s blocked by Windows excluded port range (WSAEACCES)", helperCtrlAddr))
			} else {
				extraNotes = append(extraNotes, fmt.Sprintf("control port %s bind error: %v", helperCtrlAddr, berr))
			}
		}
		if derr := doctorProbeUDPBindFn("127.0.0.1:53"); derr != nil {
			res.Metadata["dns_53_bind_error"] = derr.Error()
			extraNotes = append(extraNotes, fmt.Sprintf("UDP 127.0.0.1:53 unavailable (check Windows ICS SharedAccess / local DNS): %v", derr))
		}
		if !svcSt.Installed {
			res.Status = StatusWarn
			res.Detail = "ChatGPTRelayNetHelper Windows Service is not installed and IPC is unreachable (required for MSIX transparent mode)"
			if len(extraNotes) > 0 {
				res.Detail += "; " + strings.Join(extraNotes, "; ")
			}
			res.Remediation = "Run `relay-net-helper service install` and `relay-net-helper service start` as Administrator"
			return res
		}
		if transparentWanted && daemonRunning {
			res.Status = StatusFail
		} else {
			res.Status = StatusWarn
		}
		if serviceBinaryMissing {
			extraNotes = append(extraNotes, fmt.Sprintf("service ImagePath points to missing executable %s (client folder moved?)", nethelper.ExtractServiceExecutablePath(svcSt.BinaryPath)))
		}
		res.Detail = fmt.Sprintf("ChatGPTRelayNetHelper service installed (state=%s) but IPC unreachable", svcSt.State)
		if len(extraNotes) > 0 {
			res.Detail += "; " + strings.Join(extraNotes, "; ")
		}
		if serviceBinaryMissing {
			res.Remediation = "Reinstall service from the current client folder as Administrator: `relay-net-helper service install` then `relay-net-helper service start`"
		} else {
			res.Remediation = "Run `relay-net-helper service start` as Administrator (if port 19825 is excluded, check `netsh interface ipv4 show excludedportrange protocol=tcp` and reinstall with `--control`)"
		}
		return res
	}

	res.Status = StatusWarn
	res.Detail = "relay-net-helper is not running (only required for transparent mode)"
	res.Remediation = "Run `sudo relay-net-helper run` for transparent capture"
	return res
}

func checkMSIXLoopback(ctx context.Context, opts Options, helperClient *nethelper.ControlClient) CheckResult {
	res := CheckResult{
		ID:      "msix_checknetisolation",
		Name:    "MSIX CheckNetIsolation",
		Fixable: runtime.GOOS == "windows",
	}
	if runtime.GOOS != "windows" {
		res.Status = StatusSkip
		res.Detail = "Windows MSIX AppContainer isolation check not applicable on " + runtime.GOOS
		return res
	}

	st, err := nethelper.GetLoopbackStatus()
	if err != nil {
		res.Status = StatusWarn
		res.Detail = fmt.Sprintf("could not query MSIX loopback status: %v", err)
		return res
	}
	if len(st.InstalledPFNs) == 0 {
		res.Status = StatusSkip
		res.Fixable = false
		res.Detail = "no OpenAI.Codex or OpenAI.ChatGPT-Desktop MSIX package detected"
		return res
	}

	if len(st.MissingPFNs) > 0 && opts.Fix {
		var fixed bool
		var fixErr error
		if helperClient != nil {
			if updated, herr := helperClient.EnableLoopback(ctx, st.MissingPFNs...); herr == nil && updated != nil {
				st = *updated
				fixed = true
				res.FixAction = "enabled CheckNetIsolation LoopbackExempt via relay-net-helper"
			} else {
				fixErr = herr
			}
		}
		if !fixed {
			if _, derr := nethelper.EnableLoopbackExemptions(st.MissingPFNs...); derr == nil {
				st, _ = nethelper.GetLoopbackStatus()
				fixed = true
				res.FixAction = "enabled CheckNetIsolation LoopbackExempt directly"
				fixErr = nil
			} else if fixErr == nil {
				fixErr = derr
			}
		}
		res.Fixed = fixed
		if fixErr != nil && !fixed {
			res.FixError = fixErr.Error()
		}
	}

	res.Metadata = map[string]any{"loopback": st}
	if len(st.MissingPFNs) == 0 {
		res.Status = StatusOK
		res.Detail = fmt.Sprintf("all %d OpenAI MSIX package(s) loopback-exempt (%s)", len(st.ExemptPFNs), strings.Join(st.ExemptPFNs, ", "))
		return res
	}
	res.Status = StatusFail
	res.Detail = fmt.Sprintf("missing CheckNetIsolation LoopbackExempt for: %s", strings.Join(st.MissingPFNs, ", "))
	res.Remediation = "Run `relay-net-helper loopback enable` or `relay-client doctor --fix` as Administrator"
	return res
}

func checkOAuthCallbackPorts(ports []int) CheckResult {
	res := CheckResult{
		ID:   "oauth_callback_ports",
		Name: "OAuth Callback Ports (1455/1457)",
	}
	var busy []string
	var free []string
	for _, port := range ports {
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			busy = append(busy, addr)
		} else {
			_ = ln.Close()
			free = append(free, addr)
		}
	}
	res.Metadata = map[string]any{"free": free, "busy": busy}
	if len(busy) == 0 {
		res.Status = StatusOK
		res.Detail = fmt.Sprintf("callback ports free (%s)", strings.Join(free, ", "))
		return res
	}
	res.Status = StatusWarn
	res.Detail = fmt.Sprintf("OAuth callback port(s) already in use: %s", strings.Join(busy, ", "))
	res.Remediation = "Close conflicting processes listening on 1455/1457 if local Codex/Desktop OAuth login callbacks fail"
	return res
}

func checkLocalnetProxy(ctx context.Context, opts Options, b *config.Binding) CheckResult {
	res := CheckResult{
		ID:   "localnet_upstream_proxy",
		Name: "Corporate Upstream Proxy",
	}
	rawProxy := strings.TrimSpace(opts.UpstreamProxy)
	if rawProxy == "" && b != nil {
		rawProxy = strings.TrimSpace(b.UpstreamProxy)
	}
	rawProxy = localnet.ResolveProxyURL(rawProxy)
	if rawProxy == "" {
		res.Status = StatusOK
		res.Detail = "direct egress (no corporate upstream proxy configured)"
		return res
	}
	dialer, err := localnet.NewDialer(rawProxy)
	if err != nil {
		res.Status = StatusFail
		res.Detail = fmt.Sprintf("invalid upstream proxy URL: %v", err)
		res.Remediation = "Fix upstream_proxy in binding.json or CHATGPT_RELAY_UPSTREAM_PROXY (http://, https://, socks5://, socks5h://)"
		return res
	}
	probeCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	if err := dialer.Probe(probeCtx); err != nil {
		res.Status = StatusFail
		res.Detail = fmt.Sprintf("upstream proxy %s unreachable: %v", dialer.ProxyURL(), err)
		res.Remediation = "Verify corporate proxy host/port/VPN connectivity"
		return res
	}
	res.Status = StatusOK
	res.Detail = fmt.Sprintf("upstream proxy %s reachable (loopback bypass enabled)", dialer.ProxyURL())
	res.Metadata = map[string]any{"proxy": dialer.ProxyURL()}
	return res
}

func checkCentralServerHealth(ctx context.Context, opts Options, b *config.Binding, bindErr error) CheckResult {
	res := CheckResult{
		ID:   "central_server_health",
		Name: "Central Server TLS / Clock / Binding",
	}
	if b == nil {
		res.Status = StatusWarn
		res.Detail = fmt.Sprintf("device is not enrolled (%v)", bindErr)
		res.Remediation = "Run `relay-client login --server https://<domain>` or `relay-client enroll`"
		return res
	}
	srv := strings.TrimRight(strings.TrimSpace(b.ServerURL), "/")
	if srv == "" && b.ServerDomain != "" {
		srv = "https://" + b.ServerDomain
	}
	if srv == "" {
		res.Status = StatusFail
		res.Detail = "binding.json missing server_url and server_domain"
		res.Remediation = "Re-enroll with `relay-client login --server https://<domain>`"
		return res
	}

	client := opts.HTTPClient
	if client == nil {
		var err error
		client, err = buildDoctorServerClient(opts, b)
		if err != nil {
			res.Status = StatusFail
			res.Detail = fmt.Sprintf("failed to initialize central server HTTP client: %v", err)
			return res
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	// 1. Check /healthz (verifies TLS chain + network + HTTP Date header)
	hReq, err := http.NewRequestWithContext(reqCtx, http.MethodGet, srv+"/healthz", nil)
	if err != nil {
		res.Status = StatusFail
		res.Detail = fmt.Sprintf("invalid server URL %q: %v", srv, err)
		return res
	}
	hResp, err := localnet.DoPublicGET(client, hReq)
	if err != nil {
		res.Status = StatusFail
		res.Detail = fmt.Sprintf("central server %s TLS/connect failed: %v", srv, err)
		res.Remediation = "Check network/upstream proxy, DNS, and Org CA trust (`relay-client cert install`)"
		return res
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(hResp.Body, 4096))
	_ = hResp.Body.Close()
	if hResp.StatusCode != http.StatusOK {
		res.Status = StatusFail
		res.Detail = fmt.Sprintf("central server /healthz returned HTTP %d", hResp.StatusCode)
		return res
	}

	// 2. Check /api/cli/bootstrap (verifies device SK, binding active, upstream account active, and server clock skew)
	bReq, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, srv+"/api/cli/bootstrap", nil)
	bReq.Header.Set(wire.HeaderSK, b.SK)
	bResp, err := client.Do(bReq)
	if err != nil {
		res.Status = StatusFail
		res.Detail = fmt.Sprintf("bootstrap check against %s failed: %v", srv, err)
		return res
	}
	raw, _ := io.ReadAll(io.LimitReader(bResp.Body, 1<<20))
	_ = bResp.Body.Close()
	if bResp.StatusCode == http.StatusUnauthorized || bResp.StatusCode == http.StatusForbidden {
		res.Status = StatusFail
		res.Detail = fmt.Sprintf("central server rejected device credentials (HTTP %d — revoked or disabled)", bResp.StatusCode)
		res.Remediation = "Run `relay-client logout` and re-login with `relay-client login`"
		return res
	}
	if bResp.StatusCode != http.StatusOK {
		res.Status = StatusFail
		res.Detail = fmt.Sprintf("central server /api/cli/bootstrap returned HTTP %d: %s", bResp.StatusCode, strings.TrimSpace(string(raw)))
		return res
	}

	var boot wire.BootstrapResponse
	if err := json.Unmarshal(raw, &boot); err != nil {
		res.Status = StatusFail
		res.Detail = fmt.Sprintf("invalid bootstrap JSON from %s: %v", srv, err)
		return res
	}

	// Evaluate clock skew (critical because Ed25519 envelope rejects > ±300s).
	var skew time.Duration
	var hasClock bool
	now := opts.Now()
	if strings.TrimSpace(boot.ServerTime) != "" {
		if st, perr := time.Parse(time.RFC3339, boot.ServerTime); perr == nil {
			skew = now.Sub(st)
			hasClock = true
		}
	}
	if !hasClock {
		if dateHdr := strings.TrimSpace(bResp.Header.Get("Date")); dateHdr != "" {
			if st, perr := http.ParseTime(dateHdr); perr == nil {
				skew = now.Sub(st)
				hasClock = true
			}
		}
	}
	absSkew := skew
	if absSkew < 0 {
		absSkew = -absSkew
	}

	res.Metadata = map[string]any{
		"server_url":                 srv,
		"binding_active":             boot.BindingActive,
		"account_active":             boot.AccountActive,
		"antigravity_binding_active": boot.AntigravityBindingActive,
		"antigravity_account_active": boot.AntigravityAccountActive,
		"claude_binding_active":      boot.ClaudeBindingActive,
		"claude_account_active":      boot.ClaudeAccountActive,
		"claude_plan_type":           boot.ClaudePlanType,
		"clock_skew_secs":            int(absSkew.Seconds()),
		"plan_type":                  boot.PlanType,
	}

	if hasClock && absSkew > wire.DefaultMaxClockSkew {
		res.Status = StatusFail
		res.Detail = fmt.Sprintf("device clock skew is %v (exceeds ±%v Ed25519 envelope limit)", absSkew.Round(time.Second), wire.DefaultMaxClockSkew)
		res.Remediation = "Synchronize your OS system clock (NTP / `w32tm /resync`)"
		return res
	}
	hasAnyActive := (boot.BindingActive && boot.AccountActive) ||
		(boot.AntigravityBindingActive && boot.AntigravityAccountActive) ||
		(boot.ClaudeBindingActive && boot.ClaudeAccountActive)
	if !hasAnyActive {
		res.Status = StatusFail
		res.Detail = fmt.Sprintf("server TLS OK, but device binding_active=%v account_active=%v", boot.BindingActive, boot.AccountActive)
		res.Remediation = "Contact your administrator to assign or re-enable an upstream account"
		return res
	}
	if hasClock && absSkew > 4*time.Minute {
		res.Status = StatusWarn
		res.Detail = fmt.Sprintf("server TLS & binding OK, but clock skew is %v (approaching ±5m limit)", absSkew.Round(time.Second))
		res.Remediation = "Synchronize your OS system clock (NTP)"
		return res
	}

	res.Status = StatusOK
	if hasClock {
		res.Detail = fmt.Sprintf("TLS verified, binding & upstream account active (plan=%s, clock skew=%v)", boot.PlanType, absSkew.Round(time.Second))
	} else {
		res.Detail = fmt.Sprintf("TLS verified, binding & upstream account active (plan=%s)", boot.PlanType)
	}
	return res
}

func buildDoctorServerClient(opts Options, b *config.Binding) (*http.Client, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if orgPEM, rerr := os.ReadFile(opts.Paths.OrgCACertPath()); rerr == nil && len(orgPEM) > 0 {
		pool.AppendCertsFromPEM(orgPEM)
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
	}
	if cert, cerr := tls.LoadX509KeyPair(opts.Paths.ClientCertPath(), opts.Paths.ClientKeyPath()); cerr == nil {
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	rawProxy := strings.TrimSpace(opts.UpstreamProxy)
	if rawProxy == "" && b != nil {
		rawProxy = strings.TrimSpace(b.UpstreamProxy)
	}
	dialer, err := localnet.NewDialer(localnet.ResolveProxyURL(rawProxy))
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Transport: dialer.HTTPTransport(tlsCfg),
		Timeout:   opts.Timeout,
	}, nil
}

// inspectBrowserLocalStateDoH parses Chrome/Edge `User Data/Local State` JSON and
// reports the configured dns_over_https.mode and whether it may bypass OS NRPT.
func inspectBrowserLocalStateDoH(raw []byte) (mode string, bypassRisk bool) {
	var doc struct {
		DNSOverHTTPS struct {
			Mode string `json:"mode"`
		} `json:"dns_over_https"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", false
	}
	mode = strings.ToLower(strings.TrimSpace(doc.DNSOverHTTPS.Mode))
	// In Chromium, "secure" ALWAYS bypasses OS DNS/NRPT; "automatic" may upgrade to DoH
	// when the OS DNS server matches a known DoH template (e.g. 1.1.1.1 / 8.8.8.8).
	switch mode {
	case "secure", "automatic":
		return mode, true
	default:
		return mode, false
	}
}

func sanitizeProxyEndpoint(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			return u.Scheme + "://" + u.Host
		}
	}
	// WinINET ProxyServer can be "127.0.0.1:7897" or "http=127.0.0.1:7897;https=127.0.0.1:7897"
	if at := strings.LastIndex(s, "@"); at >= 0 {
		s = s[at+1:]
	}
	return s
}

func isOwnRelayProxyEndpoint(rawVal, ownProxyAddr string) bool {
	ownHost, ownPort, err := net.SplitHostPort(strings.TrimSpace(ownProxyAddr))
	if err != nil || ownPort == "" {
		return false
	}
	s := strings.TrimSpace(rawVal)
	if s == "" {
		return false
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return false
	}
	h, p, err := net.SplitHostPort(u.Host)
	if err != nil || p != ownPort {
		return false
	}
	norm := func(host string) string {
		host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
		if host == "localhost" || host == "::1" {
			return "127.0.0.1"
		}
		return host
	}
	return norm(h) == norm(ownHost)
}

func filterOwnSkydiveLeaseFindings(findings []string, ownProxyAddr string) []string {
	if strings.TrimSpace(ownProxyAddr) == "" || len(findings) == 0 {
		return findings
	}
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		if strings.Contains(f, `HKCU\Environment\`) {
			if idx := strings.IndexByte(f, '='); idx >= 0 && isOwnRelayProxyEndpoint(f[idx+1:], ownProxyAddr) {
				continue
			}
		}
		out = append(out, f)
	}
	return out
}

// Keep hostnames, credentials and PAC URLs out of the diagnostic.
func darwinProxyTypes(output string) []string {
	var findings []string
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(value) != "1" {
			continue
		}
		switch strings.TrimSpace(key) {
		case "HTTPEnable":
			findings = append(findings, "macOS 系统 HTTP 代理")
		case "HTTPSEnable":
			findings = append(findings, "macOS 系统 HTTPS 代理")
		case "SOCKSEnable":
			findings = append(findings, "macOS 系统 SOCKS 代理")
		case "ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable":
			findings = append(findings, "macOS 自动代理")
		}
	}
	return findings
}

func checkSystemProxyAndVPN(paths config.Paths, daemonRunning bool, binding *config.Binding) CheckResult {
	res := CheckResult{
		ID:   "system_proxy_vpn",
		Name: "System Proxy / Clash & VPN TUN",
	}

	ownProxyAddr := config.DefaultProxyAddr
	if binding != nil && strings.TrimSpace(binding.DaemonProxyAddr) != "" {
		ownProxyAddr = binding.DaemonProxyAddr
	}
	leaseActive := daemonRunning && runtime.GOOS == "windows" && strings.TrimSpace(paths.Home) != "" && doctorHasPendingSkydiveEnvFn(paths.DaemonDir())

	var findings []string
	platformFindings := inspectSystemProxyPlatform()
	if leaseActive {
		platformFindings = filterOwnSkydiveLeaseFindings(platformFindings, ownProxyAddr)
	}
	findings = append(findings, platformFindings...)

	seenEnv := make(map[string]struct{})
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		val := strings.TrimSpace(os.Getenv(key))
		if val == "" {
			continue
		}
		if leaseActive && isOwnRelayProxyEndpoint(val, ownProxyAddr) {
			continue
		}
		canon := strings.ToUpper(key)
		if _, dup := seenEnv[canon]; dup {
			continue
		}
		seenEnv[canon] = struct{}{}
		findings = append(findings, fmt.Sprintf("环境变量 %s=%s", canon, sanitizeProxyEndpoint(val)))
	}

	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, aerr := iface.Addrs()
			if aerr != nil {
				continue
			}
			lowName := strings.ToLower(iface.Name)
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				ip4 := ip.To4()
				if ip4 == nil {
					continue
				}
				// 198.18.0.0/15 is the benchmark CIDR widely used by Clash Verge / Mihomo / Surge TUN fake-ip.
				if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
					findings = append(findings, fmt.Sprintf("检测到 VPN/Clash TUN fake-ip 网卡 %s (%s)", iface.Name, ip4.String()))
					break
				}
				if strings.Contains(lowName, "clash") || strings.Contains(lowName, "mihomo") || strings.Contains(lowName, "wintun") {
					findings = append(findings, fmt.Sprintf("检测到 VPN/TUN 网卡 %s (%s)", iface.Name, ip4.String()))
					break
				}
			}
		}
	}

	res.Metadata = map[string]any{"findings": findings}
	if len(findings) == 0 {
		res.Status = StatusOK
		res.Detail = "未检测到可能干扰透明代理的系统代理、环境变量代理或 Clash/VPN TUN 网段"
		return res
	}
	res.Status = StatusWarn
	res.Detail = "检测到第三方代理/VPN 并存：" + strings.Join(findings, "；")
	if runtime.GOOS == "darwin" {
		res.Remediation = "Skydive 和 Spot 可能通过系统代理绕过 Relay。使用 Clash Verge 时，在控制中心的「子应用 → 桌面端 → Skydive 与 Spot」复制分流配置。请勿修改全机 DNS。"
		return res
	}
	res.Remediation = "透明模式会被 Clash/系统代理绕过；请保持子应用为「自动/代理模式」并通过本控制中心或托盘启动 ChatGPT / Codex 桌面端、Windows Skydive 与 Web 端（会自动注入直连代理参数与上游覆盖地址，并在受管桌面端运行期间自动维护 Windows Skydive 代理租约且保留第三方代理直通，无需关闭 Clash）"
	return res
}

func checkDesktopSingleInstance(fix bool, daemonRunning bool, backupDir string) CheckResult {
	res := CheckResult{
		ID:      "desktop_single_instance",
		Name:    "Desktop Single-Instance Lock",
		Fixable: true,
	}

	scanFailed := func() CheckResult {
		res.Status = StatusWarn
		res.Fixable = false
		res.Detail = "未能完整扫描桌面实例，暂时无法确认单实例冲突。"
		res.Remediation = "请先手动确认 ChatGPT 与 Codex 窗口，再运行自检。"
		return res
	}
	instances, scanErr := doctorInspectDesktopInstancesFn()
	if scanErr != nil {
		return scanFailed()
	}
	for _, inst := range instances {
		if inst.Uninspectable {
			res.Status = StatusWarn
			res.Fixable = false
			res.Detail = fmt.Sprintf("无法核实桌面进程（PID %d）是否受管。", inst.PID)
			res.Remediation = "请保存工作并手动退出旧窗口，再重新检测。"
			return res
		}
	}
	var unmanaged []launcher.DesktopInstanceInfo
	var managed []launcher.DesktopInstanceInfo
	for _, inst := range instances {
		if inst.Managed {
			managed = append(managed, inst)
		} else {
			unmanaged = append(unmanaged, inst)
		}
	}

	if !daemonRunning {
		transparentLeased := backupDir != "" && launcher.HasActiveTransparentDesktopLease(backupDir)
		staleTransparent := transparentLeased && len(unmanaged) > 0
		if fix && (len(managed) > 0 || staleTransparent) {
			var totalKilled int
			var errs []string
			if len(managed) > 0 {
				if killed, err := doctorTerminateManagedDeskFn(); err != nil {
					errs = append(errs, err.Error())
				} else {
					totalKilled += killed
				}
			}
			if staleTransparent {
				if killed, err := doctorTerminateTransparentDeskFn(); err != nil {
					errs = append(errs, err.Error())
				} else {
					totalKilled += killed
				}
			}
			if len(errs) > 0 {
				res.FixError = strings.Join(errs, "; ")
			}
			if totalKilled > 0 {
				res.Fixed = true
				res.FixAction = fmt.Sprintf("已关闭 %d 个残留的受管 ChatGPT/Codex 桌面端进程以释放单实例锁", totalKilled)
			}
			instances, scanErr = doctorInspectDesktopInstancesFn()
			if scanErr != nil {
				return scanFailed()
			}
			managed = nil
			unmanaged = nil
			for _, inst := range instances {
				if inst.Managed {
					managed = append(managed, inst)
				} else {
					unmanaged = append(unmanaged, inst)
				}
			}
			staleTransparent = transparentLeased && len(unmanaged) > 0
		}
		if len(managed) > 0 || staleTransparent {
			stale := append([]launcher.DesktopInstanceInfo{}, managed...)
			if staleTransparent {
				stale = append(stale, unmanaged...)
			}
			pids := make([]string, 0, len(stale))
			for _, inst := range stale {
				pids = append(pids, strconv.Itoa(inst.PID))
			}
			res.Status = StatusFail
			res.Detail = fmt.Sprintf("本地服务已停止，但仍有 %d 个由中继启动的 ChatGPT/Codex 桌面端进程正在运行（PID: %s），会触发 Electron 单实例锁或持有失效虚拟会话导致官方账号无法登录", len(stale), strings.Join(pids, ", "))
			res.Remediation = "运行 `relay-client stop` 或 `relay-client doctor --fix` 关闭残留受管桌面端进程，再重新打开官方桌面端登录"
			res.Metadata = map[string]any{"stale_managed_pids": pids, "transparent_leased": staleTransparent}
			return res
		}
		res.Status = StatusOK
		res.Detail = "本地服务未运行，无残留受管桌面端实例阻断官方账号登录"
		return res
	}

	if fix && len(unmanaged) > 0 {
		killed, err := doctorTerminateUnmanagedDeskFn()
		if err != nil {
			res.FixError = err.Error()
		} else if killed > 0 {
			res.Fixed = true
			res.FixAction = fmt.Sprintf("已关闭 %d 个未托管的 ChatGPT 桌面端进程", killed)
		}
		// Re-inspect after termination.
		instances, scanErr = doctorInspectDesktopInstancesFn()
		if scanErr != nil {
			return scanFailed()
		}
		unmanaged = nil
		managed = nil
		for _, inst := range instances {
			if inst.Managed {
				managed = append(managed, inst)
			} else {
				unmanaged = append(unmanaged, inst)
			}
		}
	}

	if len(unmanaged) > 0 {
		pids := make([]string, 0, len(unmanaged))
		for _, inst := range unmanaged {
			pids = append(pids, strconv.Itoa(inst.PID))
		}
		res.Status = StatusWarn
		res.Detail = fmt.Sprintf("检测到 %d 个未托管的 ChatGPT 桌面端实例正在运行（PID: %s），会触发 Electron 单实例锁导致新启动绕过代理并要求登录", len(unmanaged), strings.Join(pids, ", "))
		res.Remediation = "点击「立即修复」自动关闭旧实例，或在启动桌面端时选择「关闭未托管实例并重新启动」"
		res.Metadata = map[string]any{"unmanaged_pids": pids}
		return res
	}

	res.Status = StatusOK
	if len(managed) > 0 {
		res.Detail = fmt.Sprintf("检测到 %d 个已托管的 ChatGPT / Codex 桌面端实例正在运行（已接入本地代理）", len(managed))
	} else {
		res.Detail = "无未托管的桌面端单实例冲突，可直接通过控制中心启动"
	}
	return res
}

func resolveDoctorCodexHome(paths config.Paths) string {
	if home := strings.TrimSpace(os.Getenv("CODEX_HOME")); home != "" && filepath.IsAbs(home) {
		return filepath.Clean(home)
	}
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return ""
	}
	if def, err := config.DefaultPaths(); err == nil && filepath.Clean(paths.Home) == filepath.Clean(def.Home) {
		if shared, serr := config.SharedCodexHome(); serr == nil {
			return shared
		}
	}
	return ""
}

func checkCodexAuthState(opts Options, daemonRunning bool) CheckResult {
	res := CheckResult{
		ID:      "codex_auth_state",
		Name:    "Codex Auth Hygiene",
		Fixable: true,
	}
	codexHome := resolveDoctorCodexHome(opts.Paths)
	backupDir := opts.Paths.CodexAuthBackupDir()
	configCorrupted := config.IsCodexConfigCorrupted(codexHome)
	if configCorrupted && opts.Fix {
		recovered, _, recErr := config.RecoverCorruptedCodexConfig(codexHome, backupDir)
		if recErr != nil {
			res.FixError = recErr.Error()
		} else if recovered {
			res.Fixed = true
			res.FixAction = "已自动备份损坏的 config.toml 并从 last-valid-config.toml 恢复有效配置"
		}
		configCorrupted = config.IsCodexConfigCorrupted(codexHome)
	}
	pending, targetPath := doctorHasPendingCodexAuthFn(codexHome, backupDir)
	if !daemonRunning && pending && opts.Fix {
		restored, err := doctorRestoreCodexAuthFn(codexHome, backupDir)
		if err != nil {
			if res.FixError != "" {
				res.FixError += "; " + err.Error()
			} else {
				res.FixError = err.Error()
			}
		} else if restored {
			res.Fixed = true
			if res.FixAction != "" {
				res.FixAction += "；已恢复原始 ~/.codex/auth.json（清理残留的中继虚拟凭证）"
			} else {
				res.FixAction = "已恢复原始 ~/.codex/auth.json（清理残留的中继虚拟凭证）"
			}
		}
		pending, targetPath = doctorHasPendingCodexAuthFn(codexHome, backupDir)
	}

	res.Metadata = map[string]any{
		"pending_managed_auth": pending,
		"target_path":          targetPath,
		"config_corrupted":     configCorrupted,
	}
	if configCorrupted {
		res.Status = StatusFail
		res.Detail = "检测到 ~/.codex/config.toml 包含空字节（常见于系统异常断电或重启），会导致 ChatGPT / Codex 无法启动"
		res.Remediation = "运行 `relay-client doctor --fix` 从备份恢复，或检查 ~/.codex/recovery-backups 与 ~/.chatgpt-relay/codex-auth-backup/last-valid-config.toml"
		return res
	}
	if !daemonRunning && pending {
		res.Status = StatusFail
		res.Detail = "本地服务已停止，但 ~/.codex/auth.json 仍残留中继虚拟令牌，会导致官方 Codex / 桌面端登录或认证异常"
		res.Remediation = "运行 `relay-client stop` 或 `relay-client doctor --fix` 恢复原始 ~/.codex/auth.json"
		return res
	}
	res.Status = StatusOK
	if daemonRunning && pending {
		res.Detail = "当前由本地中继托管 Codex 虚拟凭证（停止本地服务时将自动恢复）"
	} else {
		res.Detail = "未检测到残留的中继虚拟凭证，官方账号可直接登录"
	}
	return res
}

func checkSkydiveEnvState(opts Options, daemonRunning bool, binding *config.Binding) CheckResult {
	res := CheckResult{
		ID:      "windows_skydive_env",
		Name:    "Windows Skydive Routing & Env Lease",
		Fixable: runtime.GOOS == "windows",
	}
	if runtime.GOOS != "windows" {
		res.Status = StatusSkip
		res.Fixable = false
		res.Detail = "Windows Skydive routing check not applicable on " + runtime.GOOS
		if runtime.GOOS == "darwin" {
			res.Detail = "macOS 不使用 Windows 代理租约。请检查系统代理，并在「子应用 → 桌面端」查看 Skydive 与 Spot 分流说明。"
		}
		return res
	}
	daemonDir := opts.Paths.DaemonDir()
	proxyAddr := config.DefaultProxyAddr
	httpsAddr := config.DefaultLocalHTTPSAddr
	if binding != nil {
		if strings.TrimSpace(binding.DaemonProxyAddr) != "" {
			proxyAddr = binding.DaemonProxyAddr
		}
		if strings.TrimSpace(binding.LocalHTTPSAddr) != "" {
			httpsAddr = binding.LocalHTTPSAddr
		}
	}
	caBundle := opts.Paths.MergedCABundlePath()
	pendingBackup := doctorHasPendingSkydiveEnvFn(daemonDir)

	if !daemonRunning {
		orphanedEnv := pendingBackup || doctorHasOrphanedSkydiveEnvFn(daemonDir, proxyAddr, httpsAddr, caBundle)
		if orphanedEnv && opts.Fix {
			var (
				restored bool
				err      error
			)
			if pendingBackup {
				restored, err = doctorReconcileSkydiveEnvFn(daemonDir)
			}
			if !restored && err == nil {
				restored, err = doctorReconcileOrphanedSkydiveFn(daemonDir, proxyAddr, httpsAddr, caBundle)
			}
			launcher.ClearManagedSkydiveState(daemonDir)
			if err != nil {
				res.FixError = err.Error()
			} else if restored {
				res.Fixed = true
				res.FixAction = "已恢复原始 HKCU\\Environment 代理设置（清理残留的 Skydive 代理租约/孤立键）"
			}
			pendingBackup = doctorHasPendingSkydiveEnvFn(daemonDir)
			orphanedEnv = pendingBackup || doctorHasOrphanedSkydiveEnvFn(daemonDir, proxyAddr, httpsAddr, caBundle)
		}
		res.Metadata = map[string]any{
			"pending_env_backup": pendingBackup,
			"orphaned_env":       orphanedEnv,
		}
		if pendingBackup {
			res.Status = StatusFail
			res.Detail = "本地服务已停止，但 HKCU\\Environment 仍残留未恢复的 Skydive 代理备份"
			res.Remediation = "运行 `relay-client stop` 或 `relay-client doctor --fix` 恢复原始用户环境变量"
			return res
		}
		if orphanedEnv {
			res.Status = StatusFail
			res.Detail = "本地服务已停止，但 HKCU\\Environment 仍残留孤立的 Relay 代理/证书环境变量（缺少备份快照），会导致 Claude Code 等本地工具无法联网"
			res.Remediation = "运行 `relay-client stop` 或 `relay-client doctor --fix` 自动清理孤立环境变量并恢复基线"
			return res
		}
		res.Status = StatusOK
		res.Detail = "本地服务未运行，无残留的 Windows Skydive HKCU\\Environment 代理覆盖"
		return res
	}
	unmanaged := doctorFindUnmanagedSkydivePIDsFn(daemonDir, proxyAddr)
	res.Metadata = map[string]any{
		"lease_active":          pendingBackup,
		"unmanaged_skydive_pid": unmanaged,
	}
	if len(unmanaged) > 0 {
		pidStrs := make([]string, 0, len(unmanaged))
		for _, pid := range unmanaged {
			pidStrs = append(pidStrs, strconv.FormatUint(uint64(pid), 10))
		}
		res.Status = StatusWarn
		res.Detail = fmt.Sprintf("检测到 %d 个未通过中继代理启动的 Skydive.exe 进程（PID: %s），可能绕过本地代理导致语音提示登录或无法验证连接", len(unmanaged), strings.Join(pidStrs, ", "))
		res.Remediation = "请通过控制中心/托盘点击「启动 Skydive」或在确认弹窗中重启桌面端，以切入中继代理租约"
		return res
	}
	res.Status = StatusOK
	if pendingBackup {
		res.Detail = "Windows Skydive 桌面会话代理租约运行中（桌面端关闭后将自动恢复原始代理环境变量）"
	} else {
		res.Detail = "Windows Skydive 代理环境就绪（通过中继启动桌面端时将自动启用会话级代理租约）"
	}
	return res
}

func checkWebSessionBridge(paths config.Paths, binding *config.Binding) CheckResult {
	res := CheckResult{
		ID:   "web_session_bridge",
		Name: "Desktop Direct Launch & Web Session Bridge",
	}

	var issues []string
	var okNotes []string

	if binding == nil || strings.TrimSpace(binding.DeviceID) == "" {
		issues = append(issues, "设备尚未完成登录接入")
	} else {
		okNotes = append(okNotes, "设备已绑定（Web 将经由 /__relay/web-boot 自动完成 OAuth 会话桥接）")
	}

	if browser, err := launcher.DiscoverChromiumBrowser(""); err == nil && browser != "" {
		okNotes = append(okNotes, "Web 独立浏览器就绪")
	} else {
		issues = append(issues, "未自动发现 Chrome/Edge/Chromium 浏览器（可在子应用设置手动指定）")
	}

	if runtime.GOOS == "windows" {
		subStore := config.SubAppStore{Paths: paths}
		subCfg, _ := subStore.Load()
		if alias := launcher.DiscoverWindowsDesktopAlias(); alias != "" {
			okNotes = append(okNotes, "已发现 Windows 桌面端直连别名 chatgpt-desktop.exe（支持与 Clash 并存）")
		} else if subCfg.EffectiveDesktopPath() != "" {
			okNotes = append(okNotes, "已手动配置桌面端可执行文件路径")
		} else {
			issues = append(issues, "未找到 WindowsApps\\chatgpt-desktop.exe 别名（将退回透明模式，若同时开启 Clash 可能导致桌面端提示登录）")
		}
	}

	if len(issues) == 0 {
		res.Status = StatusOK
		res.Detail = strings.Join(okNotes, "；")
		return res
	}
	res.Status = StatusWarn
	res.Detail = strings.Join(issues, "；")
	res.Remediation = "请完成设备接入并确认已安装官方 OpenAI ChatGPT/Codex 桌面端及 Chrome/Edge 浏览器；或在「子应用」标签手动指定程序路径"
	return res
}

func sameDoctorPath(a, b string) bool {
	ca, cb := filepath.Clean(strings.TrimSpace(a)), filepath.Clean(strings.TrimSpace(b))
	if ca == "" || cb == "" {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func checkClaudeClients(paths config.Paths, binding *config.Binding) CheckResult {
	res := CheckResult{
		ID:   "claude_clients",
		Name: "Claude CLI / Desktop & Isolation",
	}
	subCfg, _ := (config.SubAppStore{Paths: paths}).Load()
	cliBin, cliErr := launcher.DiscoverClaudeCLIBinary(subCfg.ClaudeCLIPath)
	deskBin, deskErr := launcher.DiscoverClaudeDesktopBinary(subCfg.ClaudeDesktopPath)
	cliFound := cliErr == nil && strings.TrimSpace(cliBin) != ""
	deskFound := deskErr == nil && strings.TrimSpace(deskBin) != ""
	claudeBound := binding != nil && binding.ClaudeBindingActive

	cliProfile := paths.ClaudeCLIProfileDir()
	deskProfile := paths.ClaudeDesktopProfileDir()
	_, caErr := os.Stat(paths.LocalCACertPath())
	_, bundleErr := os.Stat(paths.MergedCABundlePath())
	caReady := caErr == nil && bundleErr == nil

	isolatedOK := true
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		personalClaude := filepath.Join(home, ".claude")
		if sameDoctorPath(cliProfile, personalClaude) || sameDoctorPath(deskProfile, personalClaude) {
			isolatedOK = false
		}
	}
	if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
		personalAppData := filepath.Join(appData, "Claude")
		if sameDoctorPath(deskProfile, personalAppData) || sameDoctorPath(filepath.Join(deskProfile, "user-data"), personalAppData) {
			isolatedOK = false
		}
	}

	res.Metadata = map[string]any{
		"claude_bound":     claudeBound,
		"cli_detected":     cliFound,
		"desktop_detected": deskFound,
		"cli_profile":      cliProfile,
		"desktop_profile":  deskProfile,
		"ca_ready":         caReady,
		"isolated_ok":      isolatedOK,
	}

	if !isolatedOK {
		res.Status = StatusFail
		res.Detail = "Claude 隔离配置目录与本机个人配置目录冲突，已拒绝复用个人目录"
		res.Remediation = "请检查 CHATGPT_RELAY_HOME 设置，确保隔离目录位于 ~/.chatgpt-relay/profiles/ 下"
		return res
	}
	if !claudeBound && !cliFound && !deskFound {
		res.Status = StatusSkip
		res.Detail = "未绑定 Claude 账号且未检测到本机 Claude CLI / Desktop"
		return res
	}

	var notes []string
	if cliFound {
		notes = append(notes, "Claude CLI 已就绪（隔离 CLAUDE_CONFIG_DIR）")
	}
	if deskFound {
		notes = append(notes, "Claude Desktop 已就绪（隔离 --user-data-dir）")
	}
	if !cliFound && !deskFound {
		res.Status = StatusWarn
		res.Detail = "已绑定 Claude 账号，但未自动发现本机 Claude CLI 或 Claude Desktop 可执行文件"
		res.Remediation = "请安装 Claude Code CLI (`claude`) 或 Claude Desktop，或在控制面板「子应用」页指定本地程序路径"
		return res
	}
	if !caReady {
		res.Status = StatusWarn
		res.Detail = strings.Join(notes, "；") + "；但本地 CA 证书包尚未生成"
		res.Remediation = "请运行 `relay-client cert install` 或点击控制面板「修复」重建本地证书包"
		return res
	}
	res.Status = StatusOK
	res.Detail = strings.Join(notes, "；") + "；隔离目录与 CA 证书包正常"
	return res
}
