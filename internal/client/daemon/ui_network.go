package daemon

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"chatgpt-relay/internal/client/catrust"
	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/client/doctor"
	"chatgpt-relay/internal/client/localnet"
	"chatgpt-relay/internal/protocol/wire"
)

var errUIProxy = errors.New("请输入有效的 HTTP、HTTPS、SOCKS5 或 SOCKS5H 代理地址，不含账号、密码、路径或查询参数。")

// The CLI can load older, credentialed proxy settings. Never echo userinfo,
// paths, queries, or fragments through the local UI.
func (s *Server) uiProxyDisplay() string {
	_, _, d, _ := s.currentEgress()
	u := d.RawProxyURL()
	if u == nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func (s *Server) validateUIProxy(raw string) error {
	if raw == "" {
		if localnet.ResolveProxyURL("") != "" {
			return errors.New("客户端环境变量指定了企业代理。请先移除该设置并重启客户端，再切换为直连。")
		}
		return nil
	}
	if len(raw) > 1024 || strings.ContainsAny(raw, "\\%?#@") {
		return errUIProxy
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User != nil || parsed.Opaque != "" || (parsed.Path != "" && parsed.Path != "/") {
		return errUIProxy
	}
	if _, err := config.BootstrapHost("https://" + parsed.Host); err != nil {
		return errUIProxy
	}
	normalized, err := localnet.ParseProxyURL(raw)
	if err != nil || normalized == nil {
		return errUIProxy
	}
	if localnet.IsLoopbackHost(normalized.Hostname()) {
		a := s.Addrs()
		for _, listen := range []string{a.APIAddr, a.ProxyAddr, a.LocalHTTPSAddr, a.TransparentAddr} {
			if _, port, err := net.SplitHostPort(listen); err == nil && port == normalized.Port() {
				return errors.New("企业代理不能指向客户端自身的监听端口。")
			}
		}
	}
	return nil
}

func (s *Server) saveUIProxy(raw string) error {
	if strings.ContainsAny(raw, "\r\n") {
		return errUIProxy
	}
	raw = strings.TrimSpace(raw)
	if s.cfg.UpstreamDialer != nil || strings.TrimSpace(s.cfg.UpstreamProxy) != "" {
		return errors.New("启动参数已指定代理，请移除该参数并重启客户端后再修改。")
	}
	if err := s.validateUIProxy(raw); err != nil {
		return err
	}
	s.uiSettingsMu.Lock()
	defer s.uiSettingsMu.Unlock()
	paths := s.cfg.Paths
	current, _ := s.currentAuth()
	if paths.Home == "" || current == nil {
		return errors.New("请先完成设备接入。")
	}
	previous, err := paths.LoadBinding()
	if err != nil || current.DeviceID != previous.DeviceID || current.ServerURL != previous.ServerURL {
		return errors.New("设备绑定已更改或不可用，请重新登录并刷新面板。")
	}
	if _, err := paths.LoadSigningKey(previous.SigningKeyID, previous.DevicePublicKey); err != nil {
		return errors.New("本机设备身份校验失败，配置未改动。")
	}
	next := *previous
	next.UpstreamProxy = raw
	if err := paths.SaveBinding(&next); err != nil {
		return errors.New("无法保存网络设置，请检查配置目录权限。")
	}
	if err := s.ReloadBinding(); err != nil {
		// Do not roll back over a newer enrollment written by a different process.
		saved, readErr := paths.LoadBinding()
		if readErr != nil || saved.DeviceID != next.DeviceID || !saved.UpdatedAt.Equal(next.UpdatedAt) || paths.SaveBinding(previous) != nil {
			return errors.New("网络设置重载失败，请核对本机绑定后重试。")
		}
		return errors.New("网络设置重载失败，已恢复原配置。")
	}
	return nil
}

// Reuse the daemon's verified gateway transport, including its live corporate
// proxy. Only the enrolled origin is probed, without any UI-provided URL.
func (s *Server) uiPing(ctx context.Context) (int, int64, error) {
	s.mu.RLock()
	var origin string
	if s.binding != nil {
		origin = strings.TrimSuffix(s.binding.ServerURL, "/")
	}
	client := s.gatewayClient
	s.mu.RUnlock()
	if _, err := config.BootstrapHost(origin); err != nil || client == nil {
		return 0, 0, errors.New("请先完成设备接入。")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/healthz", nil)
	if err != nil {
		return 0, 0, errors.New("网关地址无效。")
	}
	start := time.Now()
	resp, err := localnet.DoPublicGET(client, req)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		s.recoverGatewayConnections("ping_fail")
		return 0, elapsed, errors.New("无法连接网关，请检查网络和证书有效性。")
	}
	defer resp.Body.Close()
	s.observeGatewayFeatures(resp.Header)
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	s.ui.mu.Lock()
	s.ui.lastPingMS = elapsed
	s.ui.lastPingStatus = resp.StatusCode
	s.ui.lastPingAt = time.Now().UTC()
	s.ui.mu.Unlock()
	return resp.StatusCode, elapsed, nil
}

var errDeviceScope = errors.New("设备授权已失效，请检查设备绑定状态。")
var errUsageUnavailable = errors.New("当前账号尚未绑定可用订阅或上游账号，绑定后即可查看本机用量。")
var errRecordFilter = errors.New("请检查筛选条件和时间范围。")

func (s *Server) serveUIRecords(w http.ResponseWriter, r *http.Request, metered bool) {
	// Do not let query parameters change the signed operation or device scope.
	q := url.Values{"records": {"logs"}}
	if metered {
		q.Set("records", "usage")
	}
	filters := r.URL.Query()
	if len(filters["service_tier"]) > 1 {
		writeLocalAPIError(w, 400, "bad_request", "请只选择一个速度档位。")
		return
	}
	for _, key := range []string{"page", "limit", "kind", "product", "endpoint", "model", "service_tier", "result", "search", "id", "sort", "status_min", "status_max", "errors_only", "since", "until"} {
		if value := filters.Get(key); value != "" {
			q.Set(key, value)
		}
	}
	boot, _, err := s.readUIBootstrap(r.Context(), q.Encode())
	if errors.Is(err, errRecordFilter) {
		writeLocalAPIError(w, 400, "bad_request", err.Error())
		return
	}
	if errors.Is(err, errDeviceScope) {
		writeLocalAPIError(w, 403, "device_scope_invalid", err.Error())
		return
	}
	if errors.Is(err, errUsageUnavailable) {
		writeLocalAPIError(w, 409, "usage_unavailable", err.Error())
		return
	}
	if err != nil || boot.Records == nil {
		writeLocalAPIError(w, 502, "records_unavailable", "本机明细暂不可用，请检查网关版本、设备绑定与连接。")
		return
	}
	writeLocalJSON(w, 200, boot.Records)
}

// Reuse the existing device bootstrap transport for read-only reports and quota refresh.
func (s *Server) readUIBootstrap(ctx context.Context, query string) (*wire.DeviceBootstrapResponse, *config.Binding, error) {
	b, priv := s.currentAuth()
	client, _ := s.currentGateway()
	if b == nil || client == nil {
		return nil, nil, errors.New("请先完成设备接入。")
	}
	origin := strings.TrimRight(strings.TrimSpace(b.ServerURL), "/")
	if _, err := config.BootstrapHost(origin); err != nil {
		return nil, nil, errors.New("网关地址无效。")
	}
	var req *http.Request
	var resp *http.Response
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 && !sleepWithContext(ctx, 200*time.Millisecond) {
			return nil, nil, errors.New("无法连接网关刷新额度，请检查网络与证书状态。")
		}
		reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		var err error
		req, err = http.NewRequestWithContext(reqCtx, http.MethodGet, origin+"/api/device/bootstrap?"+query, nil)
		if err != nil {
			cancel()
			return nil, nil, errors.New("无法构建额度刷新请求。")
		}
		req.Header.Set(wire.HeaderSK, b.SK)
		req.Header.Set(wire.HeaderClientVersion, wire.Version)
		if b.DeviceID != "" {
			req.Header.Set(wire.HeaderDeviceID, b.DeviceID)
		}
		if len(priv) == ed25519.PrivateKeySize && b.DeviceID != "" && b.SK != "" {
			if err := wire.SignDeviceControl(req, b.DeviceID, b.SK, priv); err != nil {
				cancel()
				return nil, nil, errDeviceScope
			}
		}
		curResp, derr := client.Do(req)
		if derr != nil {
			cancel()
			if attempt == 0 && ctx.Err() == nil && (isTransientDaemonGatewayErr(ctx, derr) || isPreSendNetworkErr(ctx, derr)) {
				s.recoverGatewayConnections("bootstrap_retry")
				continue
			}
			return nil, nil, errors.New("无法连接网关刷新额度，请检查网络与证书状态。")
		}
		s.observeGatewayFeatures(curResp.Header)
		if attempt == 0 && ctx.Err() == nil && isEdgeGatewayRetryStatus(curResp) {
			_, _ = io.Copy(io.Discard, io.LimitReader(curResp.Body, 4096))
			_ = curResp.Body.Close()
			cancel()
			s.recoverGatewayConnections("bootstrap_edge_retry")
			continue
		}
		defer cancel()
		resp = curResp
		break
	}
	if resp == nil {
		return nil, nil, errors.New("无法连接网关刷新额度，请检查网络与证书状态。")
	}
	defer resp.Body.Close()
	records := req.URL.Query().Has("records")
	if resp.StatusCode != http.StatusOK {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if records && resp.StatusCode == http.StatusBadRequest {
			return nil, nil, errRecordFilter
		}
		if resp.StatusCode == http.StatusForbidden {
			var apiErr wire.APIError
			if json.Unmarshal(rawErr, &apiErr) == nil && apiErr.Error.Code == "usage_unavailable" {
				return nil, nil, errUsageUnavailable
			}
			return nil, nil, errDeviceScope
		}
		if resp.StatusCode == http.StatusUnauthorized {
			return nil, nil, errDeviceScope
		}
		return nil, nil, errors.New("网关暂时无法返回账号额度，请稍后重试。")
	}
	var boot wire.DeviceBootstrapResponse
	maxBytes := int64(256 * 1024)
	if records || req.URL.Query().Get("gpt_selection") == "1" {
		maxBytes = 2 << 20 // a page may contain up to 200 entries with quota snapshots
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBytes)).Decode(&boot); err != nil {
		return nil, nil, errors.New("无法解析网关返回的额度数据。")
	}

	return &boot, b, nil
}

// uiRefreshQuota fetches the latest subscription tier, permissions, and account quota
// from the enrolled gateway via a signed GET /api/device/bootstrap?refresh=1 request,
// persists non-secret metadata into binding.json, and reloads the daemon snapshot.
func (s *Server) uiRefreshQuota(ctx context.Context) (map[string]any, error) {
	return s.uiSyncQuotaWithQuery(ctx, "refresh=1")
}

func (s *Server) uiSyncQuota(ctx context.Context) (map[string]any, error) {
	return s.uiSyncQuotaWithQuery(ctx, "")
}

func (s *Server) uiSyncQuotaWithQuery(ctx context.Context, query string) (map[string]any, error) {
	s.gptSwitchMu.Lock()
	defer s.gptSwitchMu.Unlock()
	return s.syncDeviceLocked(ctx, query)
}

func (s *Server) syncDeviceLocked(ctx context.Context, query string) (map[string]any, error) {
	if _, priv := s.currentAuth(); len(priv) == ed25519.PrivateKeySize {
		if query != "" {
			query += "&"
		}
		query += "gpt_selection=1"
	}
	boot, b, err := s.readUIBootstrap(ctx, query)
	if err != nil {
		return nil, err
	}
	if boot.DeviceID != "" && boot.DeviceID != b.DeviceID || boot.EmployeeID != "" && b.EmployeeID != "" && boot.EmployeeID != b.EmployeeID {
		return nil, errDeviceScope
	}
	subscriptionScoped := b.GPTSelection != nil || boot.GPTSelection != nil || b.Subscription != nil || boot.Subscription != nil || strings.HasPrefix(b.DeviceID, wire.ClaudeOnlyDevicePrefix)
	isClaudeOnly := !boot.BindingActive && strings.TrimSpace(boot.PlanType) == "" && boot.ClaudeBindingActive
	quotaIsClaude := isClaudeOnly || (!boot.AccountActive && boot.ClaudeAccountActive)
	effectivePlan := boot.PlanType
	effectiveClaudePlan := boot.ClaudePlanType
	if boot.Quota != nil && strings.TrimSpace(boot.Quota.PlanType) != "" {
		if quotaIsClaude {
			effectiveClaudePlan = wire.PreferSpecificClaudePlanType(effectiveClaudePlan, boot.Quota.PlanType)
		} else {
			effectivePlan = strings.TrimSpace(boot.Quota.PlanType)
		}
	}
	if !subscriptionScoped && effectivePlan == "" && (boot.BindingActive || (!boot.AntigravityBindingActive && !boot.ClaudeBindingActive)) {
		effectivePlan = b.PlanType
	}
	effectiveModel := boot.DefaultModel
	if effectiveModel == "" && len(boot.AvailableModels) > 0 {
		effectiveModel = boot.AvailableModels[0].Slug
	}
	if !subscriptionScoped && effectiveModel == "" {
		effectiveModel = b.DefaultModel
	}

	apply := func(binding *config.Binding) {
		binding.PlanType = effectivePlan
		binding.Subscription = boot.Subscription
		binding.GPTSelection = boot.GPTSelection
		binding.DefaultModel = effectiveModel
		binding.AntigravityBindingActive = boot.AntigravityBindingActive
		binding.AntigravityAccountActive = boot.AntigravityAccountActive
		binding.AntigravityPlanType = boot.AntigravityPlanType
		binding.ClaudeBindingActive = boot.ClaudeBindingActive
		binding.ClaudeAccountActive = boot.ClaudeAccountActive
		binding.ClaudePlanType = effectiveClaudePlan
		binding.ClaudeSubscription = boot.ClaudeSubscription
		if strings.TrimSpace(boot.ClaudeAccountEpoch) != "" {
			binding.ClaudeAccountEpoch = strings.TrimSpace(boot.ClaudeAccountEpoch)
		}
		if strings.TrimSpace(boot.ClaudeEgressTimezone) != "" {
			binding.ClaudeEgressTimezone = strings.TrimSpace(boot.ClaudeEgressTimezone)
		}
		// A missing catalog for the newly selected plan must not revive
		// models or permissions cached under the previous account.
		if subscriptionScoped || len(boot.AvailableModels) > 0 {
			binding.AvailableModels = boot.AvailableModels
			binding.ModelsUpdatedAt = boot.ModelsUpdatedAt
		}
		if subscriptionScoped || boot.Permissions != nil {
			binding.Permissions = boot.Permissions
		}
		if strings.TrimSpace(boot.LatestClientVersion) != "" {
			binding.LatestClientVersion = strings.TrimSpace(boot.LatestClientVersion)
		}
		binding.Quota = boot.Quota
	}
	s.uiSettingsMu.Lock()
	defer s.uiSettingsMu.Unlock()
	reloaded := false
	if s.cfg.Paths.Home != "" {
		if disk, lerr := s.cfg.Paths.LoadBinding(); lerr == nil && disk != nil &&
			disk.DeviceID == b.DeviceID && disk.ServerURL == b.ServerURL {
			apply(disk)
			if serr := s.cfg.Paths.SaveBinding(disk); serr == nil {
				if rerr := s.ReloadBinding(); rerr == nil {
					reloaded = true
				}
			}
		}
	}
	if !reloaded {
		s.mu.Lock()
		if s.binding != nil && s.binding.DeviceID == b.DeviceID && s.binding.ServerURL == b.ServerURL {
			updated := *s.binding
			apply(&updated)
			s.binding = &updated
		} else {
			s.mu.Unlock()
			return nil, errDeviceScope
		}
		s.mu.Unlock()
	}

	return map[string]any{
		"plan_type":                  effectivePlan,
		"subscription":               boot.Subscription,
		"gpt_selection":              boot.GPTSelection,
		"default_model":              effectiveModel,
		"available_models":           boot.AvailableModels,
		"models_updated_at":          boot.ModelsUpdatedAt,
		"latest_client_version":      strings.TrimSpace(boot.LatestClientVersion),
		"permissions":                boot.Permissions,
		"quota":                      boot.Quota,
		"antigravity_binding_active": boot.AntigravityBindingActive,
		"antigravity_account_active": boot.AntigravityAccountActive,
		"antigravity_plan_type":      boot.AntigravityPlanType,
		"claude_binding_active":      boot.ClaudeBindingActive,
		"claude_account_active":      boot.ClaudeAccountActive,
		"claude_plan_type":           effectiveClaudePlan,
		"claude_subscription":        boot.ClaudeSubscription,
		"claude_account_epoch":       strings.TrimSpace(boot.ClaudeAccountEpoch),
		"claude_egress_timezone":     strings.TrimSpace(boot.ClaudeEgressTimezone),
	}, nil
}

// Repair regenerates only the client's own files. Do not run OS-level
// doctor fixes, install certificates, or change global settings from a page.
func (s *Server) repairUIFiles() error {
	s.uiSettingsMu.Lock()
	defer s.uiSettingsMu.Unlock()
	paths := s.cfg.Paths
	b, _ := s.currentAuth()
	if b == nil || s.localCA == nil || b.OrgCAFingerprint == "" {
		return errors.New("请先完成设备接入。")
	}
	raw, err := os.ReadFile(paths.OrgCACertPath())
	if err != nil {
		return errors.New("无法读取网关证书。")
	}
	cert, err := catrust.VerifyCertFingerprint(raw, b.OrgCAFingerprint)
	if err != nil {
		return errors.New("网关证书校验失败，原有证书文件未改动。")
	}
	org := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	dir, err := os.MkdirTemp(paths.CADir(), ".ui-repair-*")
	if err != nil {
		return errors.New("客户端证书目录不可写。")
	}
	defer os.RemoveAll(dir)
	bundles, err := catrust.WriteCABundles(dir, s.localCA.CertPEM, org)
	if err != nil {
		return errors.New("无法重建客户端证书文件。")
	}
	for _, file := range []string{bundles.ExtraCAPath, bundles.MergedBundlePath} {
		if err := os.Rename(file, filepath.Join(paths.CADir(), filepath.Base(file))); err != nil {
			return errors.New("无法更新客户端证书文件。")
		}
	}
	if err := s.ReloadBinding(); err != nil {
		return errors.New("客户端配置重载失败。")
	}
	return nil
}

func (s *Server) uiDoctor(ctx context.Context, repair bool) (*doctor.Report, error) {
	active, _ := s.currentAuth()
	if s.cfg.Paths.Home == "" || active == nil {
		return nil, errors.New("请先完成设备接入。")
	}
	disk, err := s.cfg.Paths.LoadBinding()
	if err != nil || disk.DeviceID != active.DeviceID || disk.ServerURL != active.ServerURL {
		return nil, errors.New("设备配置已变化，请刷新后重新检查。")
	}
	if _, err := config.BootstrapHost(strings.TrimSuffix(disk.ServerURL, "/")); err != nil {
		return nil, errors.New("网关地址无效。")
	}
	for _, addr := range []string{disk.DaemonAPIAddr, disk.DaemonProxyAddr, disk.LocalHTTPSAddr, disk.TransparentAddr} {
		host, _, err := net.SplitHostPort(addr)
		if err != nil || (!net.ParseIP(host).IsLoopback() && host != "localhost") {
			return nil, errors.New("本地服务端口设置无效，请检查监听地址。")
		}
	}
	if repair {
		if err := s.repairUIFiles(); err != nil {
			return nil, err
		}
	}
	client, _ := s.currentGateway()
	report, err := doctor.Run(ctx, doctor.Options{
		Paths: s.cfg.Paths, HTTPClient: client, Fix: repair && !s.cfg.Isolated,
		SkipHostChecks: s.cfg.Isolated,
		UpstreamProxy:  s.cfg.UpstreamProxy, Timeout: 5 * time.Second,
	})
	if err != nil {
		return nil, errors.New("无法完成诊断，请稍后重试。")
	}
	for i, c := range report.Checks {
		if c.ID == "desktop_single_instance" && c.Status == doctor.StatusOK && !s.cfg.Isolated {
			if s.recentCodexBlock() {
				c.Status = doctor.StatusWarn
				c.Detail = "本机最近拦截了 Codex 的非托管凭据（401）。"
				c.Remediation = "请保存工作，退出旧窗口或 CLI 后从 Relay 重新启动。"
				c.Fixable = false
				report.Summary.Pass--
				report.Summary.Warn++
			}
		}
		report.Checks[i] = uiCheckResult(c)
	}
	if repair {
		report.Summary.Fixed++
		report.Summary.Pass++
		report.Checks = append(report.Checks, doctor.CheckResult{
			ID: "client_files", Name: "客户端文件", Status: doctor.StatusOK,
			Detail: "已重建本机证书文件并重新加载配置。", Fixed: true, FixAction: "刷新客户端文件",
		})
	}
	return report, nil
}

// Doctor CLI details on network/upstream checks may contain raw server response bodies
// or proxy credentials. Keep those safely templated and omit raw Metadata, while
// preserving real sanitized Detail/Remediation/FixError on local OS diagnostics.
var uiCheckLabels = map[string][3]string{
	"ca_trust":                 {"系统证书状态", "系统证书检查通过。", "请点击「管理员一键安装」安装系统根证书，或运行 relay-client cert install --machine。"},
	"firefox_enterprise_roots": {"Firefox 证书策略", "浏览器证书策略可用。", "请向管理员确认浏览器策略。"},
	"secure_dns_doh":           {"安全 DNS 设置", "未检测到配置冲突。", "请在浏览器中关闭「使用安全 DNS」以避免绕过本地解析。"},
	"daemon_ports":             {"本地服务端口", "4 个监听端口均正常。", "请检查端口占用并重启客户端。"},
	"nethelper_service_nrpt":   {"网络助手", "网络助手状态正常。", "如使用透明模式，请点击「管理员一键安装」部署并启动网络助手服务。"},
	"msix_checknetisolation":   {"Windows 应用网络权限", "应用网络权限正常。", "请点击「管理员一键安装」开启 MSIX 回环权限。"},
	"codex_protocol_handler":   {"Codex 链接处理器", "系统已识别 Codex 协议。", "请确认已安装官方 ChatGPT / Codex 桌面端。"},
	"system_proxy_vpn":         {"系统代理 / Clash / VPN 并存", "未检测到冲突的系统代理或 VPN TUN。", "请通过本控制中心或托盘以自动/代理模式启动桌面端与 Web 端（无需关闭 Clash）。"},
	"desktop_single_instance":  {"桌面端单实例冲突检测", "无冲突的未托管桌面端实例。", "请关闭旧的 ChatGPT 窗口，或点击修复/重启。"},
	"codex_auth_state":         {"Codex 凭证状态", "未检测到残留的中继虚拟凭证。", "本地服务已停止时请运行 relay-client stop 或点击修复以恢复 ~/.codex/auth.json。"},
	"windows_skydive_env":      {"Windows 桌面端代理环境变量", "未检测到残留的 Windows 用户代理环境变量。", "本地服务已停止时请运行 relay-client stop 或点击修复以恢复用户级代理设置。"},
	"web_session_bridge":       {"桌面端直连与 Web 会话桥接", "桌面端与 Web 端启动条件均已就绪。", "请确认已完成接入且已安装官方桌面端与 Chrome/Edge 浏览器。"},
	"claude_clients":           {"Claude CLI / Desktop 与隔离配置", "Claude CLI / Desktop 与隔离配置目录已就绪。", "请安装 Claude Code CLI 或 Claude Desktop，或在「子应用」页指定本地路径。"},
	"oauth_callback_ports":     {"登录回调端口", "本地登录回调端口可用。", "请确认其他登录窗口是否仍在使用回调端口。"},
	"localnet_upstream_proxy":  {"企业网络", "当前网络配置可用。", "请检查企业代理地址及网络连接。"},
	"central_server_health":    {"中央网关", "网关连接与设备授权正常。", "请检查网络、系统时间和设备授权。"},
}

func sanitizeUIDiagnosticText(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if maxLen <= 0 {
		maxLen = 360
	}
	runes := []rune(s)
	if len(runes) > maxLen {
		return strings.TrimSpace(string(runes[:maxLen])) + "..."
	}
	return s
}

func uiCheckResult(c doctor.CheckResult) doctor.CheckResult {
	label, ok := uiCheckLabels[c.ID]
	if !ok {
		label = [3]string{"客户端检查", "检查通过。", "请核对本机设置后重试。"}
	}
	out := doctor.CheckResult{
		ID:        c.ID,
		Name:      label[0],
		Status:    c.Status,
		Fixable:   c.Fixable,
		Fixed:     c.Fixed,
		FixAction: sanitizeUIDiagnosticText(c.FixAction, 200),
		FixError:  sanitizeUIDiagnosticText(c.FixError, 240),
	}

	// Keep upstream-facing network checks strictly templated so untrusted remote
	// response bodies, plan strings, or proxy credentials are never echoed to the UI.
	switch c.ID {
	case "localnet_upstream_proxy":
		if c.Status == doctor.StatusOK {
			if _, ok := c.Metadata["proxy"]; ok {
				out.Detail = "企业代理可用。"
			} else {
				out.Detail = "已选择直连网关。"
			}
		} else {
			out.Detail = "企业代理连接不可用。"
			out.Remediation = label[2]
		}
		return out
	case "central_server_health":
		if c.Status == doctor.StatusOK {
			out.Detail = label[1]
		} else if c.Status == doctor.StatusSkip {
			out.Detail = "当前环境不适用。"
		} else {
			out.Detail = "中央网关连接或设备授权检查未通过。"
			out.Remediation = label[2]
		}
		if skew, ok := c.Metadata["clock_skew_secs"].(int); ok {
			out.Detail = fmt.Sprintf("与网关时钟相差 %d 秒。", skew)
			cgptActive := c.Metadata["binding_active"] == true && c.Metadata["account_active"] == true
			agyActive := c.Metadata["antigravity_binding_active"] == true && c.Metadata["antigravity_account_active"] == true
			claudeActive := c.Metadata["claude_binding_active"] == true && c.Metadata["claude_account_active"] == true
			if !cgptActive && !agyActive && !claudeActive {
				out.Detail += "设备绑定或账号未启用。"
			} else if c.Status == doctor.StatusOK {
				out.Detail = label[1] + out.Detail
			}
		}
		return out
	}

	// For all local host diagnostics, preserve real sanitized Detail and Remediation
	// so users see concrete causes instead of generic placeholders.
	detail := sanitizeUIDiagnosticText(c.Detail, 360)
	remediation := sanitizeUIDiagnosticText(c.Remediation, 360)
	switch c.Status {
	case doctor.StatusOK:
		if detail != "" {
			out.Detail = detail
		} else {
			out.Detail = label[1]
		}
	case doctor.StatusSkip:
		if detail != "" {
			out.Detail = detail
		} else {
			out.Detail = "当前环境不适用。"
		}
	default:
		if detail != "" {
			out.Detail = detail
		} else {
			out.Detail = "需要检查。"
		}
		if remediation != "" {
			out.Remediation = remediation
		} else {
			out.Remediation = label[2]
		}
	}
	return out
}

// Always use the enrolled gateway with its verified transport. No browser
// parameter, device secret or user credential goes to a feed provider.
func (s *Server) serveUIResetFeed(w http.ResponseWriter, r *http.Request) {
	b, _ := s.currentAuth()
	client, _ := s.currentGateway()
	if b == nil || client == nil {
		writeLocalAPIError(w, 403, "not_enrolled", "请先完成设备接入。")
		return
	}
	origin := strings.TrimRight(strings.TrimSpace(b.ServerURL), "/")
	if _, err := config.BootstrapHost(origin); err != nil {
		writeLocalAPIError(w, 400, "bad_gateway", "网关地址无效。")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/api/public/codex-resets", nil)
	if err == nil {
		resp, e := localnet.DoPublicGET(client, req)
		if e == nil {
			defer resp.Body.Close()
			var data wire.ResetFeed
			if resp.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&data) == nil && data.Posts != nil {
				writeLocalJSON(w, 200, data)
				return
			}
		}
	}
	writeLocalAPIError(w, 502, "resets_unavailable", "暂时无法读取中央服务器的重置动态。")
}
