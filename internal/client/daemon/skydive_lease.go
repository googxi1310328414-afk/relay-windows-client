package daemon

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"chatgpt-relay/internal/client/catrust"
	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/client/launcher"
	"chatgpt-relay/internal/client/localnet"
)

var (
	daemonEnsureSkydiveLeaseFn        = launcher.EnsureDesktopSkydiveEnvLease
	daemonHasPendingSkydiveEnvFn      = launcher.HasPendingSkydiveEnvBackup
	daemonHasForcedSkydiveEnvFn       = launcher.HasForcedSkydiveEnvLease
	daemonHasActiveManagedSkydiveFn   = launcher.HasActiveManagedSkydive
	daemonHasActiveDesktopAuthLeaseFn = launcher.HasActiveDesktopAuthLease
	daemonHasActiveTranspDesktopFn    = launcher.HasActiveTransparentDesktopLease
	daemonInspectDesktopInstancesFn   = launcher.InspectRunningDesktopInstances
	daemonHasRunningDesktopFn         = launcher.HasRunningDesktopInstance
	defaultSkydiveLeaseStartupGrace   = 45 * time.Second

	skydiveLeaseNowFn = func() time.Time { return time.Now().UTC() }
)

func splitNoProxyEntries(raw string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' }) {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func normalizeProxyURLInput(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	return s
}

func (s *Server) isSelfDaemonProxyURL(rawURL string) bool {
	u, err := localnet.ParseProxyURL(rawURL)
	if err != nil || u == nil || strings.TrimSpace(u.Host) == "" {
		return true
	}
	addrs := s.Addrs()
	for _, selfAddr := range []string{
		addrs.ProxyAddr,
		addrs.APIAddr,
		addrs.LocalHTTPSAddr,
		addrs.TransparentAddr,
		s.cfg.ProxyAddr,
		s.cfg.APIAddr,
		s.cfg.LocalHTTPSAddr,
		s.cfg.TransparentAddr,
	} {
		if sameLoopbackAddr(u.Host, selfAddr) {
			return true
		}
	}
	return false
}

// setDirectFallbackProxy configures a secondary ModeDirect-only proxy dialer/client
// derived from the user's backed-up pre-lease HKCU\Environment proxy (e.g. Clash Verge
// http://127.0.0.1:7897) when no explicit corporate UpstreamProxy is configured.
// This ensures unrelated apps/terminals spawned during a Relay Desktop session retain
// their original proxy routing while central gateway traffic remains unaffected.
func (s *Server) setDirectFallbackProxy(rawProxyURL, rawNoProxy string) {
	_, _, explicitDialer, _ := s.currentEgress()
	if s.cfg.UpstreamDialer != nil || (explicitDialer != nil && explicitDialer.Enabled()) {
		s.clearDirectFallbackProxy()
		return
	}

	normRaw := normalizeProxyURLInput(rawProxyURL)
	if normRaw == "" {
		s.clearDirectFallbackProxy()
		return
	}
	u, err := localnet.ParseProxyURL(normRaw)
	if err != nil || u == nil || s.isSelfDaemonProxyURL(normRaw) {
		s.clearDirectFallbackProxy()
		return
	}
	normURL := u.String()
	normNoProxy := strings.TrimSpace(rawNoProxy)

	s.directFallbackMu.Lock()
	if s.directFallbackURL == normURL && s.directFallbackNoProx == normNoProxy && s.directFallbackDialer != nil {
		s.directFallbackMu.Unlock()
		return
	}
	s.directFallbackMu.Unlock()

	dialer, err := localnet.NewDialerWithOptions(localnet.Options{
		ProxyURL: normURL,
		NoProxy:  splitNoProxyEntries(normNoProxy),
		Timeout:  4 * time.Second,
		BaseDialer: &net.Dialer{
			Timeout:   2 * time.Second,
			KeepAlive: 30 * time.Second,
		},
	})
	if err != nil || !dialer.Enabled() {
		s.clearDirectFallbackProxy()
		return
	}

	tr := &http.Transport{
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     60 * time.Second,
		DisableCompression:  true,
	}
	dialer.ConfigureTransport(tr)
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	s.directFallbackMu.Lock()
	oldClient := s.directFallbackClient
	s.directFallbackURL = normURL
	s.directFallbackNoProx = normNoProxy
	s.directFallbackDialer = dialer
	s.directFallbackClient = client
	s.directFallbackMu.Unlock()

	if oldClient != nil {
		if oldTr, ok := oldClient.Transport.(*http.Transport); ok {
			oldTr.CloseIdleConnections()
		}
	}
}

func (s *Server) clearDirectFallbackProxy() {
	s.directFallbackMu.Lock()
	oldClient := s.directFallbackClient
	s.directFallbackURL = ""
	s.directFallbackNoProx = ""
	s.directFallbackDialer = nil
	s.directFallbackClient = nil
	s.directFallbackMu.Unlock()

	if oldClient != nil {
		if oldTr, ok := oldClient.Transport.(*http.Transport); ok {
			oldTr.CloseIdleConnections()
		}
	}
}

func (s *Server) currentDirectFallback() (*localnet.Dialer, *http.Client) {
	s.directFallbackMu.RLock()
	defer s.directFallbackMu.RUnlock()
	return s.directFallbackDialer, s.directFallbackClient
}

// A previously configured user proxy is an egress policy, not a hint.
// Do not replay requests or open direct connections when it is unavailable.
// An explicit enterprise proxy still takes precedence over a user setting.
func (s *Server) dialDirectContext(ctx context.Context, network, addr string) (net.Conn, error) {
	_, _, dialer, _ := s.currentEgress()
	if dialer == nil || !dialer.Enabled() {
		if saved, _ := s.currentDirectFallback(); saved != nil {
			dialer = saved
		}
	}
	return dialer.DialContext(ctx, network, addr)
}

func (s *Server) doDirectHTTP(req *http.Request) (*http.Response, error) {
	_, _, dialer, client := s.currentEgress()
	if dialer == nil || !dialer.Enabled() {
		if _, saved := s.currentDirectFallback(); saved != nil {
			client = saved
		}
	}
	return client.Do(req)
}

func (s *Server) resolveSkydiveLeaseCABundle() string {
	if strings.TrimSpace(s.cfg.Paths.Home) == "" {
		return ""
	}
	merged := s.cfg.Paths.MergedCABundlePath()
	if info, err := os.Stat(merged); err == nil && !info.IsDir() && info.Size() > 0 {
		return merged
	}
	var pems [][]byte
	if s.localCA != nil && len(s.localCA.CertPEM) > 0 {
		pems = append(pems, s.localCA.CertPEM)
	}
	if orgPEM, err := os.ReadFile(s.cfg.Paths.OrgCACertPath()); err == nil && len(orgPEM) > 0 {
		pems = append(pems, orgPEM)
	}
	if len(pems) > 0 {
		if bundles, err := catrust.WriteCABundles(s.cfg.Paths.CADir(), pems...); err == nil {
			if strings.TrimSpace(bundles.MergedBundlePath) != "" {
				return bundles.MergedBundlePath
			}
			if strings.TrimSpace(bundles.ExtraCAPath) != "" {
				return bundles.ExtraCAPath
			}
		}
	}
	if info, err := os.Stat(s.cfg.Paths.LocalCACertPath()); err == nil && !info.IsDir() && info.Size() > 0 {
		return s.cfg.Paths.LocalCACertPath()
	}
	return ""
}

func (s *Server) hasLiveManagedDesktopOrSkydive(daemonDir, backupDir, proxyAddr string) (desktopLive, skydiveLive, authLeaseLive, unmanagedDesktopLive bool) {
	for _, inst := range daemonInspectDesktopInstancesFn() {
		if inst.Managed {
			desktopLive = true
			break
		}
		if !inst.Uninspectable {
			unmanagedDesktopLive = true
		}
	}
	if !desktopLive && backupDir != "" && daemonHasRunningDesktopFn() && daemonHasActiveTranspDesktopFn(backupDir) {
		desktopLive = true
	}
	if proxyAddr != "" && daemonDir != "" {
		skydiveLive = daemonHasActiveManagedSkydiveFn(daemonDir, proxyAddr)
	}
	if !desktopLive && backupDir != "" {
		authLeaseLive = daemonHasActiveDesktopAuthLeaseFn(backupDir)
	}
	return desktopLive, skydiveLive, authLeaseLive, unmanagedDesktopLive
}

func (s *Server) activateDesktopSkydiveEnvLease(force bool) launcher.SkydiveEnvLeaseState {
	if s.isShuttingDown() {
		return launcher.SkydiveEnvLeaseState{}
	}
	s.skydiveLeaseOpMu.Lock()
	defer s.skydiveLeaseOpMu.Unlock()
	if s.isShuttingDown() {
		return launcher.SkydiveEnvLeaseState{}
	}
	s.skydiveLeaseMu.Lock()
	s.skydiveLeaseGraceUntil = skydiveLeaseNowFn().Add(defaultSkydiveLeaseStartupGrace)
	s.skydiveLeaseSeenRunning = false
	if force {
		s.skydiveLeaseForce = true
	}
	s.skydiveLeaseMu.Unlock()
	return s.syncDesktopSkydiveEnvLeaseLocked(true)
}

func (s *Server) clearSkydiveLeaseGraceAndReconcile() launcher.SkydiveEnvLeaseState {
	s.skydiveLeaseOpMu.Lock()
	defer s.skydiveLeaseOpMu.Unlock()
	s.skydiveLeaseMu.Lock()
	s.skydiveLeaseGraceUntil = time.Time{}
	s.skydiveLeaseForce = false
	s.skydiveLeaseSeenRunning = false
	s.skydiveLeaseMu.Unlock()
	if s.isShuttingDown() {
		return launcher.SkydiveEnvLeaseState{}
	}
	return s.syncDesktopSkydiveEnvLeaseLocked(false)
}

// syncDesktopSkydiveEnvLease aligns Windows HKCU\Environment and the ModeDirect
// fallback proxy dialer with the current managed Desktop / Skydive lifecycle.
func (s *Server) syncDesktopSkydiveEnvLease(forceActivate bool) launcher.SkydiveEnvLeaseState {
	if runtime.GOOS != "windows" || s.cfg.Isolated || os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" || strings.TrimSpace(s.cfg.Paths.Home) == "" {
		return launcher.SkydiveEnvLeaseState{}
	}

	s.skydiveLeaseOpMu.Lock()
	defer s.skydiveLeaseOpMu.Unlock()
	if s.isShuttingDown() {
		return launcher.SkydiveEnvLeaseState{}
	}
	return s.syncDesktopSkydiveEnvLeaseLocked(forceActivate)
}

func (s *Server) syncDesktopSkydiveEnvLeaseLocked(forceActivate bool) launcher.SkydiveEnvLeaseState {
	if s.isShuttingDown() || runtime.GOOS != "windows" || s.cfg.Isolated || os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" || strings.TrimSpace(s.cfg.Paths.Home) == "" {
		return launcher.SkydiveEnvLeaseState{}
	}

	daemonDir := s.cfg.Paths.DaemonDir()
	backupDir := s.cfg.Paths.CodexAuthBackupDir()
	addrs := s.Addrs()
	if strings.TrimSpace(addrs.ProxyAddr) == "" {
		return launcher.SkydiveEnvLeaseState{}
	}

	apps, err := (config.SubAppStore{Paths: s.cfg.Paths}).Load()
	if err != nil {
		apps = config.SubAppConfig{Mode: "auto"}
	}

	now := skydiveLeaseNowFn()
	s.skydiveLeaseMu.Lock()
	inGrace := !s.skydiveLeaseGraceUntil.IsZero() && now.Before(s.skydiveLeaseGraceUntil)
	forced := s.skydiveLeaseForce
	seenRunning := s.skydiveLeaseSeenRunning
	s.skydiveLeaseMu.Unlock()

	if !forced && daemonHasForcedSkydiveEnvFn(daemonDir) {
		forced = true
		s.skydiveLeaseMu.Lock()
		s.skydiveLeaseForce = true
		s.skydiveLeaseMu.Unlock()
	}

	desktopLive, skydiveLive, authLeaseLive, unmanagedDesktopLive := s.hasLiveManagedDesktopOrSkydive(daemonDir, backupDir, addrs.ProxyAddr)
	if desktopLive || skydiveLive {
		s.skydiveLeaseMu.Lock()
		s.skydiveLeaseSeenRunning = true
		seenRunning = true
		s.skydiveLeaseMu.Unlock()
	}

	if apps.Mode == "native" && !forceActivate && !forced && !desktopLive && !skydiveLive && !authLeaseLive {
		s.releaseDesktopSkydiveEnvLeaseLocked(daemonDir)
		return launcher.SkydiveEnvLeaseState{}
	}

	// Once Desktop/Skydive was observed running and has now exited (with no active auth lease),
	// or if the user opened an unmanaged personal Desktop window while no Relay Desktop/auth
	// lease is active, release immediately instead of waiting out startup grace.
	graceActive := inGrace && !seenRunning && !unmanagedDesktopLive
	sessionAlive := forceActivate || desktopLive || skydiveLive || authLeaseLive || graceActive
	unlocked := apps.ShouldUnlockWindowsSkydive() || forceActivate || forced || skydiveLive

	if !sessionAlive || !unlocked {
		s.releaseDesktopSkydiveEnvLeaseLocked(daemonDir)
		return launcher.SkydiveEnvLeaseState{}
	}

	if s.isShuttingDown() {
		return launcher.SkydiveEnvLeaseState{}
	}

	st, leaseErr := daemonEnsureSkydiveLeaseFn(launcher.SkydiveEnvLeaseOptions{
		DaemonDir:      daemonDir,
		ProxyAddr:      addrs.ProxyAddr,
		LocalHTTPSAddr: addrs.LocalHTTPSAddr,
		CABundlePath:   s.resolveSkydiveLeaseCABundle(),
		Forced:         forced,
	})
	if leaseErr != nil {
		return launcher.SkydiveEnvLeaseState{}
	}
	if st.Forced && !forced {
		s.skydiveLeaseMu.Lock()
		s.skydiveLeaseForce = true
		s.skydiveLeaseMu.Unlock()
	}
	s.setDirectFallbackProxy(st.PriorProxyURL, st.PriorNoProxy)
	return st
}

func (s *Server) releaseDesktopSkydiveEnvLease(daemonDir string) {
	s.skydiveLeaseOpMu.Lock()
	defer s.skydiveLeaseOpMu.Unlock()
	s.releaseDesktopSkydiveEnvLeaseLocked(daemonDir)
}

func (s *Server) releaseDesktopSkydiveEnvLeaseLocked(daemonDir string) {
	s.skydiveLeaseMu.Lock()
	s.skydiveLeaseGraceUntil = time.Time{}
	s.skydiveLeaseForce = false
	s.skydiveLeaseSeenRunning = false
	s.skydiveLeaseMu.Unlock()

	if daemonHasPendingSkydiveEnvFn(daemonDir) {
		_, _ = daemonReconcileSkydiveEnvFn(daemonDir)
	} else if runtime.GOOS == "windows" && !s.cfg.Isolated && os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" {
		addrs := s.Addrs()
		_, _ = daemonReconcileOrphanedSkydiveEnvFn(
			daemonDir,
			addrs.ProxyAddr,
			addrs.LocalHTTPSAddr,
			s.cfg.Paths.MergedCABundlePath(),
		)
	}
	s.clearDirectFallbackProxy()
}

func (s *Server) reconcileSkydiveEnvOnStart() {
	if runtime.GOOS != "windows" {
		_, _ = daemonReconcileSkydiveEnvFn(s.cfg.Paths.DaemonDir())
		return
	}
	// If a managed Desktop or Skydive session is already live (e.g. after self-update
	// hot-restart), adopt the existing skydive-env-backup.json and restore ModeDirect
	// fallback chaining seamlessly without flickering HKCU\Environment.
	// Otherwise (normal startup / crash recovery), restore HKCU\Environment immediately.
	s.syncDesktopSkydiveEnvLease(false)
}

func (s *Server) reconcileSkydiveEnvOnHotRestart() {
	if runtime.GOOS != "windows" {
		_, _ = daemonReconcileSkydiveEnvFn(s.cfg.Paths.DaemonDir())
		return
	}
	s.skydiveLeaseOpMu.Lock()
	defer s.skydiveLeaseOpMu.Unlock()
	daemonDir := s.cfg.Paths.DaemonDir()
	backupDir := s.cfg.Paths.CodexAuthBackupDir()
	addrs := s.Addrs()
	desktopLive, skydiveLive, authLeaseLive, _ := s.hasLiveManagedDesktopOrSkydive(daemonDir, backupDir, addrs.ProxyAddr)
	if desktopLive || skydiveLive || authLeaseLive {
		// Preserve live Desktop-session HKCU\Environment lease across daemon hot-restart.
		return
	}
	if restored, _ := daemonReconcileSkydiveEnvFn(daemonDir); !restored {
		_, _ = daemonReconcileOrphanedSkydiveEnvFn(
			daemonDir,
			addrs.ProxyAddr,
			addrs.LocalHTTPSAddr,
			s.cfg.Paths.MergedCABundlePath(),
		)
	}
	s.clearDirectFallbackProxy()
}

func (s *Server) watchDesktopSkydiveEnvLeaseTick(authBackupFile string) {
	if s.isShuttingDown() || runtime.GOOS != "windows" || s.cfg.Isolated || os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" || strings.TrimSpace(s.cfg.Paths.Home) == "" {
		return
	}
	daemonDir := s.cfg.Paths.DaemonDir()
	now := skydiveLeaseNowFn()
	s.skydiveLeaseMu.Lock()
	inGrace := !s.skydiveLeaseGraceUntil.IsZero() && now.Before(s.skydiveLeaseGraceUntil)
	idleTicks := s.skydiveLeaseIdleTicks
	s.skydiveLeaseMu.Unlock()

	needCheck := inGrace || daemonHasPendingSkydiveEnvFn(daemonDir)
	if !needCheck && authBackupFile != "" {
		if _, err := os.Stat(authBackupFile); err == nil {
			needCheck = true
		}
	}
	if !needCheck {
		if _, err := os.Stat(filepath.Join(daemonDir, "skydive-managed.json")); err == nil {
			needCheck = true
		}
	}
	if !needCheck {
		if idleTicks < 4 {
			s.skydiveLeaseMu.Lock()
			s.skydiveLeaseIdleTicks = idleTicks + 1
			s.skydiveLeaseMu.Unlock()
			return
		}
	}
	s.skydiveLeaseMu.Lock()
	s.skydiveLeaseIdleTicks = 0
	s.skydiveLeaseMu.Unlock()

	s.syncDesktopSkydiveEnvLease(false)
}

func (s *Server) handleLocalSkydiveLeaseSync(w http.ResponseWriter, r *http.Request) {
	if !s.requireLocalControl(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeLocalAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	if s.isShuttingDown() {
		writeLocalAPIError(w, http.StatusServiceUnavailable, "daemon_shutting_down", "local daemon is shutting down")
		return
	}
	var in struct {
		Action string `json:"action"`
		Force  bool   `json:"force,omitempty"`
	}
	if r.Body != nil && r.Body != http.NoBody {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &in); err != nil {
				writeLocalAPIError(w, http.StatusBadRequest, "invalid_json", "invalid request payload")
				return
			}
		}
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	if action == "" {
		action = "activate"
	}
	var st launcher.SkydiveEnvLeaseState
	switch action {
	case "activate":
		st = s.activateDesktopSkydiveEnvLease(in.Force)
	case "reconcile":
		st = s.clearSkydiveLeaseGraceAndReconcile()
	default:
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_action", "expected action=activate or action=reconcile")
		return
	}
	writeLocalJSON(w, http.StatusOK, map[string]any{
		"ok":                     true,
		"active":                 st.Active,
		"prior_proxy_configured": st.PriorProxyURL != "",
		"adopted_pids":           st.AdoptedPIDs,
		"unmanaged_pids":         st.UnmanagedPIDs,
	})
}
