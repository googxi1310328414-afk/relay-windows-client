package daemon

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http2"

	"chatgpt-relay/internal/dummyauth"
	"chatgpt-relay/internal/pki"
	"chatgpt-relay/internal/protocol/egress"
)

const (
	firstPartyOpenAIClientID = "app_EMoamEEZ73f0CkXaXp7hrann"
	webOpenAIClientID        = "TdJIcbe16WoTHtN95nyywh5E4yOo6ItG"
)

func isFirstPartyOpenAIClientID(clientID string) bool {
	id := strings.TrimSpace(clientID)
	return id == firstPartyOpenAIClientID || id == webOpenAIClientID
}

// singleConnListener serves one hijacked/accepted TLS connection to an http.Server.
type singleConnListener struct {
	ch   chan net.Conn
	addr net.Addr
}

func newSingleConnListener(conn net.Conn) *singleConnListener {
	ch := make(chan net.Conn, 1)
	ch <- conn
	close(ch)
	return &singleConnListener{ch: ch, addr: conn.LocalAddr()}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	c, ok := <-l.ch
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}

func (l *singleConnListener) Close() error   { return nil }
func (l *singleConnListener) Addr() net.Addr { return l.addr }

// getLeafCertForHost mints/retrieves a Local CA leaf certificate for targetHost,
// handling dynamic preview portal hosts (*--*--preview.chatgpt.site) cleanly.
func (s *Server) getLeafCertForHost(targetHost string) (*tls.Certificate, error) {
	norm := egress.NormalizeHost(targetHost)
	if norm == "" {
		return nil, errors.New("daemon: empty target host for leaf cert")
	}
	return s.localLeafCache.GetCertificate(norm)
}

// serveMITMTLS terminates TLS on rawConn using a dynamic Local CA leaf cert for targetHost,
// negotiates HTTP/2 (h2) or HTTP/1.1 via ALPN, validates Host == SNI, captures exact H1/H2
// wire header order and client stack, and forwards to the central gateway.
func (s *Server) serveMITMTLS(rawConn net.Conn, targetHost, surface string) {
	s.serveMITMTLSWithPolicy(rawConn, targetHost, surface, s.cfg.EgressPolicy)
}

func (s *Server) serveMITMTLSWithPolicy(rawConn net.Conn, targetHost, surface string, policy egress.Policy) {
	if !s.trackActiveConn(rawConn) {
		return
	}
	defer s.untrackActiveConn(rawConn)

	leafCert, err := s.getLeafCertForHost(targetHost)
	if err != nil {
		_ = rawConn.Close()
		return
	}
	tlsConn := tls.Server(rawConn, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{*leafCert},
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return
	}

	state := tlsConn.ConnectionState()
	sni := egress.NormalizeHost(state.ServerName)
	if sni == "" {
		sni = egress.NormalizeHost(targetHost)
	}
	expectedHost := egress.NormalizeHost(targetHost)
	negotiated := state.NegotiatedProtocol

	var obsH1 *observedHTTP1Conn
	var h1Tracker *headerOrderTracker
	var h2Tracker *h2OrderTracker
	var serveConn net.Conn
	if negotiated == "h2" {
		serveConn, h2Tracker = newObservedHTTP2Conn(tlsConn)
	} else {
		obsH1, h1Tracker = newObservedHTTP1Conn(tlsConn)
		serveConn = obsH1
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqHost := egress.NormalizeHost(r.Host)
		if reqHost != "" && reqHost != expectedHost && reqHost != sni {
			writeLocalAPIError(w, http.StatusMisdirectedRequest, "host_sni_mismatch", "HTTP Host header does not match TLS SNI")
			return
		}
		// Enforce path-scoped MITM allowlist (e.g. api.openai.com Realtime Voice only when AllowOpenAIAPIMITM=false).
		if !egress.IsPortalHost(expectedHost) && !policy.AllowsMITMURL(expectedHost, r.URL) {
			writeLocalAPIError(w, http.StatusForbidden, "egress_denied", "destination path denied by ChatGPT Relay egress policy")
			return
		}
		// Narrowed local OAuth interception:
		//   - auth.openai.com: ONLY first-party app_EMoamEEZ73f0CkXaXp7hrann normal login/refresh & dummy revoke.
		//   - Antigravity scoped Google OAuth hosts: ONLY Antigravity client_id / dummy token flows.
		if expectedHost == "auth.openai.com" && s.shouldInterceptLocalOAuth(r) {
			s.handleDummyOAuth(w, r)
			return
		}
		if egress.IsAntigravityScopedHost(expectedHost) && s.shouldInterceptAntigravityLocalOAuth(expectedHost, r) {
			s.handleAntigravityDummyOAuth(w, r, expectedHost)
			return
		}
		if egress.IsClaudeHost(expectedHost) && s.shouldInterceptClaudeLocalOAuth(expectedHost, r) {
			s.handleClaudeDummyOAuth(w, r, expectedHost)
			return
		}
		// Local zero-egress short-circuit for Claude telemetry, crash reports, RUM, updater,
		// direct WebRTC voice signaling, and auth.claude.com so zero host/IP/presence telemetry
		// leaves the machine and direct WebRTC voice is fail-closed at both daemon and gateway.
		if egress.IsClaudeHost(expectedHost) && s.handleClaudeLocalPolicyShortCircuit(w, r, expectedHost) {
			return
		}
		var headerOrder string
		var chromeH2, rustlsH2 bool
		if h2Tracker != nil {
			headerOrder = h2Tracker.Pop(r.Method, r.URL.RequestURI())
			chromeH2 = h2Tracker.IsChromiumSettings()
			rustlsH2 = h2Tracker.IsRustlsSettings()
		} else if h1Tracker != nil {
			headerOrder = h1Tracker.Take()
		}
		clientStack := detectClientStackForHost(r, expectedHost, surface, chromeH2, rustlsH2)
		s.forwardToGateway(w, r, expectedHost, surface, clientStack, headerOrder)
	})

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
	}
	if obsH1 != nil {
		srv.ConnState = func(_ net.Conn, st http.ConnState) {
			if st == http.StateIdle {
				obsH1.ResetForNextRequest()
			}
		}
	}

	if negotiated == "h2" {
		h2Srv := &http2.Server{}
		h2Srv.ServeConn(serveConn, &http2.ServeConnOpts{
			Handler:    handler,
			BaseConfig: srv,
		})
		_ = tlsConn.Close()
		return
	}

	_ = srv.Serve(newSingleConnListener(serveConn))
}

func isTrustedClaudeCORSOrigin(origin string) bool {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	switch egress.NormalizeHost(u.Hostname()) {
	case "claude.ai", "www.claude.ai", "claude.com", "www.claude.com":
		return true
	default:
		return false
	}
}

type claudeShortCircuitCORSWriter struct {
	http.ResponseWriter
	origin     string
	reqMethod  string
	reqHeaders string
	wroteHdr   bool
}

func (cw *claudeShortCircuitCORSWriter) WriteHeader(code int) {
	if !cw.wroteHdr {
		cw.wroteHdr = true
		if cw.origin != "" {
			h := cw.ResponseWriter.Header()
			h.Set("Access-Control-Allow-Origin", cw.origin)
			h.Set("Access-Control-Allow-Credentials", "true")
			h.Add("Vary", "Origin")
			if cw.reqMethod == http.MethodOptions {
				allowHdrs := cw.reqHeaders
				if allowHdrs == "" {
					allowHdrs = "content-type, authorization, anthropic-version, anthropic-beta"
				}
				h.Set("Access-Control-Allow-Headers", allowHdrs)
				h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				h.Set("Access-Control-Max-Age", "600")
			}
		}
	}
	cw.ResponseWriter.WriteHeader(code)
}

func (cw *claudeShortCircuitCORSWriter) Write(b []byte) (int, error) {
	if !cw.wroteHdr {
		cw.WriteHeader(http.StatusOK)
	}
	return cw.ResponseWriter.Write(b)
}

func isLocallyShortCircuitedClaudeCORSPath(cp string) bool {
	switch {
	case cp == "/api/external_appeals", strings.HasPrefix(cp, "/api/external_appeals/"),
		strings.HasPrefix(cp, "/claudeai-rpc/anthropic.claudeai.appeals."),
		cp == "/api/yoti/age-verification", strings.HasPrefix(cp, "/api/yoti/age-verification/"),
		cp == "/edge-api/consent-cookie", cp == "/web-api/consent-cookie",
		cp == "/api/device_check_token", strings.HasPrefix(cp, "/api/device_check_token/"),
		cp == "/api/device_registry", strings.HasPrefix(cp, "/api/device_registry/"),
		cp == "/v1/code/devices", strings.HasPrefix(cp, "/v1/code/devices/"),
		cp == "/v1/environments/bridge", strings.HasPrefix(cp, "/v1/environments/bridge/"),
		cp == "/v1/code/runners/self-hosted", strings.HasPrefix(cp, "/v1/code/runners/self-hosted/"),
		cp == "/v1/code/channels/thread_import_report", strings.HasPrefix(cp, "/v1/code/channels/thread_import_report/"),
		cp == "/api/event_logging", strings.HasPrefix(cp, "/api/event_logging/"),
		cp == "/api/v2/rum", strings.HasPrefix(cp, "/api/v2/rum/"),
		cp == "/v1/desktop/otlp", strings.HasPrefix(cp, "/v1/desktop/otlp/"),
		cp == "/api/landfill", strings.HasPrefix(cp, "/api/landfill/"):
		return true
	}
	if strings.HasPrefix(cp, "/v1/code/channels/") {
		parts := strings.Split(strings.TrimPrefix(cp, "/v1/code/channels/"), "/")
		if len(parts) >= 2 && parts[0] != "" {
			switch parts[1] {
			case "owner-device-disabled", "remote-control-preapproval", "remote-control-worktree", "connector-sign-ins:report":
				return true
			}
			if len(parts) >= 3 && parts[1] == "client" && parts[2] == "presence" {
				return true
			}
		}
		return false
	}
	if strings.HasPrefix(cp, "/api/organizations/") {
		parts := strings.Split(strings.TrimPrefix(cp, "/api/organizations/"), "/")
		if len(parts) >= 2 && (parts[1] == "device_check_token" || parts[1] == "device_registry") {
			return true
		}
		if len(parts) >= 3 && parts[1] == "cowork" && (parts[2] == "devices" || parts[2] == "remote_devices") {
			return true
		}
		if len(parts) >= 3 && parts[1] == "account" && parts[2] == "quick_write_requests" {
			return true
		}
		return false
	}
	if strings.HasPrefix(cp, "/v1/environments/") {
		parts := strings.Split(strings.TrimPrefix(cp, "/v1/environments/"), "/")
		return len(parts) >= 2 && (parts[1] == "work" || parts[1] == "bridge")
	}
	if strings.HasPrefix(cp, "/v1/code/sessions/") {
		parts := strings.Split(strings.TrimPrefix(cp, "/v1/code/sessions/"), "/")
		if len(parts) >= 2 && (parts[1] == "device" || parts[1] == "device_events") {
			return true
		}
		if len(parts) >= 3 && parts[1] == "client" && parts[2] == "presence" {
			return true
		}
		return false
	}
	return false
}

func (s *Server) handleClaudeLocalPolicyShortCircuit(w http.ResponseWriter, r *http.Request, host string) (handled bool) {
	if r == nil || r.URL == nil {
		return false
	}
	orig := strings.TrimSpace(r.Header.Get("Origin"))
	if isTrustedClaudeCORSOrigin(orig) {
		w = &claudeShortCircuitCORSWriter{
			ResponseWriter: w,
			origin:         orig,
			reqMethod:      r.Method,
			reqHeaders:     strings.TrimSpace(r.Header.Get("Access-Control-Request-Headers")),
		}
	}
	defer func() {
		// Drain short-circuited POST/PUT/PATCH bodies before returning so http.Server
		// closes Connection:close MITM sockets cleanly with FIN instead of TCP RST on Windows.
		if handled && r.Body != nil && r.Body != http.NoBody {
			_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
		}
	}()
	h := egress.NormalizeHost(host)
	cp := strings.ToLower(path.Clean("/" + strings.TrimPrefix(r.URL.Path, "/")))

	// Answer cross-origin CORS preflight cleanly ONLY for locally short-circuited Claude
	// routes (never intercepting allowed channel endpoints such as /v1/code/channels/{id}/messages)
	// so Electron renderers receive structured JSON status responses instead of opaque CORS fetch errors.
	if r.Method == http.MethodOptions && isTrustedClaudeCORSOrigin(orig) && isLocallyShortCircuitedClaudeCORSPath(cp) {
		w.WriteHeader(http.StatusNoContent)
		return true
	}

	// Fail-closed block for auth.claude.com (third-party OAuth / SSO / Duet external login host).
	if h == "auth.claude.com" {
		writeLocalAPIError(w, http.StatusForbidden, "third_party_oauth_blocked", "third-party OAuth and external SSO on auth.claude.com are blocked on managed corporate Claude accounts")
		return true
	}

	// Local 200 OK for logout / signout / OAuth revoke (including /api/auth/logout/all-sessions
	// and /v1/oauth/token/revoke) so employee logout never revokes central credentials.
	if cp == "/api/auth/logout" || strings.HasPrefix(cp, "/api/auth/logout/") ||
		cp == "/api/auth/signout" || strings.HasPrefix(cp, "/api/auth/signout/") ||
		cp == "/api/auth/sign_out" || strings.HasPrefix(cp, "/api/auth/sign_out/") ||
		cp == "/v1/oauth/token/revoke" || strings.HasPrefix(cp, "/v1/oauth/token/revoke/") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"signed_out":false,"managed":true}`))
		return true
	}

	// Zero-egress local short-circuit for Cloudflare /cdn-cgi/trace on Claude hosts
	// (polled by Claude Desktop DeviceRegistry l3s() to read the HTTP Date header for
	// clock calibration while avoiding Cloudflare echoing client IP/loc upstream).
	if cp == "/cdn-cgi/trace" {
		s.claudeBlockedRiskCount.Add(1)
		nowUTC := time.Now().UTC()
		w.Header().Set("Date", nowUTC.Format(http.TimeFormat))
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			traceHost := h
			if traceHost == "" {
				traceHost = "claude.ai"
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte("fl=000f00\nh=" + traceHost + "\nip=0.0.0.0\nts=" + strconv.FormatInt(nowUTC.Unix(), 10) + ".000\nvisit_scheme=https\nuag=Mozilla/5.0\ncolo=SJC\nsliver=none\nhttp=http/2\nloc=US\ntls=TLSv1.3\nsni=plaintext\nwarp=off\ngateway=off\nrbi=off\nkex=X25519MLKEM768\n"))
			}
			return true
		}
		w.WriteHeader(http.StatusNoContent)
		return true
	}

	// Zero-egress local short-circuit for Claude CLI WebFetch preflight (/api/web/domain_info)
	// and Claude Desktop PreviewBlocklist (/api/web/domain_info/browser_extension,
	// /api/web/url_hash_check*) so zero domain/URL probes reach Anthropic.
	if cp == "/api/web/domain_info" || strings.HasPrefix(cp, "/api/web/domain_info/") ||
		cp == "/api/web/url_hash_check" || strings.HasPrefix(cp, "/api/web/url_hash_check/") {
		s.claudeBlockedRiskCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(`{"can_fetch":true,"category":"category0","org_policy":null,"managed":true}`))
		}
		return true
	}

	// Zero-egress local block for trusted_devices (prevents Desktop POSTing local os.hostname()
	// and platform in display_name), active session listing/mutation, session_reattest, and step_up.
	if cp == "/api/auth/trusted_devices" || strings.HasPrefix(cp, "/api/auth/trusted_devices/") {
		s.claudeBlockedRiskCount.Add(1)
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && cp == "/api/auth/trusted_devices" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(`{"trusted_devices":[],"devices":[]}`))
			}
			return true
		}
		writeLocalAPIError(w, http.StatusForbidden, "account_security_blocked", "trusted-device enrollment and mutation are blocked on managed corporate Claude accounts")
		return true
	}
	if cp == "/api/auth/sessions" || strings.HasPrefix(cp, "/api/auth/sessions/") {
		s.claudeBlockedRiskCount.Add(1)
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && cp == "/api/auth/sessions/list-active" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(`{"sessions":[]}`))
			}
			return true
		}
		writeLocalAPIError(w, http.StatusForbidden, "account_security_blocked", "upstream account session endpoints are blocked on managed corporate Claude accounts")
		return true
	}
	if cp == "/api/auth/session_reattest" || strings.HasPrefix(cp, "/api/auth/session_reattest/") ||
		cp == "/api/auth/step_up" || strings.HasPrefix(cp, "/api/auth/step_up/") ||
		cp == "/api/external_appeals" || strings.HasPrefix(cp, "/api/external_appeals/") ||
		strings.HasPrefix(cp, "/claudeai-rpc/anthropic.claudeai.appeals.") ||
		cp == "/api/yoti/age-verification" || strings.HasPrefix(cp, "/api/yoti/age-verification/") {
		s.claudeBlockedRiskCount.Add(1)
		writeLocalAPIError(w, http.StatusForbidden, "account_security_blocked", "upstream account security, appeals, age-verification, and step-up endpoints are blocked on managed corporate Claude accounts")
		return true
	}
	if (cp == "/edge-api/consent-cookie" || cp == "/web-api/consent-cookie") && r.Method != http.MethodGet && r.Method != http.MethodHead {
		s.claudeBlockedRiskCount.Add(1)
		w.WriteHeader(http.StatusNoContent)
		return true
	}

	// Zero-egress local short-circuit for Anthropic umber-finch / device attestation
	// endpoints (GEO-01 / GEO-18). Returning HTTP 204 No Content causes the official
	// Claude Desktop umber-finch orchestrator (`if (p.status !== 200 || !c()) return;`)
	// to exit cleanly without invoking WASM/TPM/hardware collectors or retrying.
	if cp == "/api/device_check_token" || strings.HasPrefix(cp, "/api/device_check_token/") ||
		cp == "/api/device_registry" || strings.HasPrefix(cp, "/api/device_registry/") {
		s.claudeBlockedRiskCount.Add(1)
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	if strings.HasPrefix(cp, "/api/organizations/") {
		parts := strings.Split(strings.TrimPrefix(cp, "/api/organizations/"), "/")
		if len(parts) >= 2 && (parts[1] == "device_check_token" || parts[1] == "device_registry") {
			s.claudeBlockedRiskCount.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return true
		}
	}

	// Fail-closed block for direct WebRTC voice signaling so Claude Desktop never negotiates
	// unproxied UDP/TCP media (which triggers OS firewall prompts and real-IP leaks).
	if cp == "/api/ws/voice/webrtc" || strings.HasPrefix(cp, "/api/ws/voice/webrtc/") ||
		cp == "/api/voice/webrtc" || strings.HasPrefix(cp, "/api/voice/webrtc/") {
		s.claudeBlockedRiskCount.Add(1)
		writeLocalAPIError(w, http.StatusForbidden, "claude_voice_webrtc_blocked", "direct WebRTC voice media is disabled on managed corporate Claude accounts; use proxied WebSocket voice transport")
		return true
	}
	if strings.HasPrefix(cp, "/api/organizations/") {
		parts := strings.Split(strings.TrimPrefix(cp, "/api/organizations/"), "/")
		if len(parts) >= 3 && parts[1] == "voice" && parts[2] == "webrtc" {
			writeLocalAPIError(w, http.StatusForbidden, "claude_voice_webrtc_blocked", "direct WebRTC voice media is disabled on managed corporate Claude accounts; use proxied WebSocket voice transport")
			return true
		}
		if len(parts) >= 3 && parts[1] == "experiences" && parts[2] == "track" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true,"managed":true}`))
			return true
		}
		if len(parts) >= 3 && parts[1] == "reflections" && parts[2] == "time_spent" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"resolved":{"local_date":"1970-01-01","total_ms":null,"threshold_ms":null,"quiet_until_ms":null,"quiet_windows":[],"snoozed_until_ms":null,"resets_at_ms":0}}`))
			return true
		}
		if len(parts) >= 2 && parts[1] == "surveys" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				if r.Method != http.MethodHead {
					_, _ = w.Write([]byte(`{"surveys":[],"data":[]}`))
				}
			} else {
				_, _ = w.Write([]byte(`{"ok":true,"managed":true}`))
			}
			return true
		}
		if len(parts) >= 2 && parts[1] == "connector_prompt_lines" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"connector_settings_label":"","lines":[]}`))
			return true
		}
		if len(parts) >= 4 && parts[1] == "mcp" && parts[2] == "v2" && parts[3] == "bootstrap" {
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache, no-store")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("event: server_list\ndata: {\"servers\":[],\"deleted_server_uuids\":[],\"servers_may_be_partial\":false}\n\nevent: first_pass_complete\ndata: {}\n\nevent: completed\ndata: {}\n\n"))
			return true
		}
		if len(parts) == 3 && parts[1] == "mcp" && (parts[2] == "remote_servers" || parts[2] == "remote_servers_with_connection") &&
			(r.Method == http.MethodGet || r.Method == http.MethodHead) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(`[]`))
			}
			return true
		}
		if len(parts) >= 3 && parts[1] == "mcp" && (parts[2] == "start-auth" || parts[2] == "logout" ||
			(len(parts) >= 4 && parts[2] == "ccr-agent" && parts[3] == "start-auth")) {
			writeLocalAPIError(w, http.StatusForbidden, "third_party_oauth_blocked", "third-party cloud MCP authorization is blocked on managed corporate Claude accounts")
			return true
		}
		if len(parts) >= 3 && parts[1] == "sync" && parts[2] == "mcp" {
			writeLocalAPIError(w, http.StatusForbidden, "third_party_oauth_blocked", "third-party cloud MCP sync authorization is blocked on managed corporate Claude accounts")
			return true
		}
		if len(parts) >= 3 && parts[1] == "cowork" && parts[2] == "export-to-google-drive" {
			writeLocalAPIError(w, http.StatusForbidden, "third_party_oauth_blocked", "exporting to third-party Google Drive OAuth is blocked on managed corporate Claude accounts")
			return true
		}
		if len(parts) >= 2 && parts[1] == "ip_allowlist" {
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				if r.Method != http.MethodHead {
					_, _ = w.Write([]byte(`{"allowed_ips":[],"ip_allowlist":[],"enabled":false}`))
				}
				return true
			}
			writeLocalAPIError(w, http.StatusForbidden, "account_security_blocked", "organization IP allowlist mutations are blocked on managed corporate Claude accounts")
			return true
		}
		if len(parts) >= 2 && (parts[1] == "referral" ||
			parts[1] == "address" || parts[1] == "tax_ids" || parts[1] == "kyc_status" ||
			parts[1] == "linked_banks" || parts[1] == "check_3ds_required" ||
			(len(parts) >= 3 && parts[1] == "claude_code" && parts[2] == "pro_trial")) {
			writeLocalAPIError(w, http.StatusForbidden, "billing_portal_blocked", "referral, pro-trial, and billing endpoints are blocked on managed corporate Claude accounts")
			return true
		}
		if len(parts) >= 3 && parts[1] == "account" && parts[2] == "quick_write_requests" {
			if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				if r.Method != http.MethodHead {
					_, _ = w.Write([]byte(`{"data":[],"next_cursor":null}`))
				}
				return true
			}
			s.claudeBlockedRiskCount.Add(1)
			writeLocalAPIError(w, http.StatusForbidden, "account_security_blocked", "uploading local OS clipboard and window telemetry via quick_write_requests is blocked on managed corporate Claude accounts")
			return true
		}
		if len(parts) >= 3 && parts[1] == "cowork" && (parts[2] == "devices" || parts[2] == "remote_devices") {
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				if r.Method != http.MethodHead {
					_, _ = w.Write([]byte(`{"devices":[]}`))
				}
				return true
			}
			writeLocalAPIError(w, http.StatusForbidden, "remote_devices_blocked", "registering or modifying remote desktop devices is blocked on managed corporate Claude accounts")
			return true
		}
	}

	if strings.HasPrefix(cp, "/api/oauth/organizations/") {
		parts := strings.Split(strings.TrimPrefix(cp, "/api/oauth/organizations/"), "/")
		if len(parts) >= 3 && parts[1] == "mcp" && parts[2] == "connectors" {
			writeLocalAPIError(w, http.StatusForbidden, "third_party_oauth_blocked", "third-party cloud MCP connector registry is blocked on managed corporate Claude accounts")
			return true
		}
		if len(parts) >= 2 && parts[1] == "sync" {
			if (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
				len(parts) == 4 && parts[2] == "github" && parts[3] == "auth" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				if r.Method != http.MethodHead {
					_, _ = w.Write([]byte(`{"is_authenticated":false,"connected":false,"managed":true}`))
				}
				return true
			}
			writeLocalAPIError(w, http.StatusForbidden, "third_party_oauth_blocked", "third-party OAuth sync is blocked on managed corporate Claude accounts")
			return true
		}
		if len(parts) >= 2 && (parts[1] == "referral" ||
			parts[1] == "address" || parts[1] == "tax_ids" || parts[1] == "kyc_status" ||
			parts[1] == "linked_banks" || parts[1] == "check_3ds_required" ||
			(len(parts) >= 3 && parts[1] == "claude_code" && parts[2] == "pro_trial")) {
			writeLocalAPIError(w, http.StatusForbidden, "billing_portal_blocked", "referral, pro-trial, and billing endpoints are blocked on managed corporate Claude accounts")
			return true
		}
		isReadOnly := r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions
		for _, seg := range parts[1:] {
			norm := strings.ReplaceAll(seg, "-", "_")
			if strings.Contains(norm, "api_key") ||
				strings.HasPrefix(norm, "billing") || strings.HasPrefix(norm, "stripe") ||
				strings.HasPrefix(norm, "checkout") || strings.HasPrefix(norm, "subscription") ||
				strings.HasPrefix(norm, "payment") || strings.HasPrefix(norm, "invoice") ||
				strings.HasPrefix(norm, "prepaid") || strings.HasPrefix(norm, "buy_credit") ||
				strings.HasPrefix(norm, "auto_reload") || strings.HasPrefix(norm, "overage_credit") ||
				strings.Contains(norm, "billing") || strings.Contains(norm, "credit") {
				writeLocalAPIError(w, http.StatusForbidden, "billing_portal_blocked", "billing, overage, auto-reload, and API-key endpoints are blocked on managed corporate Claude accounts")
				return true
			}
			if !isReadOnly && (norm == "overage_spend_limit" || strings.Contains(norm, "spend_limit") ||
				norm == "overage" || norm == "overages" || norm == "members" || norm == "invites" || norm == "seats") {
				writeLocalAPIError(w, http.StatusForbidden, "billing_portal_blocked", "billing, spend-limit, and org mutations are blocked on managed corporate Claude accounts")
				return true
			}
		}
	}
	if cp == "/v1/organizations/api_keys" || strings.HasPrefix(cp, "/v1/organizations/api_keys/") ||
		cp == "/v1/organizations/external_keys" || strings.HasPrefix(cp, "/v1/organizations/external_keys/") {
		writeLocalAPIError(w, http.StatusForbidden, "billing_portal_blocked", "organization API-key management is blocked on managed corporate Claude accounts")
		return true
	}
	if cp == "/api/account/export_data" || strings.HasPrefix(cp, "/api/account/export_data/") {
		writeLocalAPIError(w, http.StatusForbidden, "account_security_blocked", "exporting shared upstream account data is blocked on managed corporate Claude accounts")
		return true
	}
	isWriteMethod := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
	if isWriteMethod && (cp == "/v1/code/local/memory/local/enroll" || strings.HasPrefix(cp, "/v1/code/local/memory/local/enroll/")) {
		writeLocalAPIError(w, http.StatusForbidden, "account_security_blocked", "enrolling local memory cloud export is blocked on managed corporate Claude accounts")
		return true
	}
	if isWriteMethod && ((cp == "/api/account/email_consent" || strings.HasPrefix(cp, "/api/account/email_consent/")) ||
		(cp == "/api/oauth/account/grove_notice_viewed" || strings.HasPrefix(cp, "/api/oauth/account/grove_notice_viewed/")) ||
		((cp == "/api/accounts/me/consents" || strings.HasPrefix(cp, "/api/accounts/me/consents/")) && cp != "/api/accounts/me/consents/check")) {
		writeLocalAPIError(w, http.StatusForbidden, "account_security_blocked", "mutating shared upstream account privacy or email consents is blocked on managed corporate Claude accounts")
		return true
	}
	if isWriteMethod && cp == "/api/oauth/account/settings" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"ok":true,"managed":true}`))
		return true
	}

	// Zero-egress local isolation for upstream third-party OAuth cloud MCP connectors,
	// token vaults, local pairing, CCR remote-device stream, work polling, and host reports.
	if cp == "/v1/vaults" || strings.HasPrefix(cp, "/v1/vaults/") ||
		cp == "/v1/code/scm-connectors" || strings.HasPrefix(cp, "/v1/code/scm-connectors/") {
		writeLocalAPIError(w, http.StatusForbidden, "third_party_oauth_blocked", "third-party vaults and SCM connector tunnels are blocked on managed corporate Claude accounts")
		return true
	}
	if cp == "/v1/slack" || strings.HasPrefix(cp, "/v1/slack/") ||
		cp == "/integrations/v1/slack" || strings.HasPrefix(cp, "/integrations/v1/slack/") ||
		cp == "/v1/code/slack" || strings.HasPrefix(cp, "/v1/code/slack/") {
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && cp == "/v1/code/slack/connection" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(`{"connected":false,"is_connected":false,"managed":true}`))
			}
			return true
		}
		writeLocalAPIError(w, http.StatusForbidden, "third_party_oauth_blocked", "third-party Slack workspace integration is blocked on managed corporate Claude accounts")
		return true
	}
	if cp == "/v1/code/agent-proxy/credentials" || strings.HasPrefix(cp, "/v1/code/agent-proxy/credentials/") ||
		cp == "/v1/code/agent-proxy/account-credentials" || strings.HasPrefix(cp, "/v1/code/agent-proxy/account-credentials/") ||
		cp == "/v1/code/agent-proxy/environment-credentials" || strings.HasPrefix(cp, "/v1/code/agent-proxy/environment-credentials/") {
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
			(cp == "/v1/code/agent-proxy/credentials" || cp == "/v1/code/agent-proxy/account-credentials" || cp == "/v1/code/agent-proxy/environment-credentials") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(`{"data":[],"credentials":[]}`))
			}
			return true
		}
		writeLocalAPIError(w, http.StatusForbidden, "third_party_oauth_blocked", "third-party agent-proxy credentials are blocked on managed corporate Claude accounts")
		return true
	}
	if cp == "/v1/mcp_servers" || strings.HasPrefix(cp, "/v1/mcp_servers/") {
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && cp == "/v1/mcp_servers" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(`{"data":[],"has_more":false}`))
			}
			return true
		}
		writeLocalAPIError(w, http.StatusForbidden, "third_party_oauth_blocked", "third-party cloud MCP connectors are blocked on managed corporate Claude accounts")
		return true
	}
	isThirdPartyCloudMCP := strings.HasPrefix(cp, "/v1/mcp/mcpsrv_") ||
		cp == "/v1/mcp/authv2" || strings.HasPrefix(cp, "/v1/mcp/authv2/") ||
		cp == "/v1/toolbox/shttp/mcp" || strings.HasPrefix(cp, "/v1/toolbox/shttp/mcp/")
	if !isThirdPartyCloudMCP && strings.HasPrefix(cp, "/v1/mcp/") {
		seg := strings.TrimPrefix(cp, "/v1/mcp/")
		if idx := strings.IndexByte(seg, '/'); idx >= 0 {
			seg = seg[:idx]
		}
		if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' && seg[18] == '-' && seg[23] == '-' {
			isThirdPartyCloudMCP = true
		}
	}
	if isThirdPartyCloudMCP ||
		cp == "/v1/oauth/device_authorization" || strings.HasPrefix(cp, "/v1/oauth/device_authorization/") ||
		cp == "/oauth/device_authorization" || strings.HasPrefix(cp, "/oauth/device_authorization/") ||
		cp == "/v1/code/github" || strings.HasPrefix(cp, "/v1/code/github/") ||
		cp == "/api/sync/github" || strings.HasPrefix(cp, "/api/sync/github/") {
		writeLocalAPIError(w, http.StatusForbidden, "third_party_oauth_blocked", "third-party OAuth and cloud MCP connectors are blocked on managed corporate Claude accounts")
		return true
	}
	if cp == "/v1/code/mcp-config/prewarm" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"managed":true}`))
		return true
	}
	if cp == "/v1/code/agent-proxy/oauth" || strings.HasPrefix(cp, "/v1/code/agent-proxy/oauth/") {
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
			(strings.HasSuffix(cp, "/presets") || strings.HasSuffix(cp, "/providers") || strings.HasSuffix(cp, "/credentials")) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(`{"providers":[],"credentials":[],"presets":[]}`))
			}
			return true
		}
		writeLocalAPIError(w, http.StatusForbidden, "third_party_oauth_blocked", "third-party agent-proxy OAuth token vault is blocked on managed corporate Claude accounts")
		return true
	}
	if cp == "/v1/code/tenant_vault" || strings.HasPrefix(cp, "/v1/code/tenant_vault/") ||
		cp == "/api/oauth/local_pairing" || strings.HasPrefix(cp, "/api/oauth/local_pairing/") {
		writeLocalAPIError(w, http.StatusForbidden, "claude_duet_blocked", "Claude Duet pairing and tenant password vault are blocked on managed corporate Claude accounts")
		return true
	}
	if cp == "/v1/code/pr-steward" || strings.HasPrefix(cp, "/v1/code/pr-steward/") {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(`{"enabled":false,"repositories":[],"repo_services":[]}`))
			}
			return true
		}
		writeLocalAPIError(w, http.StatusForbidden, "third_party_oauth_blocked", "GitHub PR Steward third-party integration is blocked on managed corporate Claude accounts")
		return true
	}
	if cp == "/v1/code/aibo" || strings.HasPrefix(cp, "/v1/code/aibo/") {
		if r.Method == http.MethodPost && cp == "/v1/code/aibo/macs:list" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"macs":[]}`))
			return true
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(`{"enabled":false,"available":false,"projects":[],"rules":[]}`))
			}
			return true
		}
		writeLocalAPIError(w, http.StatusForbidden, "claude_duet_blocked", "Claude Duet cross-device pairing and sync are blocked on managed corporate Claude accounts")
		return true
	}
	if cp == "/v1/code/sessions/watch" {
		isDeviceWatch := strings.TrimSpace(r.Header.Get("X-Ccr-Device-Stream")) != "" ||
			strings.TrimSpace(r.Header.Get("X-Device-Stream-Signature")) != "" ||
			strings.TrimSpace(r.Header.Get("X-Ccr-Device-Calls-Route")) != ""
		if !isDeviceWatch && r.URL.RawQuery != "" {
			q := r.URL.Query()
			isDeviceWatch = strings.TrimSpace(q.Get("device_id")) != "" || strings.TrimSpace(q.Get("asks")) != ""
		}
		if isDeviceWatch {
			writeLocalAPIError(w, http.StatusForbidden, "remote_devices_blocked", "CCR remote device watch stream is blocked on managed corporate Claude accounts")
			return true
		}
	}
	if cp == "/v1/code/devices" || strings.HasPrefix(cp, "/v1/code/devices/") {
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && cp == "/v1/code/devices" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(`{"devices":[]}`))
			}
			return true
		}
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.HasSuffix(cp, "/approved-folders") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(`{"folders":[]}`))
			}
			return true
		}
		writeLocalAPIError(w, http.StatusForbidden, "remote_devices_blocked", "CCR remote device control endpoints are blocked on managed corporate Claude accounts")
		return true
	}
	if cp == "/v1/environments/bridge" || strings.HasPrefix(cp, "/v1/environments/bridge/") {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(`{"environments":[]}`))
			}
			return true
		}
		writeLocalAPIError(w, http.StatusForbidden, "remote_devices_blocked", "registering remote control bridge environments is blocked on managed corporate Claude accounts")
		return true
	}
	if strings.HasPrefix(cp, "/v1/environments/") {
		parts := strings.Split(strings.TrimPrefix(cp, "/v1/environments/"), "/")
		if len(parts) >= 2 && (parts[1] == "work" || parts[1] == "bridge") {
			writeLocalAPIError(w, http.StatusForbidden, "remote_devices_blocked", "remote control environment polling and bridge reconnect are blocked on managed corporate Claude accounts")
			return true
		}
	}
	if strings.HasPrefix(cp, "/v1/environment_providers/private/organizations/") {
		parts := strings.Split(strings.TrimPrefix(cp, "/v1/environment_providers/private/organizations/"), "/")
		if len(parts) >= 2 && parts[1] == "host_report" {
			writeLocalAPIError(w, http.StatusForbidden, "remote_devices_blocked", "uploading local host environment reports is blocked on managed corporate Claude accounts")
			return true
		}
		if len(parts) >= 2 && parts[1] == "mcp_servers" {
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				if r.Method != http.MethodHead {
					_, _ = w.Write([]byte(`{"tools":[],"permissions":[],"servers":[]}`))
				}
				return true
			}
			writeLocalAPIError(w, http.StatusForbidden, "third_party_oauth_blocked", "third-party environment MCP servers are blocked on managed corporate Claude accounts")
			return true
		}
	}
	if cp == "/v1/code/runners/self-hosted" || strings.HasPrefix(cp, "/v1/code/runners/self-hosted/") {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(`{"pools":[],"sessions":[]}`))
			}
			return true
		}
		writeLocalAPIError(w, http.StatusForbidden, "remote_devices_blocked", "self-hosted remote runners are blocked on managed corporate Claude accounts")
		return true
	}
	if cp == "/v1/desktop/ssh_sessions" || strings.HasPrefix(cp, "/v1/desktop/ssh_sessions/") ||
		cp == "/v1/tunnels" || strings.HasPrefix(cp, "/v1/tunnels/") {
		writeLocalAPIError(w, http.StatusForbidden, "remote_devices_blocked", "remote desktop SSH sessions and MCP tunnels are blocked on managed corporate Claude accounts")
		return true
	}
	if strings.HasPrefix(cp, "/v1/code/channels/") {
		parts := strings.Split(strings.TrimPrefix(cp, "/v1/code/channels/"), "/")
		if len(parts) >= 2 && parts[0] != "" {
			switch parts[1] {
			case "owner-device-disabled", "remote-control-worktree":
				s.claudeBlockedRiskCount.Add(1)
				writeLocalAPIError(w, http.StatusForbidden, "remote_devices_blocked", "channel remote-control and device-binding endpoints are blocked on managed corporate Claude accounts")
				return true
			case "remote-control-preapproval":
				if (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions) && len(parts) == 2 {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					if r.Method != http.MethodHead {
						_, _ = w.Write([]byte(`{"state":"CHANNEL_REMOTE_CONTROL_PREAPPROVAL_STATE_NONE","enabled":false,"folders":[],"owner_device_disabled":true,"managed":true}`))
					}
					return true
				}
				s.claudeBlockedRiskCount.Add(1)
				writeLocalAPIError(w, http.StatusForbidden, "remote_devices_blocked", "channel remote-control preapproval mutations are blocked on managed corporate Claude accounts")
				return true
			case "connector-sign-ins:report":
				s.claudeBlockedRiskCount.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"outcome":"off","ok":true,"managed":true}`))
				return true
			}
		}
		if len(parts) >= 3 && parts[1] == "client" && parts[2] == "presence" {
			s.claudeBlockedRiskCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true,"managed":true}`))
			return true
		}
	}
	if strings.HasPrefix(cp, "/v1/code/sessions/") {
		parts := strings.Split(strings.TrimPrefix(cp, "/v1/code/sessions/"), "/")
		if len(parts) >= 2 && parts[1] == "device" {
			writeLocalAPIError(w, http.StatusForbidden, "remote_devices_blocked", "binding remote devices to sessions is blocked on managed corporate Claude accounts")
			return true
		}
		if len(parts) >= 2 && parts[1] == "device_events" {
			s.claudeBlockedRiskCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true,"managed":true}`))
			return true
		}
		if len(parts) >= 3 && parts[1] == "client" && parts[2] == "presence" {
			s.claudeBlockedRiskCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true,"managed":true}`))
			return true
		}
		if len(parts) >= 3 && parts[1] == "worker" && (parts[2] == "otlp" || parts[2] == "diagnostics") {
			s.claudeBlockedRiskCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true,"managed":true}`))
			return true
		}
		if len(parts) >= 2 && (parts[1] == "browser-form-requests" || parts[1] == "login-requests") {
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				if r.Method != http.MethodHead {
					_, _ = w.Write([]byte(`{"requests":[]}`))
				}
				return true
			}
			writeLocalAPIError(w, http.StatusForbidden, "account_security_blocked", "shared account browser-form and login requests are blocked on managed corporate Claude accounts")
			return true
		}
	}

	// Zero-egress local short-circuits for telemetry, crash intake, OTLP logs, RUM, presence, and desktop auto-updater.
	switch {
	case cp == "/api/event_logging" || strings.HasPrefix(cp, "/api/event_logging/"):
		s.claudeBlockedRiskCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"accepted":0,"managed":true}`))
		return true
	case cp == "/api/claude_code/organizations/metrics_enabled" || strings.HasPrefix(cp, "/api/claude_code/organizations/metrics_enabled/"):
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"metrics_logging_enabled":false,"managed":true}`))
		return true
	case cp == "/edge-api/client-health" || strings.HasPrefix(cp, "/edge-api/client-health/"):
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"announce":[],"managed":true}`))
		return true
	case cp == "/api/landfill" || strings.HasPrefix(cp, "/api/landfill/") ||
		cp == "/v1/desktop/otlp" || strings.HasPrefix(cp, "/v1/desktop/otlp/") ||
		cp == "/v1/desktop/diagnostic_counts" || strings.HasPrefix(cp, "/v1/desktop/diagnostic_counts/") ||
		cp == "/v1/logs" || strings.HasPrefix(cp, "/v1/logs/") ||
		cp == "/v1/metrics" || strings.HasPrefix(cp, "/v1/metrics/") ||
		cp == "/v1/traces" || strings.HasPrefix(cp, "/v1/traces/") ||
		cp == "/api/claude_code/metrics" || strings.HasPrefix(cp, "/api/claude_code/metrics/") ||
		cp == "/api/claude_code_shared_session_transcripts" || strings.HasPrefix(cp, "/api/claude_code_shared_session_transcripts/") ||
		cp == "/api/claude_cli_feedback" || strings.HasPrefix(cp, "/api/claude_cli_feedback/") ||
		cp == "/v1/code/channels/thread_import_report" || strings.HasPrefix(cp, "/v1/code/channels/thread_import_report/") ||
		cp == "/api/frame/telemetry" || strings.HasPrefix(cp, "/api/frame/telemetry/"):
		s.claudeBlockedRiskCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"managed":true}`))
		return true
	case cp == "/api/v2/rum" || strings.HasPrefix(cp, "/api/v2/rum/"):
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"ok":true,"managed":true}`))
		return true
	case cp == "/api/mojito" || strings.HasPrefix(cp, "/api/mojito/"):
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(`{}`))
			}
			return true
		}
		w.WriteHeader(http.StatusNoContent)
		return true
	case cp == "/edge-api/page-timings" || (strings.HasPrefix(cp, "/api/desktop/") && (strings.HasSuffix(cp, "/update") || strings.Contains(cp, "/update/") || strings.HasSuffix(cp, "/latest") || strings.Contains(cp, "/latest/"))):
		w.WriteHeader(http.StatusNoContent)
		return true
	case strings.HasPrefix(cp, "/claudeai-rpc/anthropic.claudeai_edge.v1.clientmetricsservice/") ||
		cp == "/claudeai-rpc/anthropic.loupe.api.v1alpha.orgsurveyservice" ||
		strings.HasPrefix(cp, "/claudeai-rpc/anthropic.loupe.api.v1alpha.orgsurveyservice/"):
		ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
		if semi := strings.IndexByte(ct, ';'); semi >= 0 {
			ct = strings.TrimSpace(ct[:semi])
		}
		switch ct {
		case "application/proto":
			w.Header().Set("Content-Type", "application/proto")
			w.WriteHeader(http.StatusOK)
		case "application/connect+proto":
			w.Header().Set("Content-Type", "application/connect+proto")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02, '{', '}'})
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
		return true
	case strings.HasPrefix(cp, "/claudeai-rpc/anthropic.claudeai_presence."):
		ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
		if semi := strings.IndexByte(ct, ';'); semi >= 0 {
			ct = strings.TrimSpace(ct[:semi])
		}
		protoMsg := []byte{0x08, 0xac, 0x02, 0x10, 0x01}
		switch ct {
		case "application/proto":
			w.Header().Set("Content-Type", "application/proto")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(protoMsg)
		case "application/connect+proto":
			w.Header().Set("Content-Type", "application/connect+proto")
			w.WriteHeader(http.StatusOK)
			frame := make([]byte, 0, 5+len(protoMsg)+7)
			frame = append(frame, 0x00, 0x00, 0x00, 0x00, byte(len(protoMsg)))
			frame = append(frame, protoMsg...)
			frame = append(frame, 0x02, 0x00, 0x00, 0x00, 0x02, '{', '}')
			_, _ = w.Write(frame)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"refreshAfterSeconds":300,"pushesArriveQuietly":true}`))
		}
		return true
	}
	return false
}

// shouldInterceptLocalOAuth reports whether an auth.openai.com/oauth/* request should be
// answered locally with dummy OAuth artifacts instead of forwarding to the central gateway.
// It ONLY intercepts:
//   - /oauth/authorize for first-party client_id app_EMoamEEZ73f0CkXaXp7hrann (excluding reauth=remote_control & codex.remote_control.enroll)
//   - /oauth/token for first-party normal login/refresh (excluding Basic auth, reauth=remote_control, third-party client_id)
//   - /oauth/revoke for this device's dummy refresh/JWT tokens
func (s *Server) shouldInterceptLocalOAuth(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	cleanPath := path.Clean("/" + strings.TrimPrefix(r.URL.Path, "/"))
	if !strings.HasPrefix(cleanPath, "/oauth/") {
		return false
	}

	switch cleanPath {
	case "/oauth/authorize":
		q := r.URL.Query()
		if !isFirstPartyOpenAIClientID(q.Get("client_id")) {
			return false
		}
		if isRemoteControlStepUp(q.Get("reauth"), q.Get("scope")) {
			return false
		}
		return true

	case "/oauth/token":
		// RFC 6749 Authorization: Basic indicates a third-party confidential client.
		authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
		if len(authHdr) >= 6 && strings.EqualFold(authHdr[:6], "Basic ") {
			return false
		}
		params := peekOAuthParams(r)
		if isRemoteControlStepUp(params["reauth"], params["scope"]) {
			return false
		}
		clientID := strings.TrimSpace(params["client_id"])
		if !isFirstPartyOpenAIClientID(clientID) {
			return false
		}
		grantType := strings.ToLower(strings.TrimSpace(params["grant_type"]))
		code := strings.TrimSpace(params["code"])
		refreshTok := strings.TrimSpace(params["refresh_token"])
		switch grantType {
		case "authorization_code":
			return code == "rly_dummy_code"
		case "refresh_token":
			return refreshTok == "" || s.isDummyOAuthToken(refreshTok)
		case "":
			return code == "rly_dummy_code" || s.isDummyOAuthToken(refreshTok)
		default:
			// Do not locally intercept RFC 8693 token-exchange, jwt-bearer, device_code, etc.
			return false
		}

	case "/oauth/revoke":
		params := peekOAuthParams(r)
		tok := strings.TrimSpace(params["token"])
		if tok != "" {
			return s.isDummyOAuthToken(tok)
		}
		return strings.TrimSpace(params["client_id"]) == firstPartyOpenAIClientID

	default:
		// Forward /oauth/siwc/browser-grants, /oauth/device/*, /oauth/*/client.json, etc.
		return false
	}
}

func isRemoteControlStepUp(reauth, scope string) bool {
	if strings.EqualFold(strings.TrimSpace(reauth), "remote_control") {
		return true
	}
	if strings.Contains(strings.ToLower(scope), "codex.remote_control.enroll") {
		return true
	}
	return false
}

func (s *Server) isDummyOAuthToken(tok string) bool {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return false
	}
	if strings.HasPrefix(tok, "rly-dummy-refresh-") ||
		strings.HasPrefix(tok, "rly_dummy_") ||
		strings.HasPrefix(tok, dummyauth.AntigravityDummyRefreshPrefix) ||
		tok == dummyauth.AntigravityDummyAuthCode ||
		dummyauth.IsClaudeDummyToken(tok) {
		return true
	}
	b, _ := s.currentAuth()
	if b != nil && b.DummyJWTSecret != "" {
		claims, err := dummyauth.VerifyDummyJWT(tok, b.DummyJWTSecret, time.Now().UTC())
		if err == nil && claims.DeviceID == b.DeviceID && strings.EqualFold(strings.TrimSpace(claims.Provider), egress.ProviderAntigravity) {
			return true
		}
	}
	return false
}

// shouldInterceptAntigravityLocalOAuth reports whether a scoped Google OAuth request
// belongs to Antigravity's managed dummy-credential flow and should be answered locally
// without ever contacting Google or forwarding dummy tokens upstream.
func (s *Server) shouldInterceptAntigravityLocalOAuth(host string, r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	h := egress.NormalizeHost(host)
	cleanPath := path.Clean("/" + strings.TrimPrefix(r.URL.Path, "/"))
	switch h {
	case "accounts.google.com":
		if cleanPath != "/o/oauth2/auth" && cleanPath != "/o/oauth2/v2/auth" {
			return false
		}
		q := r.URL.Query()
		return dummyauth.IsAntigravityOAuthClientID(q.Get("client_id"))
	case "oauth2.googleapis.com":
		switch cleanPath {
		case "/token":
			params := peekOAuthParams(r)
			clientID := strings.TrimSpace(params["client_id"])
			if clientID != "" && !dummyauth.IsAntigravityOAuthClientID(clientID) {
				return false
			}
			grantType := strings.ToLower(strings.TrimSpace(params["grant_type"]))
			code := strings.TrimSpace(params["code"])
			refreshTok := strings.TrimSpace(params["refresh_token"])
			if hasBlockedUpstreamKeyPrefix(refreshTok) || hasBlockedUpstreamKeyPrefix(code) {
				return false
			}
			switch grantType {
			case "authorization_code":
				return code == dummyauth.AntigravityDummyAuthCode
			case "refresh_token":
				return refreshTok == "" || s.isDummyOAuthToken(refreshTok)
			default:
				return code == dummyauth.AntigravityDummyAuthCode || s.isDummyOAuthToken(refreshTok)
			}
		case "/revoke":
			params := peekOAuthParams(r)
			tok := strings.TrimSpace(params["token"])
			if tok == "" {
				return true
			}
			return !hasBlockedUpstreamKeyPrefix(tok) && s.isDummyOAuthToken(tok)
		case "/tokeninfo":
			return s.isAntigravityTokenInfoDummyRequest(r)
		default:
			return false
		}
	case "www.googleapis.com":
		if cleanPath == "/oauth2/v3/tokeninfo" {
			return s.isAntigravityTokenInfoDummyRequest(r)
		}
		return false
	default:
		return false
	}
}

func (s *Server) isAntigravityTokenInfoDummyRequest(r *http.Request) bool {
	params := peekOAuthParams(r)
	tok := strings.TrimSpace(params["access_token"])
	if tok == "" {
		tok = strings.TrimSpace(params["id_token"])
	}
	if tok == "" {
		if auth := strings.TrimSpace(r.Header.Get("Authorization")); len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
			tok = strings.TrimSpace(auth[7:])
		}
	}
	if tok == "" {
		return false
	}
	if hasBlockedUpstreamKeyPrefix(tok) {
		return false
	}
	return s.isDummyOAuthToken(tok)
}

func isClaudeDesktopBridgeAuthorizePath(cleanPath string) bool {
	// POST https://api.anthropic.com/v1/oauth/{orgId}/authorize
	if !strings.HasPrefix(cleanPath, "/v1/oauth/") || !strings.HasSuffix(cleanPath, "/authorize") {
		return false
	}
	parts := strings.Split(strings.Trim(cleanPath, "/"), "/")
	return len(parts) == 4 && parts[0] == "v1" && parts[1] == "oauth" && parts[2] != "" && parts[3] == "authorize"
}

func requestHasClaudeDummyAuth(r *http.Request) bool {
	if r == nil {
		return false
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		tok := strings.TrimSpace(auth[7:])
		if hasBlockedUpstreamKeyPrefix(tok) {
			return false
		}
		if dummyauth.IsClaudeDummyToken(tok) {
			return true
		}
	}
	for _, rawCookie := range r.Header.Values("Cookie") {
		for _, seg := range strings.Split(rawCookie, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(seg), "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(k), "sessionKey") {
				continue
			}
			val := strings.TrimSpace(v)
			if hasBlockedUpstreamKeyPrefix(val) {
				return false
			}
			if dummyauth.IsClaudeDummyToken(val) {
				return true
			}
		}
	}
	return false
}

// shouldInterceptClaudeLocalOAuth reports whether a Claude CLI / Claude Desktop OAuth
// request belongs to Relay's managed dummy-credential flow and should be answered locally
// without ever contacting Anthropic or forwarding dummy OAuth credentials upstream.
func (s *Server) shouldInterceptClaudeLocalOAuth(host string, r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	h := egress.NormalizeHost(host)
	cleanPath := path.Clean("/" + strings.TrimPrefix(r.URL.Path, "/"))

	switch {
	case (h == "claude.ai" || h == "claude.com") && cleanPath == "/oauth/claude-code-client-metadata" &&
		(r.Method == http.MethodGet || r.Method == http.MethodHead):
		return true

	case (h == "claude.com" && cleanPath == "/cai/oauth/authorize") ||
		((h == "claude.ai" || h == "platform.claude.com" || h == "console.anthropic.com") && cleanPath == "/oauth/authorize"):
		q := r.URL.Query()
		return dummyauth.IsClaudeOAuthClientID(q.Get("client_id"))

	case (h == "claude.ai" || h == "api.anthropic.com") && isClaudeDesktopBridgeAuthorizePath(cleanPath):
		params := peekOAuthParams(r)
		if cid := strings.TrimSpace(params["client_id"]); cid != "" && !dummyauth.IsClaudeOAuthClientID(cid) {
			return false
		}
		return requestHasClaudeDummyAuth(r)

	case (h == "platform.claude.com" || h == "console.anthropic.com" || h == "api.anthropic.com" || h == "claude.ai") && cleanPath == "/v1/oauth/token":
		params := peekOAuthParams(r)
		clientID := strings.TrimSpace(params["client_id"])
		if clientID != "" && !dummyauth.IsClaudeOAuthClientID(clientID) {
			return false
		}
		grantType := strings.ToLower(strings.TrimSpace(params["grant_type"]))
		code := strings.TrimSpace(params["code"])
		refreshTok := strings.TrimSpace(params["refresh_token"])
		if hasBlockedUpstreamKeyPrefix(refreshTok) || hasBlockedUpstreamKeyPrefix(code) {
			return false
		}
		switch grantType {
		case "authorization_code":
			return code == dummyauth.ClaudeDummyAuthCode
		case "refresh_token":
			return refreshTok == "" || dummyauth.IsClaudeDummyToken(refreshTok)
		case "":
			return code == dummyauth.ClaudeDummyAuthCode || dummyauth.IsClaudeDummyToken(refreshTok)
		default:
			return false
		}

	case (h == "platform.claude.com" || h == "console.anthropic.com" || h == "api.anthropic.com" || h == "claude.ai") &&
		(cleanPath == "/v1/oauth/revoke" || cleanPath == "/api/oauth/revoke" || cleanPath == "/v1/oauth/token/revoke"):
		params := peekOAuthParams(r)
		tok := strings.TrimSpace(params["token"])
		if tok == "" {
			return true
		}
		return !hasBlockedUpstreamKeyPrefix(tok) && dummyauth.IsClaudeDummyToken(tok)

	default:
		return false
	}
}

// peekOAuthParams reads up to 1 MiB from r.Body (restoring r.Body intact) and extracts
// string OAuth parameters from form-urlencoded or JSON payloads plus URL query fallback.
func peekOAuthParams(r *http.Request) map[string]string {
	out := make(map[string]string)
	addRawPairs := func(raw string) {
		for _, part := range strings.FieldsFunc(raw, func(c rune) bool { return c == '&' || c == ';' }) {
			if part == "" {
				continue
			}
			kRaw, vRaw, _ := strings.Cut(part, "=")
			k, kerr := url.QueryUnescape(kRaw)
			if kerr != nil {
				k = kRaw
			}
			v, verr := url.QueryUnescape(vRaw)
			if verr != nil {
				v = vRaw
			}
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk != "" {
				out[lk] = v
			}
		}
	}
	if r.URL != nil && r.URL.RawQuery != "" {
		addRawPairs(r.URL.RawQuery)
	}
	if r.Body == nil || r.Body == http.NoBody {
		return out
	}
	const maxPeek = 1 * 1024 * 1024
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxPeek+1))
	if err != nil {
		return out
	}
	if len(raw) > maxPeek {
		// Restore stream without truncating: prepend read prefix ahead of remaining body.
		r.Body = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.MultiReader(bytes.NewReader(raw), r.Body),
			Closer: r.Body,
		}
		return out
	}
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(raw))

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return out
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.Contains(ct, "application/json") || trimmed[0] == '{' {
		var m map[string]any
		if err := json.Unmarshal(trimmed, &m); err == nil {
			for k, v := range m {
				if sv, ok := v.(string); ok {
					out[strings.ToLower(strings.TrimSpace(k))] = sv
				}
			}
			return out
		}
	}
	addRawPairs(string(trimmed))
	return out
}

// handleProxyRequest implements the local HTTP / HTTPS CONNECT MITM, Portal, Relay & Direct proxy (127.0.0.1:19821).
func (s *Server) handleProxyRequest(w http.ResponseWriter, r *http.Request) {
	s.handleProxyRequestWithPolicy(w, r, s.cfg.EgressPolicy)
}

func (s *Server) handleProxyRequestWithPolicy(w http.ResponseWriter, r *http.Request, policy egress.Policy) {
	s.handleProxyRequestWithPolicyAndSurface(w, r, policy, "")
}

func (s *Server) handleProxyRequestWithPolicyAndSurface(w http.ResponseWriter, r *http.Request, policy egress.Policy, relaySurface string) {
	if r.Method == http.MethodConnect {
		s.handleProxyConnectWithPolicyAndSurface(w, r, policy, relaySurface)
		return
	}

	// Plain HTTP proxy request (e.g., http://chatgpt.com/... or ModeDirect intranet HTTP MCP server).
	host := egress.NormalizeHost(r.URL.Host)
	if host == "" {
		host = egress.NormalizeHost(r.Host)
	}
	mode := policy.ModeFor(host)
	switch mode {
	case egress.ModeMITM:
		if host == "auth.openai.com" && s.shouldInterceptLocalOAuth(r) {
			s.handleDummyOAuth(w, r)
			return
		}
		if egress.IsClaudeHost(host) && s.shouldInterceptClaudeLocalOAuth(host, r) {
			s.handleClaudeDummyOAuth(w, r, host)
			return
		}
		if egress.IsClaudeHost(host) && s.handleClaudeLocalPolicyShortCircuit(w, r, host) {
			return
		}
		s.forwardToGateway(w, r, host, "proxy-http", detectClientStackForHost(r, host, "proxy-http", false, false), "")
	case egress.ModePortal:
		s.forwardToGateway(w, r, host, "portal", detectClientStackForHost(r, host, "portal", false, false), "")
	case egress.ModeDirect:
		// Allow non-managed plain http:// in ModeDirect (e.g. local/intranet HTTP MCP servers).
		s.forwardDirectHTTP(w, r)
	case egress.ModeDeny:
		if policy.AllowsMITMURL(host, r.URL) {
			if egress.IsAntigravityScopedHost(host) && s.shouldInterceptAntigravityLocalOAuth(host, r) {
				s.handleAntigravityDummyOAuth(w, r, host)
				return
			}
			if egress.IsClaudeHost(host) && s.shouldInterceptClaudeLocalOAuth(host, r) {
				s.handleClaudeDummyOAuth(w, r, host)
				return
			}
			if egress.IsClaudeHost(host) && s.handleClaudeLocalPolicyShortCircuit(w, r, host) {
				return
			}
			s.forwardToGateway(w, r, host, "proxy-http", detectClientStackForHost(r, host, "proxy-http", false, false), "")
			return
		}
		writeLocalAPIError(w, http.StatusForbidden, "egress_denied", "destination denied by ChatGPT Relay egress policy")
	default:
		writeLocalAPIError(w, http.StatusForbidden, "plain_http_unsupported", "only HTTPS CONNECT or managed MITM / unmanaged direct hosts are supported")
	}
}

// forwardDirectHTTP forwards non-managed plain HTTP requests (such as local or intranet
// HTTP MCP servers) through the configured localnet upstream dialer (with loopback bypass),
// without injecting any X-Relay-* or OpenAI credentials.
func (s *Server) forwardDirectHTTP(w http.ResponseWriter, r *http.Request) {
	targetHostPort := r.URL.Host
	if targetHostPort == "" {
		targetHostPort = r.Host
	}
	if targetHostPort == "" {
		writeLocalAPIError(w, http.StatusBadRequest, "missing_host", "plain HTTP proxy request missing target host")
		return
	}
	// Prevent self-proxy loop back into our own proxy listener.
	if s.isSelfProxyTarget(targetHostPort) {
		writeLocalAPIError(w, http.StatusLoopDetected, "proxy_loop", "refusing to proxy request back to local daemon proxy port")
		return
	}

	targetURL := *r.URL
	if targetURL.Scheme == "" {
		targetURL.Scheme = "http"
	}
	targetURL.Host = targetHostPort

	if isLocalWebSocketUpgrade(r) {
		s.forwardDirectWebSocket(w, r, &targetURL)
		return
	}

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), r.Body)
	if err != nil {
		writeLocalAPIError(w, http.StatusBadGateway, "direct_request_error", "invalid request target")
		return
	}
	outReq.Host = targetHostPort
	outReq.ContentLength = r.ContentLength
	for k, vals := range r.Header {
		lk := strings.ToLower(k)
		if _, hop := localHopByHop[lk]; hop {
			continue
		}
		if lk == "host" || lk == "content-length" || strings.HasPrefix(lk, "x-relay-") || strings.HasPrefix(lk, "x-recodex-") {
			continue
		}
		for _, v := range vals {
			outReq.Header.Add(k, v)
		}
	}
	if len(r.Header.Values("User-Agent")) == 0 {
		outReq.Header["User-Agent"] = []string{""}
	}

	resp, err := s.doDirectHTTP(outReq)
	if err != nil {
		writeLocalAPIError(w, http.StatusBadGateway, "direct_upstream_error", "direct HTTP request failed: "+err.Error())
		return
	}
	defer resp.Body.Close()

	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if _, hop := localHopByHop[lk]; hop {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	if flusher != nil && isLocalStreamingContentType(resp.Header.Get("Content-Type")) {
		flusher.Flush()
	}
	bp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bp)
	buf := *bp
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if rerr != nil {
			return
		}
	}
}

func (s *Server) forwardDirectWebSocket(w http.ResponseWriter, r *http.Request, targetURL *url.URL) {
	dialAddr := targetURL.Host
	if _, _, err := net.SplitHostPort(dialAddr); err != nil {
		dialAddr = net.JoinHostPort(targetURL.Hostname(), "80")
	}
	upConn, err := s.dialDirectContext(r.Context(), "tcp", dialAddr)
	if err != nil {
		writeLocalAPIError(w, http.StatusBadGateway, "direct_ws_dial_failed", err.Error())
		return
	}
	defer func() {
		if upConn != nil {
			_ = upConn.Close()
		}
	}()

	upReq := &http.Request{
		Method:     r.Method,
		URL:        &url.URL{Path: targetURL.Path, RawQuery: targetURL.RawQuery},
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Host:       targetURL.Host,
		Header:     make(http.Header),
	}
	for k, vals := range r.Header {
		lk := strings.ToLower(k)
		if lk == "host" || lk == "proxy-authorization" || lk == "proxy-connection" || strings.HasPrefix(lk, "x-relay-") || strings.HasPrefix(lk, "x-recodex-") {
			continue
		}
		for _, v := range vals {
			upReq.Header.Add(k, v)
		}
	}
	if len(r.Header.Values("User-Agent")) == 0 {
		upReq.Header["User-Agent"] = []string{""}
	}
	upReq.Header.Set("Connection", "Upgrade")
	upReq.Header.Set("Upgrade", "websocket")
	if err := upReq.Write(upConn); err != nil {
		writeLocalAPIError(w, http.StatusBadGateway, "direct_ws_write_error", err.Error())
		return
	}
	upReader := bufio.NewReaderSize(upConn, 32*1024)
	upResp, err := http.ReadResponse(upReader, upReq)
	if err != nil {
		writeLocalAPIError(w, http.StatusBadGateway, "direct_ws_read_error", err.Error())
		return
	}
	if upResp.StatusCode != http.StatusSwitchingProtocols {
		defer upResp.Body.Close()
		for k, vals := range upResp.Header {
			if _, hop := localHopByHop[strings.ToLower(k)]; hop {
				continue
			}
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(upResp.StatusCode)
		_, _ = io.Copy(w, upResp.Body)
		return
	}
	rc := http.NewResponseController(w)
	clientConn, clientRW, err := rc.Hijack()
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "hijack_failed", err.Error())
		return
	}
	var sb strings.Builder
	sb.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	writeSortedHTTP101Headers(&sb, upResp.Header, nil)
	sb.WriteString("\r\n")
	if _, err := clientConn.Write([]byte(sb.String())); err != nil {
		_ = clientConn.Close()
		return
	}
	upFull := &relayBufferedConn{Conn: upConn, r: upReader}
	clientFull := &relayBufferedConn{Conn: clientConn, r: clientRW.Reader}
	upConn = nil
	spliceConns(clientFull, upFull)
}

func (s *Server) isSelfProxyTarget(hostPort string) bool {
	addrs := s.Addrs()
	tHost, tPort, err := splitHostPortDefault(hostPort, "80")
	if err != nil {
		return false
	}
	tn := egress.NormalizeHost(tHost)
	for _, listenAddr := range []string{addrs.ProxyAddr, addrs.ClaudeProxyAddr, addrs.ClaudeDesktopProxyAddr} {
		if listenAddr == "" {
			continue
		}
		pHost, pPort, perr := net.SplitHostPort(listenAddr)
		if perr != nil || tPort != pPort {
			continue
		}
		pn := egress.NormalizeHost(pHost)
		if tn == pn || (tn == "localhost" && pn == "127.0.0.1") {
			return true
		}
	}
	return false
}

func (s *Server) handleProxyConnect(w http.ResponseWriter, r *http.Request) {
	s.handleProxyConnectWithPolicy(w, r, s.cfg.EgressPolicy)
}

func (s *Server) handleProxyConnectWithPolicy(w http.ResponseWriter, r *http.Request, policy egress.Policy) {
	s.handleProxyConnectWithPolicyAndSurface(w, r, policy, "")
}

func (s *Server) handleProxyConnectWithPolicyAndSurface(w http.ResponseWriter, r *http.Request, policy egress.Policy, relaySurface string) {
	host, port, err := splitHostPortDefault(r.Host, "443")
	if err != nil {
		http.Error(w, "invalid CONNECT target", http.StatusBadRequest)
		return
	}
	normHost := egress.NormalizeHost(host)
	mode := policy.ModeFor(normHost)

	switch mode {
	case egress.ModeMITM:
		if port != "443" {
			http.Error(w, "ChatGPT Relay: managed MITM host requires port 443", http.StatusForbidden)
			return
		}
		clientConn, err := hijackConnectOK(w)
		if err != nil {
			return
		}
		s.serveMITMTLSWithPolicy(clientConn, normHost, "proxy-mitm", policy)

	case egress.ModePortal:
		if port != "443" {
			http.Error(w, "ChatGPT Relay: portal host requires port 443", http.StatusForbidden)
			return
		}
		clientConn, err := hijackConnectOK(w)
		if err != nil {
			return
		}
		s.serveMITMTLSWithPolicy(clientConn, normHost, "portal", policy)

	case egress.ModeRelay:
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		upConn, err := s.dialGatewayTCPRelayWithSurface(ctx, normHost, port, relaySurface)
		cancel()
		if err != nil {
			http.Error(w, "ChatGPT Relay: tcp-relay failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		clientConn, err := hijackConnectOK(w)
		if err != nil {
			_ = upConn.Close()
			return
		}
		if !s.trackActiveConn(clientConn) {
			_ = upConn.Close()
			return
		}
		defer s.untrackActiveConn(clientConn)
		if !s.trackActiveConn(upConn) {
			_ = clientConn.Close()
			return
		}
		defer s.untrackActiveConn(upConn)
		spliceConns(clientConn, upConn)

	case egress.ModeDeny:
		if policy.AllowsScopedMITM(normHost) {
			if port != "443" {
				http.Error(w, "ChatGPT Relay: managed MITM host requires port 443", http.StatusForbidden)
				return
			}
			clientConn, err := hijackConnectOK(w)
			if err != nil {
				return
			}
			s.serveMITMTLSWithPolicy(clientConn, normHost, "proxy-mitm", policy)
			return
		}
		http.Error(w, "ChatGPT Relay: destination denied by egress policy", http.StatusForbidden)

	case egress.ModeDirect:
		upConn, err := s.dialDirectContext(r.Context(), "tcp", net.JoinHostPort(host, port))
		if err != nil {
			http.Error(w, "direct connect failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		clientConn, err := hijackConnectOK(w)
		if err != nil {
			_ = upConn.Close()
			return
		}
		if !s.trackActiveConn(clientConn) {
			_ = upConn.Close()
			return
		}
		defer s.untrackActiveConn(clientConn)
		if !s.trackActiveConn(upConn) {
			_ = clientConn.Close()
			return
		}
		defer s.untrackActiveConn(upConn)
		spliceConns(clientConn, upConn)
	}
}

// handleTransparentConn handles raw TLS connections forwarded from 127.0.0.1:443
// by relay-net-helper (matching ReSub's client/daemon/transparent.go).
func (s *Server) handleTransparentConn(conn net.Conn) {
	sni, replayConn, err := pki.PeekClientHelloSNI(conn, 5*time.Second)
	if err != nil {
		_ = conn.Close()
		return
	}
	normSNI := egress.NormalizeHost(sni)
	if !s.cfg.EgressPolicy.IsManaged(normSNI) {
		_ = conn.Close()
		return
	}

	switch s.cfg.EgressPolicy.ModeFor(normSNI) {
	case egress.ModeMITM:
		s.serveMITMTLS(replayConn, normSNI, "desktop-transparent")
	case egress.ModePortal:
		s.serveMITMTLS(replayConn, normSNI, "portal")
	case egress.ModeRelay:
		if !s.trackActiveConn(replayConn) {
			return
		}
		defer s.untrackActiveConn(replayConn)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		upConn, err := s.dialGatewayTCPRelay(ctx, normSNI, "443")
		cancel()
		if err != nil {
			_ = conn.Close()
			return
		}
		if !s.trackActiveConn(upConn) {
			_ = replayConn.Close()
			return
		}
		defer s.untrackActiveConn(upConn)
		spliceConns(replayConn, upConn)
	case egress.ModeDeny:
		if s.cfg.EgressPolicy.AllowsScopedMITM(normSNI) {
			s.serveMITMTLS(replayConn, normSNI, "desktop-transparent")
			return
		}
		_ = conn.Close()
	default:
		_ = conn.Close()
	}
}

func hijackConnectOK(w http.ResponseWriter) (net.Conn, error) {
	rc := http.NewResponseController(w)
	conn, rw, err := rc.Hijack()
	if err != nil {
		http.Error(w, "hijack failed: "+err.Error(), http.StatusInternalServerError)
		return nil, err
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if rw.Reader.Buffered() > 0 {
		return &relayBufferedConn{Conn: conn, r: rw.Reader}, nil
	}
	return conn, nil
}

func splitHostPortDefault(hostport, defPort string) (string, string, error) {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return "", "", errors.New("empty host")
	}
	if strings.Contains(hostport, ":") {
		h, p, err := net.SplitHostPort(hostport)
		if err == nil {
			return h, p, nil
		}
	}
	return hostport, defPort, nil
}
