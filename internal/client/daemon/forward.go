package daemon

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/klauspost/compress/zstd"

	"chatgpt-relay/internal/dummyauth"
	"chatgpt-relay/internal/protocol/egress"
	"chatgpt-relay/internal/protocol/wire"
)

var localHopByHop = map[string]struct{}{
	"connection":          {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"proxy-connection":    {},
	"te":                  {},
	"trailer":             {},
	"transfer-encoding":   {},
	"upgrade":             {},
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

const (
	minHopZstdCompressBytes = 4 * 1024
	maxHopZstdCompressBytes = 16 * 1024 * 1024
	minHopZstdSavingsBytes  = 512
)

var (
	hopZstdEncoderPool = sync.Pool{
		New: func() any {
			enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
			if err != nil {
				return nil
			}
			return enc
		},
	}
	httpGatewayRetryDelays          = []time.Duration{150 * time.Millisecond, 400 * time.Millisecond}
	httpGatewayMutationRetryDelays  = []time.Duration{200 * time.Millisecond, 500 * time.Millisecond}
	wsGatewayPooledHandshakeTimeout = 6 * time.Second
	wsGatewayFreshHandshakeTimeout  = 15 * time.Second
	wsGatewayRetryDelay             = 250 * time.Millisecond
)

func isSafeIdempotentMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func isHopZstdCompressible(contentType, contentEncoding string) bool {
	if strings.TrimSpace(contentEncoding) != "" {
		return false
	}
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if ct == "" {
		return false
	}
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	if ct == "application/json" ||
		strings.HasSuffix(ct, "+json") ||
		strings.HasPrefix(ct, "text/") ||
		ct == "application/x-www-form-urlencoded" ||
		ct == "application/javascript" ||
		ct == "application/xml" ||
		strings.HasSuffix(ct, "+xml") ||
		ct == "application/ndjson" ||
		ct == "application/x-ndjson" ||
		ct == "application/jsonl" {
		return true
	}
	return false
}

func maybeCompressHopBody(spooled *SpooledBody, hdr http.Header) ([]byte, bool) {
	if spooled == nil {
		return nil, false
	}
	sz := spooled.Size()
	if sz < minHopZstdCompressBytes || sz > maxHopZstdCompressBytes {
		return nil, false
	}
	if !isHopZstdCompressible(hdr.Get("Content-Type"), hdr.Get("Content-Encoding")) {
		return nil, false
	}
	var raw []byte
	if spooled.file == nil {
		raw = spooled.mem
	} else {
		r, err := spooled.Reader()
		if err != nil || r == nil {
			return nil, false
		}
		b, err := io.ReadAll(io.LimitReader(r, maxHopZstdCompressBytes+1))
		if err != nil || int64(len(b)) != sz {
			return nil, false
		}
		raw = b
	}
	if len(raw) < minHopZstdCompressBytes {
		return nil, false
	}
	enc, _ := hopZstdEncoderPool.Get().(*zstd.Encoder)
	if enc == nil {
		var err error
		enc, err = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
		if err != nil {
			return nil, false
		}
	}
	compressed := enc.EncodeAll(raw, make([]byte, 0, len(raw)/4))
	hopZstdEncoderPool.Put(enc)
	if len(compressed) == 0 || len(compressed)+minHopZstdSavingsBytes > len(raw) || len(compressed)*10 > len(raw)*9 {
		return nil, false
	}
	return compressed, true
}

func isTransientDaemonGatewayErr(ctx context.Context, err error) bool {
	if err == nil || (ctx != nil && ctx.Err() != nil) {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	lower := strings.ToLower(err.Error())
	for _, perm := range []string{"x509:", "certificate", "tls: bad", "tls: unknown", "tls: alert", "unsupported protocol"} {
		if strings.Contains(lower, perm) {
			return false
		}
	}
	if errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNABORTED) {
		return true
	}
	for _, marker := range []string{
		"connection reset",
		"broken pipe",
		"unexpected eof",
		"forcibly closed",
		"aborted by the software",
		"use of closed network connection",
		"server closed idle connection",
		"goaway",
		"refused_stream",
		"http2: client conn is closed",
		"http2: client connection lost",
		"http2: client connection force closed",
		"no cached connection",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isStrictlyPreExecutionGatewayErr(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	for _, marker := range []string{
		"refused_stream",
		"goaway",
		"server closed idle connection",
		"http2: client conn is closed",
		"no cached connection",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// isPreSendDialOrTLSTimeout identifies TCP dial or TLS handshake timeouts that
// occur strictly BEFORE any HTTP request bytes are sent, making a retry on a
// fresh TCP socket safe for both GET and POST during WAN packet loss.
func isPreSendDialOrTLSTimeout(ctx context.Context, err error) bool {
	if err == nil || (ctx != nil && ctx.Err() != nil) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "tls handshake timeout") ||
		(strings.Contains(lower, "dial tcp") && strings.Contains(lower, "timeout")) {
		return true
	}
	return false
}

// isPreSendNetworkErr identifies transient pre-send dial, DNS, routing, local-proxy,
// or TLS-handshake network errors that occur strictly BEFORE any HTTP request bytes
// reach the central gateway (e.g. brief Wi-Fi reconnect, DHCP renewal, or Clash restart).
// Permanent TLS certificate/protocol errors are strictly excluded.
func isPreSendNetworkErr(ctx context.Context, err error) bool {
	if err == nil || (ctx != nil && ctx.Err() != nil) {
		return false
	}
	lower := strings.ToLower(err.Error())
	for _, perm := range []string{"x509:", "certificate", "tls: bad", "tls: unknown", "tls: alert", "unsupported protocol"} {
		if strings.Contains(lower, perm) {
			return false
		}
	}
	if isPreSendDialOrTLSTimeout(ctx, err) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	for _, marker := range []string{
		"no such host",
		"temporary failure in name resolution",
		"server misbehaving",
		"network is unreachable",
		"no route to host",
		"host is unreachable",
		"unreachable network",
		"unreachable host",
		"connection refused",
		"no connection could be made",
		"proxyconnect",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isEdgeGatewayRetryStatus(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	if resp.StatusCode != http.StatusBadGateway &&
		resp.StatusCode != http.StatusServiceUnavailable &&
		resp.StatusCode != http.StatusGatewayTimeout {
		return false
	}
	if resp.Header.Get(wire.HeaderTrackingID) != "" || resp.Header.Get(wire.HeaderServerFeatures) != "" {
		return false
	}
	return !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/json")
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx == nil || ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

var (
	// Defense-in-depth HTML bootstrap JSON/Remix token scrubbers.
	reBootstrapSecretKV        = regexp.MustCompile(`("(?:refreshToken|refresh_token|idToken|id_token)"\s*:\s*)"([^"]*)"`)
	reBootstrapSecretKVEscaped = regexp.MustCompile(`(\\"(?:refreshToken|refresh_token|idToken|id_token)\\"\s*:\s*\\")([^\\"]*)(\\")`)
	reBootstrapAccessKV        = regexp.MustCompile(`("accessToken"\s*:\s*)"([^"]+)"`)
	reBootstrapAccessKVEscaped = regexp.MustCompile(`(\\"accessToken\\"\s*:\s*\\")([^\\"]+)(\\")`)
	reBootstrapTurboAccess     = regexp.MustCompile(`("accessToken"\s*,\s*)"(eyJ[^"]+|sk-[^"]+|sess-[^"]+)"`)
	reBootstrapTurboAccessEsc  = regexp.MustCompile(`(\\"accessToken\\"\s*,\s*\\")(eyJ[^\\"]+|sk-[^\\"]+|sess-[^\\"]+)(\\")`)
)

func hasBlockedUpstreamKeyPrefix(tok string) bool {
	tok = strings.TrimSpace(tok)
	if dummyauth.IsClaudeDummyToken(tok) {
		return false
	}
	return strings.HasPrefix(tok, "sk-") ||
		strings.HasPrefix(tok, "sess-") ||
		strings.HasPrefix(tok, "ya29.") ||
		strings.HasPrefix(tok, "1//") ||
		strings.HasPrefix(tok, "AIza") ||
		strings.HasPrefix(tok, "GOCSPX-")
}

// isEphemeralRealtimeSecret reports whether tok is a short-lived OpenAI Realtime
// ephemeral client secret (minted by /v1/realtime/client_secrets, prefixed "ek_").
// Permanent API keys (sk- / sess-) are always hard-blocked before this is ever called.
func isEphemeralRealtimeSecret(tok string) bool {
	tok = strings.TrimSpace(tok)
	if len(tok) < 16 || !strings.HasPrefix(tok, "ek_") || hasBlockedUpstreamKeyPrefix(tok) {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

// Some successful calls acknowledge setup with just an opaque ID. That is
// not an SDP answer. Match the entire receipt, not arbitrary voice JSON.
var voiceCallReceipt = regexp.MustCompile(`^\s*\{\s*"call_id"\s*:\s*"[A-Za-z0-9_-]{1,256}"\s*\}\s*$`)

func isVoiceSDPResponse(r *http.Request, contentType string) bool {
	if strings.Contains(strings.ToLower(contentType), "application/sdp") {
		return true
	}
	path := strings.ToLower(strings.TrimSuffix(r.URL.Path, "/"))
	for _, suffix := range []string{"/calls", "/sd", "/wm", "/realtime", "/live"} {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}
	return false
}

func isRealtimeVoiceRequest(r *http.Request, originalHost string) bool {
	if r == nil {
		return false
	}
	return egress.IsRealtimeVoiceURL(originalHost, r.URL)
}

func checkBlockedAuthHeaderValue(auth string) error {
	auth = strings.TrimSpace(auth)
	if auth == "" {
		return nil
	}
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		if hasBlockedUpstreamKeyPrefix(auth[7:]) {
			return errors.New("blocked real upstream API key on employee device; use managed dummy credentials")
		}
		return nil
	}
	if len(auth) > 6 && strings.EqualFold(auth[:6], "Basic ") {
		rawCred := strings.TrimSpace(auth[6:])
		if hasBlockedUpstreamKeyPrefix(rawCred) {
			return errors.New("blocked real upstream API key on employee device; use managed dummy credentials")
		}
		if decoded, err := base64.StdEncoding.DecodeString(rawCred); err == nil {
			user, pass, found := strings.Cut(string(decoded), ":")
			if hasBlockedUpstreamKeyPrefix(user) || (found && hasBlockedUpstreamKeyPrefix(pass)) {
				return errors.New("blocked real upstream API key in Basic Authorization header on employee device")
			}
		}
		return nil
	}
	// Check raw or other scheme payloads as well.
	fields := strings.Fields(auth)
	for _, f := range fields {
		if hasBlockedUpstreamKeyPrefix(f) {
			return errors.New("blocked real upstream API key on employee device; use managed dummy credentials")
		}
	}
	return nil
}

// routeAllowsNonDummyAuth reports whether (originalHost, r) is an explicitly isolated
// route permitted to carry non-dummy third-party / sandbox / legacy portal credentials.
// Real `sk-` / `sess-` keys are ALWAYS hard-blocked regardless of this function.
func routeAllowsNonDummyAuth(r *http.Request, originalHost string) bool {
	host := egress.NormalizeHost(originalHost)
	cleanPath := "/"
	if r != nil && r.URL != nil {
		cleanPath = path.Clean("/" + strings.TrimPrefix(r.URL.Path, "/"))
	}
	switch {
	case egress.IsPortalPreviewHost(host):
		// Preview sandbox apps may use arbitrary app-level auth on every path
		// EXCEPT /_portals/native-session, which authenticates against OpenAI edge.
		return cleanPath != "/_portals/native-session"

	case egress.IsCodexPortalsHost(host):
		// codex-portals.api.openai.com uses short-lived legacy Portal JWTs unless
		// x-portals-auth-mode is explicitly "oauth".
		if r == nil {
			return false
		}
		return !strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Portals-Auth-Mode")), "oauth")

	case host == "auth.openai.com" && strings.HasPrefix(cleanPath, "/oauth/"):
		// Third-party OAuth on auth.openai.com/oauth/* (including RFC 6749 Basic auth
		// and third-party tokens). First-party SIWC browser-grants still uses dummy JWT.
		return cleanPath != "/oauth/siwc/browser-grants"

	default:
		return false
	}
}

var (
	errInnerAuthProviderMismatch = errors.New("local dummy JWT provider does not match target host")
	errInnerAuthClientDenied     = errors.New("non-antigravity Google OAuth client_id is not permitted on this relay")
)

func queryContainsBlockedUpstreamSecret(rawQuery string) bool {
	if rawQuery == "" {
		return false
	}
	for _, part := range strings.FieldsFunc(rawQuery, func(r rune) bool { return r == '&' || r == ';' }) {
		if part == "" {
			continue
		}
		_, vRaw, hasEq := strings.Cut(part, "=")
		if !hasEq {
			vRaw = part
		}
		if hasBlockedUpstreamKeyPrefix(vRaw) {
			return true
		}
		if vDec, err := url.QueryUnescape(vRaw); err == nil && hasBlockedUpstreamKeyPrefix(vDec) {
			return true
		}
	}
	return false
}

// verifyInnerAuth ensures local callers cannot accidentally leak real OpenAI credentials
// through the local daemon while remaining route-aware for Dot Preview sandboxes,
// legacy Codex Portals tunnels, and third-party auth.openai.com/oauth/* flows.
func (s *Server) verifyInnerAuth(r *http.Request, originalHost string) error {
	// 1. Hard-block real OpenAI & Google credential prefixes EVERYWHERE with zero route exceptions.
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if err := checkBlockedAuthHeaderValue(auth); err != nil {
		return err
	}
	for _, xoa := range r.Header.Values("X-OpenAI-Authorization") {
		if err := checkBlockedAuthHeaderValue(xoa); err != nil {
			return err
		}
	}
	for _, googKey := range r.Header.Values("X-Goog-Api-Key") {
		if hasBlockedUpstreamKeyPrefix(googKey) {
			return errors.New("blocked real upstream Google API key on employee device; use managed dummy credentials")
		}
		if egress.IsAntigravityHost(originalHost) && strings.TrimSpace(googKey) != "" {
			return errors.New("x-goog-api-key is not permitted on managed Antigravity hosts; use managed dummy credentials")
		}
	}
	for _, apiKey := range r.Header.Values("X-Api-Key") {
		keyVal := strings.TrimSpace(apiKey)
		if keyVal == "" {
			continue
		}
		if hasBlockedUpstreamKeyPrefix(keyVal) {
			return errors.New("blocked real upstream API key on employee device; use managed dummy credentials")
		}
		if dummyauth.IsClaudeDummyToken(keyVal) {
			if !egress.IsClaudeHost(originalHost) {
				return errInnerAuthProviderMismatch
			}
			continue
		}
		if egress.IsClaudeHost(originalHost) {
			return errors.New("x-api-key on managed Claude host must use managed dummy credentials")
		}
	}
	for _, rawCookie := range r.Header.Values("Cookie") {
		for _, part := range strings.Split(rawCookie, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok {
				continue
			}
			val := strings.TrimSpace(v)
			if val == "" {
				continue
			}
			if hasBlockedUpstreamKeyPrefix(val) {
				return errors.New("blocked real upstream session cookie on employee device; use managed dummy credentials")
			}
			if strings.EqualFold(strings.TrimSpace(k), "sessionKey") && dummyauth.IsClaudeDummyToken(val) && !egress.IsClaudeHost(originalHost) {
				return errInnerAuthProviderMismatch
			}
		}
	}
	if r.URL != nil && r.URL.RawQuery != "" && queryContainsBlockedUpstreamSecret(r.URL.RawQuery) {
		return errors.New("blocked real upstream credential in query parameter on employee device; use managed dummy credentials")
	}
	if egress.IsAntigravityScopedHost(originalHost) {
		params := peekOAuthParams(r)
		for _, v := range params {
			if hasBlockedUpstreamKeyPrefix(v) {
				return errors.New("blocked real upstream Google credential in OAuth payload on employee device; use managed dummy credentials")
			}
		}
		normHost := egress.NormalizeHost(originalHost)
		cleanPath := ""
		if r.URL != nil {
			cleanPath = path.Clean("/" + strings.TrimPrefix(r.URL.Path, "/"))
		}
		if (normHost == "accounts.google.com" && (cleanPath == "/o/oauth2/auth" || cleanPath == "/o/oauth2/v2/auth")) ||
			(normHost == "oauth2.googleapis.com" && cleanPath == "/token") {
			if cid := strings.TrimSpace(params["client_id"]); cid != "" && !dummyauth.IsAntigravityOAuthClientID(cid) {
				return errInnerAuthClientDenied
			}
		}
	}
	for _, hdrVal := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, part := range strings.Split(hdrVal, ",") {
			p := strings.TrimSpace(part)
			if strings.HasPrefix(p, "openai-bearer.") {
				if hasBlockedUpstreamKeyPrefix(strings.TrimPrefix(p, "openai-bearer.")) {
					return errors.New("blocked real upstream API key on employee device; use managed dummy credentials")
				}
			} else if strings.HasPrefix(p, "openai-insecure-api-key.") {
				if hasBlockedUpstreamKeyPrefix(strings.TrimPrefix(p, "openai-insecure-api-key.")) {
					return errors.New("blocked real upstream API key on employee device; use managed dummy credentials")
				}
			} else if hasBlockedUpstreamKeyPrefix(p) {
				return errors.New("blocked real upstream API key on employee device; use managed dummy credentials")
			}
		}
	}

	// 2. Route-aware exemption for non-dummy credentials (still subject to sk-/sess- block above).
	if routeAllowsNonDummyAuth(r, originalHost) {
		return nil
	}

	// 3. Default managed OpenAI routes require valid device-signed dummy JWT if auth is supplied
	//    (with strictly scoped allowance for short-lived ek_ ephemeral secrets on Realtime Voice routes).
	realtimeRoute := isRealtimeVoiceRequest(r, originalHost)
	checkDummyToken := func(tok string) error {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			return nil
		}
		if hasBlockedUpstreamKeyPrefix(tok) {
			return errors.New("blocked real upstream API key on employee device; use managed dummy credentials")
		}
		if realtimeRoute && isEphemeralRealtimeSecret(tok) {
			return nil
		}
		b, _ := s.currentAuth()
		if b == nil {
			return errors.New("device is not enrolled")
		}
		if dummyauth.IsClaudeDummyToken(tok) {
			if egress.ProviderForHost(originalHost) != egress.ProviderClaude {
				return errInnerAuthProviderMismatch
			}
			return nil
		}
		if b.DummyJWTSecret != "" {
			claims, err := dummyauth.VerifyDummyJWT(tok, b.DummyJWTSecret, time.Now().UTC())
			if err != nil || claims.DeviceID != b.DeviceID {
				return errors.New("local Authorization token does not match enrolled device dummy JWT (blocked potential credential leak)")
			}
			claimProv := strings.ToLower(strings.TrimSpace(claims.Provider))
			if claimProv == "" {
				claimProv = egress.ProviderChatGPT
			}
			if claimProv != egress.ProviderForHost(originalHost) {
				return errInnerAuthProviderMismatch
			}
		}
		return nil
	}

	if auth != "" {
		if len(auth) <= 7 || !strings.EqualFold(auth[:7], "Bearer ") {
			return errors.New("unsupported Authorization format on local daemon")
		}
		if err := checkDummyToken(auth[7:]); err != nil {
			return err
		}
	}

	// Native Windows Skydive sends X-OpenAI-Authorization with a raw JWT (no "Bearer " prefix)
	// on Statsig /v1/initialize and /ces/v1/rgstr; validate both raw and Bearer forms.
	for _, xoaRaw := range r.Header.Values("X-OpenAI-Authorization") {
		xoa := strings.TrimSpace(xoaRaw)
		if xoa == "" {
			continue
		}
		if len(xoa) > 7 && strings.EqualFold(xoa[:7], "Bearer ") {
			xoa = strings.TrimSpace(xoa[7:])
		}
		if err := checkDummyToken(xoa); err != nil {
			return err
		}
	}

	for _, hdrVal := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, part := range strings.Split(hdrVal, ",") {
			p := strings.TrimSpace(part)
			if strings.HasPrefix(p, "openai-bearer.") {
				if err := checkDummyToken(strings.TrimPrefix(p, "openai-bearer.")); err != nil {
					return err
				}
			} else if strings.HasPrefix(p, "openai-insecure-api-key.") {
				if err := checkDummyToken(strings.TrimPrefix(p, "openai-insecure-api-key.")); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// sealDeviceEnvelope strips any untrusted X-Relay-* headers and signs the request with
// the enrolled device's Ed25519 private key using the canonical 7-field signature protocol.
func (s *Server) sealDeviceEnvelope(hdr http.Header, method, rawPath, originalHost, surface, clientStack, headerOrder string) (string, error) {
	b, priv := s.currentAuth()
	if b == nil || len(priv) == 0 {
		return "", errors.New("daemon has no active device enrollment / signing key")
	}

	for k := range hdr {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-relay-") || strings.HasPrefix(lk, "x-recodex-") {
			delete(hdr, k)
		}
	}

	trackingID := wire.NewTrackingID()
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	nonce, err := wire.RandomHex(16)
	if err != nil {
		return "", err
	}

	sig, err := wire.SignEnvelope(priv, method, rawPath, b.SK, b.DeviceID, wire.Version, ts, nonce)
	if err != nil {
		return "", err
	}

	hdr.Set(wire.HeaderSK, b.SK)
	hdr.Set(wire.HeaderDeviceID, b.DeviceID)
	hdr.Set(wire.HeaderClientVersion, wire.Version)
	hdr.Set(wire.HeaderTs, ts)
	hdr.Set(wire.HeaderNonce, nonce)
	hdr.Set(wire.HeaderSignature, sig)
	hdr.Set(wire.HeaderTrackingID, trackingID)
	if originalHost != "" {
		hdr.Set(wire.HeaderOriginalHost, egress.NormalizeHost(originalHost))
	}
	if surface != "" {
		hdr.Set(wire.HeaderSurface, surface)
	}
	if clientStack != "" {
		hdr.Set(wire.HeaderClientStack, clientStack)
	}
	if headerOrder != "" {
		hdr.Set(wire.HeaderHeaderOrder, headerOrder)
	}
	return trackingID, nil
}

func writeSortedHTTP101Headers(sb *strings.Builder, hdr http.Header, skip func(string) bool) {
	keys := make([]string, 0, len(hdr))
	for k := range hdr {
		if skip != nil && skip(k) {
			continue
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		for _, v := range hdr[k] {
			sb.WriteString(k)
			sb.WriteString(": ")
			sb.WriteString(v)
			sb.WriteString("\r\n")
		}
	}
}

func isLocalWebSocketUpgrade(r *http.Request) bool {
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	for _, connVal := range r.Header.Values("Connection") {
		for _, part := range strings.Split(connVal, ",") {
			if strings.EqualFold(strings.TrimSpace(part), "upgrade") {
				return true
			}
		}
	}
	return false
}

func openLocalDeflateReader(r io.Reader) (io.ReadCloser, error) {
	br := bufio.NewReader(r)
	peek, err := br.Peek(2)
	if len(peek) == 0 {
		if err == io.EOF {
			return nil, io.ErrUnexpectedEOF
		}
		if err != nil {
			return nil, err
		}
	}
	if len(peek) == 2 && (peek[0]&0x0F) == 8 && (peek[0]>>4) <= 7 && (peek[1]&0x20) == 0 && (uint16(peek[0])<<8|uint16(peek[1]))%31 == 0 {
		return zlib.NewReader(br)
	}
	return flate.NewReader(br), nil
}

func isHTMLContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	return ct == "text/html" || ct == "application/xhtml+xml"
}

// stripStaleClaudeRoutingHintCookie removes stale Anthropic `routingHint=sk-ant-rh-*` cookies
// that older server versions (<=1.6.77) forwarded to Claude Desktop's Electron cookie jar.
// Those cookies start with "sk-" and would otherwise trip verifyInnerAuth's real-key blocker
// with HTTP 401 on every claude.ai request forever. Real auth cookies (sessionKey=sk-ant-sid*,
// OAuth tokens, API keys) and non-Claude hosts are NEVER exempted.
func stripStaleClaudeRoutingHintCookie(r *http.Request, originalHost string) bool {
	h := egress.NormalizeHost(originalHost)
	if h != "claude.ai" && h != "claude.com" {
		return false
	}
	values := r.Header.Values("Cookie")
	if len(values) == 0 {
		return false
	}
	stripped := false
	rebuilt := make([]string, 0, len(values))
	for _, raw := range values {
		var keep []string
		for _, pair := range strings.Split(raw, ";") {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				continue
			}
			k, v, ok := strings.Cut(pair, "=")
			cleanV := strings.Trim(strings.TrimSpace(v), "\"")
			if ok && strings.EqualFold(strings.TrimSpace(k), "routingHint") &&
				strings.HasPrefix(strings.ToLower(cleanV), "sk-ant-rh-") {
				stripped = true
				continue
			}
			keep = append(keep, pair)
		}
		if len(keep) > 0 {
			rebuilt = append(rebuilt, strings.Join(keep, "; "))
		}
	}
	if !stripped {
		return false
	}
	r.Header.Del("Cookie")
	for _, line := range rebuilt {
		r.Header.Add("Cookie", line)
	}
	return true
}

func requestHasCookieValue(r *http.Request, name, wantVal string) bool {
	if r == nil || wantVal == "" {
		return false
	}
	for _, raw := range r.Header.Values("Cookie") {
		for _, pair := range strings.Split(raw, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(pair), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), name) && strings.TrimSpace(v) == wantVal {
				return true
			}
		}
	}
	return false
}

func respSetsCookieNamed(hdr http.Header, name string) bool {
	for _, raw := range hdr.Values("Set-Cookie") {
		if eq := strings.IndexByte(raw, '='); eq > 0 {
			if strings.EqualFold(strings.TrimSpace(raw[:eq]), name) {
				return true
			}
		}
	}
	return false
}

func isClaudeDummySessionSeedPath(reqPath string) bool {
	p := path.Clean("/" + strings.TrimPrefix(reqPath, "/"))
	switch p {
	case "/", "/new", "/api/bootstrap", "/edge-api/bootstrap", "/api/organizations", "/api/auth/current_account", "/api/desktop/features":
		return true
	default:
		return false
	}
}

// forwardToGateway forwards a captured local HTTP/SSE/WebSocket request to the central
// server domain wrapped in the Ed25519 7-field signed envelope.
func (s *Server) forwardToGateway(w http.ResponseWriter, r *http.Request, originalHost, surface, clientStack, headerOrder string) {
	// All gateway traffic (including plain HTTP and live WebSockets) holds
	// a shared lease. An automatic restart can claim it only between turns.
	if !s.updates.beginForward() {
		w.Header().Set("Retry-After", "2")
		writeLocalAPIError(w, http.StatusServiceUnavailable, "client_restarting", "客户端正在更新，请稍后重试")
		return
	}
	defer s.updates.inFlight.Add(-1)
	stripPanelCookies(r)
	clearedStaleRoutingHint := stripStaleClaudeRoutingHintCookie(r, originalHost)
	if err := s.verifyInnerAuth(r, originalHost); err != nil {
		switch {
		case errors.Is(err, errInnerAuthProviderMismatch):
			writeLocalAPIError(w, http.StatusForbidden, "provider_mismatch", err.Error())
		case errors.Is(err, errInnerAuthClientDenied):
			writeLocalAPIError(w, http.StatusForbidden, "oauth_client_denied", err.Error())
		default:
			if egress.NormalizeHost(originalHost) == "chatgpt.com" && r.URL.Path == "/backend-api/codex/responses" {
				// Keep a local, expiring signal only. Never record the credential
				// or infer which of several desktop / CLI processes sent it.
				if owner := s.updateScope(); owner != "" {
					s.desktopBlock.Store(&desktopAuthNotice{owner: owner, until: time.Now().Add(10 * time.Minute)})
				}
			}
			writeLocalAPIError(w, http.StatusUnauthorized, "inner_auth_blocked", err.Error())
		}
		return
	}

	b, _ := s.currentAuth()
	if b == nil {
		writeLocalAPIError(w, http.StatusUnauthorized, "not_enrolled", "device is not enrolled; run `relay-client enroll`")
		return
	}

	gwBase := strings.TrimRight(strings.TrimSpace(b.ServerURL), "/")
	if gwBase == "" && b.ServerDomain != "" {
		gwBase = "https://" + b.ServerDomain
	}
	gwURL, err := url.Parse(gwBase)
	if err != nil || gwURL.Host == "" {
		writeLocalAPIError(w, http.StatusBadGateway, "invalid_gateway_url", "invalid central server URL")
		return
	}

	if isLocalWebSocketUpgrade(r) {
		s.forwardWebSocketToGateway(w, r, gwURL, originalHost, surface, clientStack, headerOrder)
		return
	}

	now := time.Now()
	s.wsPool.RecordActivity(now)
	if isRealtimeVoiceRequest(r, originalHost) {
		// Realtime voice call setup (POST /backend-api/wham/realtime/calls, POST /realtime/wm)
		// is often followed by WebSocket connections; pre-warm standby HTTP/1.1 TLS connections
		// now so sideband upgrades complete in 1 RTT without cold dial delay.
		s.triggerWSPrewarm(gwURL, defaultWSPrewarmMaxStandby)
	} else if !s.cfg.Isolated && s.wsPool.Len(now) == 0 {
		s.triggerWSPrewarm(gwURL, 1)
	}

	spooled, err := SpoolBody(r.Body)
	if err != nil {
		status := http.StatusBadRequest
		code := "body_read_error"
		if errors.Is(err, ErrBodyTooLarge) {
			status = http.StatusRequestEntityTooLarge
			code = "body_too_large"
		}
		writeLocalAPIError(w, status, code, err.Error())
		return
	}
	defer spooled.Close()

	target := *gwURL
	target.Path = r.URL.Path
	target.RawPath = r.URL.RawPath
	target.RawQuery = r.URL.RawQuery

	var compressedBody []byte
	useHopZstd := false
	if !s.gwSupportsBodyZstd.Load() && spooled.Size() >= 32*1024 && isHopZstdCompressible(r.Header.Get("Content-Type"), r.Header.Get("Content-Encoding")) {
		s.ensureGatewayFeatureProbeStarted()
		s.waitInitialFeatureProbe(r.Context(), 8*time.Second)
	}
	if s.gwSupportsBodyZstd.Load() {
		compressedBody, useHopZstd = maybeCompressHopBody(spooled, r.Header)
	}

	isGRPC := isLocalGRPCContentType(r.Header.Get("Content-Type"))
	safeMethod := isSafeIdempotentMethod(r.Method)
	maxAttempts := 1 + len(httpGatewayMutationRetryDelays)
	if safeMethod {
		maxAttempts = 1 + len(httpGatewayRetryDelays)
	}

	var resp *http.Response
	var trackingID string
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			delays := httpGatewayMutationRetryDelays
			if safeMethod {
				delays = httpGatewayRetryDelays
			}
			var delay time.Duration
			if len(delays) > 0 {
				idx := attempt - 1
				if idx >= len(delays) {
					idx = len(delays) - 1
				}
				delay = delays[idx]
			}
			if !sleepWithContext(r.Context(), delay) {
				writeLocalAPIError(w, http.StatusBadGateway, "upstream_unavailable", "central gateway request canceled")
				return
			}
		}

		var bodyReader io.Reader
		var bodyLen int64
		var getBody func() (io.ReadCloser, error)
		if useHopZstd {
			bodyReader = bytes.NewReader(compressedBody)
			bodyLen = int64(len(compressedBody))
			getBody = func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(compressedBody)), nil
			}
		} else {
			var rerr error
			bodyReader, rerr = spooled.Reader()
			if rerr != nil {
				writeLocalAPIError(w, http.StatusInternalServerError, "body_spool_error", rerr.Error())
				return
			}
			bodyLen = spooled.Size()
			if bodyLen > 0 {
				getBody = spooled.ReadCloser
			}
		}

		var wroteRequest atomic.Bool
		reqCtx := httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{
			WroteRequest: func(info httptrace.WroteRequestInfo) {
				if info.Err == nil {
					wroteRequest.Store(true)
				}
			},
		})
		outReq, berr := http.NewRequestWithContext(reqCtx, r.Method, target.String(), bodyReader)
		if berr != nil {
			writeLocalAPIError(w, http.StatusBadGateway, "build_request_error", berr.Error())
			return
		}
		outReq.Host = gwURL.Host
		if bodyLen > 0 {
			outReq.ContentLength = bodyLen
			outReq.GetBody = getBody
		}
		for k, vals := range r.Header {
			lk := strings.ToLower(k)
			if lk == "te" && isGRPC {
				outReq.Header.Set("TE", "trailers")
				continue
			}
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
			// Prevent Go net/http from injecting "Go-http-client/2.0" (or /1.1) when a native
			// client (e.g. bare reqwest deviceauth) intentionally omits User-Agent.
			outReq.Header["User-Agent"] = []string{""}
		}
		if isGRPC && outReq.Header.Get("TE") == "" {
			outReq.Header.Set("TE", "trailers")
		}

		tid, serr := s.sealDeviceEnvelope(outReq.Header, r.Method, outReq.URL.RequestURI(), originalHost, surface, clientStack, headerOrder)
		if serr != nil {
			writeLocalAPIError(w, http.StatusUnauthorized, "envelope_sign_error", serr.Error())
			return
		}
		if useHopZstd {
			outReq.Header.Set(wire.HeaderBodyEncoding, "zstd")
		}
		trackingID = tid

		gwClient, _ := s.currentGateway()
		curResp, derr := gwClient.Do(outReq)
		if derr != nil {
			preSend := !wroteRequest.Load()
			canRetry := attempt+1 < maxAttempts &&
				r.Context().Err() == nil &&
				((preSend && isPreSendNetworkErr(r.Context(), derr)) ||
					(isTransientDaemonGatewayErr(r.Context(), derr) &&
						(safeMethod || preSend || (attempt == 0 && isStrictlyPreExecutionGatewayErr(derr)))))
			if canRetry {
				s.recoverGatewayConnections("http_retry")
				continue
			}
			writeLocalAPIError(w, http.StatusBadGateway, "upstream_unavailable", "central gateway unavailable: "+derr.Error())
			return
		}
		s.observeGatewayFeatures(curResp.Header)
		if safeMethod && attempt+1 < maxAttempts && r.Context().Err() == nil && isEdgeGatewayRetryStatus(curResp) {
			_, _ = io.Copy(io.Discard, io.LimitReader(curResp.Body, 4096))
			_ = curResp.Body.Close()
			s.recoverGatewayConnections("http_edge_retry")
			continue
		}
		resp = curResp
		break
	}
	if resp == nil {
		writeLocalAPIError(w, http.StatusBadGateway, "upstream_unavailable", "central gateway unavailable")
		return
	}
	defer resp.Body.Close()

	respHeaders := make(http.Header)
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if _, hop := localHopByHop[lk]; hop {
			continue
		}
		// Strip Alt-Svc locally to prevent QUIC/HTTP3 upgrades from bypassing local TCP MITM,
		// and strip internal X-Relay-Features capability advertisements.
		if lk == "alt-svc" || lk == strings.ToLower(wire.HeaderServerFeatures) {
			continue
		}
		for _, v := range vals {
			respHeaders.Add(k, v)
		}
	}
	if respHeaders.Get(wire.HeaderTrackingID) == "" {
		respHeaders.Set(wire.HeaderTrackingID, trackingID)
	}
	if clearedStaleRoutingHint {
		// Actively expire stale server-leaked routingHint cookies from Electron's SQLite cookie jar.
		respHeaders.Add("Set-Cookie", "routingHint=; Domain=.claude.ai; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Secure; HttpOnly")
		respHeaders.Add("Set-Cookie", "routingHint=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Secure; HttpOnly")
	}
	// Seed an unmistakable host-only (no Domain=.claude.ai!) HttpOnly; Secure dummy sessionKey
	// cookie on authenticated 2xx claude.ai bootstrap/document responses so Claude Desktop Electron
	// sees sign_in_cookie_present=true without ever leaking dummy sessionKey to *.claude.ai
	// subdomains (e.g. downloads.claude.ai, assets.claude.ai, preview.claude.ai) over ModeRelay.
	// Also actively expire any legacy Domain=.claude.ai sessionKey cookie left from earlier versions.
	if egress.NormalizeHost(originalHost) == "claude.ai" &&
		resp.StatusCode >= 200 && resp.StatusCode < 300 &&
		r.URL != nil && isClaudeDummySessionSeedPath(r.URL.Path) &&
		!respSetsCookieNamed(respHeaders, "sessionKey") {
		plan := strings.TrimSpace(b.ClaudePlanType)
		if plan == "" {
			plan = strings.TrimSpace(b.PlanType)
		}
		dummySK := dummyauth.ClaudeDummySessionKey(dummyauth.Identity{
			DeviceID:       b.DeviceID,
			DummyAccountID: b.DummyAccountID,
			DummyUserID:    b.DummyUserID,
			Email:          b.EmployeeEmail,
			PlanType:       plan,
			HMACSecret:     b.DummyJWTSecret,
		})
		if dummySK != "" {
			respHeaders.Add("Set-Cookie", "sessionKey=; Domain=.claude.ai; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Secure; HttpOnly")
			respHeaders.Add("Set-Cookie", "sessionKey="+dummySK+"; Path=/; Max-Age=2592000; Secure; HttpOnly; SameSite=Lax")
		}
	}
	commitRespHeaders := func(stripContentLength bool) {
		if stripContentLength {
			respHeaders.Del("Content-Length")
		}
		for k, vals := range respHeaders {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
	}

	// Defense-in-depth local rewrite for /api/auth/session (matching ReSub's rewriteLocalSession),
	// intentionally skipped on user/Dot preview portal, codex-portals, and Antigravity hosts.
	if r.Method != http.MethodHead &&
		resp.StatusCode >= 200 && resp.StatusCode < 300 &&
		!egress.IsPortalHost(originalHost) &&
		!egress.IsAntigravityHost(originalHost) &&
		!egress.IsClaudeHost(originalHost) &&
		r.URL.Path == "/api/auth/session" {
		var sessReader io.Reader = resp.Body
		ce := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
		if ce == "gzip" || ce == "x-gzip" {
			gr, gerr := gzip.NewReader(resp.Body)
			if gerr != nil {
				w.Header().Set(wire.HeaderTrackingID, respHeaders.Get(wire.HeaderTrackingID))
				writeLocalAPIError(w, http.StatusBadGateway, "gateway_decompress_error", "failed to decompress /api/auth/session response: "+gerr.Error())
				return
			}
			defer gr.Close()
			sessReader = gr
			respHeaders.Del("Content-Encoding")
		} else if ce == "deflate" {
			dr, derr := openLocalDeflateReader(resp.Body)
			if derr != nil {
				w.Header().Set(wire.HeaderTrackingID, respHeaders.Get(wire.HeaderTrackingID))
				writeLocalAPIError(w, http.StatusBadGateway, "gateway_decompress_error", "failed to decompress /api/auth/session response: "+derr.Error())
				return
			}
			defer dr.Close()
			sessReader = dr
			respHeaders.Del("Content-Encoding")
		}
		const maxSessionBytes = 4 * 1024 * 1024
		body, rerr := io.ReadAll(io.LimitReader(sessReader, maxSessionBytes+1))
		if rerr != nil {
			w.Header().Set(wire.HeaderTrackingID, respHeaders.Get(wire.HeaderTrackingID))
			writeLocalAPIError(w, http.StatusBadGateway, "gateway_read_error", "failed to read /api/auth/session response: "+rerr.Error())
			return
		}
		if len(body) > maxSessionBytes {
			w.Header().Set(wire.HeaderTrackingID, respHeaders.Get(wire.HeaderTrackingID))
			writeLocalAPIError(w, http.StatusBadGateway, "gateway_response_too_large", "/api/auth/session response exceeded local rewrite limit")
			return
		}
		rewritten := s.rewriteLocalSession(body)
		commitRespHeaders(true)
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(rewritten)
		return
	}

	// Defense-in-depth local bootstrap rewrite on OpenAI/ChatGPT SSR HTML responses
	// (intentionally skipped on user/Dot preview portal, codex-portals, and Antigravity hosts).
	if r.Method != http.MethodHead &&
		resp.StatusCode >= 200 && resp.StatusCode < 300 &&
		!egress.IsPortalHost(originalHost) &&
		!egress.IsAntigravityHost(originalHost) &&
		!egress.IsClaudeHost(originalHost) &&
		isHTMLContentType(resp.Header.Get("Content-Type")) {
		ce := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
		if ce == "" || ce == "gzip" || ce == "x-gzip" || ce == "deflate" {
			var htmlReader io.Reader = resp.Body
			var closer io.Closer
			switch ce {
			case "gzip", "x-gzip":
				gr, gerr := gzip.NewReader(resp.Body)
				if gerr != nil {
					w.Header().Set(wire.HeaderTrackingID, respHeaders.Get(wire.HeaderTrackingID))
					writeLocalAPIError(w, http.StatusBadGateway, "gateway_decompress_error", "failed to decompress HTML response: "+gerr.Error())
					return
				}
				closer = gr
				htmlReader = gr
				respHeaders.Del("Content-Encoding")
			case "deflate":
				dr, derr := openLocalDeflateReader(resp.Body)
				if derr != nil {
					w.Header().Set(wire.HeaderTrackingID, respHeaders.Get(wire.HeaderTrackingID))
					writeLocalAPIError(w, http.StatusBadGateway, "gateway_decompress_error", "failed to decompress HTML response: "+derr.Error())
					return
				}
				closer = dr
				htmlReader = dr
				respHeaders.Del("Content-Encoding")
			}
			if closer != nil {
				defer closer.Close()
			}
			const maxBootstrapHTMLBytes = 8 * 1024 * 1024
			body, rerr := io.ReadAll(io.LimitReader(htmlReader, maxBootstrapHTMLBytes+1))
			if rerr != nil {
				w.Header().Set(wire.HeaderTrackingID, respHeaders.Get(wire.HeaderTrackingID))
				writeLocalAPIError(w, http.StatusBadGateway, "gateway_read_error", "failed to read HTML response: "+rerr.Error())
				return
			}
			if len(body) <= maxBootstrapHTMLBytes {
				rewritten := s.rewriteLocalBootstrap(body)
				commitRespHeaders(true)
				w.WriteHeader(resp.StatusCode)
				_, _ = w.Write(rewritten)
				return
			}
			// Oversized HTML page (> 8 MiB): stream prefix + rest without breaking page load.
			commitRespHeaders(true)
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(s.rewriteLocalBootstrap(body))
			_, _ = io.Copy(w, htmlReader)
			return
		}
	}

	// Metadata (status, voices, etc.) is not a signaling answer.
	if r.Method == http.MethodPost && resp.StatusCode >= 200 && resp.StatusCode < 300 &&
		isRealtimeVoiceRequest(r, originalHost) && isVoiceSDPResponse(r, resp.Header.Get("Content-Type")) {
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxRealtimeSDPBodyBytes+1))
		if readErr != nil {
			writeLocalAPIError(w, http.StatusBadGateway, "gateway_read_error", "failed to read realtime response")
			return
		}
		if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") && voiceCallReceipt.Match(raw) {
			commitRespHeaders(false)
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(raw)
			return
		}
		allowUDP := resp.Header.Get("X-Relay-Media-Tcp-Only") != "1"
		rewritten, ok := s.maybeRewriteRealtimeSDPResponse(r, spooled, resp.Header.Get("Content-Type"), resp.Header.Get("Content-Encoding"), raw, allowUDP)
		if !ok {
			writeLocalAPIError(w, http.StatusBadGateway, "voice_relay_unavailable", "无法建立受管语音连接，请更新客户端或改用语音转文字。")
			return
		}
		respHeaders.Del("Content-Encoding")
		respHeaders.Del("X-Relay-Media-Tcp-Only")
		commitRespHeaders(true)
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(rewritten)
		return
	}

	commitRespHeaders(isLocalGRPCContentType(resp.Header.Get("Content-Type")))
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
			for k, vals := range resp.Trailer {
				for _, v := range vals {
					w.Header().Add(http.TrailerPrefix+k, v)
				}
			}
			return
		}
	}
}

func isLocalGRPCContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	return ct == "application/grpc" || strings.HasPrefix(ct, "application/grpc+") || strings.HasPrefix(ct, "application/grpc;")
}

func isLocalStreamingContentType(ct string) bool {
	if isLocalGRPCContentType(ct) {
		return true
	}
	ct = strings.ToLower(strings.TrimSpace(ct))
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	switch ct {
	case "text/event-stream", "application/x-ndjson", "application/ndjson",
		"application/jsonl", "application/stream+json", "application/json-seq":
		return true
	default:
		return false
	}
}

func (s *Server) mintCurrentDummyJWT() string {
	b, _ := s.currentAuth()
	if b == nil {
		return ""
	}
	jwtStr, err := dummyauth.MintDummyJWT(dummyauth.Identity{
		DeviceID:       b.DeviceID,
		DummyAccountID: b.DummyAccountID,
		DummyUserID:    b.DummyUserID,
		Email:          b.EmployeeEmail,
		PlanType:       b.PlanType,
		HMACSecret:     b.DummyJWTSecret,
	})
	if err != nil {
		return ""
	}
	return jwtStr
}

func (s *Server) rewriteLocalSession(body []byte) []byte {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil || doc == nil {
		return body
	}
	b, _ := s.currentAuth()
	if b == nil {
		return body
	}
	// Ensure no unexpected refreshToken/idToken ever survives to the local desktop app.
	delete(doc, "refreshToken")
	delete(doc, "refresh_token")
	delete(doc, "idToken")
	delete(doc, "id_token")
	// Preserve empty `{}` or null/non-session payloads rather than fabricating an incomplete session.
	hasUser := doc["user"] != nil
	hasAcct := doc["account"] != nil
	expStr, _ := doc["expires"].(string)
	if hasUser || hasAcct || strings.TrimSpace(expStr) != "" {
		if tok, _ := doc["accessToken"].(string); strings.TrimSpace(tok) == "" {
			if jwtStr := s.mintCurrentDummyJWT(); jwtStr != "" {
				doc["accessToken"] = jwtStr
			}
		}
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return body
	}
	return out
}

// rewriteLocalBootstrap performs defense-in-depth scrubbing of embedded SSR bootstrap
// token fields (Next.js __NEXT_DATA__ and React Router / Remix streamController.enqueue)
// so real upstream tokens can never survive onto the employee endpoint.
func (s *Server) rewriteLocalBootstrap(html []byte) []byte {
	if len(html) == 0 {
		return html
	}
	// Fast path: skip regex passes if none of the bootstrap token keys appear in HTML.
	if !bytes.Contains(html, []byte("accessToken")) &&
		!bytes.Contains(html, []byte("refreshToken")) &&
		!bytes.Contains(html, []byte("refresh_token")) &&
		!bytes.Contains(html, []byte("idToken")) &&
		!bytes.Contains(html, []byte("id_token")) {
		return html
	}

	b, _ := s.currentAuth()
	dummyJWT := s.mintCurrentDummyJWT()

	isAlreadyValidDummy := func(tok string) bool {
		if b == nil || b.DummyJWTSecret == "" {
			return false
		}
		claims, err := dummyauth.VerifyDummyJWT(tok, b.DummyJWTSecret, time.Now().UTC())
		return err == nil && claims.DeviceID == b.DeviceID
	}

	out := reBootstrapSecretKV.ReplaceAll(html, []byte(`${1}""`))
	out = reBootstrapSecretKVEscaped.ReplaceAll(out, []byte(`${1}${3}`))

	replaceAccess := func(re *regexp.Regexp, suffix []byte) {
		out = re.ReplaceAllFunc(out, func(match []byte) []byte {
			subs := re.FindSubmatch(match)
			if len(subs) < 3 {
				return match
			}
			tok := string(subs[2])
			if isAlreadyValidDummy(tok) {
				return match
			}
			var res []byte
			res = append(res, subs[1]...)
			if dummyJWT != "" {
				res = append(res, []byte(dummyJWT)...)
			}
			if len(subs) >= 4 {
				res = append(res, subs[3]...)
			} else {
				res = append(res, suffix...)
			}
			return res
		})
	}

	replaceAccess(reBootstrapAccessKV, []byte(`"`))
	replaceAccess(reBootstrapAccessKVEscaped, nil)
	replaceAccess(reBootstrapTurboAccess, []byte(`"`))
	replaceAccess(reBootstrapTurboAccessEsc, nil)
	return out
}

func (s *Server) forwardWebSocketToGateway(
	w http.ResponseWriter,
	r *http.Request,
	gwURL *url.URL,
	originalHost, surface, clientStack, headerOrder string,
) {
	var (
		gwConn   net.Conn
		gwReader *bufio.Reader
		gwResp   *http.Response
	)
	defer func() {
		if gwConn != nil {
			_ = gwConn.Close()
		}
	}()

	freshAttempts := 0
	const maxFreshWSAttempts = 2
	for attempt := 0; attempt < maxFreshWSAttempts+1; attempt++ {
		allowPool := attempt == 0
		dialCtx, dialCancel := context.WithTimeout(r.Context(), wsGatewayFreshHandshakeTimeout)
		conn, fromPool, err := s.acquireGatewayHTTP1Conn(dialCtx, gwURL, allowPool)
		dialCancel()
		if !fromPool {
			freshAttempts++
		}
		if err != nil {
			if freshAttempts < maxFreshWSAttempts && r.Context().Err() == nil && (isTransientDaemonGatewayErr(r.Context(), err) || isPreSendNetworkErr(r.Context(), err)) {
				s.recoverGatewayConnections("ws_dial_retry")
				if sleepWithContext(r.Context(), wsGatewayRetryDelay) {
					continue
				}
			}
			writeLocalAPIError(w, http.StatusBadGateway, "upstream_unavailable", "gateway ws dial failed: "+err.Error())
			return
		}
		gwConn = conn

		upReq := &http.Request{
			Method:     r.Method,
			URL:        &url.URL{Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery},
			Proto:      "HTTP/1.1",
			ProtoMajor: 1,
			ProtoMinor: 1,
			Host:       gwURL.Host,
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

		if _, err := s.sealDeviceEnvelope(upReq.Header, r.Method, upReq.URL.RequestURI(), originalHost, surface, clientStack, headerOrder); err != nil {
			writeLocalAPIError(w, http.StatusUnauthorized, "envelope_sign_error", err.Error())
			return
		}

		hsTimeout := wsGatewayFreshHandshakeTimeout
		if fromPool {
			hsTimeout = wsGatewayPooledHandshakeTimeout
		}
		_ = gwConn.SetDeadline(time.Now().Add(hsTimeout))
		stopCancel := context.AfterFunc(r.Context(), func() {
			_ = conn.SetDeadline(time.Now())
		})
		writeErr := upReq.Write(gwConn)
		var br *bufio.Reader
		var resp *http.Response
		var readErr error
		if writeErr == nil {
			br = bufio.NewReaderSize(gwConn, 32*1024)
			resp, readErr = http.ReadResponse(br, upReq)
		}
		stopped := stopCancel()
		if writeErr != nil {
			_ = gwConn.Close()
			gwConn = nil
			if fromPool && s.wsPool != nil {
				s.wsPool.Reset()
			}
			if freshAttempts < maxFreshWSAttempts && r.Context().Err() == nil && (fromPool || isTransientDaemonGatewayErr(r.Context(), writeErr)) {
				if !fromPool {
					s.recoverGatewayConnections("ws_write_retry")
				}
				if fromPool || sleepWithContext(r.Context(), wsGatewayRetryDelay) {
					continue
				}
			}
			writeLocalAPIError(w, http.StatusBadGateway, "gateway_write_error", writeErr.Error())
			return
		}
		if readErr != nil {
			_ = gwConn.Close()
			gwConn = nil
			if fromPool && s.wsPool != nil {
				s.wsPool.Reset()
			}
			if freshAttempts < maxFreshWSAttempts && r.Context().Err() == nil && (fromPool || isTransientDaemonGatewayErr(r.Context(), readErr)) {
				if !fromPool {
					s.recoverGatewayConnections("ws_read_retry")
				}
				if fromPool || sleepWithContext(r.Context(), wsGatewayRetryDelay) {
					continue
				}
			}
			writeLocalAPIError(w, http.StatusBadGateway, "gateway_read_error", readErr.Error())
			return
		}
		if !stopped && r.Context().Err() != nil {
			_ = resp.Body.Close()
			return
		}
		s.observeGatewayFeatures(resp.Header)
		if freshAttempts < maxFreshWSAttempts && r.Context().Err() == nil &&
			((fromPool && resp.StatusCode == http.StatusRequestTimeout) || isEdgeGatewayRetryStatus(resp)) {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			_ = gwConn.Close()
			gwConn = nil
			if fromPool && s.wsPool != nil {
				s.wsPool.Reset()
			} else {
				s.recoverGatewayConnections("ws_edge_retry")
			}
			if fromPool || sleepWithContext(r.Context(), wsGatewayRetryDelay) {
				continue
			}
			writeLocalAPIError(w, http.StatusBadGateway, "upstream_unavailable", "gateway ws upgrade retry canceled")
			return
		}
		_ = gwConn.SetDeadline(time.Time{})
		gwReader = br
		gwResp = resp
		break
	}
	if gwResp == nil {
		writeLocalAPIError(w, http.StatusBadGateway, "upstream_unavailable", "gateway ws upgrade failed")
		return
	}

	if gwResp.StatusCode != http.StatusSwitchingProtocols {
		defer gwResp.Body.Close()
		for k, vals := range gwResp.Header {
			lk := strings.ToLower(k)
			if _, hop := localHopByHop[lk]; hop || lk == "alt-svc" || lk == strings.ToLower(wire.HeaderServerFeatures) {
				continue
			}
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(gwResp.StatusCode)
		_, _ = io.Copy(w, gwResp.Body)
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
	writeSortedHTTP101Headers(&sb, gwResp.Header, func(k string) bool {
		return strings.EqualFold(k, "Alt-Svc") || strings.EqualFold(k, wire.HeaderServerFeatures)
	})
	sb.WriteString("\r\n")
	if _, err := clientConn.Write([]byte(sb.String())); err != nil {
		_ = clientConn.Close()
		return
	}

	trackedWAN := gwConn
	if !s.trackWANConn(trackedWAN) {
		_ = clientConn.Close()
		gwConn = nil
		return
	}
	defer s.untrackWANConn(trackedWAN)
	gwFull := &relayBufferedConn{Conn: gwConn, r: gwReader}
	clientFull := &relayBufferedConn{Conn: clientConn, r: clientRW.Reader}
	gwConn = nil
	spliceConns(clientFull, gwFull)
}

func (s *Server) dialGatewayTCPRelay(ctx context.Context, targetHost, targetPort string) (net.Conn, error) {
	return s.dialGatewayTCPRelayWithSurface(ctx, targetHost, targetPort, "tcp-relay")
}

func (s *Server) dialGatewayTCPRelayWithSurface(ctx context.Context, targetHost, targetPort, surface string) (net.Conn, error) {
	gwURL, ok := s.currentGatewayURL()
	if !ok {
		return nil, errors.New("daemon not enrolled")
	}
	if strings.TrimSpace(surface) == "" {
		surface = "tcp-relay"
	}

	freshAttempts := 0
	const maxFreshRelayAttempts = 2
	for attempt := 0; attempt < maxFreshRelayAttempts+1; attempt++ {
		hdr := make(http.Header)
		if _, err := s.sealDeviceEnvelope(hdr, http.MethodGet, "/__relay/tcp-relay", targetHost, surface, "", ""); err != nil {
			return nil, err
		}
		hdr.Set(wire.HeaderTargetHost, egress.NormalizeHost(targetHost))
		hdr.Set(wire.HeaderTargetPort, targetPort)

		dialCtx, dialCancel := context.WithTimeout(ctx, wsGatewayFreshHandshakeTimeout)
		conn, fromPool, err := s.acquireGatewayHTTP1Conn(dialCtx, gwURL, attempt == 0)
		dialCancel()
		if !fromPool {
			freshAttempts++
		}
		if err != nil {
			if freshAttempts < maxFreshRelayAttempts && ctx.Err() == nil && (isTransientDaemonGatewayErr(ctx, err) || isPreSendNetworkErr(ctx, err)) {
				s.recoverGatewayConnections("tcp_relay_dial_retry")
				if sleepWithContext(ctx, wsGatewayRetryDelay) {
					continue
				}
			}
			return nil, err
		}
		req := &http.Request{
			Method:     http.MethodGet,
			URL:        &url.URL{Path: "/__relay/tcp-relay"},
			Proto:      "HTTP/1.1",
			ProtoMajor: 1,
			ProtoMinor: 1,
			Host:       gwURL.Host,
			Header:     hdr,
		}
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		hsTimeout := wsGatewayFreshHandshakeTimeout
		if fromPool {
			hsTimeout = wsGatewayPooledHandshakeTimeout
		}
		_ = conn.SetDeadline(time.Now().Add(hsTimeout))
		stopCancel := context.AfterFunc(ctx, func() {
			_ = conn.SetDeadline(time.Now())
		})
		writeErr := req.Write(conn)
		var br *bufio.Reader
		var resp *http.Response
		var readErr error
		if writeErr == nil {
			br = bufio.NewReaderSize(conn, 32*1024)
			resp, readErr = http.ReadResponse(br, req)
		}
		stopped := stopCancel()
		if writeErr != nil {
			_ = conn.Close()
			if fromPool && s.wsPool != nil {
				s.wsPool.Reset()
			}
			if freshAttempts < maxFreshRelayAttempts && ctx.Err() == nil && (fromPool || isTransientDaemonGatewayErr(ctx, writeErr)) {
				if !fromPool {
					s.recoverGatewayConnections("tcp_relay_write_retry")
				}
				if fromPool || sleepWithContext(ctx, wsGatewayRetryDelay) {
					continue
				}
			}
			return nil, writeErr
		}
		if readErr != nil {
			_ = conn.Close()
			if fromPool && s.wsPool != nil {
				s.wsPool.Reset()
			}
			if freshAttempts < maxFreshRelayAttempts && ctx.Err() == nil && (fromPool || isTransientDaemonGatewayErr(ctx, readErr)) {
				if !fromPool {
					s.recoverGatewayConnections("tcp_relay_read_retry")
				}
				if fromPool || sleepWithContext(ctx, wsGatewayRetryDelay) {
					continue
				}
			}
			return nil, readErr
		}
		if !stopped && ctx.Err() != nil {
			_ = resp.Body.Close()
			_ = conn.Close()
			return nil, ctx.Err()
		}
		if freshAttempts < maxFreshRelayAttempts && ctx.Err() == nil &&
			((fromPool && resp.StatusCode == http.StatusRequestTimeout) || isEdgeGatewayRetryStatus(resp)) {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			_ = conn.Close()
			if fromPool && s.wsPool != nil {
				s.wsPool.Reset()
			} else {
				s.recoverGatewayConnections("tcp_relay_edge_retry")
			}
			if fromPool || sleepWithContext(ctx, wsGatewayRetryDelay) {
				continue
			}
			return nil, ctx.Err()
		}
		if resp.StatusCode != http.StatusSwitchingProtocols {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			_ = conn.Close()
			return nil, fmt.Errorf("gateway tcp-relay rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		_ = conn.SetDeadline(time.Time{})
		if !s.trackWANConn(conn) {
			return nil, net.ErrClosed
		}
		return &trackedWANConn{
			relayBufferedConn: &relayBufferedConn{Conn: conn, r: br},
			server:            s,
			raw:               conn,
		}, nil
	}
	return nil, errors.New("gateway tcp-relay dial failed")
}

func dialGatewayTCPRelayViaDialer(
	ctx context.Context,
	gatewayURL string,
	tlsCfg *tls.Config,
	headers http.Header,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
) (net.Conn, error) {
	u, err := url.Parse(gatewayURL)
	if err != nil {
		return nil, err
	}
	dialAddr := u.Host
	if _, _, err := net.SplitHostPort(dialAddr); err != nil {
		if u.Scheme == "http" {
			dialAddr = net.JoinHostPort(u.Hostname(), "80")
		} else {
			dialAddr = net.JoinHostPort(u.Hostname(), "443")
		}
	}

	rawConn, err := dialContext(ctx, "tcp", dialAddr)
	if err != nil {
		return nil, err
	}

	var conn net.Conn = rawConn
	if u.Scheme == "https" {
		cfg := tlsCfg.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = u.Hostname()
		}
		cfg.NextProtos = []string{"http/1.1"}
		tconn := tls.Client(rawConn, cfg)
		if err := tconn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		conn = tconn
	}

	req := &http.Request{
		Method:     http.MethodGet,
		URL:        &url.URL{Path: "/__relay/tcp-relay"},
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Host:       u.Host,
		Header:     headers.Clone(),
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}

	br := bufio.NewReaderSize(conn, 32*1024)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("gateway tcp-relay rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return &relayBufferedConn{Conn: conn, r: br}, nil
}

type relayBufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *relayBufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *relayBufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("daemon: underlying conn does not support CloseWrite")
}

type trackedWANConn struct {
	*relayBufferedConn
	server    *Server
	raw       net.Conn
	closeOnce sync.Once
}

func (c *trackedWANConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		if c.server != nil && c.raw != nil {
			c.server.untrackWANConn(c.raw)
		}
		err = c.relayBufferedConn.Close()
	})
	return err
}

func spliceConns(a, b net.Conn) {
	defer a.Close()
	defer b.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		bp := copyBufPool.Get().(*[]byte)
		_, err := io.CopyBuffer(dst, src, *bp)
		copyBufPool.Put(bp)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			if cerr := cw.CloseWrite(); cerr != nil {
				_ = dst.Close()
			}
		} else {
			_ = dst.Close()
		}
		if err != nil {
			_ = src.Close()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
}

func writeLocalAPIError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(wire.APIError{
		Error: wire.APIErrorBody{
			Code:      code,
			Type:      code,
			Layer:     "daemon",
			Retryable: status >= 500,
			Message:   msg,
		},
	})
}

func formatGatewayHostError(err error) string {
	return fmt.Sprintf("gateway error: %v", err)
}
