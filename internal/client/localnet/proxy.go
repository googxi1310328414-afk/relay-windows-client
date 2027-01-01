package localnet

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const defaultDialTimeout = 15 * time.Second

// Options configures an upstream corporate proxy Dialer.
type Options struct {
	// ProxyURL is the corporate upstream proxy URL:
	// http://, https://, socks5://, or socks5h:// (optional user:pass@).
	// Empty means direct egress (no upstream proxy).
	ProxyURL string
	// NoProxy is an optional list of hostnames, ".domain" suffixes, CIDRs, or "*"
	// that bypass the upstream proxy.
	NoProxy []string
	// DisableLoopbackBypass disables the default loopback (127.0.0.1 / ::1 / localhost)
	// proxy bypass. Production code must leave this false.
	DisableLoopbackBypass bool
	// ProxyTLSConfig configures TLS when connecting to an https:// upstream proxy.
	ProxyTLSConfig *tls.Config
	// BaseDialer optionally overrides the underlying TCP dialer.
	BaseDialer *net.Dialer
	// Timeout caps proxy dial + handshake duration when ctx has no earlier deadline.
	Timeout time.Duration
}

// Dialer dials outbound TCP connections either directly or through a configured
// corporate upstream proxy (http/https/socks5/socks5h) with loopback bypass.
type Dialer struct {
	proxyURL              *url.URL
	proxyAddr             string
	proxyTLSConfig        *tls.Config
	noProxy               []string
	disableLoopbackBypass bool
	baseDialer            *net.Dialer
	timeout               time.Duration
}

// ResolveProxyURL returns explicit if non-empty, otherwise CHATGPT_RELAY_UPSTREAM_PROXY.
// It intentionally does not read HTTP_PROXY/HTTPS_PROXY because those often point at
// the local ChatGPT Relay daemon itself (127.0.0.1:19821), which would create a loop.
func ResolveProxyURL(explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return s
	}
	return strings.TrimSpace(os.Getenv("CHATGPT_RELAY_UPSTREAM_PROXY"))
}

// ParseProxyURL validates and normalizes a corporate upstream proxy URL.
// An empty input returns (nil, nil) representing direct egress.
func ParseProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("localnet: invalid upstream proxy URL: %w", err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("localnet: unsupported upstream proxy scheme %q (supported: http, https, socks5, socks5h)", u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, errors.New("localnet: upstream proxy URL missing host")
	}
	port := u.Port()
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		}
	} else {
		p, perr := strconv.Atoi(port)
		if perr != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("localnet: invalid upstream proxy port %q", port)
		}
	}
	norm := *u
	norm.Scheme = scheme
	norm.Host = net.JoinHostPort(host, port)
	return &norm, nil
}

// NewDialer constructs a Dialer with default loopback bypass for proxyURL.
// Empty proxyURL creates a direct dialer.
func NewDialer(proxyURL string) (*Dialer, error) {
	return NewDialerWithOptions(Options{ProxyURL: proxyURL})
}

// NewDialerWithOptions constructs a Dialer with explicit options.
func NewDialerWithOptions(opts Options) (*Dialer, error) {
	u, err := ParseProxyURL(opts.ProxyURL)
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	base := opts.BaseDialer
	if base == nil {
		base = &net.Dialer{
			Timeout: timeout,
			KeepAliveConfig: net.KeepAliveConfig{
				Enable:   true,
				Idle:     15 * time.Second,
				Interval: 5 * time.Second,
				Count:    3,
			},
		}
	}
	var pTLS *tls.Config
	if opts.ProxyTLSConfig != nil {
		pTLS = opts.ProxyTLSConfig.Clone()
	}
	var cleanedNoProxy []string
	for _, entry := range opts.NoProxy {
		for _, part := range strings.Split(entry, ",") {
			p := strings.ToLower(strings.TrimSpace(part))
			if p != "" {
				cleanedNoProxy = append(cleanedNoProxy, p)
			}
		}
	}
	d := &Dialer{
		proxyURL:              u,
		proxyTLSConfig:        pTLS,
		noProxy:               cleanedNoProxy,
		disableLoopbackBypass: opts.DisableLoopbackBypass,
		baseDialer:            base,
		timeout:               timeout,
	}
	if u != nil {
		d.proxyAddr = u.Host
	}
	return d, nil
}

// Enabled reports whether an upstream corporate proxy is configured.
func (d *Dialer) Enabled() bool {
	return d != nil && d.proxyURL != nil
}

// ProxyURL returns the configured proxy URL with any password redacted.
func (d *Dialer) ProxyURL() string {
	if !d.Enabled() {
		return ""
	}
	return d.proxyURL.Redacted()
}

// RawProxyURL returns a copy of the parsed proxy URL, or nil when direct.
func (d *Dialer) RawProxyURL() *url.URL {
	if !d.Enabled() {
		return nil
	}
	cp := *d.proxyURL
	return &cp
}

// IsLoopbackHost reports whether host refers to localhost or a loopback IP address.
func IsLoopbackHost(host string) bool {
	h := normalizeDialHost(host)
	if h == "" {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func normalizeDialHost(host string) string {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "" {
		return ""
	}
	if strings.Contains(h, ":") {
		if parsed, _, err := net.SplitHostPort(h); err == nil {
			h = parsed
		}
	}
	h = strings.Trim(h, "[]")
	h = strings.TrimSuffix(h, ".")
	return h
}

// ShouldBypass reports whether connections to host should bypass the upstream proxy.
func (d *Dialer) ShouldBypass(host string) bool {
	if !d.Enabled() {
		return true
	}
	h := normalizeDialHost(host)
	if h == "" {
		return false
	}
	if !d.disableLoopbackBypass && IsLoopbackHost(h) {
		return true
	}
	ip := net.ParseIP(h)
	for _, rule := range d.noProxy {
		if rule == "*" {
			return true
		}
		if rule == "<local>" {
			if ip == nil && !strings.Contains(h, ".") {
				return true
			}
			continue
		}
		if ip != nil && strings.Contains(rule, "/") {
			if _, cidr, err := net.ParseCIDR(rule); err == nil && cidr.Contains(ip) {
				return true
			}
			continue
		}
		// Windows WinINET ProxyOverride IPv4 prefix wildcards (e.g. "10.*", "192.168.*", "127.*").
		if ip != nil && strings.HasSuffix(rule, ".*") {
			if v4 := ip.To4(); v4 != nil {
				prefix := strings.TrimSuffix(rule, "*")
				if strings.HasPrefix(v4.String(), prefix) {
					return true
				}
			}
			continue
		}
		clean := strings.TrimPrefix(rule, "*.")
		clean = strings.TrimPrefix(clean, ".")
		if idx := strings.IndexByte(clean, ':'); idx > 0 && !strings.Contains(clean[idx+1:], ":") {
			clean = clean[:idx]
		}
		clean = strings.TrimSuffix(clean, ".")
		if clean == "" {
			continue
		}
		if h == clean || strings.HasSuffix(h, "."+clean) {
			return true
		}
	}
	return false
}

// ConfigureTransport injects this Dialer into an http.Transport while preventing
// unintentional self-proxy loops from environment variables.
func (d *Dialer) ConfigureTransport(tr *http.Transport) {
	if tr == nil {
		return
	}
	if !d.Enabled() {
		tr.Proxy = nil
		tr.DialContext = d.baseDialContext
		return
	}
	if d.proxyURL.Scheme == "http" {
		// Standard HTTP proxy: let net/http send origin-form/absolute-URI for plain http://
		// targets (e.g. intranet MCP servers) and CONNECT tunnels for https:// targets.
		tr.Proxy = func(req *http.Request) (*url.URL, error) {
			if req == nil || req.URL == nil || d.ShouldBypass(req.URL.Hostname()) {
				return nil, nil
			}
			return d.RawProxyURL(), nil
		}
		tr.DialContext = d.baseDialContext
		return
	}
	// https://, socks5://, socks5h:// use our custom DialContext (preserving custom
	// ProxyTLSConfig and full RFC 1928/1929 SOCKS5 support).
	tr.Proxy = nil
	tr.DialContext = d.DialContext
}

// The setup wizard and daemon can share a process but rebuild their transports
// after approval. Carry a verified IPv6 recovery across that handoff only for
// the same gateway. No resolved IPs or preferences are written to disk.
var recoveredGateway atomic.Pointer[string]

func RememberIPv6Gateway(addr string) {
	recoveredGateway.Store(&addr)
}

func ResetGatewayPreference() {
	recoveredGateway.Store(nil)
}

// DialGatewayContext is only for Relay's own endpoint. A TCP connection
// can succeed over IPv6 and then reset on the first TLS read, too late for
// the standard dual-stack dialer's fallback. Prefer IPv4 for a short window
// before allowing normal dual-stack dialing. Preserve the host for TLS/SNI.
func (d *Dialer) DialGatewayContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" || d.Enabled() {
		return d.DialContext(ctx, network, addr)
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || strings.Contains(host, ":") || net.ParseIP(host) != nil {
		return d.DialContext(ctx, network, addr)
	}
	preferred := "tcp4"
	recovered := recoveredGateway.Load()
	if recovered != nil && *recovered == addr {
		preferred = "tcp6"
	}
	first, cancel := context.WithTimeout(ctx, 2*time.Second)
	conn, err := d.baseDialContext(first, preferred, addr)
	cancel()
	if err == nil || ctx.Err() != nil {
		return conn, err
	}
	if preferred == "tcp6" {
		recoveredGateway.CompareAndSwap(recovered, nil)
	}
	return d.baseDialContext(ctx, "tcp", addr)
}

// ConfigureGatewayTransport keeps HTTP CONNECT and proxy-side DNS intact.
func (d *Dialer) ConfigureGatewayTransport(tr *http.Transport) {
	d.ConfigureTransport(tr)
	if tr != nil && !d.Enabled() {
		tr.DialContext = d.DialGatewayContext
	}
}

// HTTPTransport constructs an http.Transport configured with tlsCfg and this Dialer.
func (d *Dialer) HTTPTransport(tlsCfg *tls.Config) *http.Transport {
	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	d.ConfigureGatewayTransport(tr)
	return tr
}

// Probe tests TCP (and TLS for https:// proxies) reachability to the configured proxy.
func (d *Dialer) Probe(ctx context.Context) error {
	if !d.Enabled() {
		return nil
	}
	conn, err := d.dialProxyRaw(ctx)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

// DialContext establishes a TCP connection to addr, tunneling via the configured
// upstream proxy unless bypassed (e.g. loopback or NoProxy).
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d == nil || !d.Enabled() {
		return d.baseDialContext(ctx, network, addr)
	}
	if !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("localnet: unsupported network %q through upstream proxy", network)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("localnet: invalid target address %q: %w", addr, err)
	}
	if d.ShouldBypass(host) {
		return d.baseDialContext(ctx, network, addr)
	}

	switch d.proxyURL.Scheme {
	case "http", "https":
		return d.dialHTTPConnect(ctx, host, port)
	case "socks5", "socks5h":
		// Always delegate hostname resolution to the SOCKS5 proxy (ATYP=0x03 FQDN)
		// to prevent local DNS / IPv6 leaks, matching gateway/upstream.go behavior.
		return d.dialSOCKS5(ctx, host, port, true)
	default:
		return nil, fmt.Errorf("localnet: unsupported proxy scheme %q", d.proxyURL.Scheme)
	}
}

func (d *Dialer) baseDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d != nil && d.baseDialer != nil {
		return d.baseDialer.DialContext(ctx, network, addr)
	}
	return (&net.Dialer{Timeout: defaultDialTimeout, KeepAlive: 30 * time.Second}).DialContext(ctx, network, addr)
}

func (d *Dialer) dialProxyRaw(ctx context.Context) (net.Conn, error) {
	rawConn, err := d.baseDialContext(ctx, "tcp", d.proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("localnet: dial upstream proxy %s: %w", d.proxyAddr, err)
	}
	if d.proxyURL.Scheme != "https" {
		return rawConn, nil
	}
	var cfg *tls.Config
	if d.proxyTLSConfig != nil {
		cfg = d.proxyTLSConfig.Clone()
	} else {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if cfg.ServerName == "" {
		cfg.ServerName = d.proxyURL.Hostname()
	}
	// Proxy CONNECT handshake uses HTTP/1.1 over TLS.
	cfg.NextProtos = []string{"http/1.1"}
	tconn := tls.Client(rawConn, cfg)
	if err := tconn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("localnet: TLS handshake with upstream proxy %s: %w", d.proxyAddr, err)
	}
	return tconn, nil
}

func (d *Dialer) applyHandshakeDeadline(ctx context.Context, conn net.Conn) (stopCancel func()) {
	deadline := time.Now().Add(d.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-done:
		}
	}()
	return func() {
		close(done)
		_ = conn.SetDeadline(time.Time{})
	}
}

func (d *Dialer) dialHTTPConnect(ctx context.Context, host, port string) (net.Conn, error) {
	conn, err := d.dialProxyRaw(ctx)
	if err != nil {
		return nil, err
	}
	stop := d.applyHandshakeDeadline(ctx, conn)
	target := net.JoinHostPort(host, port)

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: target},
		Host:   target,
		Header: make(http.Header),
	}
	req.Header.Set("Proxy-Connection", "Keep-Alive")
	if d.proxyURL.User != nil {
		user := d.proxyURL.User.Username()
		pass, _ := d.proxyURL.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		req.Header.Set("Proxy-Authorization", "Basic "+cred)
	}

	if err := req.Write(conn); err != nil {
		stop()
		_ = conn.Close()
		return nil, fmt.Errorf("localnet: write CONNECT to %s: %w", d.proxyAddr, err)
	}

	br := bufio.NewReaderSize(conn, 4096)
	resp, err := http.ReadResponse(br, req)
	stop()
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("localnet: read CONNECT response from %s: %w", d.proxyAddr, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("localnet: upstream proxy CONNECT %s rejected (%s): %s", target, resp.Status, strings.TrimSpace(string(body)))
	}
	if ctx.Err() != nil {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func (d *Dialer) dialSOCKS5(ctx context.Context, host, portStr string, remoteDNS bool) (net.Conn, error) {
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("localnet: invalid target port %q", portStr)
	}

	conn, err := d.dialProxyRaw(ctx)
	if err != nil {
		return nil, err
	}
	stop := d.applyHandshakeDeadline(ctx, conn)

	// 1. Greeting: VER=5, NMETHODS, METHODS
	var methods []byte
	hasAuth := d.proxyURL.User != nil
	if hasAuth {
		methods = []byte{0x05, 0x02, 0x00, 0x02} // NoAuth or User/Pass
	} else {
		methods = []byte{0x05, 0x01, 0x00} // NoAuth only
	}
	if _, err := conn.Write(methods); err != nil {
		stop()
		_ = conn.Close()
		return nil, fmt.Errorf("localnet: socks5 greeting write: %w", err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		stop()
		_ = conn.Close()
		return nil, fmt.Errorf("localnet: socks5 greeting read: %w", err)
	}
	if methodResp[0] != 0x05 {
		stop()
		_ = conn.Close()
		return nil, fmt.Errorf("localnet: unexpected socks version 0x%02x", methodResp[0])
	}

	switch methodResp[1] {
	case 0x00:
		// No auth required.
	case 0x02:
		if !hasAuth {
			stop()
			_ = conn.Close()
			return nil, errors.New("localnet: socks5 proxy requires authentication")
		}
		user := d.proxyURL.User.Username()
		pass, _ := d.proxyURL.User.Password()
		if len(user) > 255 || len(pass) > 255 {
			stop()
			_ = conn.Close()
			return nil, errors.New("localnet: socks5 credentials exceed 255 bytes")
		}
		authReq := make([]byte, 0, 3+len(user)+len(pass))
		authReq = append(authReq, 0x01, byte(len(user)))
		authReq = append(authReq, []byte(user)...)
		authReq = append(authReq, byte(len(pass)))
		authReq = append(authReq, []byte(pass)...)
		if _, err := conn.Write(authReq); err != nil {
			stop()
			_ = conn.Close()
			return nil, fmt.Errorf("localnet: socks5 auth write: %w", err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			stop()
			_ = conn.Close()
			return nil, fmt.Errorf("localnet: socks5 auth read: %w", err)
		}
		if authResp[1] != 0x00 {
			stop()
			_ = conn.Close()
			return nil, errors.New("localnet: socks5 username/password authentication failed")
		}
	default:
		stop()
		_ = conn.Close()
		return nil, fmt.Errorf("localnet: socks5 proxy rejected auth methods (0x%02x)", methodResp[1])
	}

	// 2. CONNECT request: VER=5, CMD=1, RSV=0, ATYP, DST.ADDR, DST.PORT
	req := make([]byte, 0, 4+len(host)+3)
	req = append(req, 0x05, 0x01, 0x00)

	targetIP := net.ParseIP(host)
	if targetIP == nil && !remoteDNS {
		if ips, rerr := net.DefaultResolver.LookupIPAddr(ctx, host); rerr == nil && len(ips) > 0 {
			// Prefer IPv4 when available for compatibility with IPv4-only SOCKS5 relays.
			chosen := ips[0].IP
			for _, candidate := range ips {
				if v4 := candidate.IP.To4(); v4 != nil {
					chosen = v4
					break
				}
			}
			targetIP = chosen
		}
	}

	if targetIP != nil {
		if v4 := targetIP.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, targetIP.To16()...)
		}
	} else {
		if len(host) > 255 {
			stop()
			_ = conn.Close()
			return nil, errors.New("localnet: socks5 target hostname exceeds 255 bytes")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(portNum))
	req = append(req, portBuf[:]...)

	if _, err := conn.Write(req); err != nil {
		stop()
		_ = conn.Close()
		return nil, fmt.Errorf("localnet: socks5 connect write: %w", err)
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		stop()
		_ = conn.Close()
		return nil, fmt.Errorf("localnet: socks5 connect reply header: %w", err)
	}
	if hdr[0] != 0x05 {
		stop()
		_ = conn.Close()
		return nil, fmt.Errorf("localnet: unexpected socks5 reply version 0x%02x", hdr[0])
	}
	if hdr[1] != 0x00 {
		stop()
		_ = conn.Close()
		return nil, fmt.Errorf("localnet: socks5 connect failed (reply code 0x%02x)", hdr[1])
	}

	var discardLen int
	switch hdr[3] {
	case 0x01: // IPv4 + 2-byte port
		discardLen = 4 + 2
	case 0x04: // IPv6 + 2-byte port
		discardLen = 16 + 2
	case 0x03: // 1-byte length + domain + 2-byte port
		var lenBuf [1]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			stop()
			_ = conn.Close()
			return nil, fmt.Errorf("localnet: socks5 reply domain len: %w", err)
		}
		discardLen = int(lenBuf[0]) + 2
	default:
		stop()
		_ = conn.Close()
		return nil, fmt.Errorf("localnet: socks5 unknown reply address type 0x%02x", hdr[3])
	}
	discard := make([]byte, discardLen)
	if _, err := io.ReadFull(conn, discard); err != nil {
		stop()
		_ = conn.Close()
		return nil, fmt.Errorf("localnet: socks5 reply addr read: %w", err)
	}
	stop()
	if ctx.Err() != nil {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("localnet: underlying conn does not support CloseWrite")
}
