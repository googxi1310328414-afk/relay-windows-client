package daemon

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"

	"golang.org/x/net/http2/hpack"

	"chatgpt-relay/internal/bodyspool"
	"chatgpt-relay/internal/protocol/egress"
	"chatgpt-relay/internal/protocol/wire"
)

const (
	maxInMemBodyBytes = 8 * 1024 * 1024  // 8 MiB in-memory spool threshold
	MaxSpoolBodyBytes = 64 * 1024 * 1024 // 64 MiB hard cap (comfortably supports 32 MiB Dot attachment uploads)
)

// ErrBodyTooLarge is returned when a request body exceeds MaxSpoolBodyBytes.
var ErrBodyTooLarge = errors.New("daemon: request body exceeds maximum upload limit")

// SpooledBody buffers up to 8 MiB in memory and spills larger bodies (up to 64 MiB)
// to an encrypted temporary file so large Dot attachment uploads stream smoothly and are retry-safe.
type SpooledBody struct {
	mem  []byte
	file *bodyspool.File
	size int64
}

// SpoolBody reads r into memory (<= 8 MiB) or a temp file (> 8 MiB, up to MaxSpoolBodyBytes).
func SpoolBody(r io.Reader) (*SpooledBody, error) {
	if r == nil {
		return &SpooledBody{}, nil
	}
	var buf bytes.Buffer
	limited := io.LimitReader(r, maxInMemBodyBytes+1)
	n, err := io.Copy(&buf, limited)
	if err != nil {
		return nil, err
	}
	if n <= maxInMemBodyBytes {
		return &SpooledBody{
			mem:  buf.Bytes(),
			size: n,
		}, nil
	}
	f, total, err := bodyspool.Write(io.LimitReader(io.MultiReader(&buf, r), MaxSpoolBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if total > MaxSpoolBodyBytes {
		_ = f.Close()
		return nil, fmt.Errorf("%w (%d bytes limit)", ErrBodyTooLarge, MaxSpoolBodyBytes)
	}
	return &SpooledBody{
		file: f,
		size: total,
	}, nil
}

// Reader returns a fresh reader positioned at offset 0.
// File-backed readers are wrapped in io.NopCloser so http.Client.Do cannot prematurely
// close the spill file before Close() or retries.
func (sb *SpooledBody) Reader() (io.Reader, error) {
	if sb == nil || sb.size == 0 {
		return nil, nil
	}
	if sb.file != nil {
		return io.NopCloser(sb.file.Reader()), nil
	}
	return bytes.NewReader(sb.mem), nil
}

// ReadCloser returns a fresh io.ReadCloser positioned at offset 0 (usable for http.Request.GetBody).
func (sb *SpooledBody) ReadCloser() (io.ReadCloser, error) {
	r, err := sb.Reader()
	if err != nil || r == nil {
		return http.NoBody, err
	}
	if rc, ok := r.(io.ReadCloser); ok {
		return rc, nil
	}
	return io.NopCloser(r), nil
}

// Size returns the spooled content length.
func (sb *SpooledBody) Size() int64 {
	if sb == nil {
		return 0
	}
	return sb.size
}

// Close removes any temporary spill file.
func (sb *SpooledBody) Close() error {
	if sb == nil || sb.file == nil {
		return nil
	}
	err := sb.file.Close()
	sb.file = nil
	return err
}

// headerOrderTracker records wire header order on an HTTP/1.1 connection before net/http parses it.
type headerOrderTracker struct {
	mu    sync.Mutex
	order string
}

func (h *headerOrderTracker) Set(o string) {
	h.mu.Lock()
	h.order = o
	h.mu.Unlock()
}

func (h *headerOrderTracker) Get() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.order
}

func (h *headerOrderTracker) Take() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	o := h.order
	h.order = ""
	return o
}

// observedHTTP1Conn passively observes HTTP/1.1 request headers as net/http reads
// from the connection, recording exact wire header order without extra blocking.
// ResetForNextRequest re-arms sniffing between keep-alive requests on StateIdle.
type observedHTTP1Conn struct {
	net.Conn
	tracker  *headerOrderTracker
	mu       sync.Mutex
	done     bool
	sniffBuf []byte
}

func newObservedHTTP1Conn(conn net.Conn) (*observedHTTP1Conn, *headerOrderTracker) {
	tracker := &headerOrderTracker{}
	return &observedHTTP1Conn{
		Conn:    conn,
		tracker: tracker,
	}, tracker
}

func (c *observedHTTP1Conn) ResetForNextRequest() {
	c.mu.Lock()
	c.done = false
	c.sniffBuf = nil
	c.mu.Unlock()
	c.tracker.Set("")
}

func (c *observedHTTP1Conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if !c.done {
			remain := 8192 - len(c.sniffBuf)
			if remain > 0 {
				take := n
				if take > remain {
					take = remain
				}
				c.sniffBuf = append(c.sniffBuf, p[:take]...)
				if bytes.Contains(c.sniffBuf, []byte("\r\n\r\n")) || len(c.sniffBuf) >= 8192 {
					order := extractHTTP1HeaderOrder(c.sniffBuf)
					c.done = true
					c.sniffBuf = nil
					c.mu.Unlock()
					if order != "" {
						c.tracker.Set(order)
					}
					return n, err
				}
			} else {
				c.done = true
				c.sniffBuf = nil
			}
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *observedHTTP1Conn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("daemon: underlying conn does not support CloseWrite")
}

func extractHTTP1HeaderOrder(raw []byte) string {
	idx := bytes.Index(raw, []byte("\r\n\r\n"))
	if idx <= 0 {
		idx = len(raw)
	}
	lines := strings.Split(string(raw[:idx]), "\r\n")
	if len(lines) < 2 {
		return ""
	}
	var names []string
	seen := make(map[string]struct{})
	for _, line := range lines[1:] {
		if line == "" {
			break
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(line[:colon]))
		if name == "" {
			continue
		}
		if _, ok := seen[name]; !ok {
			seen[name] = struct{}{}
			names = append(names, name)
		}
	}
	return strings.Join(names, ",")
}

// ----- HTTP/2 passive wire header-order & SETTINGS sniffer -----

var h2ClientPreface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

const (
	h2FrameHeaders      = 0x01
	h2FrameSettings     = 0x04
	h2FrameContinuation = 0x09

	h2FlagAck        = 0x01
	h2FlagEndHeaders = 0x04
	h2FlagPadded     = 0x08
	h2FlagPriority   = 0x20

	maxSniffH2FrameBytes = 128 * 1024
)

type h2OrderTracker struct {
	mu               sync.Mutex
	byKey            map[string][]string
	latest           string
	chromiumSettings bool
	rustlsSettings   bool
}

func newH2OrderTracker() *h2OrderTracker {
	return &h2OrderTracker{
		byKey: make(map[string][]string),
	}
}

func (t *h2OrderTracker) Push(method, reqPath, order string) {
	if order == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.latest = order
	if method != "" && reqPath != "" {
		key := strings.ToUpper(method) + " " + reqPath
		// Bound per-key queue size to prevent unbounded growth if unmatched.
		q := t.byKey[key]
		if len(q) >= 32 {
			q = q[1:]
		}
		t.byKey[key] = append(q, order)
		if len(t.byKey) > 256 {
			// Clear stale entries if map grows unusually large.
			for k := range t.byKey {
				if k != key {
					delete(t.byKey, k)
					if len(t.byKey) <= 128 {
						break
					}
				}
			}
		}
	}
}

func (t *h2OrderTracker) Pop(method, reqPath string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := strings.ToUpper(method) + " " + reqPath
	if q := t.byKey[key]; len(q) > 0 {
		out := q[0]
		if len(q) == 1 {
			delete(t.byKey, key)
		} else {
			t.byKey[key] = q[1:]
		}
		return out
	}
	return t.latest
}

func (t *h2OrderTracker) MarkChromiumSettings() {
	t.mu.Lock()
	t.chromiumSettings = true
	t.mu.Unlock()
}

func (t *h2OrderTracker) IsChromiumSettings() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.chromiumSettings
}

func (t *h2OrderTracker) MarkRustlsSettings() {
	t.mu.Lock()
	t.rustlsSettings = true
	t.mu.Unlock()
}

func (t *h2OrderTracker) IsRustlsSettings() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.rustlsSettings
}

// observedHTTP2Conn passively sniffs HTTP/2 client SETTINGS and HEADERS frames to
// record exact HPACK wire header order without buffering DATA frames or altering bytes.
type observedHTTP2Conn struct {
	net.Conn
	tracker *h2OrderTracker

	mu            sync.Mutex
	failed        bool
	prefaceDone   bool
	skipRemaining int
	buf           []byte

	dec       *hpack.Decoder
	curMethod string
	curPath   string
	curOrder  []string
	curSeen   map[string]struct{}
}

func newObservedHTTP2Conn(conn net.Conn) (*observedHTTP2Conn, *h2OrderTracker) {
	tracker := newH2OrderTracker()
	c := &observedHTTP2Conn{
		Conn:    conn,
		tracker: tracker,
	}
	c.dec = hpack.NewDecoder(4096, func(f hpack.HeaderField) {
		name := strings.ToLower(strings.TrimSpace(f.Name))
		switch name {
		case ":method":
			c.curMethod = f.Value
			return
		case ":path":
			c.curPath = f.Value
			return
		}
		if name == "" || strings.HasPrefix(name, ":") {
			return
		}
		if c.curSeen == nil {
			c.curSeen = make(map[string]struct{})
		}
		if _, dup := c.curSeen[name]; !dup {
			c.curSeen[name] = struct{}{}
			c.curOrder = append(c.curOrder, name)
		}
	})
	return c, tracker
}

func (c *observedHTTP2Conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.sniff(p[:n])
	}
	return n, err
}

func (c *observedHTTP2Conn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("daemon: underlying conn does not support CloseWrite")
}

func (c *observedHTTP2Conn) sniff(data []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed {
		return
	}

	// Fast-skip unread payload bytes of non-header frames (e.g. multi-MiB DATA frames).
	if c.skipRemaining > 0 {
		if len(data) <= c.skipRemaining {
			c.skipRemaining -= len(data)
			return
		}
		data = data[c.skipRemaining:]
		c.skipRemaining = 0
	}

	c.buf = append(c.buf, data...)

	if !c.prefaceDone {
		if len(c.buf) < len(h2ClientPreface) {
			return
		}
		if !bytes.Equal(c.buf[:len(h2ClientPreface)], h2ClientPreface) {
			c.failed = true
			c.buf = nil
			return
		}
		c.buf = c.buf[len(h2ClientPreface):]
		c.prefaceDone = true
	}

	for {
		if len(c.buf) < 9 {
			return
		}
		frameLen := int(c.buf[0])<<16 | int(c.buf[1])<<8 | int(c.buf[2])
		frameType := c.buf[3]
		flags := c.buf[4]

		needPayload := frameType == h2FrameHeaders || frameType == h2FrameContinuation || frameType == h2FrameSettings
		if !needPayload || frameLen > maxSniffH2FrameBytes {
			// Skip payload without buffering it in memory.
			c.buf = c.buf[9:]
			if len(c.buf) >= frameLen {
				c.buf = c.buf[frameLen:]
				continue
			}
			c.skipRemaining = frameLen - len(c.buf)
			c.buf = nil
			if needPayload && frameLen > maxSniffH2FrameBytes {
				// Skipping a huge HEADERS/CONTINUATION frame desynchronizes HPACK dynamic table.
				c.failed = true
			}
			return
		}

		if len(c.buf) < 9+frameLen {
			return
		}
		payload := c.buf[9 : 9+frameLen]
		c.buf = c.buf[9+frameLen:]

		switch frameType {
		case h2FrameSettings:
			if (flags & h2FlagAck) == 0 {
				c.inspectH2Settings(payload)
			}
		case h2FrameHeaders:
			c.curMethod = ""
			c.curPath = ""
			c.curOrder = nil
			c.curSeen = nil
			frag, ok := stripHeadersPaddingAndPriority(payload, flags)
			if !ok {
				c.failed = true
				c.buf = nil
				return
			}
			if _, err := c.dec.Write(frag); err != nil {
				c.failed = true
				c.buf = nil
				return
			}
			if (flags & h2FlagEndHeaders) != 0 {
				_ = c.dec.Close()
				c.tracker.Push(c.curMethod, c.curPath, strings.Join(c.curOrder, ","))
				c.curMethod, c.curPath, c.curOrder, c.curSeen = "", "", nil, nil
			}
		case h2FrameContinuation:
			if _, err := c.dec.Write(payload); err != nil {
				c.failed = true
				c.buf = nil
				return
			}
			if (flags & h2FlagEndHeaders) != 0 {
				_ = c.dec.Close()
				c.tracker.Push(c.curMethod, c.curPath, strings.Join(c.curOrder, ","))
				c.curMethod, c.curPath, c.curOrder, c.curSeen = "", "", nil, nil
			}
		}

		// Prevent backing slice retention when empty.
		if len(c.buf) == 0 {
			c.buf = nil
		}
	}
}

func (c *observedHTTP2Conn) inspectH2Settings(payload []byte) {
	var headerTableSize, initialWindow, enablePush uint32
	var hasEnablePush bool
	for i := 0; i+6 <= len(payload); i += 6 {
		id := binary.BigEndian.Uint16(payload[i : i+2])
		val := binary.BigEndian.Uint32(payload[i+2 : i+6])
		switch id {
		case 0x01: // SETTINGS_HEADER_TABLE_SIZE
			headerTableSize = val
		case 0x02: // SETTINGS_ENABLE_PUSH
			enablePush = val
			hasEnablePush = true
		case 0x04: // SETTINGS_INITIAL_WINDOW_SIZE
			initialWindow = val
		}
	}
	// Chromium/Electron consistently advertises HEADER_TABLE_SIZE=65536 and INITIAL_WINDOW_SIZE=6291456.
	if headerTableSize == 65536 && initialWindow == 6291456 {
		c.tracker.MarkChromiumSettings()
		return
	}
	// Rust hyper/h2 (codex.exe reqwest) advertises ENABLE_PUSH=0 and INITIAL_WINDOW_SIZE=2097152
	// without Chromium's 65536/6291456 values.
	if hasEnablePush && enablePush == 0 && initialWindow == 2097152 {
		c.tracker.MarkRustlsSettings()
	}
}

func stripHeadersPaddingAndPriority(payload []byte, flags byte) ([]byte, bool) {
	padLen := 0
	if (flags & h2FlagPadded) != 0 {
		if len(payload) < 1 {
			return nil, false
		}
		padLen = int(payload[0])
		payload = payload[1:]
	}
	if (flags & h2FlagPriority) != 0 {
		if len(payload) < 5 {
			return nil, false
		}
		payload = payload[5:]
	}
	if padLen > len(payload) {
		return nil, false
	}
	return payload[:len(payload)-padLen], true
}

func parseChromiumMajorVersion(ua, secChUA string) int {
	for _, src := range []string{ua, secChUA} {
		low := strings.ToLower(src)
		for _, marker := range []string{"chrome/", "chromium/", "edg/", `chromium";v="`, `google chrome";v="`} {
			idx := strings.Index(low, marker)
			if idx < 0 {
				continue
			}
			rest := low[idx+len(marker):]
			n := 0
			digits := 0
			for i := 0; i < len(rest) && rest[i] >= '0' && rest[i] <= '9'; i++ {
				n = n*10 + int(rest[i]-'0')
				digits++
				if digits > 4 {
					break
				}
			}
			if digits > 0 && n > 0 {
				return n
			}
		}
	}
	return 0
}

func chromiumStackForRequest(r *http.Request) string {
	if r != nil && parseChromiumMajorVersion(r.Header.Get("User-Agent"), r.Header.Get("Sec-Ch-Ua")) >= 159 {
		return wire.ClientStackChromium159
	}
	return wire.ClientStackChromium152
}

// detectClientStack classifies the local caller TLS/HTTP stack for the central gateway's
// uTLS/fhttp fingerprint pool (chromium-152 / chromium-159+ vs codex-rustls vs claude-cli-node / claude-desktop-electron).
func detectClientStack(r *http.Request, surface string, h2ChromeSettings bool) string {
	return detectClientStackWithH2(r, surface, h2ChromeSettings, false)
}

func detectClientStackWithH2(r *http.Request, surface string, h2ChromeSettings, h2RustlsSettings bool) string {
	host := ""
	if r != nil {
		host = r.Host
		if host == "" && r.URL != nil {
			host = r.URL.Host
		}
	}
	return detectClientStackForHost(r, host, surface, h2ChromeSettings, h2RustlsSettings)
}

func detectClientStackForHost(r *http.Request, targetHost, surface string, h2ChromeSettings, h2RustlsSettings bool) string {
	isClaude := egress.IsClaudeHost(targetHost)
	if r != nil {
		ua := strings.ToLower(strings.TrimSpace(r.Header.Get("User-Agent")))
		clientPlatform := strings.ToLower(strings.TrimSpace(r.Header.Get("Anthropic-Client-Platform")))
		clientApp := strings.ToLower(strings.TrimSpace(r.Header.Get("Anthropic-Client-App")))
		xApp := strings.ToLower(strings.TrimSpace(r.Header.Get("X-App")))
		hasBrowserSec := r.Header.Get("Sec-Ch-Ua") != "" ||
			r.Header.Get("Sec-Fetch-Site") != "" ||
			r.Header.Get("Sec-Fetch-Mode") != "" ||
			r.Header.Get("Sec-Fetch-Dest") != ""
		isBrowserUA := strings.Contains(ua, "chrome/") ||
			strings.Contains(ua, "chromium/") ||
			strings.Contains(ua, "electron/") ||
			strings.Contains(ua, "edg/") ||
			strings.Contains(ua, "mozilla/") ||
			strings.HasPrefix(ua, "chatgpt/") ||
			strings.Contains(ua, " chatgpt/")

		// 1. Explicit Claude Desktop (Electron/Chromium) signals.
		if clientPlatform == "desktop_app" ||
			strings.Contains(clientApp, "claudefordesktop") ||
			(strings.Contains(ua, "claude/") && (strings.Contains(ua, "electron/") || strings.Contains(ua, "chrome/"))) {
			if isModernClaudeDesktopUA(ua, r.Header.Get("Sec-Ch-Ua")) {
				return wire.ClientStackClaudeDesktopElectron45
			}
			return wire.ClientStackClaudeDesktopElectron
		}
		// 2. Explicit Claude CLI (Bun/Node/undici/axios) signals.
		if strings.Contains(ua, "claude-cli/") ||
			strings.Contains(ua, "claude-code/") ||
			strings.HasPrefix(ua, "claude-code ") ||
			(xApp == "cli" && (isClaude || r.Header.Get("Anthropic-Version") != "" || r.Header.Get("Anthropic-Beta") != "")) ||
			r.Header.Get("X-Claude-Code-Session-Id") != "" {
			if isModernClaudeCLIRequest(ua, r.Header) {
				return wire.ClientStackClaudeCLINode21358
			}
			return wire.ClientStackClaudeCLINode
		}
		// 3. Host-driven Claude classification (separates Desktop Electron vs CLI Node/Bun/axios).
		if isClaude {
			if hasBrowserSec || isBrowserUA || h2ChromeSettings {
				if isModernClaudeDesktopUA(ua, r.Header.Get("Sec-Ch-Ua")) {
					return wire.ClientStackClaudeDesktopElectron45
				}
				return wire.ClientStackClaudeDesktopElectron
			}
			if isModernClaudeCLIRequest(ua, r.Header) {
				return wire.ClientStackClaudeCLINode21358
			}
			return wire.ClientStackClaudeCLINode
		}

		if hasBrowserSec {
			return chromiumStackForRequest(r)
		}
		orig := strings.ToLower(strings.TrimSpace(r.Header.Get("Originator")))
		if strings.Contains(ua, "codex_cli") ||
			strings.Contains(ua, "codex-tui") ||
			strings.Contains(ua, "codex-cli") ||
			strings.Contains(ua, "codex_exec") ||
			strings.Contains(ua, "codex-mcp-client") ||
			strings.Contains(ua, "codex_app_server") ||
			strings.Contains(ua, "otel-otlp-exporter-rust") ||
			strings.Contains(ua, "reqwest") ||
			strings.Contains(ua, "hyper/") ||
			strings.Contains(ua, "rustls") ||
			(!isBrowserUA && (strings.Contains(ua, "codex desktop") ||
				strings.Contains(ua, "codex/") ||
				strings.Contains(ua, "codex_chatgpt_") ||
				strings.HasPrefix(orig, "codex_") ||
				strings.Contains(orig, "codex desktop"))) {
			return wire.ClientStackCodexRustls
		}
		if isBrowserUA || strings.HasPrefix(ua, "chatgpt") {
			return chromiumStackForRequest(r)
		}
		// Bare-reqwest Rust codex.exe requests (e.g. deviceauth) omit User-Agent
		// and Sec-* headers while sending Accept-Encoding: zstd,gzip.
		if ua == "" && strings.EqualFold(strings.TrimSpace(r.Header.Get("Accept-Encoding")), "zstd,gzip") {
			return wire.ClientStackCodexRustls
		}
	}
	if isClaude {
		if h2ChromeSettings {
			return wire.ClientStackClaudeDesktopElectron
		}
		return wire.ClientStackClaudeCLINode
	}
	if h2RustlsSettings && !h2ChromeSettings {
		return wire.ClientStackCodexRustls
	}
	if h2ChromeSettings {
		return chromiumStackForRequest(r)
	}
	if surface == "cli" || surface == "cli-http" {
		return wire.ClientStackCodexRustls
	}
	return chromiumStackForRequest(r)
}

func parseVersionMajor(src, marker string) int {
	low := strings.ToLower(src)
	idx := strings.Index(low, marker)
	if idx < 0 {
		return 0
	}
	rest := low[idx+len(marker):]
	n := 0
	digits := 0
	for i := 0; i < len(rest) && rest[i] >= '0' && rest[i] <= '9'; i++ {
		n = n*10 + int(rest[i]-'0')
		digits++
		if digits > 4 {
			break
		}
	}
	return n
}

func isModernClaudeDesktopUA(ua, secChUA string) bool {
	if parseChromiumMajorVersion(ua, secChUA) >= 150 {
		return true
	}
	if parseVersionMajor(ua, "electron/") >= 45 {
		return true
	}
	if parseVersionMajor(ua, "claude/") >= 19 {
		return true
	}
	return false
}

func isModernClaudeCLIRequest(ua string, hdr http.Header) bool {
	if hdr != nil && (hdr.Get("X-Claude-Code-Sandy-Plover") != "" ||
		hdr.Get("X-Claude-Code-Wiggly-Dove") != "" ||
		hdr.Get("X-Claude-Code-Upload-Ahead") != "") {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(ua))
	idx := strings.Index(low, "claude-cli/")
	if idx < 0 {
		idx = strings.Index(low, "claude-code/")
	}
	if idx < 0 {
		return false
	}
	rest := low[idx:]
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		rest = rest[slash+1:]
	}
	if sp := strings.IndexAny(rest, " \t;"); sp >= 0 {
		rest = rest[:sp]
	}
	parts := strings.Split(rest, ".")
	if len(parts) < 2 {
		return false
	}
	parsePart := func(s string) int {
		n := 0
		for i := 0; i < len(s) && s[i] >= '0' && s[i] <= '9'; i++ {
			n = n*10 + int(s[i]-'0')
		}
		return n
	}
	maj := parsePart(parts[0])
	min := parsePart(parts[1])
	pat := 0
	if len(parts) >= 3 {
		pat = parsePart(parts[2])
	}
	if maj > 2 || (maj == 2 && min > 1) || (maj == 2 && min == 1 && pat >= 350) {
		return true
	}
	return false
}
