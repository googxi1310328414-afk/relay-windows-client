package launcher

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	wsGUID            = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	cdpMaxMessageSize = 16 << 20
)

type cdpRequest struct {
	ID        int64          `json:"id"`
	Method    string         `json:"method"`
	Params    map[string]any `json:"params,omitempty"`
	SessionID string         `json:"sessionId,omitempty"`
}

type cdpInbound struct {
	ID        int64           `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
}

// cdpWSConn is a minimal RFC 6455 loopback WebSocket client that intentionally omits
// the Origin header so Chromium 111+/159+ DevTools accepts the connection without
// requiring --remote-allow-origins=*.
type cdpWSConn struct {
	conn    net.Conn
	br      *bufio.Reader
	writeMu sync.Mutex
}

func dialCDPWebSocket(ctx context.Context, rawURL string) (*cdpWSConn, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != "ws" || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid CDP websocket URL %q", rawURL)
	}
	host := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return nil, fmt.Errorf("refusing non-loopback CDP host %q", u.Hostname())
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	addr := net.JoinHostPort(u.Hostname(), port)
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	var keyBytes [16]byte
	if _, err := io.ReadFull(rand.Reader, keyBytes[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	secKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	reqPath := u.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	handshake := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		reqPath, addr, secKey,
	)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, handshake); err != nil {
		_ = conn.Close()
		return nil, err
	}

	br := bufio.NewReaderSize(conn, 64*1024)
	dummyReq, _ := http.NewRequest(http.MethodGet, "http://"+addr+reqPath, nil)
	resp, err := http.ReadResponse(br, dummyReq)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read CDP handshake response: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("CDP websocket upgrade rejected (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	h := sha1.Sum([]byte(secKey + wsGUID))
	wantAccept := base64.StdEncoding.EncodeToString(h[:])
	if got := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")); got != wantAccept {
		_ = conn.Close()
		return nil, fmt.Errorf("invalid Sec-WebSocket-Accept %q", got)
	}
	_ = conn.SetDeadline(time.Time{})
	return &cdpWSConn{conn: conn, br: br}, nil
}

func (c *cdpWSConn) Close() error {
	return c.conn.Close()
}

func (c *cdpWSConn) writeFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	var header [14]byte
	header[0] = 0x80 | (opcode & 0x0f) // FIN=1
	n := len(payload)
	idx := 2
	switch {
	case n < 126:
		header[1] = 0x80 | byte(n)
	case n <= 0xffff:
		header[1] = 0x80 | 126
		binary.BigEndian.PutUint16(header[2:4], uint16(n))
		idx = 4
	default:
		header[1] = 0x80 | 127
		binary.BigEndian.PutUint64(header[2:10], uint64(n))
		idx = 10
	}
	var mask [4]byte
	if _, err := io.ReadFull(rand.Reader, mask[:]); err != nil {
		return err
	}
	copy(header[idx:idx+4], mask[:])
	idx += 4

	masked := make([]byte, n)
	for i, b := range payload {
		masked[i] = b ^ mask[i&3]
	}
	if _, err := c.conn.Write(header[:idx]); err != nil {
		return err
	}
	if n > 0 {
		if _, err := c.conn.Write(masked); err != nil {
			return err
		}
	}
	return nil
}

func (c *cdpWSConn) WriteJSON(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.writeFrame(0x1, raw)
}

func (c *cdpWSConn) ReadMessage() ([]byte, error) {
	var msg []byte
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return nil, err
		}
		fin := (hdr[0] & 0x80) != 0
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		length := uint64(hdr[1] & 0x7f)
		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return nil, err
			}
			length = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return nil, err
			}
			length = binary.BigEndian.Uint64(ext[:])
		}
		if length > cdpMaxMessageSize || uint64(len(msg))+length > cdpMaxMessageSize {
			return nil, errors.New("CDP websocket frame exceeds max size")
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, mask[:]); err != nil {
				return nil, err
			}
		}
		payload := make([]byte, length)
		if length > 0 {
			if _, err := io.ReadFull(c.br, payload); err != nil {
				return nil, err
			}
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i&3]
			}
		}
		switch opcode {
		case 0x8: // Close
			_ = c.writeFrame(0x8, nil)
			return nil, io.EOF
		case 0x9: // Ping
			_ = c.writeFrame(0xA, payload)
			continue
		case 0xA: // Pong
			continue
		case 0x0, 0x1, 0x2:
			msg = append(msg, payload...)
			if fin {
				return msg, nil
			}
		}
	}
}

func probeLiveDevToolsActivePort(userDataDir string) bool {
	portFile := filepath.Join(userDataDir, "DevToolsActivePort")
	raw, err := os.ReadFile(portFile)
	if err != nil {
		return false
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) < 2 {
		return false
	}
	port, err := strconv.Atoi(strings.TrimSpace(lines[0]))
	if err != nil || port <= 0 || port > 65535 {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	_, err = fetchBrowserWSFromPort(ctx, port, 400*time.Millisecond)
	return err == nil
}

func waitForDevToolsActivePort(ctx context.Context, userDataDir string, timeout time.Duration) (string, error) {
	portFile := filepath.Join(userDataDir, "DevToolsActivePort")
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		raw, err := os.ReadFile(portFile)
		if err == nil {
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			if len(lines) >= 2 {
				portStr := strings.TrimSpace(lines[0])
				wsPath := strings.TrimSpace(lines[1])
				if port, perr := strconv.Atoi(portStr); perr == nil && port > 0 && port <= 65535 && strings.HasPrefix(wsPath, "/") {
					return fmt.Sprintf("ws://127.0.0.1:%d%s", port, wsPath), nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return "", errors.New("timed out waiting for Chromium DevToolsActivePort")
}

func fetchBrowserWSFromPort(ctx context.Context, port int, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	client := newLoopbackHTTPClient(2 * time.Second)
	verURL := fmt.Sprintf("http://127.0.0.1:%d/json/version", port)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, verURL, nil)
		if err == nil {
			resp, rerr := client.Do(req)
			if rerr == nil {
				var doc struct {
					WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
				}
				_ = json.NewDecoder(resp.Body).Decode(&doc)
				_ = resp.Body.Close()
				if strings.HasPrefix(doc.WebSocketDebuggerURL, "ws://127.0.0.1:") ||
					strings.HasPrefix(doc.WebSocketDebuggerURL, "ws://localhost:") {
					return doc.WebSocketDebuggerURL, nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return "", errors.New("timed out waiting for Chromium CDP /json/version")
}

type cdpGuardState struct {
	PID           int   `json:"pid"`
	HeartbeatUnix int64 `json:"heartbeat_unix"`
}

func cdpGuardStatePath(userDataDir string) string {
	return filepath.Join(userDataDir, "relay-cdp-guard.json")
}

func writeCDPGuardHeartbeat(userDataDir string) {
	if strings.TrimSpace(userDataDir) == "" {
		return
	}
	raw, err := json.Marshal(cdpGuardState{
		PID:           os.Getpid(),
		HeartbeatUnix: time.Now().Unix(),
	})
	if err != nil {
		return
	}
	_ = atomicWriteFile(cdpGuardStatePath(userDataDir), raw, 0o600)
}

func clearCDPGuardHeartbeat(userDataDir string) {
	if strings.TrimSpace(userDataDir) == "" {
		return
	}
	path := cdpGuardStatePath(userDataDir)
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var st cdpGuardState
	if json.Unmarshal(raw, &st) == nil && st.PID == os.Getpid() {
		_ = os.Remove(path)
	}
}

// isFingerprintCDPGuardAlive reports whether an active _fp-cdp-guard instance is currently
// guarding the Chromium browser at userDataDir (valid PID + recent heartbeat).
func isFingerprintCDPGuardAlive(userDataDir string) bool {
	if strings.TrimSpace(userDataDir) == "" {
		return false
	}
	raw, err := os.ReadFile(cdpGuardStatePath(userDataDir))
	if err != nil {
		return false
	}
	var st cdpGuardState
	if json.Unmarshal(raw, &st) != nil || st.PID <= 0 {
		return false
	}
	if time.Since(time.Unix(st.HeartbeatUnix, 0)) > 15*time.Second {
		return false
	}
	return isProcessAliveFn(st.PID)
}

// RunFingerprintCDPGuard attaches to a Relay-launched Chromium instance over loopback CDP
// (without sending an Origin header so Chrome 111+/159+ accepts it without --remote-allow-origins),
// applies native Emulation.setTimezoneOverride + Emulation.setLocaleOverride +
// Page.addScriptToEvaluateOnNewDocument to every page/iframe/worker target via Target.setAutoAttach,
// navigates the initial about:blank tab to startURL, and stays attached until the browser exits.
func RunFingerprintCDPGuard(ctx context.Context, userDataDir string, cdpPort int, fp DeviceFingerprint, startURL string) error {
	return RunFingerprintCDPGuardWithOptions(ctx, userDataDir, cdpPort, fp, startURL, false)
}

// RunFingerprintCDPGuardWithOptions extends RunFingerprintCDPGuard with crash-recovery mode
// (openNewTab=true): after re-attaching to an already-running browser whose prior guard exited,
// it re-shields existing targets and opens a brand-new shielded tab to startURL via CDP.
func RunFingerprintCDPGuardWithOptions(ctx context.Context, userDataDir string, cdpPort int, fp DeviceFingerprint, startURL string, openNewTab bool) error {
	script, err := BuildFingerprintInitScript(fp)
	if err != nil {
		return err
	}
	workerScript, err := BuildFingerprintWorkerScript(fp)
	if err != nil {
		return err
	}

	var wsURL string
	if cdpPort > 0 {
		wsURL, err = fetchBrowserWSFromPort(ctx, cdpPort, 15*time.Second)
	} else {
		wsURL, err = waitForDevToolsActivePort(ctx, userDataDir, 15*time.Second)
	}
	if err != nil {
		return err
	}

	ws, err := dialCDPWebSocket(ctx, wsURL)
	if err != nil {
		return err
	}
	defer ws.Close()

	hbDone := make(chan struct{})
	if userDataDir != "" {
		writeCDPGuardHeartbeat(userDataDir)
		defer func() {
			close(hbDone)
			clearCDPGuardHeartbeat(userDataDir)
		}()
		go func() {
			tk := time.NewTicker(3 * time.Second)
			defer tk.Stop()
			for {
				select {
				case <-hbDone:
					return
				case <-ctx.Done():
					return
				case <-tk.C:
					writeCDPGuardHeartbeat(userDataDir)
				}
			}
		}()
	}

	go func() {
		<-ctx.Done()
		_ = ws.Close()
	}()

	var (
		nextID       atomic.Int64
		navigated    atomic.Bool
		seenSessions sync.Map
	)
	send := func(sessionID, method string, params map[string]any) (int64, error) {
		id := nextID.Add(1)
		err := ws.WriteJSON(cdpRequest{
			ID:        id,
			Method:    method,
			Params:    params,
			SessionID: sessionID,
		})
		return id, err
	}

	applyToSession := func(sessionID, targetType, targetURL string, waitingForDebugger bool) {
		if sessionID == "" {
			return
		}
		if _, loaded := seenSessions.LoadOrStore(sessionID, struct{}{}); loaded {
			if waitingForDebugger {
				_, _ = send(sessionID, "Runtime.runIfWaitingForDebugger", nil)
			}
			return
		}
		if targetType == "page" || targetType == "iframe" {
			_, _ = send(sessionID, "Page.enable", nil)
			_, _ = send(sessionID, "Page.addScriptToEvaluateOnNewDocument", map[string]any{
				"source": script,
			})
			_, _ = send(sessionID, "Target.setAutoAttach", map[string]any{
				"autoAttach":             true,
				"waitForDebuggerOnStart": true,
				"flatten":                true,
			})
		} else if targetType == "worker" || targetType == "service_worker" {
			// Evaluate worker fingerprint shield before resuming the paused worker target
			// without enabling Runtime.enable (avoiding CDP Runtime side-channels).
			_, _ = send(sessionID, "Runtime.evaluate", map[string]any{
				"expression": workerScript,
			})
		}
		if fp.Timezone != "" {
			_, _ = send(sessionID, "Emulation.setTimezoneOverride", map[string]any{
				"timezoneId": fp.Timezone,
			})
		}
		if fp.Locale != "" {
			_, _ = send(sessionID, "Emulation.setLocaleOverride", map[string]any{
				"locale": fp.Locale,
			})
		}
		if waitingForDebugger {
			_, _ = send(sessionID, "Runtime.runIfWaitingForDebugger", nil)
		}
		// Navigate the initial (or recovery-created) blank tab to startURL strictly AFTER
		// timezone & init script are installed.
		if targetType == "page" && startURL != "" && (targetURL == "" || targetURL == "about:blank" || strings.HasPrefix(targetURL, "chrome://newtab")) {
			if navigated.CompareAndSwap(false, true) {
				_, _ = send(sessionID, "Page.navigate", map[string]any{
					"url": startURL,
				})
			}
		}
	}

	if _, err := send("", "Target.setAutoAttach", map[string]any{
		"autoAttach":             true,
		"waitForDebuggerOnStart": true,
		"flatten":                true,
	}); err != nil {
		return err
	}
	_, _ = send("", "Target.setDiscoverTargets", map[string]any{
		"discover": true,
	})
	getTargetsID, err := send("", "Target.getTargets", nil)
	if err != nil {
		return err
	}
	if openNewTab && startURL != "" {
		// Create a fresh blank tab under our active Target.setAutoAttach so shields are installed
		// BEFORE navigating to startURL (recovering cleanly after a prior guard exit).
		_, _ = send("", "Target.createTarget", map[string]any{
			"url": "about:blank",
		})
	}

	for {
		raw, err := ws.ReadMessage()
		if err != nil {
			return nil // Browser closed cleanly
		}
		var msg cdpInbound
		if json.Unmarshal(raw, &msg) != nil {
			continue
		}
		if msg.ID == getTargetsID && len(msg.Result) > 0 {
			var res struct {
				TargetInfos []struct {
					TargetID string `json:"targetId"`
					Type     string `json:"type"`
					Attached bool   `json:"attached"`
				} `json:"targetInfos"`
			}
			if json.Unmarshal(msg.Result, &res) == nil {
				for _, ti := range res.TargetInfos {
					if ti.Type == "page" && !ti.Attached && ti.TargetID != "" {
						_, _ = send("", "Target.attachToTarget", map[string]any{
							"targetId": ti.TargetID,
							"flatten":  true,
						})
					}
				}
			}
			continue
		}
		if msg.Method == "Target.attachedToTarget" && len(msg.Params) > 0 {
			var ev struct {
				SessionID          string `json:"sessionId"`
				WaitingForDebugger bool   `json:"waitingForDebugger"`
				TargetInfo         struct {
					Type string `json:"type"`
					URL  string `json:"url"`
				} `json:"targetInfo"`
			}
			if json.Unmarshal(msg.Params, &ev) == nil {
				tType := ev.TargetInfo.Type
				if tType == "page" || tType == "iframe" || tType == "worker" || tType == "service_worker" {
					applyToSession(ev.SessionID, tType, ev.TargetInfo.URL, ev.WaitingForDebugger)
				} else if ev.WaitingForDebugger && ev.SessionID != "" {
					_, _ = send(ev.SessionID, "Runtime.runIfWaitingForDebugger", nil)
				}
			}
		}
	}
}
