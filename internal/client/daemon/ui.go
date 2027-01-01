package daemon

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/gateway/web/shared"
	"chatgpt-relay/internal/protocol/wire"
)

//go:embed web/*
var uiFiles embed.FS

func localPageSource() string {
	read := func(name string) string {
		b, err := uiFiles.ReadFile("web/" + name)
		if err != nil {
			panic(err)
		}
		return string(b)
	}
	return strings.NewReplacer(
		"<!--STYLES-->", `<script data-look-init nonce="__NONCE__">`+shared.AppearanceJS+`</script><style nonce="__NONCE__">`+shared.Tokens+"\n"+shared.UsageCSS+"\n"+read("local.css")+"\n"+shared.RecordsCSS+"\n"+shared.ResetsCSS+"\n"+shared.ConsoleCSS+"\n"+strings.ReplaceAll(shared.AppearanceCSS, "/assets/relay-heading.", "/__relay/assets/relay-heading.")+"</style>",
		"<!--SCRIPTS-->", `<script nonce="__NONCE__">`+shared.UI+"\n;\n"+shared.UsageJS+"\n;\n"+shared.RecordsJS+"\n;\n"+shared.ResetsJS+"\n;\n"+read("local.js")+"</script>",
	).Replace(read("index.html"))
}

var localPage = localPageSource()

var localUIGzipPool = sync.Pool{
	New: func() any {
		zw, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return zw
	},
}

var localUIBufPool = sync.Pool{
	New: func() any {
		b := new(bytes.Buffer)
		b.Grow(64 * 1024)
		return b
	},
}

func localAcceptsGzip(headers []string) bool {
	found := false
	bestQ := 0.0
	for _, header := range headers {
		for _, part := range strings.Split(header, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			enc, params, _ := strings.Cut(part, ";")
			if !strings.EqualFold(strings.TrimSpace(enc), "gzip") {
				continue
			}
			q := 1.0
			valid := true
			for _, param := range strings.Split(params, ";") {
				param = strings.TrimSpace(param)
				if param == "" {
					continue
				}
				k, v, ok := strings.Cut(param, "=")
				if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
					parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
					if err != nil || parsed < 0 || parsed > 1 {
						valid = false
						break
					}
					q = parsed
				}
			}
			if !valid {
				continue
			}
			if !found || q > bestQ {
				bestQ = q
				found = true
			}
		}
	}
	return found && bestQ > 0
}

func compressLocalUIHTML(rendered string) ([]byte, bool) {
	buf := localUIBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	zw := localUIGzipPool.Get().(*gzip.Writer)
	zw.Reset(buf)
	defer func() {
		zw.Reset(io.Discard)
		localUIGzipPool.Put(zw)
		buf.Reset()
		localUIBufPool.Put(buf)
	}()
	if _, err := io.WriteString(zw, rendered); err != nil {
		return nil, false
	}
	if err := zw.Close(); err != nil {
		return nil, false
	}
	out := make([]byte, buf.Len())
	copy(out, buf.Bytes())
	return out, true
}

// Keep the unauthenticated page script-free. Its theme is local to this page.
var lockedPage = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>控制中心已锁定</title><link rel="icon" href="data:,"><style nonce="__NONCE__">` + shared.Tokens + shared.ConsoleCSS + `
:root {
 color-scheme:light; --bg:light-dark(#f7f9fc,#101114); --panel:light-dark(white,#17181d);
 --text:light-dark(#151a26,#f6f7fa); --soft:light-dark(#f0f3f9,#1d2027);
 --muted:light-dark(#535f71,#a4a9b5); --border:light-dark(#dfe4ec,#2c2e37)
}
html:has(#lockTheme:checked){color-scheme:dark}
.login-page{background:radial-gradient(ellipse at 20% 24%,light-dark(#e3ebff,#182748),transparent 60%),var(--bg)}
.login-tools{display:flex;gap:8px;align-items:center}
.login-tools .lock-switch{position:relative;display:flex;align-items:center;justify-content:center;min-width:44px;min-height:44px;cursor:pointer;color:var(--text)}
.lock-switch input{position:absolute;inset:0;width:100%;height:100%;margin:0;opacity:0;cursor:pointer}
.lock-switch:has(:focus-visible){outline:2px solid light-dark(#204adf,#a4bfff);outline-offset:2px}
.lock-style{gap:8px;padding:0 14px;border-radius:24px;background:var(--panel);border:1px solid var(--border);font-weight:600}
.lock-style::before{content:"";width:15px;height:15px;border-radius:4px;background:linear-gradient(140deg,#79aeff,#204adf)}
.lock-style:has(:checked)::before{height:7px;border:1px solid #111214;background:#ffd100}
#lockStyle:not(:checked)~.baton,#lockStyle:checked~.glass{display:none}
html:has(#lockStyle:checked){
 --bg:light-dark(#ecedf0,#141518);--panel:light-dark(white,#202226);--text:light-dark(#111214,#f7f7f9);
 --muted:light-dark(#535763,#b8bbc4);--soft:light-dark(#f4f5f7,#292b31);--border:light-dark(#dedfe3,#393b42)
}
.login-page:has(#lockStyle:checked){background:var(--bg)}
.login-page:has(#lockStyle:checked) .login-card{border-radius:18px;box-shadow:none}
.login-page:has(#lockStyle:checked) .brand svg{display:none}
.login-page:has(#lockStyle:checked) .brand::before{content:"";width:25px;height:25px;border-radius:7px;transform:skew(-5deg);background:linear-gradient(145deg,transparent 42%,#111214 42% 58%,transparent 58%) center/80% 80% no-repeat,#ffd100}
.login-page:has(#lockStyle:checked) h1{position:relative;padding-bottom:15px;margin-bottom:22px;border-bottom:3px solid var(--text)}
.login-page:has(#lockStyle:checked) h1::after{content:"";position:absolute;left:0;bottom:-6px;width:58px;height:9px;border:2px solid #111214;border-radius:6px;background:#ffd100}
.lock-switch .sun,#lockTheme:checked+svg .moon{display:none}
#lockTheme:checked+svg .sun{display:block}
@media(prefers-color-scheme:dark) {
 :root{color-scheme:dark}
 html:has(#lockTheme:checked){color-scheme:light}
 .lock-switch .sun,#lockTheme:checked+svg .moon{display:block}
 .lock-switch .moon,#lockTheme:checked+svg .sun{display:none}
}
.lock-steps{margin:14px 0 16px;padding-left:20px;line-height:1.7;color:var(--muted);font-size:13px}
.lock-steps li{margin-bottom:6px}
.lock-code{user-select:all;display:block;margin-top:8px;padding:10px 12px;border-radius:8px;background:var(--soft);border:1px solid var(--border);font-family:var(--mono)}
</style></head><body>
<main class="login-page">
  <div class="login-tools">
  <label class="lock-switch lock-style" title="切换琉璃与接力风格">
    <input id="lockStyle" type="checkbox" aria-label="使用接力风格">
    <span class="glass">琉璃</span><span class="baton">接力</span>
  </label>
  <label class="icon-btn console-theme lock-switch" title="切换主题">
    <input id="lockTheme" type="checkbox" data-theme-toggle aria-label="切换明暗主题">
    <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round">
      <path class="moon" d="M20.8 14.2A9 9 0 0 1 9.8 3.2a9.1 9.1 0 1 0 11 11Z"/>
      <path class="sun" d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0"/>
    </svg>
  </label>
  </div>
  <section class="login-card">
    <span class="brand"><svg aria-hidden="true" width="26" height="26" viewBox="0 0 28 28"><path fill="#2664ee" d="M3 10 23 2q2-1 2 1v12L5 24q-2 1-2-1Z"/><path fill="#57a1ff" d="m3 3 17 8v11L3 15Z"/><path fill="#1749ce" d="M3 10 10 7l10 4-7 4Z"/></svg>Relay</span>
    <h1>本地控制中心已锁定</h1>
    <p>请用一次性链接重新打开，防止其他网页读取本机配置。</p>
    <ol class="lock-steps">
      <li>在 Windows 任务栏右下角双击 Relay 图标，或右键选择“打开本地控制面板”。</li>
      <li>没有托盘图标时，先双击客户端目录里的 <code>relay-tray.exe</code>。</li>
      <li>也可以在本机终端运行下面的命令，生成一次性链接。</li>
    </ol>
    <code class="lock-code">relay-client ui</code>
  </section>
</main>
</body></html>`

type uiSession struct {
	host    string
	expires time.Time
	csrf    string
	profile *config.BootstrapProfile
}
type uiSessions struct {
	mu              sync.Mutex
	now             func() time.Time
	tickets         map[string]uiSession
	active          map[string]uiSession
	login           uiLogin
	loginCancel     context.CancelFunc
	loginSeq        uint64
	autoSetup       AutoSetupState
	autoSetupCancel context.CancelFunc
	autoSetupSeq    uint64
	updateCheckedAt time.Time
	updateRetryAt   time.Time
	updateSequence  uint64
	updateError     string
	updateServer    string
	updateChecking  bool
	updateResult    *config.UpdateResult
	lastPingMS      int64
	lastPingStatus  int
	lastPingAt      time.Time
}

const ticketTTL = time.Minute
const sessionTTL = 8 * time.Hour
const uiCookiePrefix = "relay_ui_"

// Browsers scope cookies by host, not port. The local API also carries
// non-UI requests, which must never forward a panel session to the gateway.
func stripPanelCookies(r *http.Request) {
	values := r.Header.Values("Cookie")
	for _, line := range values {
		if !strings.Contains(line, uiCookiePrefix) {
			continue
		}
		r.Header.Del("Cookie")
		for _, raw := range values {
			var keep []string
			for _, pair := range strings.Split(raw, ";") {
				pair = strings.TrimSpace(pair)
				if pair != "" && !strings.HasPrefix(pair, uiCookiePrefix) {
					keep = append(keep, pair)
				}
			}
			if len(keep) > 0 {
				r.Header.Add("Cookie", strings.Join(keep, "; "))
			}
		}
		return
	}
}

func (u *uiSessions) prune(now time.Time) {
	for _, m := range []map[string]uiSession{u.tickets, u.active} {
		for k, v := range m {
			if !now.Before(v.expires) {
				delete(m, k)
			}
		}
	}
}

func (s *Server) registerUI(mux *http.ServeMux) {
	s.ui.now = time.Now
	s.ui.tickets = make(map[string]uiSession)
	s.ui.active = make(map[string]uiSession)
	s.loadAndConsumeUIRelaunchTicket()
	mux.HandleFunc("/ui", s.serveLocalUI)
	mux.HandleFunc("/__relay/ui/", s.serveLocalUI)
	mux.HandleFunc("/__relay/assets/archivo-latin.woff2", s.serveLocalFont)
	mux.HandleFunc("/__relay/assets/relay-heading.woff2", s.serveLocalFont)
	mux.HandleFunc("/__relay/assets/relay-heading-OFL.txt", s.serveLocalFont)
}

func (s *Server) serveLocalFont(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	if !s.isLocalUIRequest(r) {
		writeLocalAPIError(w, 403, "invalid_host", "仅支持本机访问")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	font := shared.ArchivoFont
	w.Header().Set("Content-Type", "font/woff2")
	switch r.URL.Path {
	case "/__relay/assets/relay-heading.woff2":
		font = shared.HeadingFont
	case "/__relay/assets/relay-heading-OFL.txt":
		font = []byte(shared.HeadingLicense)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	w.Header().Set("Cache-Control", "private, max-age=86400")
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Length", strconv.Itoa(len(font)))
		w.WriteHeader(http.StatusOK)
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(font)))
	_, _ = w.Write(font)
}

type uiRelaunchTicket struct {
	Token     string    `json:"token"`
	Host      string    `json:"host"`
	ExpiresAt time.Time `json:"expires_at"`
}

func writeUIRelaunchTicket(paths config.Paths, token, host string, ttl time.Duration) error {
	if paths.Home == "" || len(token) != 64 || strings.TrimSpace(host) == "" {
		return nil
	}
	if _, err := hex.DecodeString(token); err != nil {
		return err
	}
	if ttl <= 0 || ttl > ticketTTL {
		ttl = ticketTTL
	}
	if err := os.MkdirAll(paths.DaemonDir(), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(uiRelaunchTicket{
		Token:     token,
		Host:      host,
		ExpiresAt: time.Now().UTC().Add(ttl),
	})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(paths.DaemonDir(), ".ui-relaunch-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	_ = tmp.Chmod(0o600)
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, paths.UIRelaunchTicketPath()); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (s *Server) loadAndConsumeUIRelaunchTicket() {
	if s.cfg.Isolated || s.cfg.Paths.Home == "" {
		return
	}
	ticketPath := s.cfg.Paths.UIRelaunchTicketPath()
	raw, err := os.ReadFile(ticketPath)
	_ = os.Remove(ticketPath)
	if err != nil || len(raw) == 0 || len(raw) > 4096 {
		return
	}
	var rec uiRelaunchTicket
	if err := json.Unmarshal(raw, &rec); err != nil {
		return
	}
	if len(rec.Token) != 64 {
		return
	}
	if _, err := hex.DecodeString(rec.Token); err != nil {
		return
	}
	_, port, err := net.SplitHostPort(s.Addrs().APIAddr)
	if err != nil || port == "" || port == "0" {
		return
	}
	if rec.Host != "127.0.0.1:"+port && rec.Host != "localhost:"+port && rec.Host != "[::1]:"+port {
		return
	}
	now := s.ui.now()
	if !now.Before(rec.ExpiresAt) {
		return
	}
	exp := rec.ExpiresAt
	if maxExp := now.Add(ticketTTL); exp.After(maxExp) {
		exp = maxExp
	}
	s.ui.mu.Lock()
	s.ui.tickets[rec.Token] = uiSession{host: rec.Host, expires: exp}
	s.ui.mu.Unlock()
}

func (s *Server) isLocalUIRequest(r *http.Request) bool {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !net.ParseIP(peer).IsLoopback() {
		return false
	}
	_, port, err := net.SplitHostPort(s.Addrs().APIAddr)
	if err != nil || port == "" || port == "0" {
		return false
	}
	return r.Host == "127.0.0.1:"+port || r.Host == "localhost:"+port || r.Host == "[::1]:"+port
}

func (s *Server) serveLocalUI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	if !s.isLocalUIRequest(r) {
		writeLocalAPIError(w, 403, "invalid_host", "仅支持本机访问")
		return
	}
	if r.URL.Path == "/__relay/ui/mint-token" {
		if r.Method != "POST" {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(405)
			return
		}
		if !s.requireLocalControl(w, r) {
			return
		}
		s.mintUI(w, r)
		return
	}
	_, port, _ := net.SplitHostPort(r.Host)
	cookieName := uiCookiePrefix + port
	if r.URL.Path == "/ui" {
		if r.Method != "GET" && r.Method != "HEAD" {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(405)
			return
		}
		if r.URL.Query().Has("token") {
			if r.Method != "GET" {
				w.Header().Set("Allow", "GET")
				w.WriteHeader(405)
				return
			}
			s.redeemUI(w, r, cookieName)
			return
		}
	}
	c, err := r.Cookie(cookieName)
	u := &s.ui
	u.mu.Lock()
	u.prune(u.now())
	var session uiSession
	if err == nil {
		session = u.active[c.Value]
	}
	u.mu.Unlock()
	valid := session.host == r.Host
	if r.URL.Path == "/ui" {
		// WebKit serializes the Origin of a same-origin POST as null under
		// no-referrer. Keep ticket redirects and all API responses private.
		if valid {
			w.Header().Set("Referrer-Policy", "same-origin")
		}
		nonce := rand.Text()
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; font-src 'self'; img-src 'self' data:; connect-src 'self'; script-src-attr 'none'; style-src-attr 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Add("Vary", "Accept-Encoding")
		page := localPage
		if !valid {
			page = lockedPage
		}
		useGzip := localAcceptsGzip(r.Header.Values("Accept-Encoding"))
		if r.Method == "HEAD" {
			if useGzip {
				w.Header().Set("Content-Encoding", "gzip")
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		rendered := strings.ReplaceAll(page, "__NONCE__", nonce)
		if useGzip {
			if gz, ok := compressLocalUIHTML(rendered); ok {
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Set("Content-Length", strconv.Itoa(len(gz)))
				_, _ = w.Write(gz)
				return
			}
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(rendered)))
		_, _ = io.WriteString(w, rendered)
		return
	}
	if !valid {
		writeLocalAPIError(w, 401, "unauthorized", "请从本机重新打开控制中心")
		return
	}
	if r.Method != "GET" {
		if len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != "http://"+r.Host || len(r.Header.Values("X-Relay-UI-CSRF")) != 1 || subtle.ConstantTimeCompare([]byte(session.csrf), []byte(r.Header.Get("X-Relay-UI-CSRF"))) != 1 {
			writeLocalAPIError(w, 403, "invalid_origin", "请从当前控制中心提交操作")
			return
		}
		typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || typ != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
			writeLocalAPIError(w, 415, "json_required", "请求格式必须为 JSON")
			return
		}
	}
	s.handleUIAPI(w, r, session)
}

func readUIJSON(w http.ResponseWriter, r *http.Request, out any) bool {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 128<<10))
	raw = bytes.TrimSpace(raw)
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err != nil || len(raw) == 0 || raw[0] != '{' || d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		writeLocalAPIError(w, 400, "invalid_json", "请检查提交的配置字段")
		return false
	}
	return true
}

func (s *Server) mintUI(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Profile *config.BootstrapProfile `json:"profile"`
	}
	if r.Body != nil && r.ContentLength != 0 && !readUIJSON(w, r, &input) {
		return
	}
	if input.Profile != nil {
		if input.Profile.Validate() != nil {
			writeLocalAPIError(w, 400, "invalid_profile", "接入配置无效")
			return
		}
		input.Profile.PreferRelayOrigin()
	}
	token, err := wire.RandomHex(32)
	if err != nil {
		w.WriteHeader(500)
		return
	}
	u := &s.ui
	u.mu.Lock()
	now := u.now()
	u.prune(now)
	if len(u.tickets) >= 64 {
		u.mu.Unlock()
		w.WriteHeader(429)
		return
	}
	u.tickets[token] = uiSession{host: r.Host, expires: now.Add(ticketTTL), profile: input.Profile}
	u.mu.Unlock()
	writeLocalJSON(w, 200, map[string]any{"token": token, "expires_in": int(ticketTTL.Seconds())})
}

func (s *Server) redeemUI(w http.ResponseWriter, r *http.Request, name string) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q["token"]) != 1 || len(q["tab"]) > 1 {
		w.WriteHeader(403)
		return
	}
	dest := "/ui"
	switch tab := q.Get("tab"); tab {
	case "setup", "overview", "usage", "logs", "subapps", "mcp", "network", "doctor", "maintenance":
		dest += "?tab=" + tab
	}
	u := &s.ui
	u.mu.Lock()
	now := u.now()
	u.prune(now)
	session, ok := u.tickets[q.Get("token")]
	if !ok || session.host != r.Host {
		u.mu.Unlock()
		w.WriteHeader(403)
		return
	}
	delete(u.tickets, q.Get("token"))
	if old, err := r.Cookie(name); err == nil {
		delete(u.active, old.Value)
	}
	if len(u.active) >= 128 {
		u.mu.Unlock()
		w.WriteHeader(429)
		return
	}
	cookie := rand.Text()
	session.expires = now.Add(sessionTTL)
	session.csrf = rand.Text()
	u.active[cookie] = session
	u.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: name, Value: cookie, HttpOnly: true, SameSite: http.SameSiteStrictMode, Path: "/"})
	w.Header().Set("Location", dest)
	w.WriteHeader(http.StatusSeeOther)
}
