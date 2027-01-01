package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"chatgpt-relay/internal/client/cliinstall"
	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/client/launcher"
	"chatgpt-relay/internal/protocol/wire"
)

type updatePolicy struct {
	Monitor       bool `json:"monitor"`
	Relay         bool `json:"relay"`
	Desktop       bool `json:"desktop"`
	Codex         bool `json:"codex"`
	Antigravity   bool `json:"antigravity"`
	Agy           bool `json:"agy"`
	ClaudeDesktop bool `json:"claude-desktop"`
	ClaudeCLI     bool `json:"claude-cli"`
}

func (p updatePolicy) enabled(id string) bool {
	switch id {
	case "desktop":
		return p.Desktop
	case "codex":
		return p.Codex
	case "antigravity":
		return p.Antigravity
	case "agy":
		return p.Agy
	case "claude-desktop":
		return p.ClaudeDesktop
	case "claude-cli":
		return p.ClaudeCLI
	}
	return false
}

type toolVersion struct {
	ID        string `json:"id"`
	Channel   string `json:"channel"`
	Current   string `json:"current"`
	Latest    string `json:"latest"`
	Message   string `json:"message"`
	CanUpdate bool   `json:"can_update"`
}
type updateState struct {
	Policy  updatePolicy  `json:"policy"`
	Busy    bool          `json:"busy"`
	Message string        `json:"message"`
	Tools   []toolVersion `json:"tools"`
	Checked time.Time     `json:"checked"`
}
type updateManager struct {
	mu       sync.Mutex
	inFlight atomic.Int64 // -1 once the automatic restart has claimed an idle moment
	cancel   context.CancelFunc
	state    updateState
	owner    string
	next     time.Time
}

var toolIDs = []string{"desktop", "codex", "claude-desktop", "claude-cli", "antigravity", "agy"}
var toolSemver = regexp.MustCompile(`^v?([0-9]{1,9}(?:\.[0-9]{1,9}){2,3})$`)

func cleanToolVersion(v string) string {
	if m := toolSemver.FindStringSubmatch(strings.TrimSpace(v)); m != nil {
		return m[1]
	}
	return ""
}

// extractToolVersion extracts a validated semver from single- or multi-line CLI
// `--version` output (e.g. "agy 1.5.24" or "codex-cli 0.178.0") while rejecting
// strings containing shell metacharacters.
func extractToolVersion(raw string) string {
	if v := cleanToolVersion(raw); v != "" {
		return v
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.ContainsAny(line, "&|;<>`$") {
			continue
		}
		if v := cleanToolVersion(line); v != "" {
			return v
		}
		for _, tok := range strings.Fields(line) {
			tok = strings.Trim(tok, ",;()[]\"'")
			if idx := strings.IndexAny(tok, "-+"); idx > 0 {
				tok = tok[:idx]
			}
			if v := cleanToolVersion(tok); v != "" {
				return v
			}
		}
	}
	return ""
}

// No path, package, URL or process argument comes from the browser.
type versionSource struct {
	run    func(context.Context, string, ...string) (string, error)
	latest func(context.Context, string) string
}

type managedCheckOptions struct {
	Apps              config.SubAppConfig
	AllowHostFallback bool
}

func (vs versionSource) hostFallbackEnabled(opts managedCheckOptions) bool {
	if opts.AllowHostFallback {
		return true
	}
	if vs.run == nil {
		return false
	}
	return reflect.ValueOf(vs.run).Pointer() == reflect.ValueOf(runUpdater).Pointer()
}

// WinGet reads and writes a shared source index. Concurrent list/show
// processes can fail even if both packages are installed. Respect the
// request deadline while waiting, including when another upgrade is active.
var wingetSlot = make(chan struct{}, 1)

func resolveUpdaterExecutable(name string) (string, error) {
	if filepath.IsAbs(name) {
		if info, err := os.Stat(name); err == nil && !info.IsDir() {
			if runtime.GOOS == "windows" && !strings.EqualFold(filepath.Ext(name), ".exe") {
				return "", errors.New("native updater executable required")
			}
			return name, nil
		}
		return "", errors.New("updater unavailable")
	}
	if exe, err := exec.LookPath(name); err == nil && filepath.IsAbs(exe) {
		if runtime.GOOS != "windows" || strings.EqualFold(filepath.Ext(exe), ".exe") {
			return exe, nil
		}
	}
	if runtime.GOOS == "windows" {
		low := strings.ToLower(strings.TrimSpace(name))
		exeName := name
		if !strings.HasSuffix(low, ".exe") {
			exeName = name + ".exe"
		}
		// Refresh PATH from Windows Registry so background tray daemons discover tools
		// installed after Windows login without needing a reboot.
		for _, dir := range launcher.WindowsRegistryPathDirs() {
			cand := filepath.Join(dir, exeName)
			if info, err := os.Stat(cand); err == nil && !info.IsDir() {
				return cand, nil
			}
		}
		var extras []string
		home, _ := os.UserHomeDir()
		localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
		pf := strings.TrimSpace(os.Getenv("ProgramFiles"))
		switch low {
		case "agy", "agy.exe":
			if home != "" {
				extras = append(extras, filepath.Join(home, ".local", "bin", "agy.exe"))
			}
			if localApp != "" {
				extras = append(extras,
					filepath.Join(localApp, "Programs", "Antigravity", "bin", "agy.exe"),
					filepath.Join(localApp, "Programs", "antigravity", "bin", "agy.exe"),
				)
			}
		case "node", "node.exe":
			if pf != "" {
				extras = append(extras, filepath.Join(pf, "nodejs", "node.exe"))
			}
			if localApp != "" {
				extras = append(extras, filepath.Join(localApp, "Programs", "nodejs", "node.exe"))
			}
		case "winget", "winget.exe":
			if localApp != "" {
				extras = append(extras, filepath.Join(localApp, "Microsoft", "WindowsApps", "winget.exe"))
			}
		}
		for _, cand := range extras {
			if info, err := os.Stat(cand); err == nil && !info.IsDir() {
				return cand, nil
			}
		}
		return "", errors.New("updater unavailable")
	}
	// Unix well-known fallback for agy when launched from GUI/launchd without ~/.local/bin in PATH.
	if name == "agy" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			for _, cand := range []string{
				filepath.Join(home, ".local", "bin", "agy"),
				"/usr/local/bin/agy",
				"/opt/homebrew/bin/agy",
			} {
				if info, serr := os.Stat(cand); serr == nil && !info.IsDir() {
					return cand, nil
				}
			}
		}
	}
	return "", errors.New("updater unavailable")
}

func runUpdater(ctx context.Context, name string, args ...string) (string, error) {
	if name == "winget" {
		select {
		case wingetSlot <- struct{}{}:
			defer func() { <-wingetSlot }()
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	exe, err := resolveUpdaterExecutable(name)
	if err != nil || !filepath.IsAbs(exe) {
		return "", errors.New("updater unavailable")
	}
	if runtime.GOOS == "windows" && !strings.EqualFold(filepath.Ext(exe), ".exe") {
		return "", errors.New("native updater executable required")
	}
	// Apply a bounded per-command execution timeout AFTER acquiring wingetSlot so
	// queued tools do not starve waiting for another tool's WinGet call.
	execCtx := ctx
	var cancel context.CancelFunc
	if name == "winget" && (len(args) == 0 || args[0] != "upgrade") {
		execCtx, cancel = context.WithTimeout(ctx, 42*time.Second)
		defer cancel()
	}
	cmd := exec.CommandContext(execCtx, exe, args...)
	if len(args) == 1 && args[0] == "--version" && (filepath.Base(exe) == "claude.exe" || filepath.Base(exe) == "claude") {
		cmd.Env = append(os.Environ(), "DISABLE_AUTOUPDATER=1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1")
	}
	hideDaemonChildWindow(cmd)
	cmd.WaitDelay = 2 * time.Second
	cmd.Dir = filepath.Dir(exe)
	out, err := cmd.Output()
	if err != nil || len(out) > 2<<20 {
		return "", errors.New("updater command failed")
	}
	return strings.TrimSpace(string(out)), nil
}

func fetchToolVersion(ctx context.Context, rawURL string) string {
	return fetchToolVersionWithProxy(ctx, rawURL, "", "")
}

func fetchToolVersionWithProxy(ctx context.Context, rawURL, upstreamProxy, selfProxyAddr string) string {
	parsedTarget, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	doFetch := func(proxyFn func(*http.Request) (*url.URL, error)) (string, bool) {
		req, err := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
		if err != nil {
			return "", false
		}
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = proxyFn
		client := http.Client{
			Timeout:       12 * time.Second,
			Transport:     tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		res, err := client.Do(req)
		if err != nil {
			return "", false
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return "", true
		}
		if strings.HasPrefix(rawURL, claudeReleaseBase) {
			body, err := io.ReadAll(io.LimitReader(res.Body, 65))
			if err != nil || len(body) > 64 {
				return "", true
			}
			return cleanToolVersion(string(body)), true
		}
		var doc struct {
			Version string
			Tag     string `json:"tag_name"`
		}
		if json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&doc) != nil {
			return "", true
		}
		if doc.Tag != "" {
			return cleanToolVersion(doc.Tag), true
		}
		if parsedTarget.Host == "formulae.brew.sh" {
			doc.Version, _, _ = strings.Cut(doc.Version, ",")
		}
		return cleanToolVersion(doc.Version), true
	}

	var proxyURL *url.URL
	if p := strings.TrimSpace(upstreamProxy); p != "" {
		if !strings.Contains(p, "://") {
			p = "http://" + p
		}
		u, perr := url.Parse(p)
		if perr != nil || u.Host == "" || isSameLoopbackAddr(u.Host, selfProxyAddr) {
			return ""
		}
		proxyURL = u
	}
	if proxyURL == nil {
		if u, perr := http.ProxyFromEnvironment(&http.Request{URL: parsedTarget}); perr == nil && u != nil && u.Host != "" && !isSameLoopbackAddr(u.Host, selfProxyAddr) {
			proxyURL = u
		}
	}
	if proxyURL == nil {
		proxyURL = readWindowsSystemProxyURL(parsedTarget.Scheme, selfProxyAddr)
	}
	if proxyURL != nil {
		// Optional version checks must not bypass an unavailable proxy.
		v, _ := doFetch(http.ProxyURL(proxyURL))
		return v
	}
	v, _ := doFetch(nil)
	return v
}

func stripLineSpinner(line string) string {
	line = strings.TrimRight(line, "\r")
	if idx := strings.LastIndexByte(line, '\r'); idx >= 0 {
		line = line[idx+1:]
	}
	return line
}

func wingetCurrent(list, pkg string) string {
	for _, line := range strings.Split(list, "\n") {
		line = stripLineSpinner(line)
		f := strings.Fields(line)
		for i, t := range f {
			if strings.EqualFold(t, pkg) && i+1 < len(f) {
				if v := cleanToolVersion(f[i+1]); v != "" {
					return v
				}
				if f[i+1] == "<" && i+2 < len(f) {
					return cleanToolVersion(f[i+2])
				}
			}
		}
	}
	return ""
}
func wingetLatest(list string) string {
	latest := ""
	for _, line := range strings.Split(list, "\n") {
		v := cleanToolVersion(stripLineSpinner(line))
		if v != "" && config.CompareVersions(v, latest) > 0 {
			latest = v
		}
	}
	return latest
}

func (vs versionSource) wingetLatestOnly(ctx context.Context, pkg string) string {
	if runtime.GOOS != "windows" {
		return ""
	}
	flags := []string{"--id", pkg, "--exact", "--source", "winget", "--disable-interactivity"}
	versions, err := vs.run(ctx, "winget", append([]string{"show", "--versions"}, flags...)...)
	if err != nil {
		return ""
	}
	return wingetLatest(versions)
}

func (vs versionSource) winget(ctx context.Context, t *toolVersion, pkg string) []string {
	t.Channel = "WinGet · " + pkg
	if runtime.GOOS != "windows" {
		t.Message = "请通过原安装渠道更新桌面端"
		return nil
	}
	flags := []string{"--id", pkg, "--exact", "--source", "winget", "--disable-interactivity"}
	list, err := vs.run(ctx, "winget", append([]string{"list"}, flags...)...)
	if err != nil {
		t.Message = "未检测到此安装包或 WinGet 不可用"
		return nil
	}
	t.Current = wingetCurrent(list, pkg)
	if t.Current == "" {
		t.Message = "安装版本未知"
		return nil
	}
	versions, err := vs.run(ctx, "winget", append([]string{"show", "--versions"}, flags...)...)
	if err != nil {
		t.Message = "WinGet 版本源暂不可用，请稍后重试"
		return nil
	}
	t.Latest = wingetLatest(versions)
	return append([]string{"winget", "upgrade", "--silent", "--version", t.Latest}, flags...)
}

func readCodexNpmPackageVersion() string {
	var roots []string
	if prefix := strings.TrimSpace(os.Getenv("NPM_CONFIG_PREFIX")); prefix != "" {
		roots = append(roots, filepath.Join(prefix, "node_modules"))
	}
	if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
		roots = append(roots, filepath.Join(appData, "npm", "node_modules"))
	}
	if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localApp != "" {
		roots = append(roots, filepath.Join(localApp, "npm", "node_modules"))
	}
	for _, root := range roots {
		raw, err := os.ReadFile(filepath.Join(root, "@openai", "codex", "package.json"))
		if err != nil {
			continue
		}
		var info struct{ Name, Version string }
		if json.Unmarshal(raw, &info) == nil && info.Name == "@openai/codex" {
			if v := cleanToolVersion(info.Version); v != "" {
				return v
			}
		}
	}
	return ""
}

func readAntigravityPackageVersion(exePath string) string {
	if strings.TrimSpace(exePath) == "" {
		return ""
	}
	// Read ONLY resources/app/package.json; never the Chromium/Electron `version` file.
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(exePath), "resources", "app", "package.json"))
	if err != nil {
		return ""
	}
	var info struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(raw, &info) != nil {
		return ""
	}
	return cleanToolVersion(info.Version)
}

func detectLocalCodexCLIVersion(ctx context.Context, explicitPath string) string {
	binPath, err := launcher.DiscoverCodexBinary(explicitPath)
	if err != nil || strings.TrimSpace(binPath) == "" {
		return ""
	}
	execCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	low := strings.ToLower(binPath)
	if runtime.GOOS == "windows" && (strings.HasSuffix(low, ".cmd") || strings.HasSuffix(low, ".bat")) {
		cmd = exec.CommandContext(execCtx, "cmd.exe", "/C", binPath, "--version")
	} else {
		cmd = exec.CommandContext(execCtx, binPath, "--version")
	}
	hideDaemonChildWindow(cmd)
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	return extractToolVersion(string(out))
}

func npmUpdater() ([]string, bool) {
	npm := []string{"npm"}
	hasNpm := true
	if runtime.GOOS == "windows" {
		hasNpm = false
		if node, err := resolveUpdaterExecutable("node.exe"); err == nil && filepath.IsAbs(node) {
			npmCLI := filepath.Join(filepath.Dir(node), "node_modules", "npm", "bin", "npm-cli.js")
			if info, serr := os.Stat(npmCLI); serr == nil && !info.IsDir() {
				npm = []string{node, npmCLI}
				hasNpm = true
			}
		}
	}
	return npm, hasNpm
}

func (vs versionSource) codex(ctx context.Context, t *toolVersion, opts managedCheckOptions) []string {
	t.Channel = "npm · @openai/codex"
	npm, hasNpm := npmUpdater()
	if hasNpm {
		root, err := vs.run(ctx, npm[0], append(npm[1:], "root", "--global")...)
		if err == nil && filepath.IsAbs(root) {
			raw, e := os.ReadFile(filepath.Join(root, "@openai", "codex", "package.json"))
			var info struct{ Name, Version string }
			if e == nil && json.Unmarshal(raw, &info) == nil && info.Name == "@openai/codex" {
				t.Current = cleanToolVersion(info.Version)
				t.Latest = vs.latest(ctx, "https://registry.npmjs.org/@openai%2Fcodex/latest")
				return append(npm, "install", "--global", "--ignore-scripts", "--no-audit", "--no-fund", "--registry=https://registry.npmjs.org", "@openai/codex@"+t.Latest)
			}
		}
	}
	// Fast direct npm global package.json probe (works even with Volta/nvm/fnm or stale daemon PATH).
	if vs.hostFallbackEnabled(opts) {
		if ver := readCodexNpmPackageVersion(); ver != "" {
			t.Current = ver
			t.Latest = vs.latest(ctx, "https://registry.npmjs.org/@openai%2Fcodex/latest")
			if hasNpm {
				return append(npm, "install", "--global", "--ignore-scripts", "--no-audit", "--no-fund", "--registry=https://registry.npmjs.org", "@openai/codex@"+t.Latest)
			}
			return nil
		}
	}
	if runtime.GOOS == "windows" {
		if cmd := vs.winget(ctx, t, "OpenAI.Codex"); cmd != nil || t.Current != "" {
			return cmd
		}
	}
	// Final fallback: discover standalone / Scoop / custom-path Codex CLI binary and probe `--version`.
	if vs.hostFallbackEnabled(opts) {
		if ver := detectLocalCodexCLIVersion(ctx, opts.Apps.CLIPath); ver != "" {
			t.Channel = "Codex CLI · 本机"
			t.Current = ver
			t.Message = ""
			t.Latest = vs.latest(ctx, "https://registry.npmjs.org/@openai%2Fcodex/latest")
			return nil
		}
	}
	if t.Message == "" {
		t.Message = "未检测到 npm 全局安装"
	}
	return nil
}

func (vs versionSource) check(ctx context.Context, id string) (toolVersion, []string) {
	return vs.checkWithOptions(ctx, id, managedCheckOptions{})
}

func (vs versionSource) checkWithOptions(ctx context.Context, id string, opts managedCheckOptions) (toolVersion, []string) {
	t := toolVersion{ID: id}
	var cmd []string
	switch id {
	case "desktop":
		cmd = vs.winget(ctx, &t, "OpenAI.ChatGPT")
		if runtime.GOOS == "windows" && t.Current == "" && vs.hostFallbackEnabled(opts) {
			if _, ver := launcher.DiscoverWindowsOpenAIDesktopVersion(); ver != "" {
				if clean := cleanToolVersion(ver); clean != "" {
					t.Channel = "MSIX · OpenAI.ChatGPT"
					t.Current = clean
					t.Message = ""
					t.Latest = vs.wingetLatestOnly(ctx, "OpenAI.ChatGPT")
				}
			}
		}
	case "antigravity":
		cmd = vs.winget(ctx, &t, "Google.Antigravity")
		if runtime.GOOS == "windows" && t.Current == "" && vs.hostFallbackEnabled(opts) {
			regExe, regVer := launcher.DiscoverWindowsAntigravityInstall()
			cur := cleanToolVersion(regVer)
			if cur == "" {
				exe := regExe
				if exe == "" {
					exe, _ = launcher.DiscoverAntigravityBinary(opts.Apps.AntigravityPath)
				}
				cur = readAntigravityPackageVersion(exe)
			}
			if cur != "" {
				t.Channel = "本机安装 · Antigravity"
				t.Current = cur
				t.Message = ""
				t.Latest = vs.wingetLatestOnly(ctx, "Google.Antigravity")
			}
		}
	case "codex":
		cmd = vs.codex(ctx, &t, opts)
	case "claude-desktop", "claude-cli":
		cmd = vs.claude(ctx, &t, opts)
	case "agy":
		t.Channel = "agy update"
		raw, _ := vs.run(ctx, "agy", "--version")
		t.Current = extractToolVersion(strings.TrimPrefix(raw, "agy "))
		if t.Current != "" {
			t.Latest = vs.latest(ctx, "https://api.github.com/repos/google-antigravity/antigravity-cli/releases/latest")
			cmd = []string{"agy", "update"}
		}
	default:
		return t, nil
	}
	if t.Message != "" {
		return t, nil
	}
	switch {
	case t.Current == "":
		t.Message = "未识别安装版本"
	case t.Latest == "":
		t.Message = "版本源暂不可用"
	case config.CompareVersions(t.Current, t.Latest) > 0:
		t.Message = "本机高于渠道版本"
	case config.CompareVersions(t.Current, t.Latest) == 0:
		t.Message = "已是最新"
	default:
		t.Message = "有可用更新"
		t.CanUpdate = len(cmd) > 0
	}
	return t, cmd
}

func (vs versionSource) process(ctx context.Context, id string, apply bool, idle func() bool) toolVersion {
	return vs.processWithOptions(ctx, id, apply, idle, managedCheckOptions{})
}

func (vs versionSource) processWithOptions(ctx context.Context, id string, apply bool, idle func() bool, opts managedCheckOptions) toolVersion {
	// Allow enough overall budget for queued WinGet probes while each individual
	// WinGet invocation enforces its own 42s execution cap after acquiring wingetSlot.
	check, cancel := context.WithTimeout(ctx, 150*time.Second)
	t, cmd := vs.checkWithOptions(check, id, opts)
	cancel()
	if !apply || !t.CanUpdate {
		return t
	}
	if ctx.Err() != nil || !idle() {
		t.Message = "正在使用，已推迟"
		return t
	}
	install, stop := context.WithTimeout(ctx, 4*time.Minute)
	defer stop()
	if _, err := vs.run(install, cmd[0], cmd[1:]...); err != nil {
		t.Message = "更新未完成，请关闭应用并检查安装权限或网络"
		return t
	}
	confirm, end := context.WithTimeout(ctx, 90*time.Second)
	defer end()
	after, _ := vs.checkWithOptions(confirm, id, opts)
	if after.Channel != t.Channel || after.Current == "" || config.CompareVersions(after.Current, t.Latest) < 0 {
		t.Message = "尚未确认新版本，请稍后重新检查"
		return t
	}
	after.Message = "已更新并复验"
	return after
}

func (s *Server) updateScope() string {
	b, _ := s.currentAuth()
	if b == nil || s.cfg.Isolated || s.cfg.Paths.Home == "" || b.DeviceID == "" || b.ServerURL == "" {
		return ""
	}
	return wire.Hash256(b.ServerURL + "\x00" + b.DeviceID)
}

func (s *Server) policyPath(owner string) string {
	return filepath.Join(s.cfg.Paths.ConfigDir(), "updates-"+owner+".json")
}
func (s *Server) syncUpdateOwner(owner string) {
	m := &s.updates
	if m.owner == owner {
		return
	}
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	m.owner = owner
	m.state = updateState{}
	m.next = time.Time{}
	if owner != "" {
		var p updatePolicy
		if raw, err := os.ReadFile(s.policyPath(owner)); err == nil && json.Unmarshal(raw, &p) == nil {
			m.state.Policy = p
		}
	}
}
func (s *Server) managedState() updateState {
	s.updates.mu.Lock()
	defer s.updates.mu.Unlock()
	s.syncUpdateOwner(s.updateScope())
	return s.updates.state
}
func (s *Server) saveUpdatePolicy(p updatePolicy) error {
	m := &s.updates
	m.mu.Lock()
	defer m.mu.Unlock()
	owner := s.updateScope()
	s.syncUpdateOwner(owner)
	if owner == "" || m.state.Busy {
		return errors.New("无法更改设置，请等待检查完成")
	}
	if !p.Monitor {
		p = updatePolicy{Relay: p.Relay}
	}
	tmp, err := os.CreateTemp(s.cfg.Paths.ConfigDir(), ".updates-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	err = json.NewEncoder(tmp).Encode(p)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), s.policyPath(owner)); err != nil {
		return err
	}
	m.state.Policy = p
	m.next = time.Time{}
	return nil
}

// Start only an allow-listed job in the registered local UI's scope. Polling
// uses a snapshot, never a new scanner per tab, and stops with the daemon.
func (s *Server) startManagedUpdates(target string, automatic bool) bool {
	m := &s.updates
	m.mu.Lock()
	defer m.mu.Unlock()
	owner := s.updateScope()
	s.syncUpdateOwner(owner)
	p := m.state.Policy
	if owner == "" || m.state.Busy || s.runCtx == nil || s.runCtx.Err() != nil {
		return false
	}
	if automatic && (target != "" || !p.Relay && !p.Monitor || time.Now().Before(m.next)) {
		return false
	}
	if target != "" && !slices.Contains(toolIDs, target) {
		return false
	}
	m.state.Busy = true
	m.state.Message = "正在核对版本…"
	previous := m.state.Tools
	ctx, cancel := context.WithCancel(s.runCtx)
	m.cancel = cancel
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer cancel()
		idle := func() bool { return ctx.Err() == nil && s.updateScope() == owner && s.idleForUpdate() }
		tools := append([]toolVersion(nil), previous...)
		note := "检查完成"
		retry := false
		if !automatic || p.Monitor {
			b, _ := s.currentAuth()
			upstreamProxy := ""
			if b != nil {
				upstreamProxy = b.UpstreamProxy
			}
			selfProxy := s.Addrs().ProxyAddr
			apps, appsErr := (config.SubAppStore{Paths: s.cfg.Paths}).Load()
			checkOpts := managedCheckOptions{Apps: apps, AllowHostFallback: true}
			vs := versionSource{
				run: runUpdater,
				latest: func(c context.Context, u string) string {
					return fetchToolVersionWithProxy(c, u, upstreamProxy, selfProxy)
				},
			}
			ch := make(chan toolVersion, len(toolIDs))
			count := 0
			for _, id := range toolIDs {
				if target != "" && target != id {
					continue
				}
				count++
				go func(toolID string) {
					if appsErr != nil && (toolID == "claude-desktop" || toolID == "claude-cli") {
						ch <- toolVersion{ID: toolID, Message: "无法读取子应用配置，已跳过检查"}
						return
					}
					ch <- vs.processWithOptions(ctx, toolID, target == toolID || automatic && p.enabled(toolID), idle, checkOpts)
				}(id)
			}
			if target == "" {
				tools = nil
			}
			results := map[string]toolVersion{}
			for i := 0; i < count; i++ {
				t := <-ch
				results[t.ID] = t
			}
			for _, t := range tools {
				if t.ID != target {
					results[t.ID] = t
				}
			}
			tools = nil
			for _, id := range toolIDs {
				if t, ok := results[id]; ok {
					tools = append(tools, t)
					if t.CanUpdate && p.enabled(id) && automatic {
						retry = true
					}
				}
			}
		}
		if automatic && p.Relay && ctx.Err() == nil && s.updateScope() == owner {
			if idle() {
				msg, again := s.autoInstallRelay(ctx, idle)
				note = msg
				retry = retry || again
			} else {
				note = "Relay 正在使用，将在空闲时更新"
				retry = true
			}
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if owner != m.owner || ctx.Err() != nil {
			return
		}
		m.cancel = nil
		m.state.Busy = false
		m.state.Tools = tools
		m.state.Message = note
		if !automatic || p.Monitor {
			m.state.Checked = time.Now().UTC()
		}
		if automatic {
			m.next = time.Now().Add(6 * time.Hour)
			if retry {
				m.next = time.Now().Add(10 * time.Minute)
			}
		}
	}()
	return true
}

func (m *updateManager) beginForward() bool {
	for {
		n := m.inFlight.Load()
		if n < 0 {
			return false
		}
		if m.inFlight.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func (s *Server) idleForUpdate() bool {
	return s.updates.inFlight.Load() == 0 && s.activeConnCount() == 0
}

func (s *Server) autoInstallRelay(parent context.Context, idle func() bool) (string, bool) {
	if !s.uiSettingsMu.TryLock() {
		return "本机配置正在变更，稍后再试", true
	}
	defer s.uiSettingsMu.Unlock()
	b, _ := s.currentAuth()
	if b == nil || parent.Err() != nil || !idle() {
		return "已推迟更新", true
	}
	if _, err := config.BootstrapHost(b.ServerURL); err != nil || !strings.HasPrefix(b.ServerURL, "https://") {
		return "需要有效的 HTTPS 网关", true
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Minute)
	defer cancel()
	pem, _ := os.ReadFile(s.cfg.Paths.OrgCACertPath())
	seq := s.beginUpdate(strings.TrimSpace(b.ServerURL), true)
	res, err := checkAndUpdateFn(ctx, config.UpdateOptions{ServerURL: b.ServerURL, OrgCAPEM: pem, UpstreamProxy: b.UpstreamProxy, BeforeInstall: func() error {
		if ctx.Err() != nil || !idle() {
			return errors.New("device busy")
		}
		return nil
	}})
	if res == nil && err == nil {
		err = errors.New("missing update status")
	}
	s.finishUpdate(seq, res, err)
	if err != nil || res == nil {
		return "Relay 自动更新未完成，稍后重试", true
	}
	if !res.Updated {
		return "Relay 已是最新版本", false
	}
	_ = cliinstall.SyncIfInstalled(s.cfg.Paths, res.TargetBinary)
	spec := s.buildRelaunchSpec(res.TargetBinary)
	// A new call may have arrived after the binary was swapped. Wait for
	// completion and only then register the restart; an explicit shutdown
	// while waiting must not relaunch the client.
	if s.runCtx != nil {
		go s.restartWhenIdle(s.runCtx, wire.Hash256(b.ServerURL+"\x00"+b.DeviceID), spec)
	}
	return "已校验更新，正在重启", false
}

func (s *Server) restartWhenIdle(ctx context.Context, owner string, spec daemonRelaunchSpec) {
	for ctx.Err() == nil && s.updateScope() == owner {
		if s.activeConnCount() == 0 && s.updates.inFlight.CompareAndSwap(0, -1) {
			defer s.updates.inFlight.Store(0)
			if ctx.Err() != nil || s.updateScope() != owner {
				return
			}
			s.setPostCloseHook(func() { _ = relaunchDaemonAfterUpdateSpecFn(spec) })
			_ = s.Close()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func (s *Server) runUpdateMonitor(ctx context.Context) {
	timer := time.NewTimer(45 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			s.startManagedUpdates("", true)
			timer.Reset(time.Minute)
		}
	}
}
