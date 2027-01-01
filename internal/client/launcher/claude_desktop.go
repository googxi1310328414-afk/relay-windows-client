package launcher

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"chatgpt-relay/internal/client/catrust"
	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/client/localnet"
)

// ClaudeDesktopLaunchOptions configures launching Claude Desktop with a strictly
// isolated Relay user-data directory, isolated CLAUDE_CONFIG_DIR seeded with dummy
// credentials only, local daemon proxy, and local/org CA trust bundles.
// It NEVER reads or modifies personal %APPDATA%\Claude, ~/Library/Application Support/Claude,
// or ~/.claude.
type ClaudeDesktopLaunchOptions struct {
	ExplicitAppPath string
	ProxyURL        string
	Bundles         catrust.BundlePaths
	Paths           config.Paths
	Binding         *config.Binding
	ProfileDir      string // Optional isolated override (defaults to Paths.ClaudeDesktopProfileDir())
	ExtraArgs       []string
}

// ClaudeDesktopLaunch holds the prepared command and isolated profile paths.
type ClaudeDesktopLaunch struct {
	Cmd             *exec.Cmd
	Description     string
	ProfileDir      string
	UserDataDir     string
	AppDataDir      string
	ClaudeConfigDir string
}

// discoverWindowsAnthropicClaudeAppExe finds the highest-version Squirrel Electron binary
// under %LOCALAPPDATA%\AnthropicClaude\app-*\claude.exe (preferring direct Electron exe
// over the Squirrel launcher stub so --user-data-dir, --proxy-server, and env survive).
func discoverWindowsAnthropicClaudeAppExe(localApp string) string {
	localApp = strings.TrimSpace(localApp)
	if localApp == "" {
		return ""
	}
	return discoverNewestClaudeAppSubdirExe(filepath.Join(localApp, "AnthropicClaude"))
}

func discoverNewestClaudeAppSubdirExe(rootDir string) string {
	entries, err := os.ReadDir(rootDir)
	if err != nil {
		return ""
	}
	type appCand struct {
		version string
		exePath string
	}
	var cands []appCand
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		low := strings.ToLower(name)
		if !strings.HasPrefix(low, "app-") {
			continue
		}
		ver := strings.TrimSpace(name[4:])
		for _, exeName := range []string{"claude.exe", "Claude.exe"} {
			p := filepath.Join(rootDir, name, exeName)
			if info, serr := os.Stat(p); serr == nil && !info.IsDir() {
				cands = append(cands, appCand{version: ver, exePath: p})
				break
			}
		}
	}
	if len(cands) == 0 {
		return ""
	}
	slices.SortFunc(cands, func(a, b appCand) int {
		if cmp := config.CompareVersions(b.version, a.version); cmp != 0 {
			return cmp
		}
		return strings.Compare(strings.ToLower(b.exePath), strings.ToLower(a.exePath))
	})
	return cands[0].exePath
}

// DiscoverClaudeDesktopBinary locates the locally installed Claude Desktop executable.
func DiscoverClaudeDesktopBinary(explicit string) (string, error) {
	if p := strings.TrimSpace(explicit); p != "" {
		if _, err := os.Stat(p); err != nil {
			return "", fmt.Errorf("configured Claude Desktop executable not found: %w", err)
		}
		return p, nil
	}
	var candidates []string
	switch runtime.GOOS {
	case "windows":
		localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
		pf := strings.TrimSpace(os.Getenv("ProgramFiles"))
		pf86 := strings.TrimSpace(os.Getenv("ProgramFiles(x86)"))
		if localApp != "" {
			if directApp := discoverWindowsAnthropicClaudeAppExe(localApp); directApp != "" {
				candidates = append(candidates, directApp)
			}
			candidates = append(candidates,
				filepath.Join(localApp, "AnthropicClaude", "claude.exe"),
				filepath.Join(localApp, "AnthropicClaude", "Claude.exe"),
				filepath.Join(localApp, "Programs", "Claude", "Claude.exe"),
				filepath.Join(localApp, "Programs", "claude", "claude.exe"),
			)
		}
		if pf != "" {
			candidates = append(candidates, filepath.Join(pf, "Claude", "Claude.exe"))
		}
		if pf86 != "" {
			candidates = append(candidates, filepath.Join(pf86, "Claude", "Claude.exe"))
		}
		if regExe, _ := DiscoverWindowsClaudeDesktopInstall(); regExe != "" {
			candidates = append(candidates, regExe)
		}
		if msixExe := DiscoverWindowsClaudeDesktopMSIXExe(); msixExe != "" {
			candidates = append(candidates, msixExe)
		}
		if localApp != "" {
			winApps := filepath.Join(localApp, "Microsoft", "WindowsApps")
			candidates = append(candidates,
				filepath.Join(winApps, "claude.exe"),
				filepath.Join(winApps, "Claude.exe"),
			)
		}
	case "darwin":
		candidates = append(candidates, "/Applications/Claude.app")
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			candidates = append(candidates, filepath.Join(home, "Applications", "Claude.app"))
		}
	default:
		candidates = append(candidates,
			"/usr/lib/claude-desktop/claude-desktop",
			"/opt/claude-desktop/claude-desktop",
			"/usr/bin/claude-desktop",
			"/usr/local/bin/claude-desktop",
		)
	}
	for _, c := range candidates {
		if strings.TrimSpace(c) == "" {
			continue
		}
		if _, err := os.Stat(c); err == nil {
			return c, nil
		}
	}
	if runtime.GOOS != "windows" {
		if p, err := exec.LookPath("claude-desktop"); err == nil && strings.TrimSpace(p) != "" {
			return p, nil
		}
	}
	return "", errors.New("未找到 Claude Desktop 桌面程序，请在子应用设置中选择本地 Claude 可执行文件路径")
}

func ensureIsolatedClaudeDesktopDir(profileDir string) error {
	clean := filepath.Clean(strings.TrimSpace(profileDir))
	if clean == "" || !filepath.IsAbs(clean) {
		return errors.New("launcher: isolated Claude Desktop profile directory must be an absolute path")
	}
	if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
		if sameLocalPath(clean, filepath.Join(appData, "Claude")) || sameLocalPath(clean, appData) {
			return errors.New("launcher: refusing to use personal %APPDATA%\\Claude directory for isolated Relay profile")
		}
	}
	if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
		for _, personal := range []string{
			localAppData,
			filepath.Join(localAppData, "Claude-Data"),
			filepath.Join(localAppData, "Claude"),
			filepath.Join(localAppData, "AnthropicClaude"),
		} {
			if sameLocalPath(clean, personal) {
				return errors.New("launcher: refusing to use personal %LOCALAPPDATA% Claude directory for isolated Relay profile")
			}
		}
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		for _, personal := range []string{
			filepath.Join(home, ".claude"),
			filepath.Join(home, "Library", "Application Support", "Claude"),
			filepath.Join(home, ".config", "Claude"),
		} {
			if sameLocalPath(clean, personal) {
				return errors.New("launcher: refusing to use personal Claude directory for isolated Relay profile")
			}
		}
	}
	return nil
}

func dedicatedClaudeDesktopProxy(b *config.Binding) (string, error) {
	if b == nil {
		return "", errors.New("launcher: binding is required")
	}
	if addr := strings.TrimSpace(b.ClaudeDesktopProxyAddr); addr != "" {
		host, port, err := net.SplitHostPort(addr)
		number, e := strconv.Atoi(port)
		if err == nil && e == nil && number >= 1 && number <= 65535 && localnet.IsLoopbackHost(host) && addr != strings.TrimSpace(b.DaemonProxyAddr) {
			return "http://" + addr, nil
		}
	}
	return dedicatedClaudeProxy(b)
}

// PrepareClaudeDesktopLaunch prepares an isolated profile directory (user-data, app-data,
// and claude-config seeded only with dummy credentials) and returns the managed exec.Cmd
// wired through the local daemon strict Claude Desktop proxy and CA trust bundles.
func PrepareClaudeDesktopLaunch(opts ClaudeDesktopLaunchOptions) (*ClaudeDesktopLaunch, error) {
	if opts.Binding == nil {
		return nil, errors.New("launcher: binding is required to launch Claude Desktop")
	}
	proxyURL, err := dedicatedClaudeDesktopProxy(opts.Binding)
	if err != nil {
		return nil, err
	}
	if override := strings.TrimSpace(opts.ProxyURL); override != "" && override != proxyURL {
		fallbackURL, _ := dedicatedClaudeProxy(opts.Binding)
		if override != fallbackURL {
			return nil, errors.New("Claude 代理与当前设备不匹配")
		}
		proxyURL = override
	}
	binPath, err := DiscoverClaudeDesktopBinary(opts.ExplicitAppPath)
	if err != nil {
		return nil, err
	}

	profileDir := strings.TrimSpace(opts.ProfileDir)
	if profileDir == "" {
		if strings.TrimSpace(opts.Paths.Home) == "" {
			return nil, errors.New("launcher: relay home path is required for isolated Claude Desktop profile")
		}
		profileDir = opts.Paths.ClaudeDesktopProfileDir()
	}
	if err := ensureIsolatedClaudeDesktopDir(profileDir); err != nil {
		return nil, err
	}
	if err := reconcileClaudeProfileAccountEpoch(profileDir, opts.Binding); err != nil {
		return nil, err
	}

	userDataDir := filepath.Join(profileDir, "user-data")
	appDataDir := filepath.Join(profileDir, "app-data")
	claudeConfigDir := filepath.Join(profileDir, "claude-config")
	dirsToCreate := []string{profileDir, userDataDir, appDataDir, claudeConfigDir}
	switch runtime.GOOS {
	case "windows":
		dirsToCreate = append(dirsToCreate,
			filepath.Join(appDataDir, "local"),
		)
	case "linux":
		dirsToCreate = append(dirsToCreate,
			filepath.Join(appDataDir, "config"),
			filepath.Join(appDataDir, "data"),
			filepath.Join(appDataDir, "cache"),
		)
	case "darwin":
		dirsToCreate = append(dirsToCreate,
			filepath.Join(appDataDir, "home"),
			filepath.Join(appDataDir, "home", "Library", "Application Support"),
			filepath.Join(appDataDir, "home", "Library", "Caches"),
			filepath.Join(appDataDir, "home", "Library", "Preferences"),
			filepath.Join(appDataDir, "config"),
			filepath.Join(appDataDir, "data"),
			filepath.Join(appDataDir, "cache"),
		)
	}
	for _, dir := range dirsToCreate {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create isolated claude desktop directory %s: %w", dir, err)
		}
	}
	if _, _, err := seedClaudeIsolatedConfigDir(claudeConfigDir, opts.Binding); err != nil {
		return nil, err
	}
	if err := seedClaudeDesktopWebRTCPreferences(userDataDir); err != nil {
		return nil, err
	}

	// Note: Claude Desktop 19.56994.1+ hard-refuses to start (exit 1) if any switch from its
	// debugging/network-override blocklist is present (--host-resolver-rules, --host-rules,
	// --remote-debugging-port, --ignore-certificate-errors*, etc.). Rely on --proxy-server
	// (pointing to the fail-closed strict Claude Desktop proxy, sending hostnames over HTTP
	// CONNECT), --disable-features=AsyncDns,DnsOverHttps,WebRtcHideLocalIpsWithMdns,
	// --disable-quic, --webrtc-ip-handling-policy=disable_non_proxied_udp,
	// --enforce-webrtc-ip-permission-check, isolated Chromium Preferences, gateway HTML
	// Geo+WebRTC guard, and fail-closed /api/ws/voice/webrtc/* + /device_check_token blocking.
	args := []string{
		"--user-data-dir=" + userDataDir,
		"--proxy-server=" + proxyURL,
		"--proxy-bypass-list=localhost;127.0.0.1;::1",
		"--lang=en-US",
		"--disable-features=AsyncDns,DnsOverHttps,WebRtcHideLocalIpsWithMdns",
		"--disable-quic",
		"--webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--enforce-webrtc-ip-permission-check",
	}
	args = append(args, opts.ExtraArgs...)

	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" && strings.HasSuffix(strings.ToLower(binPath), ".app") {
		if exe := resolveDarwinAppExecutable(binPath); exe != "" {
			cmd = exec.Command(exe, args...)
		} else {
			cmd = exec.Command("/usr/bin/open", append([]string{"-a", binPath, "--args"}, args...)...)
		}
	} else {
		cmd = exec.Command(binPath, args...)
	}
	cmd.Env = buildClaudeDesktopEnvForOSWithTZ(
		nativeEnvironment(os.Environ()),
		proxyURL,
		opts.Bundles,
		appDataDir,
		claudeConfigDir,
		effectiveClaudeTimezone(opts.Binding),
		runtime.GOOS,
	)

	return &ClaudeDesktopLaunch{
		Cmd:             cmd,
		Description:     binPath,
		ProfileDir:      profileDir,
		UserDataDir:     userDataDir,
		AppDataDir:      appDataDir,
		ClaudeConfigDir: claudeConfigDir,
	}, nil
}

func buildClaudeDesktopEnvForOS(base []string, proxyURL string, bundles catrust.BundlePaths, appDataDir, claudeConfigDir, goos string) []string {
	return buildClaudeDesktopEnvForOSWithTZ(base, proxyURL, bundles, appDataDir, claudeConfigDir, "America/New_York", goos)
}

func buildClaudeDesktopEnvForOSWithTZ(base []string, proxyURL string, bundles catrust.BundlePaths, appDataDir, claudeConfigDir, tz, goos string) []string {
	tz = strings.TrimSpace(tz)
	if tz == "" {
		tz = "America/New_York"
	}
	overrides := map[string]string{
		"HTTP_PROXY":          proxyURL,
		"HTTPS_PROXY":         proxyURL,
		"ALL_PROXY":           proxyURL,
		"http_proxy":          proxyURL,
		"https_proxy":         proxyURL,
		"all_proxy":           proxyURL,
		"NO_PROXY":            "localhost,127.0.0.1,::1",
		"no_proxy":            "localhost,127.0.0.1,::1",
		"TZ":                  tz,
		"LANG":                "en_US.UTF-8",
		"LC_ALL":              "en_US.UTF-8",
		"LC_TIME":             "en_US.UTF-8",
		"LC_MESSAGES":         "en_US.UTF-8",
		"LANGUAGE":            "en_US:en",
		"NODE_USE_ENV_PROXY":  "1",
		"DISABLE_AUTOUPDATER": "1",
		"DISABLE_TELEMETRY":   "1",
		"DO_NOT_TRACK":        "1",
		"DISABLE_GROWTHBOOK":  "1",
		"CLAUDE_CODE_DISABLE_FEATURE_FLAGS":        "1",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
		"DISABLE_ERROR_REPORTING":                  "1",
		"DISABLE_BUG_COMMAND":                      "1",
		"DISABLE_FEEDBACK_COMMAND":                 "1",
		"CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY":      "1",
		"CLAUDE_CODE_DISABLE_VOICE":                "1",
		"DISABLE_UPDATES":                          "1",
		"ENABLE_CLAUDEAI_MCP_SERVERS":              "false",
		"CLAUDE_CONFIG_DIR":                        claudeConfigDir,
	}
	if strings.TrimSpace(appDataDir) != "" {
		switch goos {
		case "windows":
			// Isolate Electron app.getPath('appData') (%APPDATA%\Claude) AND Windows
			// MSIX/Squirrel unvirtualizedResources (%LOCALAPPDATA%\Claude-Data) so
			// personal host directories are never read or written.
			overrides["APPDATA"] = appDataDir
			overrides["LOCALAPPDATA"] = filepath.Join(appDataDir, "local")
		case "linux":
			// Isolate Electron XDG base dirs so personal ~/.config/Claude and ~/.local/share/Claude are never touched.
			overrides["XDG_CONFIG_HOME"] = filepath.Join(appDataDir, "config")
			overrides["XDG_DATA_HOME"] = filepath.Join(appDataDir, "data")
			overrides["XDG_CACHE_HOME"] = filepath.Join(appDataDir, "cache")
		case "darwin":
			// Isolate macOS Electron HOME + XDG base dirs so personal ~/Library/Application Support/Claude,
			// ~/Library/Caches/Claude, and ~/.claude are never read or written (GEO-04).
			overrides["HOME"] = filepath.Join(appDataDir, "home")
			overrides["XDG_CONFIG_HOME"] = filepath.Join(appDataDir, "config")
			overrides["XDG_DATA_HOME"] = filepath.Join(appDataDir, "data")
			overrides["XDG_CACHE_HOME"] = filepath.Join(appDataDir, "cache")
		}
	}
	if strings.TrimSpace(bundles.ExtraCAPath) != "" {
		overrides["NODE_EXTRA_CA_CERTS"] = bundles.ExtraCAPath
	} else if strings.TrimSpace(bundles.MergedBundlePath) != "" {
		overrides["NODE_EXTRA_CA_CERTS"] = bundles.MergedBundlePath
	}
	if strings.TrimSpace(bundles.MergedBundlePath) != "" {
		overrides["SSL_CERT_FILE"] = bundles.MergedBundlePath
		overrides["REQUESTS_CA_BUNDLE"] = bundles.MergedBundlePath
		overrides["CURL_CA_BUNDLE"] = bundles.MergedBundlePath
	} else if strings.TrimSpace(bundles.ExtraCAPath) != "" {
		overrides["SSL_CERT_FILE"] = bundles.ExtraCAPath
		overrides["REQUESTS_CA_BUNDLE"] = bundles.ExtraCAPath
		overrides["CURL_CA_BUNDLE"] = bundles.ExtraCAPath
	}

	skip := make(map[string]struct{}, len(overrides))
	for k := range overrides {
		skip[strings.ToLower(k)] = struct{}{}
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		lk := strings.ToLower(k)
		if _, drop := skip[lk]; drop || isBlockedClaudeEnvKey(lk) {
			continue
		}
		out = append(out, entry)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

// seedClaudeDesktopWebRTCPreferences merges non-proxied-UDP WebRTC restrictions into
// Relay's isolated Chromium Preferences files (user-data/Preferences and
// user-data/Default/Preferences) without disturbing existing profile state or touching
// personal %APPDATA%\Claude.
func seedClaudeDesktopWebRTCPreferences(userDataDir string) error {
	for _, prefPath := range []string{
		filepath.Join(userDataDir, "Preferences"),
		filepath.Join(userDataDir, "Default", "Preferences"),
	} {
		if err := os.MkdirAll(filepath.Dir(prefPath), 0o700); err != nil {
			return fmt.Errorf("launcher: create isolated preferences dir: %w", err)
		}
		doc := make(map[string]any)
		if raw, err := os.ReadFile(prefPath); err == nil && len(raw) > 0 {
			raw = []byte(strings.TrimPrefix(string(raw), "\ufeff"))
			var parsed map[string]any
			if json.Unmarshal(raw, &parsed) == nil && parsed != nil {
				doc = parsed
			}
		}
		webrtcObj, ok := doc["webrtc"].(map[string]any)
		if !ok || webrtcObj == nil {
			webrtcObj = make(map[string]any)
			doc["webrtc"] = webrtcObj
		}
		webrtcObj["ip_handling_policy"] = "disable_non_proxied_udp"
		webrtcObj["multiple_routes_enabled"] = false
		webrtcObj["nonproxied_udp_enabled"] = false

		intlObj, ok := doc["intl"].(map[string]any)
		if !ok || intlObj == nil {
			intlObj = make(map[string]any)
			doc["intl"] = intlObj
		}
		intlObj["accept_languages"] = "en-US,en"
		intlObj["selected_languages"] = "en-US,en"

		spellObj, ok := doc["spellcheck"].(map[string]any)
		if !ok || spellObj == nil {
			spellObj = make(map[string]any)
			doc["spellcheck"] = spellObj
		}
		spellObj["dictionaries"] = []string{"en-US"}
		spellObj["use_spelling_service"] = false
		encoded, err := json.Marshal(doc)
		if err != nil {
			return fmt.Errorf("launcher: encode isolated preferences: %w", err)
		}
		if err := atomicWriteFile(prefPath, encoded, 0o600); err != nil {
			return fmt.Errorf("launcher: write isolated preferences %s: %w", prefPath, err)
		}
	}
	return nil
}
