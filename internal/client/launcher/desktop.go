package launcher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"chatgpt-relay/internal/client/catrust"
	"chatgpt-relay/internal/client/config"
)

// DesktopTarget identifies which ChatGPT/Codex desktop surface to launch.
type DesktopTarget string

const managedChatGPTWebURL = "https://chatgpt.com/__relay/web-boot"

const (
	TargetDesktop        DesktopTarget = "desktop"
	TargetChatGPTDesktop DesktopTarget = "chatgpt"
	TargetCodexDesktop   DesktopTarget = "codex"
	TargetWebApp         DesktopTarget = "web"
	TargetAntigravity    DesktopTarget = "antigravity"
	TargetClaudeDesktop  DesktopTarget = "claude-desktop"

	// EnvWindowsComputerUse is the Electron main-process override inspected by
	// OpenAI.Codex (early-bootstrap) on win32 to enable Windows Computer Use / Skydive.
	EnvWindowsComputerUse = "CODEX_ELECTRON_ENABLE_WINDOWS_COMPUTER_USE"
)

func isDesktopAppTarget(t DesktopTarget) bool {
	return t == TargetDesktop || t == TargetChatGPTDesktop || t == TargetCodexDesktop
}

var (
	discoverWindowsDesktopAliasFn      = discoverWindowsDesktopAliasDefault
	discoverWindowsCodexPackageRootsFn = discoverWindowsCodexPackageRootsDefault
	resolveWindowsCodexUserDataDirFn   = resolveWindowsCodexUserDataDirDefault
)

// DiscoverWindowsDesktopAlias returns the trusted Windows MSIX AppExecutionAlias
// (%LOCALAPPDATA%\Microsoft\WindowsApps\chatgpt-desktop.exe) if installed.
// Launching this alias directly via exec.Command preserves --proxy-server and cmd.Env
// even alongside WinINET/Clash/TUN proxies.
func DiscoverWindowsDesktopAlias() string {
	return discoverWindowsDesktopAliasFn()
}

func isWindowsDesktopAliasPath(exePath string) bool {
	trimmed := strings.TrimSpace(exePath)
	if trimmed == "" {
		return false
	}
	base := strings.ToLower(path.Base(strings.ReplaceAll(trimmed, `\`, "/")))
	if base == "chatgpt-desktop.exe" {
		return true
	}
	if base != "chatgpt.exe" {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(trimmed, "/", `\`))
	return strings.Contains(norm, `\microsoft\windowsapps\`)
}

func isDesktopWrapperCommand(cmd *exec.Cmd) bool {
	if cmd == nil {
		return true
	}
	rawPath := strings.TrimSpace(cmd.Path)
	if rawPath == "" && len(cmd.Args) > 0 {
		rawPath = strings.TrimSpace(cmd.Args[0])
	}
	if isWindowsDesktopAliasPath(rawPath) {
		return true
	}
	base := strings.ToLower(path.Base(strings.ReplaceAll(rawPath, `\`, "/")))
	switch base {
	case "explorer.exe", "explorer", "open", "chatgpt-desktop.exe", "chatgpt-desktop":
		return true
	default:
		return false
	}
}

// RecordDesktopLaunchProcess records the started child PID onto authSess when cmd
// runs a direct Desktop executable (not a short-lived MSIX/OS handoff wrapper such
// as explorer.exe, macOS open, or chatgpt-desktop.exe).
func RecordDesktopLaunchProcess(cmd *exec.Cmd, authSess *ManagedAuthSession) {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 || authSess == nil {
		return
	}
	if isDesktopWrapperCommand(cmd) {
		return
	}
	authSess.UpdateLeasePID(cmd.Process.Pid)
}

// resolveWindowsCodexUserDataDirDefault returns the canonical Owl Chromium
// --user-data-dir (%APPDATA%\Codex\web\<UserDataDirectoryName>) when launching
// Windows OpenAI.Codex via its AppExecutionAlias (chatgpt-desktop.exe).
//
// Without --user-data-dir, Owl's chrome_elf.dll looks for resources\owl-app.ini
// next to argv[0] (%LOCALAPPDATA%\Microsoft\WindowsApps\), fails to find it,
// and falls back to %APPDATA%\Codex\web\chatgpt-desktop — splitting Chromium's
// ProcessSingleton lock from MSIX codex:// protocol activations (which launch
// app\ChatGPT.exe and use %APPDATA%\Codex\web\Codex). Aligning --user-data-dir
// ensures third-party OAuth callbacks (codex://connector/oauth_callback?...)
// hand off via second-instance to the running managed Desktop instance instead
// of spawning an unmanaged unproxied second instance.
func resolveWindowsCodexUserDataDirDefault(exePath string) string {
	if runtime.GOOS != "windows" || !isWindowsDesktopAliasPath(exePath) {
		return ""
	}
	return resolveWindowsCodexUserDataDirForEnvWithRoots(
		exePath,
		os.Getenv("APPDATA"),
		os.Getenv("LOCALAPPDATA"),
		discoverWindowsCodexPackageRootsFn(),
	)
}

func resolveWindowsCodexUserDataDirForEnv(exePath, appData, localAppData string) string {
	return resolveWindowsCodexUserDataDirForEnvWithRoots(exePath, appData, localAppData, nil)
}

func resolveWindowsCodexUserDataDirForEnvWithRoots(exePath, appData, localAppData string, pkgRoots []string) string {
	if !isWindowsDesktopAliasPath(exePath) {
		return ""
	}
	appData = strings.TrimSpace(appData)
	if appData == "" {
		return ""
	}
	dirName := "Codex"
	if iniName := readOwlUserDataDirName(filepath.Join(filepath.Dir(exePath), "resources", "owl-app.ini")); iniName != "" {
		dirName = iniName
	} else if pkgIniName := readOwlUserDataDirNameFromPackageRoots(pkgRoots); pkgIniName != "" {
		dirName = pkgIniName
	} else if inferred := inferInstalledCodexUserDataDirName(localAppData); inferred != "" {
		dirName = inferred
	}
	return filepath.Join(appData, "Codex", "web", dirName)
}

func readOwlUserDataDirNameFromPackageRoots(pkgRoots []string) string {
	for _, root := range pkgRoots {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		for _, rel := range []string{
			filepath.Join(root, "app", "resources", "owl-app.ini"),
			filepath.Join(root, "resources", "owl-app.ini"),
		} {
			if name := readOwlUserDataDirName(rel); name != "" {
				return name
			}
		}
	}
	return ""
}

func readOwlUserDataDirName(iniPath string) string {
	raw, err := os.ReadFile(iniPath)
	if err != nil {
		return ""
	}
	inOwl := false
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.TrimSpace(line[1 : len(line)-1])
			inOwl = strings.EqualFold(sec, "Owl")
			continue
		}
		if !inOwl {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "UserDataDirectoryName") {
			val := strings.TrimSpace(v)
			if val != "" && !strings.ContainsAny(val, `/\:*?"<>|`) {
				return val
			}
		}
	}
	return ""
}

func inferInstalledCodexUserDataDirName(localAppData string) string {
	localAppData = strings.TrimSpace(localAppData)
	if localAppData == "" {
		return ""
	}
	entries, err := os.ReadDir(filepath.Join(localAppData, "Packages"))
	if err != nil {
		return ""
	}
	hasBeta := false
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		low := strings.ToLower(entry.Name())
		if strings.HasPrefix(low, "openai.codex_") {
			return "Codex"
		}
		if strings.HasPrefix(low, "openai.codexbeta_") {
			hasBeta = true
		}
	}
	if hasBeta {
		return "Codex (Beta)"
	}
	return ""
}

func discoverWindowsDesktopAliasDefault() string {
	if runtime.GOOS != "windows" {
		return ""
	}
	localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	if localAppData == "" {
		return ""
	}
	windowsApps := filepath.Join(localAppData, "Microsoft", "WindowsApps")
	aliasNames := []string{"chatgpt-desktop.exe", "ChatGPT.exe"}
	for _, name := range aliasNames {
		candidate := filepath.Join(windowsApps, name)
		if config.ValidateAppPath(candidate, "desktop") == nil {
			return candidate
		}
	}
	// Fallback: check package-family subdirectories (%LOCALAPPDATA%\Microsoft\WindowsApps\OpenAI.*\)
	// in case the top-level alias was disabled or shadowed while the MSIX package alias remains active.
	for _, pfn := range discoverWindowsDesktopPFNsFromRegistry() {
		for _, name := range aliasNames {
			candidate := filepath.Join(windowsApps, pfn, name)
			if config.ValidateAppPath(candidate, "desktop") == nil {
				return candidate
			}
		}
	}
	return ""
}

// DesktopLaunchOptions configures launching ChatGPT Desktop / Codex Desktop / ChatGPT Web.
type DesktopLaunchOptions struct {
	Target               DesktopTarget
	ExplicitAppPath      string
	ProxyURL             string // e.g. "http://127.0.0.1:19821"
	TransparentMode      bool   // true when relay-net-helper NRPT/443->9443 capture is active
	Bundles              catrust.BundlePaths
	Paths                config.Paths
	Binding              *config.Binding
	UnlockWindowsSkydive bool
	// CodexHome optionally overrides the shared ~/.codex directory (used for tests).
	CodexHome string
}

// DesktopLaunch holds the prepared command and managed ~/.codex/auth.json CAS session.
type DesktopLaunch struct {
	Cmd             *exec.Cmd
	Description     string
	AuthSession     *ManagedAuthSession
	IsWindowsMSIX   bool
	RecommendedMode string // "transparent" for Windows MSIX, "proxy" otherwise
}

// PrepareDesktopLaunch discovers the target client, atomically backs up & writes
// managed ~/.codex/auth.json (for BOTH TargetChatGPTDesktop and TargetCodexDesktop,
// supporting unified OpenAI.Codex MSIX), and prepares the launch command.
func PrepareDesktopLaunch(opts DesktopLaunchOptions) (*DesktopLaunch, error) {
	if opts.Binding == nil {
		return nil, errors.New("launcher: binding is required")
	}

	var authSess *ManagedAuthSession
	// Unified ChatGPT / Codex Desktop reads ~/.codex/auth.json while preserving
	// config.toml, [mcp_servers.*], [features].use_xaa, MCP OAuth credentials, and skills/.
	if isDesktopAppTarget(opts.Target) {
		backupDir := ""
		if opts.Paths.Home != "" {
			backupDir = opts.Paths.CodexAuthBackupDir()
		}
		leaseMode := "proxy"
		if opts.TransparentMode {
			leaseMode = "transparent"
		}
		sess, err := PrepareManagedCodexAuthWithLease(opts.CodexHome, backupDir, opts.Binding, "desktop", leaseMode, 0)
		if err != nil {
			return nil, fmt.Errorf("launcher: prepare managed ~/.codex/auth.json failed: %w", err)
		}
		authSess = sess
		// Best-effort: seed local Codex workspace roots, sidebar project order, pinned threads,
		// SSH remote auto-connect, and Recents visibility into the active Relay owner shard
		// before Desktop reads ~/.codex/.codex-global-state.{sqlite,json}.
		_, _ = SeedDesktopWorkspaceStateWithLedger(opts.CodexHome, opts.Paths.Home, opts.Binding)
		// Best-effort: promote cached models in models_cache.json to each model's live
		// official max_context_window before Desktop reads the local cache on startup.
		_ = PromoteCachedCodexModelContextWindows(filepath.Dir(authSess.TargetPath))
	}

	switch opts.Target {
	case TargetWebApp:
		browser, err := DiscoverChromiumBrowser(opts.ExplicitAppPath)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(opts.Paths.ManagedBrowserProfileDir(opts.Binding), 0o700); err != nil {
			return nil, err
		}
		webURL := managedChatGPTWebURL
		args := []string{
			"--user-data-dir=" + opts.Paths.ManagedBrowserProfileDir(opts.Binding),
			"--app=" + webURL,
			"--no-first-run",
			"--no-default-browser-check",
			"--disable-blink-features=AutomationControlled",
			"--disable-quic",
			"--disable-features=AsyncDns,DnsOverHttps",
			"--webrtc-ip-handling-policy=disable_non_proxied_udp",
		}
		if !opts.TransparentMode && opts.ProxyURL != "" {
			args = append(args,
				"--proxy-server="+opts.ProxyURL,
				"--proxy-bypass-list=localhost;127.0.0.1;::1",
				"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost , EXCLUDE 127.0.0.1",
			)
		}
		cmd := exec.Command(browser, args...)
		cmd.Env = buildDesktopEnv(os.Environ(), opts)
		return &DesktopLaunch{
			Cmd:             cmd,
			Description:     browser,
			RecommendedMode: "proxy",
		}, nil

	case TargetDesktop, TargetChatGPTDesktop, TargetCodexDesktop:
		envOpts := opts
		if authSess != nil && strings.TrimSpace(envOpts.CodexHome) == "" {
			envOpts.CodexHome = filepath.Dir(authSess.TargetPath)
		}
		if opts.ExplicitAppPath != "" {
			args := []string{}
			if userDataDir := resolveWindowsCodexUserDataDirFn(opts.ExplicitAppPath); userDataDir != "" {
				args = append(args, "--user-data-dir="+userDataDir)
			}
			if !opts.TransparentMode && opts.ProxyURL != "" {
				args = append(args,
					"--proxy-server="+opts.ProxyURL,
					"--proxy-bypass-list=localhost;127.0.0.1;::1",
				)
			}
			cmd := BuildExecCommand(opts.ExplicitAppPath, args)
			cmd.Env = buildDesktopEnv(os.Environ(), envOpts)
			return &DesktopLaunch{
				Cmd:             cmd,
				Description:     opts.ExplicitAppPath,
				AuthSession:     authSess,
				RecommendedMode: "proxy",
			}, nil
		}

		appCmd, desc, isMSIX, err := discoverNativeDesktopApp(opts, true)
		if err != nil {
			if authSess != nil {
				_, _ = authSess.Release()
			}
			return nil, err
		}
		appCmd.Env = buildDesktopEnv(os.Environ(), envOpts)
		recMode := "proxy"
		if isMSIX {
			recMode = "transparent"
		}
		return &DesktopLaunch{
			Cmd:             appCmd,
			Description:     desc,
			AuthSession:     authSess,
			IsWindowsMSIX:   isMSIX,
			RecommendedMode: recMode,
		}, nil

	default:
		return nil, fmt.Errorf("launcher: unsupported desktop target %q", opts.Target)
	}
}

// PrepareDesktopCommand is a backwards-compatible wrapper around PrepareDesktopLaunch.
func PrepareDesktopCommand(opts DesktopLaunchOptions) (*exec.Cmd, string, error) {
	launch, err := PrepareDesktopLaunch(opts)
	if err != nil {
		return nil, "", err
	}
	return launch.Cmd, launch.Description, nil
}

func buildDesktopEnv(base []string, opts DesktopLaunchOptions) []string {
	return buildDesktopEnvForOS(base, opts, runtime.GOOS)
}

func buildDesktopEnvForOS(base []string, opts DesktopLaunchOptions, goos string) []string {
	out := make([]string, 0, len(base)+24)
	for _, kv := range base {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		lk := strings.ToLower(kv[:eq])
		if privateEnvKey(lk) {
			continue
		}
		switch lk {
		case "http_proxy", "https_proxy", "all_proxy", "no_proxy",
			"node_use_env_proxy",
			"node_extra_ca_certs", "ssl_cert_file", "requests_ca_bundle", "curl_ca_bundle",
			"codex_ca_certificate",
			"codex_app_server_chatgpt_base_url", "codex_app_server_openai_base_url",
			"codex_refresh_token_url_override", "codex_revoke_token_url_override",
			"codex_electron_enable_windows_computer_use":
			continue
		}
		if isDesktopAppTarget(opts.Target) {
			if strings.HasPrefix(lk, "openai_") {
				continue
			}
			switch lk {
			case "chatgpt_base_url",
				"codex_api_key", "codex_access_token", "codex_api_base",
				"codex_model_provider", "codex_profile",
				"codex_preferred_auth_method", "codex_forced_login_method",
				"codex_auth_mode",
				"codex_cli_auth_credentials_store", "codex_auth_credentials_store",
				"codex_forced_chatgpt_workspace_id":
				continue
			}
		}
		if opts.CodexHome != "" && lk == "codex_home" {
			continue
		}
		out = append(out, kv)
	}
	if opts.CodexHome != "" {
		out = append(out, "CODEX_HOME="+opts.CodexHome)
	}
	if goos == "windows" && isDesktopAppTarget(opts.Target) && opts.UnlockWindowsSkydive {
		out = append(out, EnvWindowsComputerUse+"=1")
	}
	out = append(out,
		"NO_PROXY=127.0.0.1,localhost,::1",
		"no_proxy=127.0.0.1,localhost,::1",
	)
	if !opts.TransparentMode && opts.ProxyURL != "" {
		out = append(out,
			"HTTP_PROXY="+opts.ProxyURL,
			"HTTPS_PROXY="+opts.ProxyURL,
			"ALL_PROXY="+opts.ProxyURL,
			"http_proxy="+opts.ProxyURL,
			"https_proxy="+opts.ProxyURL,
			"all_proxy="+opts.ProxyURL,
			"NODE_USE_ENV_PROXY=1",
		)
	}
	if !opts.TransparentMode && isDesktopAppTarget(opts.Target) && opts.Binding != nil {
		httpsAddr := strings.TrimSpace(opts.Binding.LocalHTTPSAddr)
		if httpsAddr == "" {
			httpsAddr = config.DefaultLocalHTTPSAddr
		}
		httpsBase := "https://" + httpsAddr
		out = append(out,
			"CODEX_APP_SERVER_CHATGPT_BASE_URL="+httpsBase+"/backend-api",
			"CODEX_APP_SERVER_OPENAI_BASE_URL="+httpsBase+"/backend-api/codex",
			"CODEX_REFRESH_TOKEN_URL_OVERRIDE="+httpsBase+"/oauth/token",
			"CODEX_REVOKE_TOKEN_URL_OVERRIDE="+httpsBase+"/oauth/revoke",
		)
	}
	if opts.Bundles.ExtraCAPath != "" {
		out = append(out, "NODE_EXTRA_CA_CERTS="+opts.Bundles.ExtraCAPath)
	}
	if opts.Bundles.MergedBundlePath != "" {
		out = append(out,
			"SSL_CERT_FILE="+opts.Bundles.MergedBundlePath,
			"REQUESTS_CA_BUNDLE="+opts.Bundles.MergedBundlePath,
			"CURL_CA_BUNDLE="+opts.Bundles.MergedBundlePath,
			"CODEX_CA_CERTIFICATE="+opts.Bundles.MergedBundlePath,
		)
	} else if opts.Bundles.ExtraCAPath != "" {
		out = append(out, "CODEX_CA_CERTIFICATE="+opts.Bundles.ExtraCAPath)
	}
	return out
}

// selectWindowsDesktopPFN implements unified desktop app priority for BOTH
// TargetChatGPTDesktop and TargetCodexDesktop: prefers OpenAI.Codex* first,
// then OpenAI.CodexBeta*, then OpenAI.ChatGPT-Desktop*, then OpenAI.ChatGPT*,
// strictly excluding *PrimaryRuntime* helper packages.
func selectWindowsDesktopPFN(installedPFNs []string) string {
	var best string
	bestRank := 99
	for _, raw := range installedPFNs {
		pfn := strings.TrimSpace(raw)
		if pfn == "" {
			continue
		}
		low := strings.ToLower(pfn)
		if strings.Contains(low, "primaryruntime") {
			continue
		}
		rank := 99
		switch {
		case strings.HasPrefix(low, "openai.codex_") || low == "openai.codex":
			rank = 0
		case strings.HasPrefix(low, "openai.codexbeta_") || low == "openai.codexbeta":
			rank = 1
		case strings.HasPrefix(low, "openai.chatgpt-desktop_") || low == "openai.chatgpt-desktop":
			rank = 2
		case strings.HasPrefix(low, "openai.chatgpt_") || low == "openai.chatgpt":
			rank = 3
		}
		if rank < bestRank {
			bestRank = rank
			best = pfn
		}
	}
	return best
}

// DiscoverWindowsDesktopPFNs queries installed Windows MSIX PackageFamilyNames matching
// OpenAI.Codex* / OpenAI.CodexBeta* (preferred) and OpenAI.ChatGPT-Desktop* / OpenAI.ChatGPT*.
func DiscoverWindowsDesktopPFNs() ([]string, error) {
	return discoverWindowsDesktopPFNs(context.Background())
}

func discoverWindowsDesktopPFNs(ctx context.Context) ([]string, error) {
	if runtime.GOOS != "windows" {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Fast native path: read Windows AppModel registry directly (<1ms, zero PowerShell).
	// Avoids timeouts and AV/360 script blocking on Get-AppxPackage.
	if pfns := discoverWindowsDesktopPFNsFromRegistry(); len(pfns) > 0 {
		return pfns, nil
	}
	psScript := `try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch {}; $pkgs = @(); foreach ($pat in @('OpenAI.Codex*','OpenAI.ChatGPT-Desktop*','OpenAI.ChatGPT*')) { $found = Get-AppxPackage -Name $pat -ErrorAction SilentlyContinue; if ($found) { $pkgs += $found } }; $pkgs | Select-Object -ExpandProperty PackageFamilyName -Unique`
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", psScript)
	hideLauncherChildWindow(cmd)
	cmd.WaitDelay = 250 * time.Millisecond
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	var pfns []string
	seen := make(map[string]struct{})
	for _, line := range strings.Split(string(out), "\n") {
		pfn := strings.TrimSpace(line)
		if pfn == "" {
			continue
		}
		low := strings.ToLower(pfn)
		if strings.Contains(low, "primaryruntime") {
			continue
		}
		if _, dup := seen[low]; !dup {
			seen[low] = struct{}{}
			pfns = append(pfns, pfn)
		}
	}
	return pfns, nil
}

// A Windows process may outlive CommandContext cancellation while the OS
// finishes startup or teardown. Never wait for that process on the UI path.
type desktopScan struct {
	done chan struct{}
	pfns []string
	err  error
}

type desktopDiscovery struct {
	mu     sync.Mutex
	active *desktopScan
}

var windowsDesktopDiscovery desktopDiscovery

func (d *desktopDiscovery) probe(ctx context.Context, lookup func(context.Context) ([]string, error)) ([]string, error) {
	d.mu.Lock()
	scan := d.active
	if scan == nil {
		scan = &desktopScan{done: make(chan struct{})}
		d.active = scan
		go func() {
			scan.pfns, scan.err = lookup(ctx)
			d.mu.Lock()
			d.active = nil
			close(scan.done)
			d.mu.Unlock()
		}()
	}
	d.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-scan.done:
		return scan.pfns, scan.err
	}
}

func discoverNativeDesktopApp(opts DesktopLaunchOptions, launch bool) (*exec.Cmd, string, bool, error) {
	switch runtime.GOOS {
	case "windows":
		// Prefer official MSIX AppExecutionAlias (chatgpt-desktop.exe) launched directly
		// via exec.Command so cmd.Env (CODEX_ELECTRON_ENABLE_WINDOWS_COMPUTER_USE=1, CA
		// bundles, and in proxy mode proxy/CODEX_APP_SERVER_* overrides) and --user-data-dir
		// survive. In transparent mode we omit --proxy-server (and buildDesktopEnv omits
		// HTTP_PROXY/CODEX_APP_SERVER_*) so traffic routes transparently via relay-net-helper
		// while Electron's main process still inherits cmd.Env.
		if alias := discoverWindowsDesktopAliasFn(); alias != "" {
			args := []string{}
			if userDataDir := resolveWindowsCodexUserDataDirFn(alias); userDataDir != "" {
				args = append(args, "--user-data-dir="+userDataDir)
			}
			if !opts.TransparentMode && opts.ProxyURL != "" {
				args = append(args,
					"--proxy-server="+opts.ProxyURL,
					"--proxy-bypass-list=localhost;127.0.0.1;::1",
				)
			}
			return exec.Command(alias, args...), alias, false, nil
		}
		// Fallback to shell:AppsFolder MSIX activation only when no AppExecutionAlias is present.
		// MSIX discovery is optional on the local state page. A slow
		// Get-AppxPackage must not block authentication or update controls.
		var pfns []string
		var err error
		if launch {
			pfns, err = DiscoverWindowsDesktopPFNs()
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			pfns, err = windowsDesktopDiscovery.probe(ctx, discoverWindowsDesktopPFNs)
		}
		if err == nil {
			if pfn := selectWindowsDesktopPFN(pfns); pfn != "" {
				if launch && !opts.TransparentMode && opts.ProxyURL != "" {
					return nil, "", false, errors.New("Windows 应用启动别名不可用，无法应用代理设置。请在「子应用」指定桌面程序路径或恢复应用执行别名。")
				}
				appURI := `shell:AppsFolder\` + pfn + `!App`
				return exec.Command("explorer.exe", appURI), appURI, true, nil
			}
		}
		return nil, "", false, fmt.Errorf("%s desktop app (OpenAI.Codex / OpenAI.ChatGPT-Desktop) not found on Windows; install it or pass --app-path or use `--target web`", opts.Target)

	case "darwin":
		candidates := []string{"/Applications/Codex.app", "/Applications/ChatGPT.app"}
		if opts.Target == TargetChatGPTDesktop {
			candidates = []string{"/Applications/ChatGPT.app", "/Applications/Codex.app"}
		}
		for _, appPath := range candidates {
			if _, err := os.Stat(appPath); err == nil {
				var proxyArgs []string
				if !opts.TransparentMode && opts.ProxyURL != "" {
					proxyArgs = []string{"--proxy-server=" + opts.ProxyURL, "--proxy-bypass-list=localhost;127.0.0.1;::1"}
				}
				// Prefer launching the macOS bundle executable directly so cmd.Env
				// (OPENAI_API_KEY stripping, CODEX_HOME, proxy/CA/app-server URL overrides)
				// is inherited rather than discarded by LaunchServices (`open -a`).
				if binPath := resolveDarwinAppExecutable(appPath); binPath != "" {
					return exec.Command(binPath, proxyArgs...), binPath, false, nil
				}
				args := []string{"-a", appPath}
				if len(proxyArgs) > 0 {
					args = append(args, "--args")
					args = append(args, proxyArgs...)
				}
				return exec.Command("open", args...), appPath, false, nil
			}
		}
		return nil, "", false, fmt.Errorf("%s not found; pass --app-path or use `--target web`", candidates[0])

	default:
		return nil, "", false, errors.New("native ChatGPT/Codex desktop app not found on Linux; use `--target web` or pass --app-path")
	}
}

// resolveDarwinAppExecutable locates the main executable inside a macOS .app bundle
// (e.g. /Applications/Codex.app/Contents/MacOS/Codex) so launching it directly
// preserves cmd.Env rather than losing env sanitization through `open -a`.
func resolveDarwinAppExecutable(appPath string) string {
	appPath = strings.TrimSpace(appPath)
	if appPath == "" || !strings.HasSuffix(strings.ToLower(appPath), ".app") {
		return ""
	}
	macosDir := filepath.Join(appPath, "Contents", "MacOS")
	var names []string
	if rawPlist, err := os.ReadFile(filepath.Join(appPath, "Contents", "Info.plist")); err == nil {
		if exe := parseXMLPlistString(string(rawPlist), "CFBundleExecutable"); exe != "" {
			names = append(names, exe)
		}
	}
	baseName := strings.TrimSuffix(filepath.Base(appPath), filepath.Ext(appPath))
	if baseName != "" {
		names = append(names, baseName)
	}
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
			continue
		}
		candidate := filepath.Join(macosDir, name)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

func parseXMLPlistString(plist, key string) string {
	needle := "<key>" + key + "</key>"
	idx := strings.Index(plist, needle)
	if idx < 0 {
		return ""
	}
	rest := plist[idx+len(needle):]
	start := strings.Index(rest, "<string>")
	if start < 0 {
		return ""
	}
	rest = rest[start+len("<string>"):]
	end := strings.Index(rest, "</string>")
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(rest[:end])
}

// DiscoverChromiumBrowser finds Chrome, Edge, or Chromium for launching an isolated ChatGPT web app.
func DiscoverChromiumBrowser(explicit string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		if _, err := os.Stat(explicit); err != nil {
			return "", err
		}
		return explicit, nil
	}
	var candidates []string
	switch runtime.GOOS {
	case "windows":
		pf := os.Getenv("ProgramFiles")
		pf86 := os.Getenv("ProgramFiles(x86)")
		localApp := os.Getenv("LOCALAPPDATA")
		candidates = []string{
			filepath.Join(pf, "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(pf86, "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(localApp, "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
			filepath.Join(pf, "Microsoft", "Edge", "Application", "msedge.exe"),
		}
	case "darwin":
		candidates = []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
		}
	default:
		for _, name := range []string{"google-chrome", "chromium", "chromium-browser", "microsoft-edge"} {
			if p, err := exec.LookPath(name); err == nil {
				return p, nil
			}
		}
	}
	for _, c := range candidates {
		if c != "" {
			if _, err := os.Stat(c); err == nil {
				return c, nil
			}
		}
	}
	return "", errors.New("no Chromium/Chrome/Edge browser found; pass --app-path")
}
