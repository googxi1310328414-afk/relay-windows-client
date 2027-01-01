package launcher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"chatgpt-relay/internal/client/catrust"
	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/dummyauth"
	"chatgpt-relay/internal/protocol/wire"
)

var detectCodexCLIVersionFn = detectCodexCLIVersion

// ProviderMode selects how official Codex CLI talks to the local daemon.
const (
	ProviderOpenAI = "openai" // Default ReSub mode: native openai provider over local HTTPS :19822
	ProviderCustom = "custom" // Fallback custom provider over local HTTP :19820
)

// blockedEnvPrefixes and exact keys match ReSub's 27-key SanitizeEnv matrix.
var blockedEnvExact = map[string]struct{}{
	"openai_api_key":              {},
	"openai_base_url":             {},
	"openai_org_id":               {},
	"openai_project_id":           {},
	"openai_organization":         {},
	"chatgpt_base_url":            {},
	"codex_home":                  {},
	"codex_api_key":               {},
	"codex_model":                 {},
	"codex_ca_certificate":        {},
	"http_proxy":                  {},
	"https_proxy":                 {},
	"all_proxy":                   {},
	"no_proxy":                    {},
	"node_extra_ca_certs":         {},
	"ssl_cert_file":               {},
	"requests_ca_bundle":          {},
	"curl_ca_bundle":              {},
	"rust_backtrace":              {},
	"otel_exporter_otlp_endpoint": {},
}

var blockedEnvPrefixes = []string{
	"openai_",
	"codex_",
	"chatgpt_",
	"otel_",
}

// CodexArgsOptions configures optional validations for BuildCodexLaunchArgsWithOptions.
type CodexArgsOptions struct {
	// AllowRemote permits passing `--remote` / `--remote=...` to Codex CLI.
	// Defaults to false (blocked under managed ChatGPT Relay mode).
	AllowRemote bool
}

// CodexLaunchOptions configures PrepareCodexCLILaunch using the shared ~/.codex
// profile (atomic auth.json backup & CAS restore), daemon proxy routing (useProxy=true
// by default so CLI /dot WS and codex cloud work), and CODEX_CA_CERTIFICATE injection.
type CodexLaunchOptions struct {
	ProviderMode    string // ProviderOpenAI (default) or ProviderCustom
	ExplicitBin     string // Optional explicit codex binary path
	Paths           config.Paths
	Binding         *config.Binding
	Bundles         catrust.BundlePaths
	CodexHome       string // Defaults to config.SharedCodexHome() (~/.codex)
	WorkDir         string // Optional working directory for the launched codex process (empty inherits caller CWD)
	ModelOverride   string // Optional saved CLI default model override (overridden by explicit passthrough -m/--model)
	DisableProxy    bool   // Default false => useProxy=true
	AllowRemote     bool   // Configurable --remote flag policy (default false)
	PassthroughArgs []string
}

// CodexLaunch holds the prepared Codex CLI command and its managed auth.json session.
// Callers MUST defer launch.AuthSession.Restore() when the child process exits.
type CodexLaunch struct {
	Cmd         *exec.Cmd
	BinaryPath  string
	CodexHome   string
	WorkDir     string
	AuthSession *ManagedAuthSession
}

// ResolveCodexWorkDir expands ~ / relative paths and verifies that the target exists and is a directory.
// An empty raw input returns ("", nil), meaning the child process inherits the caller's current directory.
func ResolveCodexWorkDir(raw string) (string, error) {
	if strings.ContainsFunc(raw, unicode.IsControl) {
		return "", errors.New("launcher: working directory contains invalid control characters")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if trimmed == "~" || strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("launcher: resolve home directory for %q: %w", trimmed, err)
		}
		if trimmed == "~" {
			trimmed = home
		} else {
			trimmed = filepath.Join(home, trimmed[2:])
		}
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("launcher: resolve working directory %q: %w", raw, err)
	}
	clean := filepath.Clean(abs)
	info, err := os.Stat(clean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("launcher: working directory does not exist: %s", clean)
		}
		return "", fmt.Errorf("launcher: cannot access working directory %s: %w", clean, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("launcher: working directory is not a directory: %s", clean)
	}
	return clean, nil
}

// PrepareCodexCLILaunch resolves the official codex binary, prepares shared ~/.codex
// with atomic auth.json backup & CAS restore (preserving config.toml, [mcp_servers.*],
// [features].use_xaa, MCP OAuth credentials, and skills/), enables daemon proxy routing
// (useProxy=true unless DisableProxy is set), injects CODEX_CA_CERTIFICATE, and returns
// the ready-to-run command.
func PrepareCodexCLILaunch(opts CodexLaunchOptions) (*CodexLaunch, error) {
	if opts.Binding == nil {
		return nil, errors.New("launcher: binding is required")
	}
	workDir, err := ResolveCodexWorkDir(opts.WorkDir)
	if err != nil {
		return nil, err
	}
	codexBin, err := DiscoverCodexBinary(opts.ExplicitBin)
	if err != nil {
		return nil, err
	}
	provider := strings.TrimSpace(opts.ProviderMode)
	if provider == "" {
		provider = ProviderOpenAI
	}

	codexHome := strings.TrimSpace(opts.CodexHome)
	if codexHome == "" {
		shared, err := config.SharedCodexHome()
		if err != nil {
			return nil, fmt.Errorf("launcher: resolve shared ~/.codex: %w", err)
		}
		codexHome = shared
	}

	apiBase := "http://" + opts.Binding.DaemonAPIAddr
	httpsBase := "https://" + opts.Binding.LocalHTTPSAddr
	defaultModel := strings.TrimSpace(opts.ModelOverride)
	if defaultModel == "" {
		defaultModel = strings.TrimSpace(opts.Binding.DefaultModel)
		switch strings.ToLower(defaultModel) {
		case "", "auto", "latest", "gpt-5.4":
			defaultModel = ""
		}
	}
	if defaultModel != "" && !userSpecifiedCodexModel(opts.PassthroughArgs) && modelHasMinClientVersion(defaultModel, opts.Binding.AvailableModels) {
		if cliVer := wire.NormalizeClientVersion(detectCodexCLIVersionFn(codexBin)); cliVer != "" {
			defaultModel = resolveCompatibleCodexModel(defaultModel, cliVer, opts.Binding.AvailableModels)
		}
	}
	launchArgs, err := BuildCodexLaunchArgsWithOptions(
		provider,
		apiBase,
		httpsBase,
		defaultModel,
		opts.PassthroughArgs,
		CodexArgsOptions{AllowRemote: opts.AllowRemote},
	)
	if err != nil {
		return nil, err
	}
	if wantsEmbeddedCLI(opts.PassthroughArgs) && supportsNoDaemon(codexBin) {
		launchArgs = append([]string{"--no-daemon"}, launchArgs...)
	}
	if err := ValidateCmdShimArgs(codexBin, launchArgs); err != nil {
		return nil, err
	}

	backupDir := ""
	if opts.Paths.Home != "" {
		backupDir = opts.Paths.CodexAuthBackupDir()
	}
	authSess, err := PrepareManagedCodexAuthWithOwner(codexHome, backupDir, opts.Binding, "cli", os.Getpid())
	if err != nil {
		return nil, fmt.Errorf("launcher: prepare managed ~/.codex/auth.json: %w", err)
	}
	_ = PromoteCachedCodexModelContextWindows(codexHome)

	cmd := BuildExecCommand(codexBin, launchArgs)
	if workDir != "" {
		cmd.Dir = workDir
	}
	env := SanitizeAndBuildCodexEnv(
		os.Environ(),
		codexHome,
		opts.Paths.Home,
		opts.Binding.DeviceID,
		apiBase,
		"http://"+opts.Binding.DaemonProxyAddr,
		!opts.DisableProxy, // useProxy=true by default so CLI /dot WS & codex cloud route through daemon
		opts.Bundles,
	)
	if opts.Binding.LocalHTTPSAddr != "" {
		env = append(env,
			"CODEX_REFRESH_TOKEN_URL_OVERRIDE="+httpsBase+"/oauth/token",
			"CODEX_REVOKE_TOKEN_URL_OVERRIDE="+httpsBase+"/oauth/revoke",
		)
	}
	cmd.Env = env
	return &CodexLaunch{
		Cmd:         cmd,
		BinaryPath:  codexBin,
		CodexHome:   codexHome,
		WorkDir:     workDir,
		AuthSession: authSess,
	}, nil
}

// BuildCodexRouteOverrides constructs the -c key=value TOML overrides matching ReSub's CodexRouteOverrides.
func BuildCodexRouteOverrides(mode, apiBase, localHTTPSBase string) []string {
	var fields [][2]string
	if mode == ProviderCustom {
		base := strings.TrimRight(strings.TrimSpace(apiBase), "/")
		if base == "" {
			base = "http://" + config.DefaultAPIAddr
		}
		fields = append(fields,
			[2]string{"model_provider", tomlString("relay")},
			[2]string{"chatgpt_base_url", tomlString(base + "/backend-api")},
			[2]string{"model_providers.relay.name", tomlString("ChatGPT-Relay")},
			[2]string{"model_providers.relay.base_url", tomlString(base + "/backend-api/codex")},
			[2]string{"model_providers.relay.wire_api", tomlString("responses")},
			[2]string{"model_providers.relay.requires_openai_auth", "true"},
			[2]string{"model_providers.relay.supports_websockets", "true"},
			[2]string{"model_providers.relay.capabilities.remote_compaction", tomlString("v2")},
			[2]string{"model_providers.relay.request_max_retries", "2"},
			[2]string{"model_providers.relay.stream_max_retries", "3"},
			[2]string{"model_providers.relay.stream_idle_timeout_ms", "600000"},
		)
	} else {
		httpsBase := strings.TrimRight(strings.TrimSpace(localHTTPSBase), "/")
		if httpsBase == "" {
			httpsBase = "https://" + config.DefaultLocalHTTPSAddr
		}
		fields = append(fields,
			[2]string{"model_provider", tomlString("openai")},
			[2]string{"openai_base_url", tomlString(httpsBase + "/backend-api/codex")},
			[2]string{"chatgpt_base_url", tomlString(httpsBase + "/backend-api")},
		)
	}
	fields = append(fields, [2]string{"cli_auth_credentials_store", tomlString("file")})

	out := make([]string, 0, len(fields))
	for _, f := range fields {
		out = append(out, f[0]+"="+f[1])
	}
	return out
}

// BuildCodexLaunchArgs validates passthrough args (blocking --remote by default) and prepends managed route overrides.
func BuildCodexLaunchArgs(mode, apiBase, localHTTPSBase, defaultModel string, passthrough []string) ([]string, error) {
	return BuildCodexLaunchArgsWithOptions(mode, apiBase, localHTTPSBase, defaultModel, passthrough, CodexArgsOptions{})
}

// BuildCodexLaunchArgsWithOptions validates passthrough args with configurable AllowRemote and prepends managed route overrides.
func BuildCodexLaunchArgsWithOptions(mode, apiBase, localHTTPSBase, defaultModel string, passthrough []string, opts CodexArgsOptions) ([]string, error) {
	userSpecifiedModel := false
	for i := 0; i < len(passthrough); i++ {
		arg := passthrough[i]
		if arg == "--" {
			break
		}
		if !opts.AllowRemote && (arg == "--remote" || strings.HasPrefix(arg, "--remote=")) {
			return nil, errors.New("launcher: --remote is blocked under managed ChatGPT Relay mode (pass --allow-remote to override)")
		}
		if arg == "-m" || strings.HasPrefix(arg, "-m=") || arg == "--model" || strings.HasPrefix(arg, "--model=") {
			userSpecifiedModel = true
		}
		if (arg == "-c" || arg == "--config") && i+1 < len(passthrough) {
			kv := strings.TrimSpace(passthrough[i+1])
			if isProtectedCodexOverride(kv) {
				return nil, fmt.Errorf("launcher: conflicting %s override %q is managed by ChatGPT Relay", arg, kv)
			}
			if overrideKey(kv) == "model" {
				userSpecifiedModel = true
			}
			i++
		} else if strings.HasPrefix(arg, "-c=") || strings.HasPrefix(arg, "--config=") {
			kv := strings.SplitN(arg, "=", 2)[1]
			if isProtectedCodexOverride(kv) {
				return nil, fmt.Errorf("launcher: conflicting config override %q is managed by ChatGPT Relay", kv)
			}
			if overrideKey(kv) == "model" {
				userSpecifiedModel = true
			}
		}
	}

	overrides := BuildCodexRouteOverrides(mode, apiBase, localHTTPSBase)
	args := make([]string, 0, len(overrides)*2+2+len(passthrough))
	for _, ov := range overrides {
		args = append(args, "-c", ov)
	}
	if !userSpecifiedModel && strings.TrimSpace(defaultModel) != "" {
		args = append(args, "--model", strings.TrimSpace(defaultModel))
	}
	args = append(args, passthrough...)
	return args, nil
}

func overrideKey(kv string) string {
	k := kv
	if eq := strings.IndexByte(kv, '='); eq >= 0 {
		k = kv[:eq]
	}
	return strings.ToLower(strings.TrimSpace(k))
}

func isProtectedCodexOverride(kv string) bool {
	key := overrideKey(kv)
	switch key {
	case "model_provider", "openai_base_url", "chatgpt_base_url", "cli_auth_credentials_store":
		return true
	}
	return strings.HasPrefix(key, "model_providers.relay.") ||
		strings.HasPrefix(key, "model_providers.openai.")
}

// ValidateCmdShimArgs rejects cmd.exe shell metacharacters when invoking Windows .cmd/.bat shims.
func ValidateCmdShimArgs(binPath string, args []string) error {
	lower := strings.ToLower(strings.TrimSpace(binPath))
	if !strings.HasSuffix(lower, ".cmd") && !strings.HasSuffix(lower, ".bat") {
		return nil
	}
	for _, a := range args {
		if strings.ContainsAny(a, "\r\n&|<>^%") {
			return fmt.Errorf("launcher: argument %q contains disallowed cmd.exe metacharacters for %s", a, filepath.Base(binPath))
		}
	}
	return nil
}

// SanitizeAndBuildCodexEnv strips conflicting OpenAI/Codex/Proxy vars and injects managed
// CODEX_HOME, NO_PROXY, optional HTTP(S)_PROXY (for /dot WS & codex cloud), CODEX_CA_CERTIFICATE,
// and merged CA trust bundles.
func SanitizeAndBuildCodexEnv(baseEnv []string, codexHome, relayHome, deviceID, daemonAPIURL, proxyURL string, useProxy bool, bundles catrust.BundlePaths) []string {
	out := make([]string, 0, len(baseEnv)+18)
	for _, kv := range baseEnv {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		lk := strings.ToLower(kv[:eq])
		if _, blocked := blockedEnvExact[lk]; blocked || privateEnvKey(lk) {
			continue
		}
		skip := false
		for _, pfx := range blockedEnvPrefixes {
			if strings.HasPrefix(lk, pfx) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		out = append(out, kv)
	}

	out = append(out,
		"CODEX_HOME="+codexHome,
		"CHATGPT_RELAY_HOME="+relayHome,
		"CHATGPT_RELAY_DEVICE_ID="+deviceID,
		"CHATGPT_RELAY_DAEMON_API="+daemonAPIURL,
		"NO_PROXY=127.0.0.1,localhost,::1",
		"no_proxy=127.0.0.1,localhost,::1",
	)
	if useProxy && proxyURL != "" {
		out = append(out,
			"HTTP_PROXY="+proxyURL,
			"HTTPS_PROXY="+proxyURL,
			"ALL_PROXY="+proxyURL,
			"http_proxy="+proxyURL,
			"https_proxy="+proxyURL,
			"all_proxy="+proxyURL,
			"NODE_USE_ENV_PROXY=1",
		)
	}
	if bundles.ExtraCAPath != "" {
		out = append(out, "NODE_EXTRA_CA_CERTS="+bundles.ExtraCAPath)
	}
	if bundles.MergedBundlePath != "" {
		out = append(out,
			"SSL_CERT_FILE="+bundles.MergedBundlePath,
			"REQUESTS_CA_BUNDLE="+bundles.MergedBundlePath,
			"CURL_CA_BUNDLE="+bundles.MergedBundlePath,
			"CODEX_CA_CERTIFICATE="+bundles.MergedBundlePath,
		)
	} else if bundles.ExtraCAPath != "" {
		out = append(out, "CODEX_CA_CERTIFICATE="+bundles.ExtraCAPath)
	}
	return out
}

// WriteManagedAuthJSON writes the ReSub-style dummy JWT auth.json atomically into targetCodexHome.
func WriteManagedAuthJSON(targetCodexHome string, b *config.Binding) (string, error) {
	if err := os.MkdirAll(targetCodexHome, 0o700); err != nil {
		return "", err
	}
	raw, _, err := dummyauth.BuildDesktopAuthJSON(dummyauth.Identity{
		DeviceID:       b.DeviceID,
		DummyAccountID: b.DummyAccountID,
		DummyUserID:    b.DummyUserID,
		Email:          b.EmployeeEmail,
		PlanType:       b.PlanType,
		HMACSecret:     b.DummyJWTSecret,
	})
	if err != nil {
		return "", err
	}
	authPath := filepath.Join(targetCodexHome, "auth.json")
	if err := atomicWriteFile(authPath, raw, 0o600); err != nil {
		return "", err
	}
	return authPath, nil
}

// DiscoverCodexBinary finds the official codex CLI binary on PATH or common install locations.
func DiscoverCodexBinary(explicitPath string) (string, error) {
	if strings.TrimSpace(explicitPath) != "" {
		if _, err := os.Stat(explicitPath); err != nil {
			return "", fmt.Errorf("specified codex binary not found: %w", err)
		}
		return explicitPath, nil
	}
	names := []string{"codex"}
	if runtime.GOOS == "windows" {
		names = []string{"codex.exe", "codex.cmd", "codex"}
	}
	for _, name := range names {
		if p, err := exec.LookPath(name); err == nil {
			return p, nil
		}
	}
	if runtime.GOOS == "windows" {
		// Search refreshed Windows Registry PATH dirs so long-running tray daemons
		// discover codex installed after login without requiring a reboot.
		for _, dir := range WindowsRegistryPathDirs() {
			for _, name := range []string{"codex.exe", "codex.cmd"} {
				candidate := filepath.Join(dir, name)
				if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
					return candidate, nil
				}
			}
		}
		var candidates []string
		if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
			candidates = append(candidates,
				filepath.Join(appData, "npm", "codex.cmd"),
				filepath.Join(appData, "npm", "codex.exe"),
			)
		}
		if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localApp != "" {
			candidates = append(candidates,
				filepath.Join(localApp, "Microsoft", "WinGet", "Links", "codex.exe"),
			)
		}
		if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			candidates = append(candidates,
				filepath.Join(home, ".local", "bin", "codex.exe"),
				filepath.Join(home, "scoop", "shims", "codex.exe"),
				filepath.Join(home, ".volta", "bin", "codex.exe"),
				filepath.Join(home, ".cargo", "bin", "codex.exe"),
			)
		}
		for _, candidate := range candidates {
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				return candidate, nil
			}
		}
	}
	if runtime.GOOS != "windows" {
		if p := discoverUnixCodex(); p != "" {
			return p, nil
		}
	}
	return "", errors.New("official codex CLI not found in PATH; install `@openai/codex` or pass --codex-bin")
}

// BuildExecCommand creates an *exec.Cmd handling Windows .cmd/.ps1 wrappers cleanly.
func BuildExecCommand(binPath string, args []string) *exec.Cmd {
	return buildExecCommandContext(context.Background(), binPath, args)
}

func buildExecCommandContext(ctx context.Context, binPath string, args []string) *exec.Cmd {
	lower := strings.ToLower(binPath)
	if runtime.GOOS == "windows" {
		if strings.HasSuffix(lower, ".cmd") || strings.HasSuffix(lower, ".bat") {
			cmdArgs := append([]string{"/C", binPath}, args...)
			return exec.CommandContext(ctx, "cmd.exe", cmdArgs...)
		}
		if strings.HasSuffix(lower, ".ps1") {
			psArgs := append([]string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-File", binPath}, args...)
			return exec.CommandContext(ctx, "powershell.exe", psArgs...)
		}
	}
	return exec.CommandContext(ctx, binPath, args...)
}

// Only the interactive client needs to opt out of the shared daemon when
// Relay supplies its per-launch route. Respect explicit daemon/remote choices.
func wantsEmbeddedCLI(args []string) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		name, _, inline := strings.Cut(arg, "=")
		switch name {
		case "--no-daemon", "--daemon", "--remote", "--help", "-h", "-V", "--version":
			return false
		case "-c", "--config", "--enable", "--disable", "--env", "-i", "--image", "-m", "--model", "--local-provider", "-p", "--profile", "-s", "--sandbox", "-C", "--cd", "--add-dir", "-a", "--ask-for-approval":
			if !inline {
				i++
			}
		case "exec", "e", "review", "login", "logout", "mcp", "plugin", "app-server", "remote-control", "app", "completion", "update", "doctor", "sandbox", "debug", "queue", "archive", "delete", "migrate-rollouts", "migrate-nfs-db", "unarchive", "exec-server", "features", "help":
			return false
		}
	}
	return true
}

func supportsNoDaemon(bin string) bool {
	// Do not execute arbitrary explicit launch wrappers an extra time.
	switch strings.ToLower(filepath.Base(bin)) {
	case "codex", "codex.exe", "codex.cmd", "codex.ps1":
	default:
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := buildExecCommandContext(ctx, bin, []string{"--help"})
	cmd.WaitDelay = 200 * time.Millisecond
	out, err := cmd.Output()
	if err != nil {
		return false
	}
	for _, flag := range strings.Fields(string(out)) {
		if flag == "--no-daemon" {
			return true
		}
	}
	return false
}

func detectCodexCLIVersion(binPath string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := buildExecCommandContext(ctx, binPath, []string{"--version"})
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	return extractSemverFromVersionOutput(string(out))
}

func extractSemverFromVersionOutput(raw string) string {
	for _, field := range strings.Fields(raw) {
		tok := strings.Trim(field, ",;()[]\"'")
		if idx := strings.IndexAny(tok, "-+"); idx > 0 {
			tok = tok[:idx]
		}
		if v := wire.NormalizeClientVersion(tok); v != "" {
			return v
		}
	}
	return ""
}

func userSpecifiedCodexModel(passthrough []string) bool {
	for i := 0; i < len(passthrough); i++ {
		arg := passthrough[i]
		if arg == "--" {
			break
		}
		if arg == "-m" || strings.HasPrefix(arg, "-m=") || arg == "--model" || strings.HasPrefix(arg, "--model=") {
			return true
		}
		if (arg == "-c" || arg == "--config") && i+1 < len(passthrough) {
			if overrideKey(strings.TrimSpace(passthrough[i+1])) == "model" {
				return true
			}
			i++
		} else if strings.HasPrefix(arg, "-c=") || strings.HasPrefix(arg, "--config=") {
			kv := strings.SplitN(arg, "=", 2)[1]
			if overrideKey(kv) == "model" {
				return true
			}
		}
	}
	return false
}

func modelHasMinClientVersion(model string, available []wire.ModelOption) bool {
	model = strings.TrimSpace(model)
	if model == "" {
		return false
	}
	for _, m := range available {
		if strings.TrimSpace(m.Slug) == model && wire.NormalizeClientVersion(m.MinimalClientVersion) != "" {
			return true
		}
	}
	return false
}

// resolveCompatibleCodexModel checks whether defaultModel requires a minimal_client_version
// newer than the local codex binary. If so, it selects the highest-priority compatible visible
// codex model from available (or returns "" so Codex picks its own catalog default).
func resolveCompatibleCodexModel(defaultModel, cliVersion string, available []wire.ModelOption) string {
	defaultModel = strings.TrimSpace(defaultModel)
	cliVer := wire.NormalizeClientVersion(cliVersion)
	if defaultModel == "" || cliVer == "" {
		return defaultModel
	}
	var reqMin string
	for _, m := range available {
		if strings.TrimSpace(m.Slug) == defaultModel {
			reqMin = wire.NormalizeClientVersion(m.MinimalClientVersion)
			break
		}
	}
	if reqMin == "" || wire.CompareSemver(cliVer, reqMin) >= 0 {
		return defaultModel
	}
	for _, m := range available {
		slug := strings.TrimSpace(m.Slug)
		if slug == "" || strings.EqualFold(strings.TrimSpace(m.Source), "web") {
			continue
		}
		vis := strings.ToLower(strings.TrimSpace(m.Visibility))
		if vis == "hide" || vis == "hidden" {
			continue
		}
		minVer := wire.NormalizeClientVersion(m.MinimalClientVersion)
		if minVer == "" || wire.CompareSemver(cliVer, minVer) >= 0 {
			return slug
		}
	}
	return ""
}

func tomlString(s string) string {
	escaped := strings.ReplaceAll(s, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}
