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

	"chatgpt-relay/internal/client/catrust"
	"chatgpt-relay/internal/client/config"
)

// DetectSubApps returns only display paths, never command lines or environment data.
func DetectSubApps(paths config.Paths, c config.SubAppConfig) map[string]string {
	out := map[string]string{"chatgpt": "", "codex": "", "cli": "", "web": ""}
	for target := range out {
		if target == "codex" && runtime.GOOS == "windows" {
			continue
		}
		_, out[target], _ = nativeTarget(paths, c, target, false)
	}
	if runtime.GOOS == "windows" {
		if c.CodexPath == "" && c.ChatGPTPath == "" && c.DesktopPath == "" {
			out["codex"] = out["chatgpt"] // Unified OpenAI ChatGPT / Codex desktop app.
		} else if c.DesktopPath != "" && c.CodexPath == "" {
			out["codex"] = out["chatgpt"]
		} else {
			_, out["codex"], _ = nativeTarget(paths, c, "codex", false)
		}
	}
	return out
}

// DetectAntigravityApp returns the display path of the configured or locally installed Antigravity app.
func DetectAntigravityApp(c config.SubAppConfig) string {
	if p := strings.TrimSpace(c.AntigravityPath); p != "" {
		if config.ValidateAppPath(p, "antigravity") == nil {
			return p
		}
		return ""
	}
	p, err := DiscoverAntigravityBinary("")
	if err != nil {
		return ""
	}
	if config.ValidateAppPath(p, "antigravity") != nil {
		return ""
	}
	return p
}

// DetectClaudeCLIApp returns the display path of the configured or locally installed Claude CLI binary.
func DetectClaudeCLIApp(c config.SubAppConfig) string {
	if p := strings.TrimSpace(c.ClaudeCLIPath); p != "" {
		if config.ValidateAppPath(p, "claude-cli") == nil {
			return p
		}
		return ""
	}
	p, err := DiscoverClaudeCLIBinary("")
	if err != nil {
		return ""
	}
	if config.ValidateAppPath(p, "claude-cli") != nil {
		return ""
	}
	return p
}

// DetectClaudeDesktopApp returns the display path of the configured or locally installed Claude Desktop app.
func DetectClaudeDesktopApp(c config.SubAppConfig) string {
	if p := strings.TrimSpace(c.ClaudeDesktopPath); p != "" {
		if config.ValidateAppPath(p, "claude-desktop") == nil {
			return p
		}
		return ""
	}
	p, err := DiscoverClaudeDesktopBinary("")
	if err != nil {
		return ""
	}
	if config.ValidateAppPath(p, "claude-desktop") != nil {
		return ""
	}
	return p
}

// LaunchSubApp only accepts a stored target identifier. No ad-hoc path,
// argument, proxy, identity or certificate is supplied by a launch request.
func LaunchSubApp(paths config.Paths, c config.SubAppConfig, target string) error {
	cmd, _, err := nativeTarget(paths, c, target, true)
	if err != nil {
		return err
	}
	cmd.Env = nativeEnvironment(os.Environ())
	if target == "cli" {
		return startSubAppTerminal(cmd)
	}
	return startSubAppProcess(cmd)
}

// ManagedSubAppOptions configures launching any built-in or custom sub-app
// through the active ChatGPT Relay local daemon (managed auth, proxy/transparent
// routing, and CA trust bundles).
type ManagedSubAppOptions struct {
	Paths            config.Paths
	Binding          *config.Binding
	Config           config.SubAppConfig
	Bundles          catrust.BundlePaths
	Target           string
	ClientBin        string // Path to relay-client executable for managed CLI terminal launch
	WorkDir          string // Optional per-launch working directory override for target=="cli"
	EnsureNetHelper  func(context.Context) error
	CodexHome        string // Optional override for deterministic testing
	RestartUnmanaged bool   // Terminate unmanaged Desktop single-instance lock conflicts before launch
}

// BuildManagedCodexCLIArgs builds the managed `relay-client codex ...` argument vector
// honoring the user's saved SubAppConfig preferences.
func BuildManagedCodexCLIArgs(c config.SubAppConfig) []string {
	return BuildManagedCodexCLIArgsWithWorkDir(c, c.CLIWorkDir)
}

// BuildManagedCodexCLIArgsWithWorkDir builds the managed `relay-client codex ...` argument
// vector with an optional explicit working directory (--dir).
func BuildManagedCodexCLIArgsWithWorkDir(c config.SubAppConfig, workDir string) []string {
	provider := strings.TrimSpace(c.Provider)
	if provider != ProviderCustom {
		provider = ProviderOpenAI
	}
	args := []string{"codex", "--provider", provider}
	if !c.UseCLIProxy() {
		args = append(args, "--no-proxy")
	}
	if c.AllowRemote {
		args = append(args, "--allow-remote")
	}
	if p := strings.TrimSpace(c.CLIPath); p != "" {
		args = append(args, "--codex-bin", p)
	}
	if dir := strings.TrimSpace(workDir); dir != "" {
		args = append(args, "--dir", dir)
	}
	if m := strings.TrimSpace(c.Model); m != "" {
		args = append(args, "--", "--model", m)
	}
	return args
}

// BuildManagedClaudeCLIArgs builds the managed `relay-client claude ...` argument vector
// honoring the user's saved Claude CLI preferences.
func BuildManagedClaudeCLIArgs(c config.SubAppConfig) []string {
	return BuildManagedClaudeCLIArgsWithWorkDir(c, c.ClaudeCLIWorkDir)
}

// BuildManagedClaudeCLIArgsWithWorkDir builds the managed `relay-client claude ...` argument
// vector with an optional explicit working directory (--dir).
func BuildManagedClaudeCLIArgsWithWorkDir(c config.SubAppConfig, workDir string) []string {
	args := []string{"claude"}
	if p := strings.TrimSpace(c.ClaudeCLIPath); p != "" {
		args = append(args, "--claude-bin", p)
	}
	if dir := strings.TrimSpace(workDir); dir != "" {
		args = append(args, "--dir", dir)
	}
	if m := strings.TrimSpace(c.ClaudeModel); m != "" {
		args = append(args, "--", "--model", m)
	}
	return args
}

// LaunchManagedSubApp prepares and launches a built-in or custom sub-app routed
// through the local ChatGPT Relay daemon according to the saved SubAppConfig.
func LaunchManagedSubApp(ctx context.Context, opts ManagedSubAppOptions) error {
	if opts.Binding == nil {
		return errors.New("请先完成设备接入")
	}
	if opts.Target == "skydive" {
		return LaunchWindowsSkydive(ctx, opts)
	}
	if opts.Target == "fingerprint-browser" {
		bCopy := *opts.Binding
		bCopy.FillDefaults()
		if opts.Config.BrowserPath != "" {
			if err := config.ValidateAppPath(opts.Config.BrowserPath, "web"); err != nil {
				return err
			}
		}
		_, err := LaunchFingerprintBrowser(ctx, FingerprintBrowserLaunchOptions{
			Engine:            opts.Config.FingerprintEngine,
			StartURL:          opts.Config.FingerprintURL,
			Timezone:          opts.Config.FingerprintTimezone,
			ExplicitBrowser:   opts.Config.BrowserPath,
			AdsPowerAPIURL:    opts.Config.AdsPowerAPIURL,
			AdsPowerProfileID: opts.Config.AdsPowerProfileID,
			Bundles:           opts.Bundles,
			Paths:             opts.Paths,
			Binding:           &bCopy,
			// Prefer detached _fp-cdp-guard whenever ClientBin is known so both short-lived
			// `relay-client launch --target fingerprint-browser` invocations AND daemon restarts
			// preserve active CDP fingerprint shielding.
			InProcessCDPGuard: strings.TrimSpace(opts.ClientBin) == "",
			ClientBin:         opts.ClientBin,
		})
		return err
	}
	if (opts.Target == "desktop" || opts.Target == "chatgpt" || opts.Target == "codex") && opts.Config.Mode != "native" {
		if err := CheckAndResolveDesktopConflict(opts.RestartUnmanaged); err != nil {
			return err
		}
	}
	cmd, authSess, isTerminal, err := prepareManagedSubAppCommandWithAuth(ctx, opts)
	if err != nil {
		return err
	}
	var startErr error
	if isTerminal {
		startErr = startSubAppTerminal(cmd)
	} else {
		backupDir := ""
		if opts.Paths.Home != "" {
			backupDir = opts.Paths.CodexAuthBackupDir()
		}
		startErr = startSubAppProcessWithAuth(cmd, authSess, backupDir)
	}
	if startErr != nil && authSess != nil {
		_, _ = authSess.Release()
	}
	return startErr
}

func prepareManagedSubAppCommand(ctx context.Context, opts ManagedSubAppOptions) (*exec.Cmd, bool, error) {
	cmd, _, isTerminal, err := prepareManagedSubAppCommandWithAuth(ctx, opts)
	return cmd, isTerminal, err
}

func prepareManagedSubAppCommandWithAuth(ctx context.Context, opts ManagedSubAppOptions) (*exec.Cmd, *ManagedAuthSession, bool, error) {
	c := opts.Config
	b := opts.Binding
	if b == nil {
		return nil, nil, false, errors.New("请先完成设备接入")
	}
	bCopy := *b
	bCopy.FillDefaults()
	proxyURL := "http://" + bCopy.DaemonProxyAddr

	switch opts.Target {
	case "desktop", "chatgpt", "codex":
		if c.Mode == "native" {
			// Immediately reclaim any dead Relay auth lease before launching native Desktop
			// so switching back to native mode never boots with stale acc_rly_* credentials.
			if opts.Paths.Home != "" {
				_, _, _ = ReconcileStaleAuthLeases(opts.Paths.CodexAuthBackupDir(), 0)
			}
			cmd, _, err := nativeTarget(opts.Paths, c, opts.Target, true)
			if err != nil {
				return nil, nil, false, err
			}
			cmd.Env = nativeEnvironment(os.Environ())
			return cmd, nil, false, nil
		}
		explicit := c.EffectiveDesktopPath()
		if opts.Target == "codex" && strings.TrimSpace(c.DesktopPath) == "" && strings.TrimSpace(c.CodexPath) != "" {
			explicit = strings.TrimSpace(c.CodexPath)
		}
		if explicit != "" {
			if err := config.ValidateAppPath(explicit, "desktop"); err != nil {
				return nil, nil, false, err
			}
		}
		hasDirectAlias := runtime.GOOS == "windows" && discoverWindowsDesktopAliasFn() != ""
		transparent := c.Mode == "transparent" ||
			(c.Mode == "auto" && runtime.GOOS == "windows" && strings.TrimSpace(explicit) == "" && !hasDirectAlias)
		if transparent && opts.EnsureNetHelper != nil {
			if err := opts.EnsureNetHelper(ctx); err != nil {
				return nil, nil, false, fmt.Errorf("透明捕获未就绪（请先安装并启动 relay-net-helper 服务，或在子应用设置切换为代理模式）：%w", err)
			}
		}
		launchTarget := DesktopTarget(opts.Target)
		if launchTarget == "" {
			launchTarget = TargetDesktop
		}
		launch, err := PrepareDesktopLaunch(DesktopLaunchOptions{
			Target:               launchTarget,
			ExplicitAppPath:      explicit,
			ProxyURL:             proxyURL,
			TransparentMode:      transparent,
			Bundles:              opts.Bundles,
			Paths:                opts.Paths,
			Binding:              &bCopy,
			UnlockWindowsSkydive: c.ShouldUnlockWindowsSkydive(),
			CodexHome:            opts.CodexHome,
		})
		if err != nil {
			return nil, nil, false, err
		}
		return launch.Cmd, launch.AuthSession, false, nil

	case "antigravity":
		if c.AntigravityPath != "" {
			if err := config.ValidateAppPath(c.AntigravityPath, "antigravity"); err != nil {
				return nil, nil, false, err
			}
		}
		launch, err := PrepareAntigravityLaunch(AntigravityLaunchOptions{
			ExplicitAppPath: c.AntigravityPath,
			ProxyURL:        proxyURL,
			Bundles:         opts.Bundles,
			Paths:           opts.Paths,
			Binding:         &bCopy,
		})
		if err != nil {
			return nil, nil, false, err
		}
		return launch.Cmd, nil, false, nil

	case "claude-desktop":
		if c.ClaudeDesktopPath != "" {
			if err := config.ValidateAppPath(c.ClaudeDesktopPath, "claude-desktop"); err != nil {
				return nil, nil, false, err
			}
		}
		launch, err := PrepareClaudeDesktopLaunch(ClaudeDesktopLaunchOptions{
			ExplicitAppPath: c.ClaudeDesktopPath,
			Bundles:         opts.Bundles,
			Paths:           opts.Paths,
			Binding:         &bCopy,
		})
		if err != nil {
			return nil, nil, false, err
		}
		return launch.Cmd, nil, false, nil

	case "claude-cli":
		explicitWorkDir := strings.TrimSpace(opts.WorkDir)
		prefs := config.SubAppConfig{ClaudeModel: c.ClaudeModel, ClaudeCLIPath: c.ClaudeCLIPath}
		if explicitWorkDir == "" {
			prefs.ClaudeCLIWorkDir = c.ClaudeCLIWorkDir
		}
		if err := prefs.Validate(); err != nil {
			return nil, nil, false, err
		}
		if explicitWorkDir != "" {
			if err := config.ValidateWorkDir(explicitWorkDir); err != nil {
				return nil, nil, false, err
			}
		} else if savedDir := strings.TrimSpace(c.ClaudeCLIWorkDir); savedDir != "" {
			explicitWorkDir = savedDir
		}
		cmdDir := explicitWorkDir
		if cmdDir == "" {
			if home, herr := os.UserHomeDir(); herr == nil && strings.TrimSpace(home) != "" {
				if info, serr := os.Stat(home); serr == nil && info.IsDir() {
					cmdDir = home
				}
			}
		}
		clientBin := strings.TrimSpace(opts.ClientBin)
		if clientBin != "" {
			cmd := exec.Command(clientBin, BuildManagedClaudeCLIArgsWithWorkDir(c, explicitWorkDir)...)
			cmd.Dir = cmdDir
			env := nativeEnvironment(os.Environ())
			if opts.Paths.Home != "" {
				env = append(env, "CHATGPT_RELAY_HOME="+opts.Paths.Home)
			}
			cmd.Env = env
			return cmd, nil, true, nil
		}
		launch, err := PrepareClaudeCLILaunch(ClaudeCLILaunchOptions{
			ExplicitBin:   c.ClaudeCLIPath,
			Paths:         opts.Paths,
			Binding:       &bCopy,
			Bundles:       opts.Bundles,
			WorkDir:       cmdDir,
			ModelOverride: c.ClaudeModel,
		})
		if err != nil {
			return nil, nil, false, err
		}
		return launch.Cmd, nil, true, nil

	case "web":
		if c.BrowserPath != "" {
			if err := config.ValidateAppPath(c.BrowserPath, "web"); err != nil {
				return nil, nil, false, err
			}
		}
		launch, err := PrepareDesktopLaunch(DesktopLaunchOptions{
			Target:          TargetWebApp,
			ExplicitAppPath: c.BrowserPath,
			ProxyURL:        proxyURL,
			TransparentMode: false,
			Bundles:         opts.Bundles,
			Paths:           opts.Paths,
			Binding:         &bCopy,
		})
		if err != nil {
			return nil, nil, false, err
		}
		return launch.Cmd, launch.AuthSession, false, nil

	case "cli":
		explicitWorkDir := strings.TrimSpace(opts.WorkDir)
		prefs := config.SubAppConfig{Model: c.Model, Provider: c.Provider, Mode: c.Mode, CLIPath: c.CLIPath}
		if explicitWorkDir == "" {
			prefs.CLIWorkDir = c.CLIWorkDir
		}
		if err := prefs.Validate(); err != nil {
			return nil, nil, false, err
		}
		if explicitWorkDir != "" {
			if err := config.ValidateWorkDir(explicitWorkDir); err != nil {
				return nil, nil, false, err
			}
		} else if savedDir := strings.TrimSpace(c.CLIWorkDir); savedDir != "" {
			explicitWorkDir = savedDir
		}
		// Never drop GUI/Tray terminal launches into System32 or the relay-client unzip dir;
		// fall back to the user's home directory when no explicit/saved directory is set.
		cmdDir := explicitWorkDir
		if cmdDir == "" {
			if home, herr := os.UserHomeDir(); herr == nil && strings.TrimSpace(home) != "" {
				if info, serr := os.Stat(home); serr == nil && info.IsDir() {
					cmdDir = home
				}
			}
		}
		clientBin := strings.TrimSpace(opts.ClientBin)
		if clientBin != "" {
			cmd := exec.Command(clientBin, BuildManagedCodexCLIArgsWithWorkDir(c, explicitWorkDir)...)
			cmd.Dir = cmdDir
			env := nativeEnvironment(os.Environ())
			if opts.Paths.Home != "" {
				env = append(env, "CHATGPT_RELAY_HOME="+opts.Paths.Home)
			}
			cmd.Env = env
			return cmd, nil, true, nil
		}
		// Fallback when invoked without a sibling relay-client path (e.g. unit tests).
		passthrough := []string{}
		if m := strings.TrimSpace(c.Model); m != "" {
			passthrough = append(passthrough, "--model", m)
		}
		launch, err := PrepareCodexCLILaunch(CodexLaunchOptions{
			ProviderMode:    c.Provider,
			ExplicitBin:     c.CLIPath,
			Paths:           opts.Paths,
			Binding:         &bCopy,
			Bundles:         opts.Bundles,
			CodexHome:       opts.CodexHome,
			WorkDir:         cmdDir,
			DisableProxy:    !c.UseCLIProxy(),
			AllowRemote:     c.AllowRemote,
			PassthroughArgs: passthrough,
		})
		if err != nil {
			return nil, nil, false, err
		}
		return launch.Cmd, launch.AuthSession, true, nil

	default:
		if !strings.HasPrefix(opts.Target, "custom-") {
			return nil, nil, false, errors.New("未知的应用标识")
		}
		var customApp *config.CustomSubApp
		for i := range c.Custom {
			if c.Custom[i].ID == opts.Target {
				customApp = &c.Custom[i]
				break
			}
		}
		if customApp == nil {
			return nil, nil, false, errors.New("未知的应用标识")
		}
		cmd, _, err := nativeTarget(opts.Paths, c, opts.Target, true)
		if err != nil {
			return nil, nil, false, err
		}
		baseEnv := nativeEnvironment(os.Environ())
		if customApp.ShouldInjectProxy() {
			cmd.Env = buildDesktopEnv(baseEnv, DesktopLaunchOptions{
				ProxyURL:        proxyURL,
				TransparentMode: false,
				Bundles:         opts.Bundles,
			})
		} else {
			cmd.Env = baseEnv
		}
		return cmd, nil, false, nil
	}
}

func startSubAppProcess(cmd *exec.Cmd) error {
	return startSubAppProcessWithAuth(cmd, nil, "")
}

func startSubAppProcessWithAuth(cmd *exec.Cmd, authSess *ManagedAuthSession, backupDir string) error {
	if err := cmd.Start(); err != nil {
		return errors.New("应用启动失败，请检查程序路径与运行权限")
	}
	RecordDesktopLaunchProcess(cmd, authSess)
	go func() {
		_ = cmd.Wait()
		if authSess != nil && strings.TrimSpace(backupDir) != "" {
			_, _, _ = ReconcileStaleAuthLeases(backupDir, defaultDesktopLeaseGrace)
		}
	}()
	return nil
}

func privateEnvKey(key string) bool {
	return key == "token" || key == "password" || key == "sk" || key == "api_key" ||
		strings.HasSuffix(key, "_dsn") || strings.HasSuffix(key, "_signing_key") || strings.HasSuffix(key, "_master_key") ||
		strings.HasSuffix(key, "_token") || strings.HasSuffix(key, "_secret") ||
		strings.HasSuffix(key, "_password") || strings.HasSuffix(key, "_api_key") ||
		strings.HasSuffix(key, "_access_key") || strings.HasSuffix(key, "_private_key")
}

func nativeEnvironment(base []string) []string {
	env := make([]string, 0, len(base))
	for _, pair := range base {
		key, _, _ := strings.Cut(pair, "=")
		key = strings.ToLower(key)
		_, blocked := blockedEnvExact[key]
		if (blocked && key != "codex_home") || privateEnvKey(key) || strings.HasPrefix(key, "relay_") || strings.HasPrefix(key, "chatgpt_relay_") {
			continue
		}
		env = append(env, pair)
	}
	return env
}

func nativeTarget(paths config.Paths, c config.SubAppConfig, target string, launch bool) (*exec.Cmd, string, error) {
	var path, dir string
	var args []string
	switch target {
	case "desktop", "chatgpt", "codex":
		path = c.EffectiveDesktopPath()
		if target == "codex" && strings.TrimSpace(c.DesktopPath) == "" && strings.TrimSpace(c.CodexPath) != "" {
			path = strings.TrimSpace(c.CodexPath)
		}
		if path == "" {
			cmd, desc, _, err := discoverNativeDesktopApp(DesktopLaunchOptions{Target: DesktopTarget(target)}, launch)
			if err != nil {
				return nil, "", errors.New("未找到桌面应用，请选择本地程序")
			}
			return cmd, desc, nil
		}
	case "cli":
		prefs := config.SubAppConfig{Model: c.Model, Provider: c.Provider, CLIWorkDir: c.CLIWorkDir}
		if err := prefs.Validate(); err != nil {
			return nil, "", err
		}
		path = c.CLIPath
		if path == "" {
			path = discoverNativeCLI()
		}
		dir = strings.TrimSpace(c.CLIWorkDir)
		// The provider must already exist in the user's native configuration.
		// AllowRemote is a preference, not permission to supply an endpoint.
		if c.Provider != "" {
			args = append(args, "-c", "model_provider="+c.Provider)
		}
		if c.Model != "" {
			args = append(args, "--model", c.Model)
		}
	case "antigravity":
		path = c.AntigravityPath
		if path == "" {
			path, _ = DiscoverAntigravityBinary("")
		}
		args = []string{"--user-data-dir=" + filepath.Join(paths.AntigravityProfileDir(), "user-data")}
	case "claude-desktop":
		path = c.ClaudeDesktopPath
		if path == "" {
			path, _ = DiscoverClaudeDesktopBinary("")
		}
		args = []string{"--user-data-dir=" + filepath.Join(paths.ClaudeDesktopProfileDir(), "user-data")}
	case "claude-cli":
		prefs := config.SubAppConfig{ClaudeModel: c.ClaudeModel, ClaudeCLIWorkDir: c.ClaudeCLIWorkDir}
		if err := prefs.Validate(); err != nil {
			return nil, "", err
		}
		path = c.ClaudeCLIPath
		if path == "" {
			path, _ = DiscoverClaudeCLIBinary("")
		}
		dir = strings.TrimSpace(c.ClaudeCLIWorkDir)
		if c.ClaudeModel != "" {
			args = append(args, "--model", c.ClaudeModel)
		}
	case "web":
		path = c.BrowserPath
		if path == "" {
			path, _ = DiscoverChromiumBrowser("")
			if runtime.GOOS == "linux" && config.ValidateAppPath(path, "web") != nil {
				for _, candidate := range []string{"/opt/google/chrome/chrome", "/usr/lib/chromium/chromium", "/opt/microsoft/msedge/msedge"} {
					if config.ValidateAppPath(candidate, "web") == nil {
						path = candidate
						break
					}
				}
			}
		}
		args = []string{"--user-data-dir=" + paths.BrowserProfileDir(), "--app=https://chatgpt.com", "--no-first-run", "--no-default-browser-check"}
	default:
		if strings.HasPrefix(target, "custom-") {
			for _, app := range c.Custom {
				if app.ID != target {
					continue
				}
				if err := app.Validate(); err != nil {
					return nil, "", err
				}
				path, dir, args = app.Path, app.WorkDir, app.Args
				break
			}
		}
		if path == "" {
			return nil, "", errors.New("未知的应用标识")
		}
		target = "custom"
	}
	if path == "" {
		return nil, "", errors.New("没有找到对应的原生应用")
	}
	if target != "custom" {
		if err := config.ValidateAppPath(path, target); err != nil {
			return nil, "", err
		}
	}
	if launch && target == "web" {
		if err := os.MkdirAll(paths.BrowserProfileDir(), 0700); err != nil {
			return nil, "", errors.New("无法创建独立浏览器目录")
		}
	}
	if launch && target == "antigravity" {
		if err := os.MkdirAll(filepath.Join(paths.AntigravityProfileDir(), "user-data"), 0700); err != nil {
			return nil, "", errors.New("无法创建独立 Antigravity 配置目录")
		}
	}
	if launch && target == "claude-desktop" {
		if err := os.MkdirAll(filepath.Join(paths.ClaudeDesktopProfileDir(), "user-data"), 0700); err != nil {
			return nil, "", errors.New("无法创建独立 Claude Desktop 配置目录")
		}
	}
	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" && strings.HasSuffix(strings.ToLower(path), ".app") {
		cmd = exec.Command("/usr/bin/open", append([]string{"-a", path, "--args"}, args...)...)
	} else {
		cmd = exec.Command(path, args...)
	}
	cmd.Dir = dir
	return cmd, path, nil
}

// GUI-launched daemons often have a minimal PATH. Validate the resolved
// native binary so a symlink to a shell wrapper never becomes a UI target.
func discoverUnixCodex() string {
	var candidates []string
	if p, err := exec.LookPath("codex"); err == nil && filepath.IsAbs(p) {
		candidates = append(candidates, p)
	}
	if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
		for _, dir := range []string{".local/bin", ".codex/packages/standalone/current/bin", ".npm-global/bin", ".nvm/current/bin", ".volta/bin", ".bun/bin", ".cargo/bin"} {
			candidates = append(candidates, filepath.Join(home, dir, "codex"))
		}
	}
	candidates = append(candidates, "/opt/homebrew/bin/codex", "/usr/local/bin/codex")
	for _, p := range candidates {
		real, err := filepath.EvalSymlinks(p)
		if err == nil && config.ValidateAppPath(real, "cli") == nil {
			return real
		}
	}
	return ""
}

func discoverNativeCLI() string {
	if runtime.GOOS != "windows" {
		return discoverUnixCodex()
	}
	if path, err := DiscoverCodexBinary(""); err == nil && config.ValidateAppPath(path, "cli") == nil {
		return path
	}
	// The npm command on Windows is usually a script. Resolve its associated
	// native package without evaluating the shim or passing it to a shell.
	if runtime.GOOS == "windows" {
		root := filepath.Join(os.Getenv("APPDATA"), "npm", "node_modules", "@openai", "codex", "node_modules", "@openai")
		for _, bin := range []string{"bin", "codex"} {
			path := filepath.Join(root, "codex-win32-x64", "vendor", "x86_64-pc-windows-msvc", bin, "codex.exe")
			if config.ValidateAppPath(path, "cli") == nil {
				return path
			}
		}
	}
	return ""
}
