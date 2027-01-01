package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"chatgpt-relay/internal/client/autostart"
	"chatgpt-relay/internal/client/catrust"
	"chatgpt-relay/internal/client/cliinstall"
	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/client/doctor"
	"chatgpt-relay/internal/client/launcher"
	"chatgpt-relay/internal/client/localnet"
	"chatgpt-relay/internal/client/urihandler"
	"chatgpt-relay/internal/nethelper"
	"chatgpt-relay/internal/protocol/wire"
)

func resolveProfile(paths config.Paths, explicit string, server, fp *string) error {
	if *server != "" && explicit == "" {
		if _, err := config.BootstrapHost(*server); err != nil {
			return err
		}
		if *fp != "" {
			p, err := config.NewBootstrapProfile(*server, *fp)
			if err != nil {
				return err
			}
			if p.PreferRelayOrigin() {
				*server = p.ServerURL
			}
			return nil
		}
		return nil
	}
	p, _, err := config.DiscoverBootstrapProfile(paths, explicit)
	if errors.Is(err, os.ErrNotExist) && explicit == "" {
		return nil
	}
	if err != nil {
		return err
	}
	if *server != "" {
		if candidate, cerr := config.NewBootstrapProfile(*server, p.OrgCAFingerprint); cerr == nil && candidate.PreferRelayOrigin() {
			*server = candidate.ServerURL
		}
	}
	if (*server != "" && *server != p.ServerURL) || (*fp != "" && !strings.EqualFold(*fp, p.OrgCAFingerprint)) {
		return errors.New("specified server or fingerprint conflicts with bootstrap profile")
	}
	*server, *fp = p.ServerURL, p.OrgCAFingerprint
	return nil
}

func cmdSetup(paths config.Paths, args []string) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	file := fs.String("bootstrap", "", "Bootstrap file")
	server := fs.String("server", "", "Gateway HTTPS origin")
	fp := fs.String("ca-fingerprint", "", "Organization SHA-256 fingerprint")
	token := fs.String("token", "", "One-time device registration code")
	proxy := fs.String("upstream-proxy", "", "Corporate proxy")
	noBrowser := fs.Bool("no-browser", false, "Print the approval and local panel links instead of opening a browser")
	noUI := fs.Bool("no-ui", false, "Do not open the local control panel")
	noURI := fs.Bool("no-uri-handler", false, "Skip protocol registration")
	noCLIPath := fs.Bool("no-cli-path", false, "Skip installing global rcodex command into ~/.chatgpt-relay/bin and PATH")
	noAutostart := fs.Bool("no-autostart", false, "Skip enabling Windows login autostart for relay-tray")
	noTray := fs.Bool("no-tray", false, "Skip launching sibling relay-tray on Windows after setup")
	noElevate := fs.Bool("no-elevate", false, "Use only per-user configuration")
	relogin := fs.Bool("relogin", false, "Authenticate this device again")
	mtls := fs.Bool("mtls", true, "Request a device certificate")
	timeout := fs.Duration("timeout", 10*time.Minute, "Maximum approval wait")
	tofu := fs.Bool("insecure-tofu", false, "Unsupported for guided setup; use a verified fingerprint")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *tofu || *timeout <= 0 {
		return errors.New("setup requires a trusted gateway, a positive timeout and named options")
	}
	*server = strings.TrimRight(strings.TrimSpace(*server), "/")
	*fp = strings.TrimSpace(*fp)
	if err := resolveProfile(paths, *file, server, fp); err != nil {
		return err
	}
	b, err := paths.LoadBinding()
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if b != nil {
		if *server == "" {
			*server = b.ServerURL
		}
		if *fp == "" && b.MatchesGateway(*server, b.OrgCAFingerprint) {
			*fp = b.OrgCAFingerprint
		}
		if !*relogin && !b.MatchesGateway(*server, *fp) {
			return errors.New("gateway changed; verify the profile before explicitly using --relogin")
		}
	}
	if *server == "" {
		*server = strings.TrimRight(os.Getenv("RELAY_SERVER_URL"), "/")
	}
	if *server == "" && *token == "" && *fp == "" && !*noUI {
		opts := []string{"--tab", "setup"}
		if *noBrowser {
			opts = append(opts, "--no-browser")
		}
		return cmdUI(paths, opts)
	}
	if _, err := config.BootstrapHost(*server); err != nil {
		return err
	}
	if *fp != "" {
		if _, err := config.NewBootstrapProfile(*server, *fp); err != nil {
			return err
		}
	}
	if _, err := localnet.ParseProxyURL(*proxy); err != nil {
		return errors.New("invalid corporate proxy")
	}
	if b == nil || *relogin {
		common := []string{"--server", *server, "--ca-fingerprint", *fp, "--mtls=" + strconv.FormatBool(*mtls), "--upstream-proxy", *proxy}
		if *token != "" {
			err = cmdEnroll(paths, append(common, "--token", *token))
		} else {
			err = cmdLogin(paths, append(common, "--no-browser="+strconv.FormatBool(*noBrowser), "--timeout", timeout.String()))
		}
		if err != nil {
			return err
		}
		b, err = paths.LoadBinding()
		if err != nil {
			return err
		}
	} else {
		if _, err := paths.LoadSigningKey(b.SigningKeyID, b.DevicePublicKey); err != nil {
			return errors.New("device identity unavailable; verify the existing enrollment")
		}
		if *proxy != "" && b.UpstreamProxy != *proxy {
			b.UpstreamProxy = *proxy
			if err := paths.SaveBinding(b); err != nil {
				return err
			}
			if validUIAddr(b.DaemonAPIAddr) && daemonHealthy(b.DaemonAPIAddr) {
				if err := reloadRunningDaemon(paths, b.DaemonAPIAddr); err != nil {
					return err
				}
			}
		}
	}
	p, err := config.NewBootstrapProfile(b.ServerURL, b.OrgCAFingerprint)
	if err != nil {
		return err
	}
	if err := config.SaveBootstrapProfile(paths, p); err != nil {
		return err
	}
	testIsolated := os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1"
	if _, berr := ensureCABundles(paths); berr != nil {
		return fmt.Errorf("prepare CA bundles: %w", berr)
	}
	if !testIsolated {
		if *noElevate || runtime.GOOS != "windows" {
			if !areUserScopeCAsTrusted(paths) {
				if cerr := cmdCert(paths, []string{"install"}); cerr != nil {
					fmt.Fprintf(os.Stderr, "warning: user CA install skipped/failed (%v); run `relay-client cert install` manually if needed.\n", cerr)
				}
			}
		} else {
			if err := runWindowsElevatedSetup(paths); err != nil {
				fmt.Fprintf(os.Stderr, "note: elevated machine setup skipped (%v); falling back to user-level CA install.\n", err)
				if !areUserScopeCAsTrusted(paths) {
					if cerr := cmdCert(paths, []string{"install"}); cerr != nil {
						fmt.Fprintf(os.Stderr, "warning: user CA install failed: %v\n", cerr)
					}
				}
			}
		}
	}
	if runtime.GOOS == "windows" {
		if *noURI {
			if err := urihandler.DisableAutoRegistration(paths); err != nil {
				return err
			}
		} else if err := cmdProtocol(paths, []string{"install"}); err != nil {
			fmt.Fprintln(os.Stderr, "协议注册未完成，可通过 relay-client ui 打开控制中心。")
		}
	}
	if !testIsolated && !*noCLIPath {
		if exe, eerr := os.Executable(); eerr == nil {
			exe = config.StripOldBackupSuffix(exe)
			if st, cerr := cliinstall.Install(paths, exe, cliinstall.InstallOptions{}); cerr != nil {
				fmt.Fprintf(os.Stderr, "note: global `rcodex` CLI install skipped (%v); run `relay-client cli install` manually if desired.\n", cerr)
			} else {
				fmt.Printf("已安装全局快捷命令 `%s` / `rclaude` (%s)，可在任意项目目录运行 `rcodex` 或 `rclaude`。\n", st.Name, st.BinPath)
			}
		}
	}
	if runtime.GOOS == "windows" && !testIsolated && !*noAutostart {
		if exe, eerr := os.Executable(); eerr == nil {
			exe = config.StripOldBackupSuffix(exe)
			if aerr := autostart.Set(exe, true); aerr == nil {
				fmt.Println("已开启当前用户 Windows 登录自动启动托盘。")
			} else if !errors.Is(aerr, autostart.ErrTrayBinaryMissing) && !errors.Is(aerr, autostart.ErrUnsupported) {
				fmt.Fprintf(os.Stderr, "note: login autostart skipped (%v); you can toggle it in Local UI.\n", aerr)
			}
		}
	}
	if !validUIAddr(b.DaemonAPIAddr) {
		return errors.New("invalid local service address")
	}
	if err := ensureDaemonRunning(paths, b); err != nil {
		return err
	}
	if runtime.GOOS == "windows" && !testIsolated && !*noTray && !*noUI {
		if exe, eerr := os.Executable(); eerr == nil {
			_, _ = launchSiblingTray(paths, config.StripOldBackupSuffix(exe), "-silent-if-running")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	report, err := doctor.Run(ctx, doctor.Options{Paths: paths, Fix: !testIsolated, SkipHostChecks: testIsolated, Timeout: 3 * time.Second})
	if err != nil {
		return errors.New("配置已保存，诊断暂时不可用")
	}
	fmt.Printf("Doctor: %d 通过，%d 提示，%d 待处理，%d 跳过\n", report.Summary.Pass, report.Summary.Warn, report.Summary.Fail, report.Summary.Skip)
	fmt.Printf("控制中心 http://%s/ui\n", b.DaemonAPIAddr)
	if *noUI {
		return nil
	}
	return cmdUI(paths, []string{"--no-browser=" + strconv.FormatBool(*noBrowser)})
}

var localControlClient = &http.Client{
	Timeout:       4 * time.Second,
	Transport:     &http.Transport{DisableKeepAlives: true},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func validUIAddr(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	n, e := strconv.ParseUint(port, 10, 16)
	return err == nil && e == nil && n > 0 && strconv.FormatUint(n, 10) == port && (host == "127.0.0.1" || host == "::1" || host == "localhost")
}

func cmdUI(paths config.Paths, args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	addr := fs.String("api", "", "Loopback control address")
	tab := fs.String("tab", "", "Panel tab")
	noBrowser := fs.Bool("no-browser", false, "Print a one-time link")
	ensureOnly := fs.Bool("ensure-only", false, "Start local service only")
	server := fs.String("server", "", "Pre-fill the setup form")
	fp := fs.String("ca-fingerprint", "", "Pre-fill the fingerprint")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("ui accepts named options only")
	}
	switch *tab {
	case "", "overview", "setup", "subapps", "mcp", "network", "doctor", "maintenance":
	default:
		return errors.New("invalid panel tab")
	}
	var p *config.BootstrapProfile
	if *server != "" || *fp != "" {
		profile, err := config.NewBootstrapProfile(*server, *fp)
		if err != nil {
			return err
		}
		profile.PreferRelayOrigin()
		p = &profile
		*tab = "setup"
	}
	b, err := paths.LoadBinding()
	if os.IsNotExist(err) {
		b = &config.Binding{}
		b.FillDefaults()
	} else if err != nil {
		return err
	}
	if *addr != "" {
		b.DaemonAPIAddr = *addr
	}
	if !validUIAddr(b.DaemonAPIAddr) {
		return errors.New("invalid local service address")
	}
	if err := ensureDaemonRunning(paths, b); err != nil {
		return err
	}
	if *ensureOnly {
		return nil
	}
	link, err := localUILink(paths, b.DaemonAPIAddr, *tab, p)
	if err != nil {
		return err
	}
	if *noBrowser {
		fmt.Println(link)
		return nil
	}
	if err := openSystemBrowser(link); err != nil {
		return errors.New("无法打开浏览器，请运行 relay-client ui --no-browser")
	}
	return nil
}

func localUILink(paths config.Paths, addr, tab string, p *config.BootstrapProfile) (string, error) {
	if !validUIAddr(addr) {
		return "", errors.New("invalid local service address")
	}
	raw, err := os.ReadFile(paths.ControlTokenPath())
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return "", errors.New("本地服务控制凭据不可用")
	}
	origin := "http://" + addr
	body, err := json.Marshal(struct {
		Profile *config.BootstrapProfile `json:"profile,omitempty"`
	}{p})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequest("POST", origin+"/__relay/ui/mint-token", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set(wire.HeaderLocalControl, strings.TrimSpace(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	res, err := localControlClient.Do(req)
	if err != nil {
		return "", errors.New("无法连接本地控制中心")
	}
	defer res.Body.Close()
	var ticket struct {
		Token string `json:"token"`
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&ticket) != nil {
		return "", errors.New("本地控制中心拒绝访问，请检查客户端版本与身份")
	}
	if b, e := hex.DecodeString(ticket.Token); e != nil || len(b) != 32 {
		return "", errors.New("invalid UI ticket")
	}
	link := origin + "/ui?token=" + ticket.Token
	if tab != "" {
		link += "&tab=" + url.QueryEscape(tab)
	}
	return link, nil
}

func cmdProtocol(paths config.Paths, args []string) error {
	if len(args) < 1 || len(args) > 2 {
		return errors.New("uri-handler install [--force]|uninstall|status")
	}
	action := args[0]
	force := false
	if len(args) == 2 {
		if action == "install" && (args[1] == "--force" || args[1] == "-force") {
			force = true
		} else {
			return errors.New("uri-handler install [--force]|uninstall|status")
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if action == "status" {
		yes, err := urihandler.Status(exe)
		if err != nil {
			if errors.Is(err, urihandler.ErrConflict) && urihandler.IsStale(exe) {
				fmt.Println("stale")
				return nil
			}
			return err
		}
		if yes {
			fmt.Println("installed")
		} else {
			fmt.Println("not-installed")
		}
		return nil
	}
	if action == "install" && force {
		return urihandler.Configure(paths, exe, "install-force")
	}
	return urihandler.Configure(paths, exe, action)
}

func cmdOpenURI(paths config.Paths, args []string) error {
	if len(args) != 1 {
		return urihandler.ErrInvalidURI
	}
	action, err := urihandler.Parse(args[0])
	if err != nil {
		return err
	}
	switch action.Kind {
	case "setup":
		return cmdUI(paths, []string{"--tab", "setup", "--server", action.Server, "--ca-fingerprint", action.Fingerprint})
	case "open-ui":
		return cmdUI(paths, []string{"--tab", action.Tab})
	case "launch":
		return cmdLaunch(paths, []string{"--target", action.Target})
	}
	return urihandler.ErrInvalidURI
}
func cmdLaunch(paths config.Paths, args []string) error {
	fs := flag.NewFlagSet("launch", flag.ContinueOnError)
	target := fs.String("target", "", "desktop, chatgpt, codex, skydive, antigravity, claude-cli, claude-desktop, fingerprint-browser, web or cli")
	dir := fs.String("dir", "", "Working directory for Codex CLI or Claude CLI launch")
	cwd := fs.String("cwd", "", "Alias for --dir (working directory for Codex CLI or Claude CLI launch)")
	restart := fs.Bool("restart", false, "Close running unmanaged ChatGPT/Codex Desktop instances before launching")
	if err := fs.Parse(args); err != nil {
		return err
	}
	chosen := strings.TrimSpace(*target)
	if chosen == "" && fs.NArg() == 1 {
		chosen = strings.TrimSpace(fs.Arg(0))
	} else if fs.NArg() != 0 {
		return errors.New("launch accepts a single target")
	}
	switch chosen {
	case "desktop", "chatgpt", "codex", "skydive", "antigravity", "claude-cli", "claude-desktop", "fingerprint-browser", "web", "cli":
	default:
		return errors.New("unknown app target")
	}
	rawDir := *dir
	if rawDir == "" {
		rawDir = *cwd
	}
	resolvedDir := ""
	if rawDir != "" && (strings.TrimSpace(rawDir) != "" || strings.ContainsFunc(rawDir, unicode.IsControl)) {
		if chosen != "cli" && chosen != "claude-cli" {
			return errors.New("--dir/--cwd is only supported for --target cli or --target claude-cli")
		}
		var derr error
		resolvedDir, derr = launcher.ResolveCodexWorkDir(rawDir)
		if derr != nil {
			return derr
		}
		if err := config.ValidateWorkDir(resolvedDir); err != nil {
			return err
		}
	}
	b, err := paths.LoadBinding()
	if err != nil {
		return errors.New("请先完成设备接入")
	}
	apps, err := (config.SubAppStore{Paths: paths}).Load()
	if err != nil {
		return err
	}
	// The tray and portal launch links enter here, not through cmdDesktop.
	// Check the current assignment before changing any local app state.
	if apps.Mode != "native" && (chosen == "desktop" || chosen == "chatgpt" || chosen == "codex") {
		if err := refreshAndValidateBootstrap(paths, b); err != nil {
			return err
		}
		if b.GPTSelection != nil && b.GPTSelection.Required {
			return errors.New("请先在本地控制台选择本机 GPT 订阅")
		}
	}
	if err := ensureDaemonRunning(paths, b); err != nil {
		return err
	}
	if cliAddr, deskAddr := queryDaemonClaudeProxyAddrs(b.DaemonAPIAddr); cliAddr != "" {
		b.ClaudeProxyAddr = cliAddr
		if deskAddr != "" {
			b.ClaudeDesktopProxyAddr = deskAddr
		}
	}
	bundles, err := ensureCABundles(paths)
	if err != nil {
		return err
	}
	exe, _ := os.Executable()
	exe = config.StripOldBackupSuffix(exe)
	activateSkydiveLease := runtime.GOOS == "windows" && apps.Mode != "native" &&
		(chosen == "skydive" || ((chosen == "desktop" || chosen == "chatgpt" || chosen == "codex") && apps.ShouldUnlockWindowsSkydive()))
	if activateSkydiveLease {
		syncDaemonSkydiveLease(paths, b.DaemonAPIAddr, "activate", chosen == "skydive")
	}
	if err := launcher.LaunchManagedSubApp(context.Background(), launcher.ManagedSubAppOptions{
		Paths:            paths,
		Binding:          b,
		Config:           apps,
		Bundles:          bundles,
		Target:           chosen,
		ClientBin:        exe,
		WorkDir:          resolvedDir,
		RestartUnmanaged: *restart,
		EnsureNetHelper: func(context.Context) error {
			return ensureNetHelperEnabled(paths, config.DefaultNetHelperAddr)
		},
	}); err != nil {
		if activateSkydiveLease {
			syncDaemonSkydiveLease(paths, b.DaemonAPIAddr, "reconcile", false)
		}
		return err
	}
	if chosen == "cli" && resolvedDir != "" {
		_, _ = (config.SubAppStore{Paths: paths}).RecordCLIRecentDir(resolvedDir)
	}
	return nil
}

func cmdSubapps(paths config.Paths, args []string) error {
	fs := flag.NewFlagSet("subapps", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Output structured JSON summary")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("subapps accepts named options only")
	}
	apps, err := (config.SubAppStore{Paths: paths}).Load()
	if err != nil {
		return err
	}
	var detected map[string]string
	var presets []launcher.SubAppPreset
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		detected = map[string]string{}
		presets = []launcher.SubAppPreset{}
	} else {
		detected = launcher.DetectSubApps(paths, apps)
		detected["antigravity"] = launcher.DetectAntigravityApp(apps)
		detected["claude-cli"] = launcher.DetectClaudeCLIApp(apps)
		detected["claude-desktop"] = launcher.DetectClaudeDesktopApp(apps)
		detected["fingerprint-browser"] = launcher.DetectFingerprintBrowser(apps)
		presets = launcher.DetectSubAppPresets()
	}
	return writeSubappsSummary(os.Stdout, apps, detected, presets, *asJSON)
}

func writeSubappsSummary(w io.Writer, apps config.SubAppConfig, detected map[string]string, presets []launcher.SubAppPreset, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"desktop_mode": apps.Mode,
			"cli": map[string]any{
				"path":         apps.CLIPath,
				"work_dir":     apps.CLIWorkDir,
				"recent_dirs":  apps.CLIRecentDirs,
				"provider":     apps.Provider,
				"model":        apps.Model,
				"use_proxy":    apps.UseCLIProxy(),
				"allow_remote": apps.AllowRemote,
			},
			"config":   apps,
			"detected": detected,
			"presets":  presets,
		})
	}

	displayPath := func(configured, found string) string {
		if strings.TrimSpace(configured) != "" {
			return configured + " (configured)"
		}
		if strings.TrimSpace(found) != "" {
			return found + " (detected)"
		}
		return "(auto / not detected)"
	}

	modelLabel := apps.Model
	if strings.TrimSpace(modelLabel) == "" {
		modelLabel = "(default)"
	}

	desktopDetected := detected["desktop"]
	if desktopDetected == "" {
		if detected["chatgpt"] != "" {
			desktopDetected = detected["chatgpt"]
		} else {
			desktopDetected = detected["codex"]
		}
	}
	fmt.Fprintln(w, "Desktop Apps:")
	fmt.Fprintf(w, "  Mode            : %s\n", apps.Mode)
	fmt.Fprintf(w, "  Desktop (Unified): %s\n", displayPath(apps.EffectiveDesktopPath(), desktopDetected))
	fmt.Fprintf(w, "  ChatGPT Desktop : %s\n", displayPath(apps.ChatGPTPath, detected["chatgpt"]))
	fmt.Fprintf(w, "  Codex Desktop   : %s\n", displayPath(apps.CodexPath, detected["codex"]))
	fmt.Fprintf(w, "  Antigravity     : %s\n", displayPath(apps.AntigravityPath, detected["antigravity"]))
	fmt.Fprintf(w, "  Claude Desktop  : %s\n", displayPath(apps.ClaudeDesktopPath, detected["claude-desktop"]))
	fmt.Fprintf(w, "  Web Browser     : %s\n", displayPath(apps.BrowserPath, detected["web"]))
	fmt.Fprintln(w, "\nClaude CLI (Isolated):")
	fmt.Fprintf(w, "  Binary          : %s\n", displayPath(apps.ClaudeCLIPath, detected["claude-cli"]))
	if strings.TrimSpace(apps.ClaudeCLIWorkDir) != "" {
		fmt.Fprintf(w, "  Default WorkDir : %s\n", apps.ClaudeCLIWorkDir)
	} else {
		fmt.Fprintln(w, "  Default WorkDir : (auto / current directory)")
	}
	claudeModel := strings.TrimSpace(apps.ClaudeModel)
	if claudeModel == "" {
		claudeModel = "(default)"
	}
	fmt.Fprintf(w, "  Default Model   : %s\n", claudeModel)
	fmt.Fprintln(w, "\nCodex CLI:")
	fmt.Fprintf(w, "  Binary          : %s\n", displayPath(apps.CLIPath, detected["cli"]))
	if strings.TrimSpace(apps.CLIWorkDir) != "" {
		fmt.Fprintf(w, "  Default WorkDir : %s\n", apps.CLIWorkDir)
	} else {
		fmt.Fprintln(w, "  Default WorkDir : (auto / user home)")
	}
	fmt.Fprintf(w, "  Provider        : %s\n", apps.Provider)
	fmt.Fprintf(w, "  Default Model   : %s\n", modelLabel)
	fmt.Fprintf(w, "  Local Proxy     : %t\n", apps.UseCLIProxy())
	fmt.Fprintf(w, "  Allow Remote    : %t\n", apps.AllowRemote)

	fmt.Fprintf(w, "\nCustom Sub-Apps (%d):\n", len(apps.Custom))
	if len(apps.Custom) == 0 {
		fmt.Fprintln(w, "  (none configured)")
	} else {
		for _, item := range apps.Custom {
			proxyFlag := "proxy=on"
			if !item.ShouldInjectProxy() {
				proxyFlag = "proxy=off"
			}
			fmt.Fprintf(w, "  - %s [%s] (%s, args=%d): %s\n", item.Name, item.ID, proxyFlag, len(item.Args), item.Path)
		}
	}

	var foundPresets []launcher.SubAppPreset
	for _, p := range presets {
		if p.Detected && strings.TrimSpace(p.Path) != "" {
			foundPresets = append(foundPresets, p)
		}
	}
	fmt.Fprintf(w, "\nDetected IDE / Tool Presets (%d):\n", len(foundPresets))
	if len(foundPresets) == 0 {
		fmt.Fprintln(w, "  (none detected)")
	} else {
		for _, p := range foundPresets {
			fmt.Fprintf(w, "  - %s [%s]: %s\n", p.Name, p.Category, p.Path)
		}
	}
	return nil
}

func areUserScopeCAsTrusted(paths config.Paths) bool {
	localSt := catrust.CheckTrustStatus(paths.LocalCACertPath())
	if !localSt.UserTrusted && !localSt.MachineTrusted {
		return false
	}
	if orgPath := paths.OrgCACertPath(); orgPath != "" {
		if _, err := os.Stat(orgPath); err == nil {
			orgSt := catrust.CheckTrustStatus(orgPath)
			if !orgSt.UserTrusted && !orgSt.MachineTrusted {
				return false
			}
		}
	}
	return true
}

func isWindowsElevatedSetupReady(paths config.Paths) bool {
	if runtime.GOOS != "windows" {
		return true
	}
	// Verify LocalMachine\Root CA trust (local + org), MSIX loopback exemptions, safe nethelper
	// service flags (no legacy --auto-enable=true), AND nethelper service reachability WITHOUT
	// enabling system-wide transparent NRPT capture.
	caSt := catrust.CheckTrustStatus(paths.LocalCACertPath())
	if !caSt.MachineTrusted {
		return false
	}
	if orgPath := paths.OrgCACertPath(); orgPath != "" {
		if _, err := os.Stat(orgPath); err == nil {
			if orgSt := catrust.CheckTrustStatus(orgPath); !orgSt.MachineTrusted {
				return false
			}
		}
	}
	if svcSt, err := nethelper.QueryWindowsServiceStatus(); err == nil && svcSt.Installed &&
		(strings.Contains(strings.ToLower(svcSt.BinaryPath), "--auto-enable=true") ||
			nethelper.IsServiceBinaryMissing(svcSt.BinaryPath)) {
		return false
	}
	if lb, err := nethelper.GetLoopbackStatus(); err == nil && len(lb.MissingPFNs) > 0 {
		return false
	}
	hc := nethelper.NewControlClient("", config.DefaultNetHelperAddr, paths.NetHelperTokenPath())
	hc.Timeout = 3 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	st, err := hc.Status(ctx)
	// Require a modern nethelper service with daemon watchdog enabled so upgrading from <=1.1.9 triggers UAC service update.
	return err == nil && st != nil && st.WatchdogEnabled
}

func runWindowsElevatedSetup(paths config.Paths) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	// If machine trust & net-helper service are already healthy (even in standby), avoid redundant UAC prompts.
	if isWindowsElevatedSetupReady(paths) {
		return nil
	}
	if os.Getenv("CHATGPT_RELAY_NO_UAC") == "1" {
		return errors.New("CHATGPT_RELAY_NO_UAC=1")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe = config.StripOldBackupSuffix(exe)
	helperBin := filepath.Join(filepath.Dir(exe), "relay-net-helper.exe")
	if _, statErr := os.Stat(helperBin); statErr != nil {
		if found, lerr := exec.LookPath("relay-net-helper.exe"); lerr == nil {
			helperBin = found
		} else {
			return errors.New("relay-net-helper.exe not found next to relay-client.exe")
		}
	}
	escPS := func(s string) string { return strings.ReplaceAll(s, "'", "''") }
	resultPath := paths.InstallServiceResultPath()
	inner := fmt.Sprintf(
		"$ErrorActionPreference='Continue'; try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch {}; $env:CHATGPT_RELAY_HOME='%s'; $resFile='%s'; "+
			"$steps = New-Object System.Collections.Generic.List[object]; $allOk = $true; "+
			"function Invoke-Step([string]$id,[string]$name,[scriptblock]$fn,[bool]$required=$true){ "+
			"Write-Host (\"==> \" + $name); $global:LASTEXITCODE = 0; $errMsg = ''; "+
			"try { $out = & $fn 2>&1; $cmdOk = $?; $code = $global:LASTEXITCODE; if ($null -eq $code) { $code = 0 }; "+
			"if (-not $cmdOk -and $code -eq 0) { $code = 1 }; "+
			"$txt = ($out | Out-String).Trim(); if ($txt) { Write-Host $txt }; "+
			"if ($code -ne 0) { if ($required) { $script:allOk = $false }; if ($txt.Length -gt 1200) { $errMsg = $txt.Substring(0,1200) } else { $errMsg = $txt }; "+
			"if ($required) { Write-Host (\"[失败] \" + $name + \" (退出码 \" + $code + \")\") -ForegroundColor Red } else { Write-Host (\"[提示] \" + $name + \" 存在待处理项 (退出码 \" + $code + \")\") -ForegroundColor Yellow } } "+
			"else { Write-Host (\"[成功] \" + $name) -ForegroundColor Green }; "+
			"$steps.Add([pscustomobject]@{id=$id;name=$name;ok=($code -eq 0);exit_code=[int]$code;error=$errMsg}) } "+
			"catch { if ($required) { $script:allOk = $false }; $em = $_.Exception.Message; Write-Host (\"[失败] \" + $name + \": \" + $em) -ForegroundColor Red; $steps.Add([pscustomobject]@{id=$id;name=$name;ok=$false;exit_code=1;error=$em}) } }; "+
			"Invoke-Step 'cert' '安装系统受信任根证书' { & '%s' cert install --machine } $true; "+
			"Invoke-Step 'loopback' '开启 Windows 应用本地回环权限' { & '%s' loopback enable } $true; "+
			"Invoke-Step 'service_install' '安装网络助手服务' { & '%s' service install } $true; "+
			"Invoke-Step 'service_start' '启动网络助手服务' { & '%s' service start } $true; "+
			"Invoke-Step 'doctor' '执行环境体检与自动修复' { & '%s' doctor --fix } $false; "+
			"$dir = Split-Path -Parent $resFile; if ($dir -and !(Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }; "+
			"$payload = [pscustomobject]@{ok=$allOk;completed_at=(Get-Date).ToUniversalTime().ToString('o');steps=$steps}; "+
			"$json = $payload | ConvertTo-Json -Depth 4 -Compress; [System.IO.File]::WriteAllText($resFile, $json, [System.Text.UTF8Encoding]::new($false)); "+
			"if (-not $allOk) { exit 1 }",
		escPS(paths.Home), escPS(resultPath), escPS(exe), escPS(helperBin), escPS(helperBin), escPS(helperBin), escPS(exe),
	)
	u16 := utf16.Encode([]rune(inner))
	rawU16 := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(rawU16[i*2:], v)
	}
	encoded := base64.StdEncoding.EncodeToString(rawU16)
	if isWindowsProcessElevated() {
		fmt.Println("当前已是管理员权限，正在直接完成系统根证书、MSIX 回环豁免与网络助手服务配置...")
		cmd := exec.Command("powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd.Run()
	}
	psArgs := fmt.Sprintf(
		`$p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand','%s'); exit $p.ExitCode`,
		encoded,
	)
	fmt.Println("正在请求一次管理员授权以安装本机根证书、MSIX 回环豁免与透明捕获服务...")
	cmd := exec.Command("powershell.exe", "-NoProfile", "-Command", psArgs)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
