package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode"
)

const maxSubAppsBytes = 128 << 10

// SubAppConfig contains local launch preferences, never credentials or authentication overrides.
type SubAppConfig struct {
	DesktopPath          string         `json:"desktop_path,omitempty"`
	ChatGPTPath          string         `json:"chatgpt_path"`
	CodexPath            string         `json:"codex_path"`
	CLIPath              string         `json:"cli_path"`
	CLIWorkDir           string         `json:"cli_work_dir,omitempty"`
	CLIRecentDirs        []string       `json:"cli_recent_dirs,omitempty"`
	BrowserPath          string         `json:"browser_path"`
	AntigravityPath      string         `json:"antigravity_path,omitempty"`
	ClaudeCLIPath        string         `json:"claude_cli_path,omitempty"`
	ClaudeCLIWorkDir     string         `json:"claude_cli_work_dir,omitempty"`
	ClaudeDesktopPath    string         `json:"claude_desktop_path,omitempty"`
	ClaudeModel          string         `json:"claude_model,omitempty"`
	FingerprintEngine    string         `json:"fingerprint_engine,omitempty"`
	FingerprintURL       string         `json:"fingerprint_url,omitempty"`
	FingerprintTimezone  string         `json:"fingerprint_timezone,omitempty"`
	AdsPowerAPIURL       string         `json:"adspower_api_url,omitempty"`
	AdsPowerProfileID    string         `json:"adspower_profile_id,omitempty"`
	Model                string         `json:"model"`
	Provider             string         `json:"provider"`
	Mode                 string         `json:"mode"`
	CLIUseProxy          *bool          `json:"cli_use_proxy,omitempty"`
	AllowRemote          bool           `json:"allow_remote"`
	WindowsSkydiveUnlock *bool          `json:"windows_skydive_unlock,omitempty"`
	Custom               []CustomSubApp `json:"custom"`
}

// EffectiveDesktopPath returns the unified ChatGPT / Codex desktop executable path,
// preserving backward compatibility with legacy chatgpt_path / codex_path fields.
func (c SubAppConfig) EffectiveDesktopPath() string {
	for _, p := range []string{c.DesktopPath, c.ChatGPTPath, c.CodexPath} {
		if strings.TrimSpace(p) != "" {
			return strings.TrimSpace(p)
		}
	}
	return ""
}

// UseCLIProxy returns whether Codex CLI should route via the local daemon proxy
// (default true so /dot WS and codex cloud work seamlessly).
func (c SubAppConfig) UseCLIProxy() bool {
	if c.CLIUseProxy == nil {
		return true
	}
	return *c.CLIUseProxy
}

// ShouldUnlockWindowsSkydive returns whether managed Windows ChatGPT / Codex Desktop
// launches should inject CODEX_ELECTRON_ENABLE_WINDOWS_COMPUTER_USE=1 to lift the
// Electron main-process Windows Skydive / Computer Use gate (default true).
func (c SubAppConfig) ShouldUnlockWindowsSkydive() bool {
	if c.WindowsSkydiveUnlock == nil {
		return true
	}
	return *c.WindowsSkydiveUnlock
}

type CustomSubApp struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Path        string   `json:"path"`
	Args        []string `json:"args"`
	WorkDir     string   `json:"work_dir"`
	InjectProxy *bool    `json:"inject_proxy,omitempty"`
}

// ShouldInjectProxy returns whether the custom sub-app receives local daemon proxy
// and CA bundle environment variables on launch (default true).
func (a CustomSubApp) ShouldInjectProxy() bool {
	if a.InjectProxy == nil {
		return true
	}
	return *a.InjectProxy
}

type SubAppStore struct{ Paths Paths }

// SubAppValidationError contains only fixed labels and positions safe to show in the UI.
type SubAppValidationError string

func (e SubAppValidationError) Error() string { return string(e) }

func (c *SubAppConfig) fillDefaults() {
	if c.Mode == "" {
		c.Mode = "auto"
	}
	if c.Provider == "" {
		c.Provider = "openai"
	}
	if c.Custom == nil {
		c.Custom = []CustomSubApp{}
	}
}

func (s SubAppStore) Load() (SubAppConfig, error) {
	var c SubAppConfig
	path := filepath.Join(s.Paths.ConfigDir(), "subapps.json")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		c.fillDefaults()
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxSubAppsBytes {
		return c, errors.New("子应用配置文件无效")
	}
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSubAppsBytes+1))
	if err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if len(data) > maxSubAppsBytes || !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) || d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF {
		return SubAppConfig{}, errors.New("无法解析子应用配置")
	}
	c.fillDefaults()
	// Keep an uninstalled application's settings editable. Its executable must
	// pass the on-disk checks again at the time of launch.
	if err := c.validate(false); err != nil {
		return SubAppConfig{}, err
	}
	return c, nil
}

var subAppsStoreMu sync.Mutex

func (s SubAppStore) withLock(fn func() error) error {
	subAppsStoreMu.Lock()
	defer subAppsStoreMu.Unlock()

	dir := s.Paths.ConfigDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return withConfigLock(filepath.Join(dir, ".subapps.lock"), fn)
}

func withConfigLock(lockPath string, fn func() error) error {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := lockConfigFile(f); err != nil {
		return err
	}
	defer func() { _ = unlockConfigFile(f) }()
	return fn()
}

func (s SubAppStore) saveLocked(c SubAppConfig) error {
	c.fillDefaults()
	if err := c.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if len(data) > maxSubAppsBytes {
		return SubAppValidationError("子应用配置超过 128 KiB，请减少应用数量或启动参数")
	}
	return saveConfigJSON(s.Paths.ConfigDir(), "subapps.json", data)
}

func (s SubAppStore) Save(c SubAppConfig) error {
	c.fillDefaults()
	if err := c.Validate(); err != nil {
		return err
	}
	return s.withLock(func() error {
		return s.saveLocked(c)
	})
}

// Update executes fn under an intra-process and cross-process advisory file lock
// on subapps.json so concurrent writers (e.g., Local UI daemon and `rcodex`) never
// lose updates. When fn returns nil, the returned config is validated, saved
// atomically, and reloaded before releasing the lock.
func (s SubAppStore) Update(fn func(current SubAppConfig, loadErr error) (SubAppConfig, error)) (SubAppConfig, error) {
	var saved SubAppConfig
	err := s.withLock(func() error {
		cur, loadErr := s.Load()
		next, err := fn(cur, loadErr)
		if err != nil {
			return err
		}
		if err := s.saveLocked(next); err != nil {
			return err
		}
		reloaded, err := s.Load()
		if err != nil {
			return err
		}
		saved = reloaded
		return nil
	})
	return saved, err
}

// RecordCLIRecentDir prepends a validated existing local directory into cli_recent_dirs
// and persists subapps.json without failing on unrelated uninstalled app paths.
func (s SubAppStore) RecordCLIRecentDir(dir string) ([]string, error) {
	normalized := NormalizeWorkDirInput(dir)
	if err := ValidateWorkDir(normalized); err != nil {
		return nil, err
	}
	cleanDir := filepath.Clean(normalized)
	var result []string
	err := s.withLock(func() error {
		c, err := s.Load()
		if err != nil {
			return err
		}
		c.fillDefaults()
		updated := NormalizeCLIRecentDirs(c.CLIRecentDirs, cleanDir)
		if slices.Equal(c.CLIRecentDirs, updated) {
			if _, statErr := os.Stat(filepath.Join(s.Paths.ConfigDir(), "subapps.json")); statErr == nil {
				result = c.CLIRecentDirs
				return nil
			}
		}
		c.CLIRecentDirs = updated
		if err := c.validate(false); err != nil {
			return err
		}
		data, err := json.MarshalIndent(c, "", "  ")
		if err != nil {
			return err
		}
		if len(data) > maxSubAppsBytes {
			return SubAppValidationError("子应用配置超过 128 KiB，请减少应用数量或启动参数")
		}
		if err := saveConfigJSON(s.Paths.ConfigDir(), "subapps.json", data); err != nil {
			return err
		}
		result = c.CLIRecentDirs
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

var (
	customAppID       = regexp.MustCompile(`^custom-[a-zA-Z0-9_-]{1,60}$`)
	modelID           = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$`)
	ianaTimezoneID    = regexp.MustCompile(`^(?:UTC|Etc/GMT(?:[+-]\d{1,2})?|[A-Za-z]+/[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)?)$`)
	adsPowerProfileRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	sensitiveValue    = regexp.MustCompile(`(?i)(^|[^a-z0-9])(sk[-_]|enr_|eyJ[a-z0-9_-]+\.|bearer\s|(?:password|passwd|authorization|cookie|secret|(?:api|private)[_-]?key|(?:access[_-]?|refresh[_-]?|admin[_-]?)?token)(?:\s|[:=]|$))`)
	blockedApp        = regexp.MustCompile(`(?i)^(cmd|powershell(?:_ise)?|pwsh|cscript|wscript|mshta|rundll32|regsvr32|reg|msiexec|explorer|open|xdg-open|terminal|wt|conhost|wsl|wslhost|env|sudo|su|doas|osascript|sh|bash|dash|ksh|zsh|fish|csh|tcsh|busybox|pythonw?|py|node(?:js)?|deno|bun|ruby|perl|php|lua|javaw?|dotnet|ssh|curl|wget|relay-client|relay-server|relay-net-helper|relay-tray)(?:[-.]?\d+)*(?:\.exe)?$`)
)

func safeAppText(s string) bool {
	return !strings.ContainsFunc(s, unicode.IsControl) && !sensitiveValue.MatchString(s)
}

func localAppPath(p string) bool {
	return filepath.IsAbs(p) && len(p) <= 4096 && filepath.Clean(p) == filepath.FromSlash(p) &&
		!strings.HasPrefix(filepath.ToSlash(p), "//") && !strings.ContainsAny(p[len(filepath.VolumeName(p)):], ":\"") &&
		safeAppText(p)
}

func (c SubAppConfig) Validate() error {
	c.fillDefaults()
	return c.validate(true)
}

func (c SubAppConfig) validate(checkFiles bool) error {
	switch c.Mode {
	case "auto", "transparent", "proxy", "native":
	default:
		return SubAppValidationError("请重新选择桌面端启动方式")
	}
	if c.Provider != "openai" && c.Provider != "custom" {
		return SubAppValidationError("请重新选择 Codex CLI 模型提供方")
	}
	if c.Model != "" && (!modelID.MatchString(c.Model) || !safeAppText(c.Model) || strings.Contains(c.Model, "://")) {
		return SubAppValidationError("Codex CLI 模型名称无效，请填写模型 ID 或留空")
	}
	if c.ClaudeModel != "" && (!modelID.MatchString(c.ClaudeModel) || !safeAppText(c.ClaudeModel) || strings.Contains(c.ClaudeModel, "://")) {
		return SubAppValidationError("Claude CLI 模型名称无效，请填写模型 ID 或留空")
	}
	switch strings.ToLower(strings.TrimSpace(c.FingerprintEngine)) {
	case "", "auto", "chromium", "adspower":
	default:
		return SubAppValidationError("指纹浏览器引擎仅支持 auto、chromium 或 adspower")
	}
	if fpURL := strings.TrimSpace(c.FingerprintURL); fpURL != "" {
		if !safeAppText(fpURL) || len(fpURL) > 512 {
			return SubAppValidationError("指纹浏览器默认站点无效")
		}
		switch fpURL {
		case "https://claude.ai", "https://claude.ai/new", "https://chatgpt.com", "https://chatgpt.com/", "https://chatgpt.com/__relay/web-boot":
		default:
			return SubAppValidationError("指纹浏览器默认站点仅支持 https://claude.ai 或 https://chatgpt.com")
		}
	}
	if tz := strings.TrimSpace(c.FingerprintTimezone); tz != "" {
		if len(tz) > 64 || !ianaTimezoneID.MatchString(tz) || !safeAppText(tz) {
			return SubAppValidationError("指纹浏览器时区格式无效，请填写标准 IANA 时区（如 America/New_York 或 Asia/Taipei）")
		}
	}
	if adsURL := strings.TrimSpace(c.AdsPowerAPIURL); adsURL != "" {
		if !safeAppText(adsURL) || len(adsURL) > 128 {
			return SubAppValidationError("AdsPower Local API 地址无效")
		}
		if !strings.HasPrefix(adsURL, "http://127.0.0.1:") && !strings.HasPrefix(adsURL, "http://localhost:") {
			return SubAppValidationError("AdsPower Local API 仅允许本机回环地址（如 http://127.0.0.1:50325）")
		}
	}
	if pid := strings.TrimSpace(c.AdsPowerProfileID); pid != "" {
		if !adsPowerProfileRe.MatchString(pid) || !safeAppText(pid) {
			return SubAppValidationError("AdsPower 环境 ID 格式无效")
		}
	}
	if c.CLIWorkDir != "" {
		if err := ValidateWorkDirPath(c.CLIWorkDir, checkFiles); err != nil {
			return SubAppValidationError("Codex CLI 默认工作目录无效，" + err.Error())
		}
	}
	if c.ClaudeCLIWorkDir != "" {
		if err := ValidateWorkDirPath(c.ClaudeCLIWorkDir, checkFiles); err != nil {
			return SubAppValidationError("Claude CLI 默认工作目录无效，" + err.Error())
		}
	}
	if len(c.CLIRecentDirs) > MaxCLIRecentDirs {
		return SubAppValidationError(fmt.Sprintf("Codex CLI 最近目录最多 %d 个", MaxCLIRecentDirs))
	}
	for _, dir := range c.CLIRecentDirs {
		if err := ValidateWorkDirPath(dir, false); err != nil {
			return SubAppValidationError("Codex CLI 最近目录无效，" + err.Error())
		}
	}
	for _, field := range []struct{ target, path, label string }{
		{"desktop", c.DesktopPath, "桌面端路径"},
		{"chatgpt", c.ChatGPTPath, "ChatGPT 桌面端路径"},
		{"codex", c.CodexPath, "Codex 桌面端路径"},
		{"cli", c.CLIPath, "Codex CLI 路径"},
		{"web", c.BrowserPath, "浏览器路径"},
		{"antigravity", c.AntigravityPath, "Antigravity 路径"},
		{"claude-cli", c.ClaudeCLIPath, "Claude CLI 路径"},
		{"claude-desktop", c.ClaudeDesktopPath, "Claude Desktop 路径"},
	} {
		if field.path != "" {
			if err := validateAppPath(field.path, field.target, checkFiles); err != nil {
				return SubAppValidationError(field.label + "无效，" + err.Error())
			}
		}
	}
	if len(c.Custom) > 64 {
		return SubAppValidationError("自定义应用最多 64 个")
	}
	ids := make(map[string]bool, len(c.Custom))
	for i, a := range c.Custom {
		if ids[a.ID] {
			return SubAppValidationError(fmt.Sprintf("第 %d 个自定义应用的 ID 重复", i+1))
		}
		ids[a.ID] = true
		if err := a.validate(checkFiles); err != nil {
			return SubAppValidationError(fmt.Sprintf("第 %d 个自定义应用的%v", i+1, err))
		}
	}
	return nil
}

// Validate checks a saved entry immediately before preparing a local launch.
func (a CustomSubApp) Validate() error { return a.validate(true) }

func (a CustomSubApp) validate(checkFiles bool) error {
	if !customAppID.MatchString(a.ID) || !safeAppText(a.ID) {
		return errors.New("应用标识无效")
	}
	if strings.TrimSpace(a.Name) == "" || len(a.Name) > 160 || !safeAppText(a.Name) {
		return errors.New("名称无效，请填写不含敏感信息且不超过 160 字节的名称")
	}
	if err := validateAppPath(a.Path, "custom", checkFiles); err != nil {
		return fmt.Errorf("可执行文件路径无效，%w", err)
	}
	if a.WorkDir != "" {
		if !localAppPath(a.WorkDir) {
			return errors.New("工作目录必须是本地绝对路径")
		}
		if checkFiles {
			dir, err := os.Lstat(a.WorkDir)
			if err != nil || !dir.IsDir() {
				return errors.New("工作目录不存在或不可用")
			}
		}
	}
	if len(a.Args) > 32 {
		return errors.New("启动参数最多 32 项")
	}
	for i, arg := range a.Args {
		if len(arg) > 1024 || !safeAppText(arg) || !safeAppArg(arg) {
			return fmt.Errorf("第 %d 个启动参数无效，仅支持常规窗口选项和本地绝对路径，请勿填写命令或凭证", i+1)
		}
	}
	return nil
}

func safeAppArg(arg string) bool {
	switch arg {
	case "--new-window", "--reuse-window", "--fullscreen", "--wait", "--disable-extensions", "--disable-gpu", "--verbose", "--version", "--help", "-n", "-r", "-w":
		return true
	}
	return localAppPath(arg) && !strings.ContainsAny(arg, ";&|`$<>")
}

// MaxCLIRecentDirs caps the number of recent Codex CLI working directories stored in subapps.json.
const MaxCLIRecentDirs = 8

// NormalizeWorkDirInput trims surrounding whitespace and redundant trailing path
// separators without cleaning traversal segments (`..`, `.`), stripping control
// characters, or collapsing double-slash / UNC prefixes (`//`, `\\`) into `/`.
// Callers must pass the result to ValidateWorkDir before calling filepath.Clean.
func NormalizeWorkDirInput(raw string) string {
	if raw == "" || strings.ContainsFunc(raw, unicode.IsControl) {
		return raw
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "//") || strings.HasPrefix(s, `\\`) {
		return s
	}
	for len(s) > 1 {
		last := s[len(s)-1]
		if last != '/' && (runtime.GOOS != "windows" || last != '\\') {
			break
		}
		if runtime.GOOS == "windows" && len(s) == 3 && s[1] == ':' {
			break
		}
		s = s[:len(s)-1]
	}
	return s
}

// ValidateWorkDir checks that dir is a clean local absolute path pointing to an existing directory.
func ValidateWorkDir(dir string) error { return ValidateWorkDirPath(dir, true) }

// ValidateWorkDirPath validates a local working directory path and optionally verifies it exists on disk.
func ValidateWorkDirPath(dir string, checkExists bool) error {
	if !localAppPath(dir) {
		return errors.New("工作目录必须是本地绝对路径")
	}
	if !checkExists {
		return nil
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return errors.New("工作目录不存在或不可用")
	}
	return nil
}

// NormalizeCLIRecentDirs prepends dir to existing recent directories, deduplicating
// (case-insensitively on Windows) and capping length at MaxCLIRecentDirs.
func NormalizeCLIRecentDirs(existing []string, dir string) []string {
	normDir := NormalizeWorkDirInput(dir)
	if normDir == "" || !localAppPath(normDir) {
		out := make([]string, 0, len(existing))
		for _, item := range existing {
			if len(out) >= MaxCLIRecentDirs {
				break
			}
			normItem := NormalizeWorkDirInput(item)
			if normItem != "" && localAppPath(normItem) {
				out = append(out, filepath.Clean(normItem))
			}
		}
		return out
	}
	clean := filepath.Clean(normDir)
	sameDir := func(a, b string) bool {
		if runtime.GOOS == "windows" {
			return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
		}
		return filepath.Clean(a) == filepath.Clean(b)
	}
	out := make([]string, 0, MaxCLIRecentDirs)
	out = append(out, clean)
	for _, item := range existing {
		if len(out) >= MaxCLIRecentDirs {
			break
		}
		normItem := NormalizeWorkDirInput(item)
		if normItem == "" || !localAppPath(normItem) {
			continue
		}
		trimmed := filepath.Clean(normItem)
		if sameDir(trimmed, clean) {
			continue
		}
		dup := false
		for _, prev := range out {
			if sameDir(prev, trimmed) {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, trimmed)
		}
	}
	return out
}

// ValidateAppPath never resolves an application from a shell command string.
func ValidateAppPath(path, target string) error { return validateAppPath(path, target, true) }

func validateAppPath(path, target string, checkFiles bool) error {
	if !localAppPath(path) {
		return errors.New("应用路径必须是本地绝对路径")
	}
	base := strings.ToLower(filepath.Base(path))
	if blockedApp.MatchString(strings.TrimSuffix(base, ".app")) {
		return errors.New("不支持命令解释器或系统工具")
	}
	name := strings.TrimSuffix(strings.TrimSuffix(base, ".exe"), ".app")
	if target == "claude-cli" {
		name = strings.TrimSuffix(name, ".cmd")
	}
	switch target {
	case "desktop", "chatgpt", "codex":
		if name != "chatgpt" && name != "codex" && name != "chatgpt-desktop" {
			return errors.New("请选择 ChatGPT / Codex 桌面程序")
		}
	case "cli":
		if name != "codex" {
			return errors.New("请选择 Codex 原生可执行文件")
		}
	case "web":
		switch name {
		case "chrome", "msedge", "chromium", "google chrome", "microsoft edge", "google-chrome", "google-chrome-stable", "chromium-browser", "microsoft-edge", "microsoft-edge-stable":
		default:
			return errors.New("请选择 Chromium、Chrome 或 Edge 浏览器")
		}
	case "antigravity":
		if name != "antigravity" && name != "antigravity-desktop" {
			return errors.New("请选择 Antigravity 桌面程序")
		}
	case "claude-cli":
		if name != "claude" && name != "claude-code" {
			return errors.New("请选择 Claude CLI 可执行文件")
		}
	case "claude-desktop":
		if name != "claude" && name != "claude-desktop" {
			return errors.New("请选择 Claude Desktop 桌面程序")
		}
	case "custom":
	default:
		return errors.New("未知的应用类型")
	}
	isClaudeCLICmdShim := runtime.GOOS == "windows" && target == "claude-cli" && strings.HasSuffix(base, ".cmd")
	if runtime.GOOS == "windows" && !strings.HasSuffix(base, ".exe") && !isClaudeCLICmdShim {
		return errors.New("请选择 .exe 程序，不支持脚本")
	}
	if !checkFiles {
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return errors.New("找不到指定应用")
	}
	if runtime.GOOS == "darwin" && strings.HasSuffix(base, ".app") && info.IsDir() && target != "cli" && target != "claude-cli" {
		if dir, err := os.Stat(filepath.Join(path, "Contents", "MacOS")); err == nil && dir.IsDir() {
			return nil
		}
	}
	if runtime.GOOS == "windows" && isTrustedWindowsAppExecutionAlias(path) {
		return nil
	}
	if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0111 == 0) {
		return errors.New("请选择本地可执行文件，不支持链接或脚本")
	}
	if isClaudeCLICmdShim {
		if info.Size() == 0 || info.Size() > 64*1024 {
			return errors.New("Claude CLI npm 启动脚本无效")
		}
		return nil
	}
	// Check the native header before launching. In particular, do not hand
	// a shebang script or batch wrapper to an interpreter (except validated npm claude CLI shims).
	f, err := os.Open(path)
	if err != nil {
		return errors.New("无法检查应用文件")
	}
	defer f.Close()
	var magic [4]byte
	if _, err = io.ReadFull(f, magic[:]); err == nil {
		switch runtime.GOOS {
		case "windows":
			if string(magic[:2]) == "MZ" {
				return nil
			}
		case "darwin":
			switch string(magic[:]) {
			case "\xcf\xfa\xed\xfe", "\xfe\xed\xfa\xcf", "\xca\xfe\xba\xbe", "\xca\xfe\xba\xbf":
				return nil
			}
			if target == "claude-cli" && string(magic[:2]) == "#!" {
				return nil
			}
		default:
			if string(magic[:]) == "\x7fELF" {
				return nil
			}
			if target == "claude-cli" && string(magic[:2]) == "#!" {
				return nil
			}
		}
	}
	return errors.New("仅支持当前平台的原生可执行文件")
}
