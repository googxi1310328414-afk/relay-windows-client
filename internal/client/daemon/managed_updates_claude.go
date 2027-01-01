package daemon

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"chatgpt-relay/internal/client/launcher"
)

const claudeReleaseBase = "https://downloads.claude.ai/claude-code-releases/"

func (vs versionSource) claude(ctx context.Context, t *toolVersion, opts managedCheckOptions) []string {
	desktop := t.ID == "claude-desktop"
	if desktop && strings.TrimSpace(opts.Apps.ClaudeDesktopPath) != "" ||
		!desktop && strings.TrimSpace(opts.Apps.ClaudeCLIPath) != "" {
		t.Message = "自定义路径，请通过原安装渠道更新"
		return nil
	}
	host := vs.hostFallbackEnabled(opts)
	if desktop {
		if runtime.GOOS == "windows" {
			cmd := vs.winget(ctx, t, "Anthropic.Claude")
			if t.Current == "" && host {
				// An MSIX or standalone installation need not be managed by WinGet.
				_, version := launcher.DiscoverWindowsClaudeDesktopMSIX()
				if version == "" {
					_, version = launcher.DiscoverWindowsClaudeDesktopInstall()
				}
				if v := cleanToolVersion(version); v != "" {
					t.Channel, t.Current = "本机安装 · Claude", v
					t.Latest = vs.wingetLatestOnly(ctx, "Anthropic.Claude")
					t.Message = "请通过桌面端或原安装渠道更新"
				}
			}
			return cmd
		}
		if runtime.GOOS == "darwin" {
			if cmd := vs.claudeCask(ctx, t); cmd != nil {
				return cmd
			}
		}
		t.Message = "未检测到可管理的桌面端，请通过原安装渠道更新"
		return nil
	}

	if host {
		if exe, err := launcher.DiscoverClaudeCLIBinary(""); err == nil && isNativeClaudeCLI(exe) {
			return vs.nativeClaude(ctx, t, exe)
		}
	}
	if runtime.GOOS == "windows" {
		if cmd := vs.winget(ctx, t, "Anthropic.ClaudeCode"); cmd != nil || t.Current != "" {
			return cmd
		}
	} else if runtime.GOOS == "darwin" {
		if cmd := vs.claudeCask(ctx, t); cmd != nil {
			return cmd
		}
	}
	if npm, ok := npmUpdater(); ok {
		root, err := vs.run(ctx, npm[0], append(npm[1:], "root", "--global")...)
		if err == nil && filepath.IsAbs(root) {
			raw, e := os.ReadFile(filepath.Join(root, "@anthropic-ai", "claude-code", "package.json"))
			var info struct{ Name, Version string }
			if e == nil && json.Unmarshal(raw, &info) == nil && info.Name == "@anthropic-ai/claude-code" {
				t.Channel, t.Message = "npm · @anthropic-ai/claude-code", ""
				t.Current = cleanToolVersion(info.Version)
				t.Latest = vs.latest(ctx, "https://registry.npmjs.org/@anthropic-ai%2Fclaude-code/latest")
				return append(npm, "install", "--global", "--no-audit", "--no-fund", "--registry=https://registry.npmjs.org", "@anthropic-ai/claude-code@"+t.Latest)
			}
		}
	}
	t.Channel = ""
	t.Message = "未检测到可管理的 Claude Code，请通过原安装渠道更新"
	return nil
}

// Only run the native installer's standard entry point. In particular, the
// Desktop executable, WindowsApps alias and arbitrary PATH shims share its name.
func isNativeClaudeCLI(exe string) bool {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return false
	}
	entry := filepath.Join(home, ".local", "bin", "claude")
	if runtime.GOOS == "windows" {
		entry += ".exe"
	}
	if filepath.Clean(exe) != entry {
		return false
	}
	info, err := os.Lstat(entry)
	if err != nil {
		return false
	}
	if info.Mode().IsRegular() {
		return true
	}
	target, err := filepath.EvalSymlinks(entry)
	return err == nil && filepath.Dir(target) == filepath.Join(home, ".local", "share", "claude", "versions") && cleanToolVersion(filepath.Base(target)) != ""
}

func claudeUpdateChannel() string {
	dir := strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR"))
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		dir = filepath.Join(home, ".claude")
	}
	f, err := os.Open(filepath.Join(dir, "settings.json"))
	if os.IsNotExist(err) {
		return "latest"
	}
	if err != nil {
		return ""
	}
	defer f.Close()
	var settings struct {
		Channel string `json:"autoUpdatesChannel"`
	}
	if json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&settings) != nil {
		return ""
	}
	switch settings.Channel {
	case "", "latest":
		return "latest"
	case "stable":
		return "stable"
	default:
		return ""
	}
}

func (vs versionSource) nativeClaude(ctx context.Context, t *toolVersion, exe string) []string {
	channel := claudeUpdateChannel()
	t.Channel = "Claude Code 原生"
	if channel != "" {
		t.Channel += " · " + channel
	}
	probe, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	raw, err := vs.run(probe, exe, "--version")
	version, ok := strings.CutSuffix(strings.TrimSpace(raw), " (Claude Code)")
	if err != nil || !ok {
		return nil
	}
	t.Current = cleanToolVersion(version)
	if t.Current == "" {
		return nil
	}
	if channel == "" {
		t.Message = "无法确认更新渠道，请检查 Claude Code 设置"
		return nil
	}
	t.Latest = vs.latest(ctx, claudeReleaseBase+channel)
	return []string{exe, "update"}
}

func (vs versionSource) claudeCask(ctx context.Context, t *toolVersion) []string {
	raw, err := vs.run(ctx, "brew", "list", "--cask", "--versions")
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		token := fields[0]
		if t.ID == "claude-desktop" && token != "claude" || t.ID == "claude-cli" && token != "claude-code" && token != "claude-code@latest" {
			continue
		}
		version, _, _ := strings.Cut(fields[1], ",")
		t.Current = cleanToolVersion(version)
		t.Channel = "Homebrew · " + token
		t.Latest = vs.latest(ctx, "https://formulae.brew.sh/api/cask/"+token+".json")
		return []string{"brew", "upgrade", "--cask", "--greedy", token}
	}
	return nil
}
