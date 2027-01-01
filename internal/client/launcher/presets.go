package launcher

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"chatgpt-relay/internal/client/config"
)

// SubAppPreset describes a well-known local developer IDE or API tool that can
// be one-click added as a managed custom sub-app (with local proxy & CA trust).
type SubAppPreset struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Category string   `json:"category"`
	Path     string   `json:"path"`
	Args     []string `json:"args,omitempty"`
	Detected bool     `json:"detected"`
}

type subAppPresetSpec struct {
	id         string
	name       string
	category   string
	args       []string
	candidates []string
}

// DetectSubAppPresets probes standard installation locations for Visual Studio Code,
// Cursor, Windsurf, Claude Desktop, and Postman. Every detected candidate must pass
// config.ValidateAppPath(path, "custom") so shell interpreters, scripts, and symlinks
// are never returned.
func DetectSubAppPresets() []SubAppPreset {
	return detectSubAppPresets(defaultSubAppPresetSpecs(runtime.GOOS))
}

func detectSubAppPresets(specs []subAppPresetSpec) []SubAppPreset {
	out := make([]SubAppPreset, 0, len(specs))
	for _, spec := range specs {
		item := SubAppPreset{
			ID:       spec.id,
			Name:     spec.name,
			Category: spec.category,
		}
		if len(spec.args) > 0 {
			item.Args = append([]string(nil), spec.args...)
		}
		for _, raw := range spec.candidates {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			clean := filepath.Clean(raw)
			if config.ValidateAppPath(clean, "custom") == nil {
				item.Path = clean
				item.Detected = true
				break
			}
		}
		out = append(out, item)
	}
	return out
}

func joinAbs(base string, elems ...string) string {
	base = strings.TrimSpace(base)
	if base == "" || !filepath.IsAbs(base) {
		return ""
	}
	parts := append([]string{base}, elems...)
	return filepath.Clean(filepath.Join(parts...))
}

func defaultSubAppPresetSpecs(goos string) []subAppPresetSpec {
	switch goos {
	case "windows":
		localAppData := os.Getenv("LOCALAPPDATA")
		progFiles := os.Getenv("ProgramFiles")
		progFilesX86 := os.Getenv("ProgramFiles(x86)")
		return []subAppPresetSpec{
			{
				id:       "vscode",
				name:     "Visual Studio Code",
				category: "IDE",
				candidates: []string{
					joinAbs(localAppData, "Programs", "Microsoft VS Code", "Code.exe"),
					joinAbs(progFiles, "Microsoft VS Code", "Code.exe"),
					joinAbs(progFilesX86, "Microsoft VS Code", "Code.exe"),
				},
			},
			{
				id:       "cursor",
				name:     "Cursor",
				category: "IDE",
				candidates: []string{
					joinAbs(localAppData, "Programs", "cursor", "Cursor.exe"),
					joinAbs(localAppData, "Programs", "Cursor", "Cursor.exe"),
					joinAbs(progFiles, "Cursor", "Cursor.exe"),
				},
			},
			{
				id:       "windsurf",
				name:     "Windsurf",
				category: "IDE",
				candidates: []string{
					joinAbs(localAppData, "Programs", "Windsurf", "Windsurf.exe"),
					joinAbs(progFiles, "Windsurf", "Windsurf.exe"),
				},
			},
			{
				id:       "claude-desktop",
				name:     "Claude Desktop",
				category: "AI 工具",
				candidates: []string{
					discoverWindowsAnthropicClaudeAppExe(localAppData),
					joinAbs(localAppData, "AnthropicClaude", "claude.exe"),
					joinAbs(localAppData, "AnthropicClaude", "Claude.exe"),
					joinAbs(localAppData, "Programs", "Claude", "Claude.exe"),
					joinAbs(progFiles, "Claude", "Claude.exe"),
				},
			},
			{
				id:       "postman",
				name:     "Postman",
				category: "API 工具",
				candidates: []string{
					joinAbs(localAppData, "Postman", "Postman.exe"),
					joinAbs(localAppData, "Programs", "Postman", "Postman.exe"),
					joinAbs(progFiles, "Postman", "Postman.exe"),
				},
			},
		}
	case "darwin":
		home, _ := os.UserHomeDir()
		return []subAppPresetSpec{
			{
				id:       "vscode",
				name:     "Visual Studio Code",
				category: "IDE",
				candidates: []string{
					"/Applications/Visual Studio Code.app",
					joinAbs(home, "Applications", "Visual Studio Code.app"),
				},
			},
			{
				id:       "cursor",
				name:     "Cursor",
				category: "IDE",
				candidates: []string{
					"/Applications/Cursor.app",
					joinAbs(home, "Applications", "Cursor.app"),
				},
			},
			{
				id:       "windsurf",
				name:     "Windsurf",
				category: "IDE",
				candidates: []string{
					"/Applications/Windsurf.app",
					joinAbs(home, "Applications", "Windsurf.app"),
				},
			},
			{
				id:       "claude-desktop",
				name:     "Claude Desktop",
				category: "AI 工具",
				candidates: []string{
					"/Applications/Claude.app",
					joinAbs(home, "Applications", "Claude.app"),
				},
			},
			{
				id:       "postman",
				name:     "Postman",
				category: "API 工具",
				candidates: []string{
					"/Applications/Postman.app",
					joinAbs(home, "Applications", "Postman.app"),
				},
			},
		}
	default:
		return []subAppPresetSpec{
			{
				id:       "vscode",
				name:     "Visual Studio Code",
				category: "IDE",
				candidates: []string{
					"/usr/share/code/code",
					"/opt/visual-studio-code/code",
					"/usr/bin/code",
				},
			},
			{
				id:       "cursor",
				name:     "Cursor",
				category: "IDE",
				candidates: []string{
					"/usr/share/cursor/cursor",
					"/opt/cursor/cursor",
					"/opt/Cursor/cursor",
					"/usr/bin/cursor",
				},
			},
			{
				id:       "windsurf",
				name:     "Windsurf",
				category: "IDE",
				candidates: []string{
					"/usr/share/windsurf/windsurf",
					"/opt/windsurf/windsurf",
					"/opt/Windsurf/windsurf",
				},
			},
			{
				id:       "claude-desktop",
				name:     "Claude Desktop",
				category: "AI 工具",
				candidates: []string{
					"/usr/lib/claude-desktop/claude-desktop",
					"/opt/claude-desktop/claude-desktop",
					"/usr/bin/claude-desktop",
				},
			},
			{
				id:       "postman",
				name:     "Postman",
				category: "API 工具",
				candidates: []string{
					"/opt/Postman/Postman",
					"/opt/postman/Postman",
					"/usr/share/postman/Postman",
				},
			},
		}
	}
}
