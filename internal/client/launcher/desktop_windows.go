//go:build windows

package launcher

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"chatgpt-relay/internal/client/config"
)

func hideLauncherChildWindow(cmd *exec.Cmd) {
	if cmd != nil {
		cmd.SysProcAttr = &windows.SysProcAttr{HideWindow: true}
	}
}

const (
	appModelPackagesRegPath = `Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages`
	appxAllUserAppsRegPath  = `SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications`
)

func classifyOpenAIPackageFullName(fullName string) (priority int, pfn, version string, ok bool) {
	fullName = strings.TrimSpace(fullName)
	low := strings.ToLower(fullName)
	if low == "" || strings.Contains(low, "primaryruntime") {
		return 0, "", "", false
	}
	switch {
	case strings.HasPrefix(low, "openai.codex_"):
		priority = 0
	case strings.HasPrefix(low, "openai.codexbeta_"):
		priority = 1
	case strings.HasPrefix(low, "openai.chatgpt-desktop_"):
		priority = 2
	case strings.HasPrefix(low, "openai.chatgpt_"):
		priority = 3
	default:
		return 0, "", "", false
	}
	first := strings.IndexByte(fullName, '_')
	last := strings.LastIndexByte(fullName, '_')
	if first <= 0 || last <= first || last+1 >= len(fullName) {
		return 0, "", "", false
	}
	pfn = fullName[:first] + "_" + fullName[last+1:]
	rest := fullName[first+1:]
	if next := strings.IndexByte(rest, '_'); next > 0 {
		version = rest[:next]
	}
	return priority, pfn, version, true
}

type openAIAppModelEntry struct {
	fullName string
	pfn      string
	version  string
	priority int
	root     registry.Key
	regPath  string
}

func enumerateWindowsOpenAIAppModelEntries() []openAIAppModelEntry {
	var entries []openAIAppModelEntry
	scan := func(root registry.Key, regPath string) {
		key, err := registry.OpenKey(root, regPath, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			return
		}
		defer key.Close()
		names, err := key.ReadSubKeyNames(0)
		if err != nil {
			return
		}
		for _, name := range names {
			prio, pfn, ver, ok := classifyOpenAIPackageFullName(name)
			if !ok {
				continue
			}
			entries = append(entries, openAIAppModelEntry{
				fullName: name,
				pfn:      pfn,
				version:  ver,
				priority: prio,
				root:     root,
				regPath:  regPath,
			})
		}
	}
	scan(registry.CURRENT_USER, appModelPackagesRegPath)
	scan(registry.LOCAL_MACHINE, appxAllUserAppsRegPath)
	if usersKey, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS); err == nil {
		if sids, err := usersKey.ReadSubKeyNames(0); err == nil {
			for _, sid := range sids {
				if !strings.HasPrefix(sid, "S-1-5-21-") || strings.HasSuffix(strings.ToLower(sid), "_classes") {
					continue
				}
				scan(registry.USERS, sid+`\`+appModelPackagesRegPath)
			}
		}
		usersKey.Close()
	}
	sortOpenAIAppModelEntries(entries)
	return entries
}

func sortOpenAIAppModelEntries(entries []openAIAppModelEntry) {
	slices.SortFunc(entries, func(a, b openAIAppModelEntry) int {
		if a.priority != b.priority {
			if a.priority < b.priority {
				return -1
			}
			return 1
		}
		// Newer package versions first using numeric comparison (e.g. 26.1215.2850.0 > 26.9.0.0).
		if cmp := config.CompareVersions(b.version, a.version); cmp != 0 {
			return cmp
		}
		return strings.Compare(strings.ToLower(b.fullName), strings.ToLower(a.fullName))
	})
}

// discoverWindowsDesktopPFNsFromRegistry returns installed OpenAI MSIX PackageFamilyNames
// in <1ms using pure Win32 Registry APIs (immune to AV/360 PowerShell blocking).
func discoverWindowsDesktopPFNsFromRegistry() []string {
	entries := enumerateWindowsOpenAIAppModelEntries()
	if len(entries) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(entries))
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		low := strings.ToLower(e.pfn)
		if _, dup := seen[low]; dup {
			continue
		}
		seen[low] = struct{}{}
		out = append(out, e.pfn)
	}
	return out
}

// DiscoverWindowsOpenAIDesktopVersion returns the installed OpenAI ChatGPT / Codex MSIX
// package family name and version directly from the Windows AppModel registry in <1ms.
func DiscoverWindowsOpenAIDesktopVersion() (pfn, version string) {
	for _, e := range enumerateWindowsOpenAIAppModelEntries() {
		if e.version != "" {
			return e.pfn, e.version
		}
	}
	return "", ""
}

// discoverWindowsCodexPackageRootsDefault inspects HKCU/HKLM AppModel package registries
// to locate installed OpenAI Desktop MSIX install roots (<PackageRootFolder>) in <1ms,
// preferring OpenAI.Codex_* -> OpenAI.CodexBeta_* -> OpenAI.ChatGPT-Desktop_* -> OpenAI.ChatGPT_*
// and excluding OpenAI.CodexPrimaryRuntime.* helper packages.
func discoverWindowsCodexPackageRootsDefault() []string {
	entries := enumerateWindowsOpenAIAppModelEntries()
	if len(entries) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(entries))
	var roots []string
	for _, e := range entries {
		sk, err := registry.OpenKey(e.root, e.regPath+`\`+e.fullName, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		root, _, err := sk.GetStringValue("PackageRootFolder")
		_ = sk.Close()
		if err != nil {
			continue
		}
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		lowRoot := strings.ToLower(root)
		if _, dup := seen[lowRoot]; dup {
			continue
		}
		seen[lowRoot] = struct{}{}
		roots = append(roots, root)
	}
	return roots
}

// WindowsRegistryPathDirs reads user + machine PATH entries directly from the Windows
// Registry so long-running tray/daemon processes still discover tools installed after login.
func WindowsRegistryPathDirs() []string {
	var dirs []string
	seen := make(map[string]struct{})
	addRaw := func(raw string) {
		for _, part := range filepath.SplitList(raw) {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			expanded := expandWindowsEnvVars(part)
			cleaned := filepath.Clean(expanded)
			if cleaned == "" || cleaned == "." {
				continue
			}
			low := strings.ToLower(cleaned)
			if _, dup := seen[low]; dup {
				continue
			}
			seen[low] = struct{}{}
			dirs = append(dirs, cleaned)
		}
	}
	addRaw(os.Getenv("PATH"))
	readEnvPath := func(root registry.Key, subPath string) {
		k, err := registry.OpenKey(root, subPath, registry.QUERY_VALUE)
		if err != nil {
			return
		}
		defer k.Close()
		if v, _, err := k.GetStringValue("Path"); err == nil && v != "" {
			addRaw(v)
		}
	}
	readEnvPath(registry.CURRENT_USER, `Environment`)
	readEnvPath(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`)
	return dirs
}

func expandWindowsEnvVars(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		return s
	}
	buf := make([]uint16, 1024)
	n, err := windows.ExpandEnvironmentStrings(p, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		return s
	}
	if int(n) > len(buf) {
		buf = make([]uint16, n+1)
		n, err = windows.ExpandEnvironmentStrings(p, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 {
			return s
		}
	}
	return windows.UTF16ToString(buf[:n])
}

// DiscoverWindowsAntigravityInstall inspects Windows Uninstall registry hives for
// Antigravity desktop (strictly excluding Antigravity IDE) and returns its executable
// path and DisplayVersion in <1ms without relying on WinGet.
func DiscoverWindowsAntigravityInstall() (exePath, version string) {
	hives := []struct {
		root registry.Key
		path string
	}{
		{registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.LOCAL_MACHINE, `Software\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.LOCAL_MACHINE, `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`},
	}
	for _, hive := range hives {
		parent, err := registry.OpenKey(hive.root, hive.path, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		names, err := parent.ReadSubKeyNames(0)
		_ = parent.Close()
		if err != nil {
			continue
		}
		for _, sub := range names {
			k, err := registry.OpenKey(hive.root, hive.path+`\`+sub, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			displayName, _, _ := k.GetStringValue("DisplayName")
			displayVer, _, _ := k.GetStringValue("DisplayVersion")
			displayIcon, _, _ := k.GetStringValue("DisplayIcon")
			installLoc, _, _ := k.GetStringValue("InstallLocation")
			_ = k.Close()

			if !isAntigravityDesktopUninstallEntry(displayName, displayIcon, installLoc) {
				continue
			}
			candExe := extractAntigravityExeFromUninstall(displayIcon, installLoc)
			ver := strings.TrimSpace(displayVer)
			if candExe != "" {
				if _, serr := os.Stat(candExe); serr == nil {
					return candExe, ver
				}
			}
			if ver != "" && version == "" {
				version = ver
			}
		}
	}
	return exePath, version
}

func isAntigravityDesktopUninstallEntry(displayName, displayIcon, installLoc string) bool {
	lowName := strings.ToLower(strings.TrimSpace(displayName))
	if lowName == "" {
		return false
	}
	// Exclude "Antigravity IDE (User)" and unrelated tools.
	if strings.Contains(lowName, "antigravity ide") {
		return false
	}
	if lowName == "antigravity" || strings.HasPrefix(lowName, "antigravity ") {
		lowIcon := strings.ToLower(displayIcon)
		lowLoc := strings.ToLower(installLoc)
		if strings.Contains(lowIcon, "antigravity ide") || strings.Contains(lowLoc, "antigravity ide") {
			return false
		}
		return true
	}
	return false
}

func extractAntigravityExeFromUninstall(displayIcon, installLoc string) string {
	icon := strings.TrimSpace(displayIcon)
	if icon != "" {
		if idx := strings.LastIndexByte(icon, ','); idx > 0 {
			icon = icon[:idx]
		}
		icon = strings.Trim(strings.TrimSpace(icon), `"`)
		if strings.EqualFold(filepath.Base(icon), "antigravity.exe") {
			return icon
		}
	}
	loc := strings.Trim(strings.TrimSpace(installLoc), `"`)
	if loc != "" {
		return filepath.Join(loc, "Antigravity.exe")
	}
	return ""
}

// DiscoverWindowsClaudeDesktopInstall inspects Windows Uninstall registry hives for
// Anthropic Claude Desktop (preferring direct app-*\claude.exe Electron binary).
func DiscoverWindowsClaudeDesktopInstall() (exePath, version string) {
	hives := []struct {
		root registry.Key
		path string
	}{
		{registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.LOCAL_MACHINE, `Software\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.LOCAL_MACHINE, `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`},
	}
	for _, hive := range hives {
		parent, err := registry.OpenKey(hive.root, hive.path, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		names, err := parent.ReadSubKeyNames(0)
		_ = parent.Close()
		if err != nil {
			continue
		}
		for _, sub := range names {
			k, err := registry.OpenKey(hive.root, hive.path+`\`+sub, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			displayName, _, _ := k.GetStringValue("DisplayName")
			displayVer, _, _ := k.GetStringValue("DisplayVersion")
			displayIcon, _, _ := k.GetStringValue("DisplayIcon")
			installLoc, _, _ := k.GetStringValue("InstallLocation")
			publisher, _, _ := k.GetStringValue("Publisher")
			_ = k.Close()

			if !isClaudeDesktopUninstallEntry(displayName, publisher, displayIcon, installLoc) {
				continue
			}
			candExe := extractClaudeDesktopExeFromUninstall(displayIcon, installLoc)
			ver := strings.TrimSpace(displayVer)
			if candExe != "" {
				if _, serr := os.Stat(candExe); serr == nil {
					return candExe, ver
				}
			}
			if ver != "" && version == "" {
				version = ver
			}
		}
	}
	return exePath, version
}

func isClaudeDesktopUninstallEntry(displayName, publisher, displayIcon, installLoc string) bool {
	lowName := strings.ToLower(strings.TrimSpace(displayName))
	if lowName == "" || strings.Contains(lowName, "claude code") || strings.Contains(lowName, "cli") {
		return false
	}
	lowPub := strings.ToLower(strings.TrimSpace(publisher))
	lowLoc := strings.ToLower(strings.TrimSpace(installLoc))
	lowIcon := strings.ToLower(strings.TrimSpace(displayIcon))
	if lowName == "claude" || lowName == "claude desktop" {
		return lowPub == "" || strings.Contains(lowPub, "anthropic") || strings.Contains(lowLoc, "anthropic") || strings.Contains(lowIcon, "anthropic")
	}
	return strings.Contains(lowPub, "anthropic") && strings.Contains(lowName, "claude")
}

func extractClaudeDesktopExeFromUninstall(displayIcon, installLoc string) string {
	loc := strings.Trim(strings.TrimSpace(installLoc), `"`)
	if loc != "" {
		if appExe := discoverNewestClaudeAppSubdirExe(loc); appExe != "" {
			return appExe
		}
		for _, name := range []string{"claude.exe", "Claude.exe"} {
			cand := filepath.Join(loc, name)
			if _, err := os.Stat(cand); err == nil {
				return cand
			}
		}
	}
	icon := strings.TrimSpace(displayIcon)
	if icon != "" {
		if idx := strings.LastIndexByte(icon, ','); idx > 0 {
			icon = icon[:idx]
		}
		icon = strings.Trim(strings.TrimSpace(icon), `"`)
		if strings.EqualFold(filepath.Base(icon), "claude.exe") {
			if appExe := discoverNewestClaudeAppSubdirExe(filepath.Dir(icon)); appExe != "" {
				return appExe
			}
			return icon
		}
	}
	return ""
}

// DiscoverWindowsClaudeDesktopMSIXExe locates an installed Anthropic Claude Desktop MSIX
// package (`Claude_*`) directly via Windows AppModel / AppxAllUserStore registry hives
// in <1ms (zero PowerShell), returning `<PackageRootFolder>\app\claude.exe` for newest version.
func DiscoverWindowsClaudeDesktopMSIXExe() string {
	exe, _ := DiscoverWindowsClaudeDesktopMSIX()
	return exe
}

// DiscoverWindowsClaudeDesktopMSIX returns the executable and version of the same installed package.
func DiscoverWindowsClaudeDesktopMSIX() (string, string) {
	type msixCand struct {
		version  string
		fullName string
		rootDir  string
	}
	var cands []msixCand
	seen := make(map[string]struct{})
	addPkg := func(fullName, rootDir string) {
		fullName = strings.TrimSpace(fullName)
		low := strings.ToLower(fullName)
		if !strings.HasPrefix(low, "claude_") {
			return
		}
		if _, dup := seen[low]; dup {
			return
		}
		rest := fullName[len("claude_"):]
		ver := rest
		if idx := strings.IndexByte(rest, '_'); idx > 0 {
			ver = rest[:idx]
		}
		if rootDir == "" {
			if pf := strings.TrimSpace(os.Getenv("ProgramFiles")); pf != "" {
				rootDir = filepath.Join(pf, "WindowsApps", fullName)
			}
		}
		if rootDir == "" {
			return
		}
		seen[low] = struct{}{}
		cands = append(cands, msixCand{version: ver, fullName: fullName, rootDir: rootDir})
	}
	scanRepo := func(root registry.Key, regPath string) {
		key, err := registry.OpenKey(root, regPath, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			return
		}
		defer key.Close()
		names, err := key.ReadSubKeyNames(0)
		if err != nil {
			return
		}
		for _, name := range names {
			if !strings.HasPrefix(strings.ToLower(name), "claude_") {
				continue
			}
			var pkgRoot string
			if sk, serr := registry.OpenKey(root, regPath+`\`+name, registry.QUERY_VALUE); serr == nil {
				pkgRoot, _, _ = sk.GetStringValue("PackageRootFolder")
				_ = sk.Close()
			}
			addPkg(name, strings.TrimSpace(pkgRoot))
		}
	}
	scanRepo(registry.CURRENT_USER, appModelPackagesRegPath)
	scanRepo(registry.LOCAL_MACHINE, appxAllUserAppsRegPath)
	if storeKey, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore`, registry.ENUMERATE_SUB_KEYS); err == nil {
		if subNames, err := storeKey.ReadSubKeyNames(0); err == nil {
			for _, sub := range subNames {
				if !strings.HasPrefix(sub, "S-1-5-21-") {
					continue
				}
				scanRepo(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\`+sub)
			}
		}
		_ = storeKey.Close()
	}
	if len(cands) == 0 {
		return "", ""
	}
	slices.SortFunc(cands, func(a, b msixCand) int {
		if cmp := config.CompareVersions(b.version, a.version); cmp != 0 {
			return cmp
		}
		return strings.Compare(strings.ToLower(b.fullName), strings.ToLower(a.fullName))
	})
	for _, c := range cands {
		for _, rel := range []string{
			filepath.Join("app", "claude.exe"),
			filepath.Join("app", "Claude.exe"),
			"claude.exe",
			"Claude.exe",
		} {
			p := filepath.Join(c.rootDir, rel)
			if info, err := os.Stat(p); err == nil && !info.IsDir() {
				return p, c.version
			}
		}
	}
	return "", ""
}
