package launcher

import (
	"fmt"
	"net"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// DesktopInstanceInfo describes one running ChatGPT / Codex Desktop main process.
type DesktopInstanceInfo struct {
	PID           int    `json:"pid"`
	ProcessName   string `json:"process_name"`
	Managed       bool   `json:"managed"`
	Uninspectable bool   `json:"uninspectable,omitempty"`
	ProxyAddr     string `json:"-"`
}

// isDesktopHelperCommandLine reports whether a Chromium / Electron / Owl command line
// belongs to a child/helper process (renderer, gpu, utility, crashpad) rather than a
// main top-level Desktop application window.
func isDesktopHelperCommandLine(cmdLine string) bool {
	low := strings.ToLower(cmdLine)
	if strings.Contains(low, "--type=") ||
		strings.Contains(low, "--crashpad-handler") ||
		strings.Contains(low, "--monitor-self") {
		return true
	}
	return strings.Contains(low, "--database=") && strings.Contains(low, "--metrics-dir=")
}

// DesktopConflictError is returned when one or more unmanaged ChatGPT / Codex Desktop
// instances are already running and would hijack a new launch via Electron's single-instance lock.
type DesktopConflictError struct {
	Instances []DesktopInstanceInfo `json:"instances"`
	Message   string                `json:"message"`
}

func (e *DesktopConflictError) Error() string {
	if e == nil {
		return ""
	}
	if strings.TrimSpace(e.Message) != "" {
		return e.Message
	}
	return fmt.Sprintf("检测到 %d 个未托管的 ChatGPT / Codex 桌面端进程正在运行，请先关闭后重新启动", len(e.Instances))
}

var (
	inspectRunningDesktopInstancesFn  = inspectRunningDesktopInstancesPlatform
	terminateUnmanagedDesktopFn       = terminateUnmanagedDesktopPlatform
	terminateManagedDesktopForProxyFn = terminateManagedDesktopPlatform
	terminateTransparentDesktopFn     = terminateTransparentDesktopPlatform
	terminateManagedWebBrowserFn      = terminateManagedWebBrowserPlatform
	isProcessAliveFn                  = isProcessAlivePlatform
)

func normalizeLoopbackProxyAddr(addr string) string {
	addr = strings.ToLower(strings.TrimSpace(addr))
	if addr == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	switch host {
	case "localhost", "::1":
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// extractManagedDesktopProxyAddr parses our relay-injected proxy flags from a Desktop
// or managed Web browser process command line. Requires BOTH a loopback --proxy-server
// (127.0.0.1 / localhost / [::1]) AND --proxy-bypass-list=localhost;127.0.0.1;::1 so
// third-party proxies like Clash Verge (--proxy-server=http://127.0.0.1:7897) are never
// misclassified as managed.
func extractManagedDesktopProxyAddr(cmdLine string) (string, bool) {
	low := strings.ToLower(cmdLine)
	hasBypass := strings.Contains(low, "--proxy-bypass-list=localhost;127.0.0.1;::1") ||
		strings.Contains(low, `--proxy-bypass-list="localhost;127.0.0.1;::1"`)
	if !hasBypass {
		return "", false
	}
	for _, prefix := range []string{
		`--proxy-server="http://127.0.0.1:`,
		`--proxy-server=http://127.0.0.1:`,
		`--proxy-server="http://localhost:`,
		`--proxy-server=http://localhost:`,
		`--proxy-server="http://[::1]:`,
		`--proxy-server=http://[::1]:`,
	} {
		idx := strings.Index(low, prefix)
		if idx < 0 {
			continue
		}
		rest := low[idx+len(prefix):]
		end := 0
		for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
			end++
		}
		if end == 0 {
			continue
		}
		portStr := rest[:end]
		p, err := strconv.Atoi(portStr)
		if err != nil || p <= 0 || p > 65535 {
			continue
		}
		return "127.0.0.1:" + portStr, true
	}
	return "", false
}

func isManagedDesktopCommandLine(cmdLine string) bool {
	_, ok := extractManagedDesktopProxyAddr(cmdLine)
	return ok
}

func managedInstanceMatchesProxy(inst DesktopInstanceInfo, wantProxyAddr string) bool {
	if !inst.Managed {
		return false
	}
	want := normalizeLoopbackProxyAddr(wantProxyAddr)
	if want == "" {
		return true
	}
	return normalizeLoopbackProxyAddr(inst.ProxyAddr) == want
}

func isManagedWebBrowserCommandLine(cmdLine, browserProfileDir, wantProxyAddr string) bool {
	if strings.TrimSpace(browserProfileDir) == "" {
		return false
	}
	low := strings.ToLower(cmdLine)
	if strings.Contains(low, "--type=") {
		return false
	}
	proxyAddr, ok := extractManagedDesktopProxyAddr(cmdLine)
	if !ok {
		return false
	}
	if want := normalizeLoopbackProxyAddr(wantProxyAddr); want != "" && normalizeLoopbackProxyAddr(proxyAddr) != want {
		return false
	}
	profile := strings.ToLower(strings.ReplaceAll(filepath.Clean(strings.TrimSpace(browserProfileDir)), `\`, "/"))
	line := strings.ReplaceAll(low, `\`, "/")
	// Accept both Chromium quoting forms, without matching a prefix of a
	// sibling profile (including a quoted path with a space suffix).
	if strings.Count(line, "--user-data-dir=") != 1 {
		return false
	}
	before, value, _ := strings.Cut(line, "--user-data-dir=")
	quoted := strings.HasSuffix(before, `"`) || strings.HasPrefix(value, `"`)
	before = strings.TrimSuffix(before, `"`)
	if before != "" && !strings.HasSuffix(before, " ") && !strings.HasSuffix(before, "\t") {
		return false
	}
	value = strings.TrimPrefix(value, `"`)
	tail, ok := strings.CutPrefix(value, profile)
	if !ok {
		return false
	}
	if quoted {
		tail, ok = strings.CutPrefix(tail, `"`)
		if !ok {
			return false
		}
	}
	if tail == "" {
		return true
	}
	if tail[0] == ' ' || tail[0] == '\t' {
		rest := strings.TrimSpace(tail)
		return rest == "" || strings.HasPrefix(rest, "--") || strings.HasPrefix(rest, `"--`)
	}
	return false
}

func isUnixWebBrowserCommand(cmdLine string) bool {
	trimmed := strings.TrimSpace(cmdLine)
	if trimmed == "" {
		return false
	}
	low := strings.ToLower(trimmed)
	if strings.Contains(low, "--type=") ||
		strings.Contains(low, "relay-client") ||
		strings.Contains(low, "relay-tray") ||
		strings.Contains(low, "relay-net-helper") {
		return false
	}
	for _, marker := range []string{
		"/google chrome.app/contents/macos/",
		"/microsoft edge.app/contents/macos/",
		"/chromium.app/contents/macos/",
	} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return false
	}
	base := strings.ToLower(path.Base(strings.ReplaceAll(strings.Trim(fields[0], `"'`), `\`, "/")))
	switch base {
	case "chrome", "google-chrome", "chromium", "chromium-browser", "msedge", "microsoft-edge":
		return true
	default:
		return false
	}
}

func parseUnixManagedWebBrowserPSOutput(out, browserProfileDir, wantProxyAddr string) []int {
	var pids []int
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		sp := strings.IndexAny(line, " \t")
		if sp <= 0 {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(line[:sp]))
		if err != nil || pid <= 0 {
			continue
		}
		cmdLine := strings.TrimSpace(line[sp+1:])
		if !isUnixWebBrowserCommand(cmdLine) {
			continue
		}
		if isManagedWebBrowserCommandLine(cmdLine, browserProfileDir, wantProxyAddr) {
			pids = append(pids, pid)
		}
	}
	return pids
}

func isUnixDesktopProcessCommand(cmdLine string) (string, bool) {
	trimmed := strings.TrimSpace(cmdLine)
	if trimmed == "" {
		return "", false
	}
	low := strings.ToLower(trimmed)
	// Skip Electron renderer/gpu/utility/crashpad helper processes and our own relay binaries.
	if strings.Contains(low, "--type=") ||
		strings.Contains(low, "relay-client") ||
		strings.Contains(low, "relay-tray") ||
		strings.Contains(low, "relay-net-helper") {
		return "", false
	}
	// macOS ps prints unquoted paths with spaces. Check the bundle's main
	// executable as well as its name, not just the first word of argv.
	exe := strings.TrimLeft(low, `"'`)
	if strings.Contains(exe, "/extension-host/") || strings.HasPrefix(exe, "chatgpt for chrome") ||
		strings.Contains(exe, "/chatgpt for chrome") {
		return "", false
	}
	if strings.Contains(exe, ".app/contents/") {
		// A bundle mentioned in another executable's arguments is not a match.
		if !strings.HasPrefix(exe, "/") {
			return "", false
		}
		for _, name := range []string{"ChatGPT", "Codex"} {
			base := strings.ToLower(name)
			marker := "/" + base + ".app/contents/macos/" + base
			before, after, found := strings.Cut(exe, marker)
			if !found || strings.Contains(before, ".app/contents/") || strings.Contains(before, " -") {
				continue
			}
			after = strings.TrimLeft(after, `"'`)
			if after == "" || strings.HasPrefix(after, " -") || strings.HasPrefix(after, "\t-") {
				return name, true
			}
		}
		return "", false
	}
	// Direct desktop executable name (never bare "codex" CLI).
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return "", false
	}
	base := strings.ToLower(path.Base(strings.ReplaceAll(strings.Trim(fields[0], `"'`), `\`, "/")))
	switch base {
	case "chatgpt", "chatgpt-desktop", "codex-desktop":
		return path.Base(strings.ReplaceAll(strings.Trim(fields[0], `"'`), `\`, "/")), true
	default:
		return "", false
	}
}

// parseUnixDesktopPSOutput parses `ps -eo pid=,args=` output into running Desktop main instances.
func parseUnixDesktopPSOutput(out string) []DesktopInstanceInfo {
	var mains []DesktopInstanceInfo
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		sp := strings.IndexAny(line, " \t")
		if sp <= 0 {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(line[:sp]))
		if err != nil || pid <= 0 {
			continue
		}
		cmdLine := strings.TrimSpace(line[sp+1:])
		procName, ok := isUnixDesktopProcessCommand(cmdLine)
		if !ok {
			continue
		}
		proxyAddr, managed := extractManagedDesktopProxyAddr(cmdLine)
		mains = append(mains, DesktopInstanceInfo{
			PID:         pid,
			ProcessName: procName,
			Managed:     managed,
			ProxyAddr:   proxyAddr,
		})
	}
	return mains
}

// InspectRunningDesktopInstances returns all running ChatGPT / Codex Desktop main instances.
func InspectRunningDesktopInstances() []DesktopInstanceInfo {
	return inspectRunningDesktopInstancesFn()
}

// FindUnmanagedDesktopInstances returns running Desktop main instances that were NOT
// launched with local ChatGPT Relay proxy routing.
func FindUnmanagedDesktopInstances() []DesktopInstanceInfo {
	return desktopConflicts(inspectRunningDesktopInstancesFn(), "")
}

func desktopConflicts(all []DesktopInstanceInfo, wantProxy string) []DesktopInstanceInfo {
	var unmanaged []DesktopInstanceInfo
	for _, inst := range all {
		if !managedInstanceMatchesProxy(inst, wantProxy) {
			unmanaged = append(unmanaged, inst)
		}
	}
	return unmanaged
}

// ScanDesktopConflicts also reports an instance still using an old Relay port.
// It remains marked Managed so it cannot be closed as an unmanaged instance.
// The boolean reports a window already using this Relay port. It can own
// the singleton even when its previous local session has ended.
func ScanDesktopConflicts(proxy string) ([]DesktopInstanceInfo, bool, error) {
	all, err := ScanDesktopInstances()
	conflicts := desktopConflicts(all, proxy)
	return conflicts, proxy != "" && len(all) > len(conflicts), err
}

// FindManagedDesktopInstances returns running Desktop main instances that WERE launched
// with local ChatGPT Relay proxy routing.
func FindManagedDesktopInstances() []DesktopInstanceInfo {
	all := inspectRunningDesktopInstancesFn()
	var managed []DesktopInstanceInfo
	for _, inst := range all {
		if inst.Managed {
			managed = append(managed, inst)
		}
	}
	return managed
}

// HasRunningDesktopInstance reports whether any ChatGPT / Codex Desktop instance is running.
func HasRunningDesktopInstance() bool {
	return len(inspectRunningDesktopInstancesFn()) > 0
}

// HasRunningManagedDesktopInstance reports whether a ChatGPT / Codex Desktop instance
// launched with ChatGPT Relay managed proxy routing is currently running.
func HasRunningManagedDesktopInstance() bool {
	for _, inst := range inspectRunningDesktopInstancesFn() {
		if inst.Managed {
			return true
		}
	}
	return false
}

// TerminateUnmanagedDesktopInstances terminates unmanaged ChatGPT / Codex Desktop instances
// so a fresh managed instance can acquire Electron's single-instance lock cleanly.
func TerminateUnmanagedDesktopInstances() (int, error) {
	return terminateUnmanagedDesktopFn()
}

// TerminateManagedDesktopInstances terminates ALL managed ChatGPT / Codex Desktop instances
// launched by ChatGPT Relay (strictly sparing unmanaged personal instances) so stopping the
// local daemon releases Electron's single-instance lock and allows official account login.
func TerminateManagedDesktopInstances() (int, error) {
	return terminateManagedDesktopForProxyFn("")
}

// TerminateManagedDesktopInstancesForProxy terminates managed ChatGPT / Codex Desktop
// instances routed to proxyAddr (or all managed instances if proxyAddr is empty), strictly
// sparing unmanaged personal instances and instances belonging to other proxy ports.
func TerminateManagedDesktopInstancesForProxy(proxyAddr string) (int, error) {
	return terminateManagedDesktopForProxyFn(proxyAddr)
}

// TerminateTransparentDesktopInstances terminates Desktop instances (and child Codex
// app-servers) when ChatGPT Relay launched Desktop in transparent mode (where no
// --proxy-server flag is present on the command line). Callers MUST gate this with
// HasActiveTransparentDesktopLease(backupDir) so personal Desktop windows are spared.
func TerminateTransparentDesktopInstances() (int, error) {
	return terminateTransparentDesktopFn()
}

// TerminateManagedWebBrowserInstances closes relay-managed isolated ChatGPT Web App
// browser windows matching BOTH browserProfileDir and our managed proxy flags, strictly
// leaving the user's normal personal browser windows untouched.
func TerminateManagedWebBrowserInstances(browserProfileDir, proxyAddr string) (int, error) {
	if strings.TrimSpace(browserProfileDir) == "" {
		return 0, nil
	}
	return terminateManagedWebBrowserFn(browserProfileDir, proxyAddr)
}

// CheckAndResolveDesktopConflict verifies no unmanaged Desktop instance will hijack the
// launch. When restartUnmanaged is true, it terminates unmanaged instances first.
func CheckAndResolveDesktopConflict(restartUnmanaged bool) error {
	unmanaged := FindUnmanagedDesktopInstances()
	if len(unmanaged) == 0 {
		return nil
	}
	for _, inst := range unmanaged {
		if inst.Uninspectable {
			return fmt.Errorf("检测到无法核实的桌面实例（PID %d）。请先手动确认并退出该窗口，再从 Relay 启动。", inst.PID)
		}
	}
	if restartUnmanaged {
		if _, err := TerminateUnmanagedDesktopInstances(); err != nil {
			return fmt.Errorf("关闭未托管桌面端实例失败: %w", err)
		}
		if still := FindUnmanagedDesktopInstances(); len(still) > 0 {
			return &DesktopConflictError{
				Instances: still,
				Message:   "仍有未托管的 ChatGPT / Codex 桌面端实例未完全退出，请手动关闭后重试。",
			}
		}
		return nil
	}
	return &DesktopConflictError{
		Instances: unmanaged,
		Message:   "检测到已有未托管的 ChatGPT / Codex 桌面端窗口在运行。由于 Electron 单实例锁，直接启动会被旧窗口接管并跳过本地代理导致要求登录；请先关闭旧窗口，或点击「关闭未托管实例并重新启动」。",
	}
}
