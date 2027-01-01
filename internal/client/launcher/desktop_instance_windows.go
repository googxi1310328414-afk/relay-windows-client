//go:build windows

package launcher

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modNtdll                   = windows.NewLazySystemDLL("ntdll.dll")
	procNtQueryInformationProc = modNtdll.NewProc("NtQueryInformationProcess")
)

const (
	processCommandLineInformation = 60
	statusInfoLengthMismatch      = 0xC0000004
	statusBufferTooSmall          = 0xC0000023
	statusBufferOverflow          = 0x80000005
)

func decodeNTUnicodeStringFromBuffer(buf []byte, baseAddr uintptr) (string, bool) {
	ptrSize := unsafe.Sizeof(uintptr(0))
	hdrSize := ptrSize * 2 // UNICODE_STRING: Length(2) + MaxLength(2) + [pad(4) on 64-bit] + Buffer(ptrSize)
	if uintptr(len(buf)) < hdrSize {
		return "", false
	}
	byteLen := int(binary.LittleEndian.Uint16(buf[0:2]))
	if byteLen == 0 {
		return "", true
	}
	var bufPtr uintptr
	if ptrSize == 8 {
		bufPtr = uintptr(binary.LittleEndian.Uint64(buf[8:16]))
	} else {
		bufPtr = uintptr(binary.LittleEndian.Uint32(buf[4:8]))
	}
	if bufPtr < baseAddr {
		return "", false
	}
	offset := int(bufPtr - baseAddr)
	if offset < int(hdrSize) || offset+byteLen > len(buf) {
		return "", false
	}
	n := byteLen / 2
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		u16[i] = binary.LittleEndian.Uint16(buf[offset+i*2 : offset+i*2+2])
	}
	return string(utf16.Decode(u16)), true
}

func queryProcessCommandLineWin32(pid uint32) (string, bool) {
	if pid == 0 {
		return "", false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(h)

	buf := make([]byte, 4096)
	for attempt := 0; attempt < 2; attempt++ {
		var retLen uint32
		baseAddr := uintptr(unsafe.Pointer(&buf[0]))
		r1, _, _ := procNtQueryInformationProc.Call(
			uintptr(h),
			uintptr(processCommandLineInformation),
			baseAddr,
			uintptr(len(buf)),
			uintptr(unsafe.Pointer(&retLen)),
		)
		runtime.KeepAlive(buf)
		status := uint32(r1)
		if status == 0 {
			return decodeNTUnicodeStringFromBuffer(buf, baseAddr)
		}
		if (status == statusInfoLengthMismatch || status == statusBufferTooSmall || status == statusBufferOverflow) && retLen > uint32(len(buf)) && retLen <= 1<<20 {
			buf = make([]byte, retLen)
			continue
		}
		break
	}
	return "", false
}

func isDesktopExeName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	return low == "chatgpt.exe" || low == "chatgpt-desktop.exe"
}

func isDesktopCandidateExeName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	return low == "chatgpt.exe" || low == "chatgpt-desktop.exe" || low == "codex.exe"
}

func isManagedDesktopChildExeName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	return low == "chatgpt.exe" ||
		low == "chatgpt-desktop.exe" ||
		low == "codex.exe" ||
		low == "skydive.exe" ||
		low == "codex-code-mode-host.exe" ||
		low == "codex-computer-use-swift.exe"
}

func snapshotAllParentPIDs() (map[int]int, map[int]string) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, nil
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil, nil
	}
	parentByPID := make(map[int]int, 256)
	nameByPID := make(map[int]string, 256)
	for {
		pid := int(pe.ProcessID)
		parentByPID[pid] = int(pe.ParentProcessID)
		nameByPID[pid] = windows.UTF16ToString(pe.ExeFile[:])
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return parentByPID, nameByPID
}

type desktopPIDEntry struct {
	visible   bool
	pid       uint32
	parentPID uint32
	name      string
}

func snapshotDesktopPIDs() []desktopPIDEntry {
	pids, _ := scanDesktopPIDs()
	return pids
}

// Use window ownership only. Titles and user-visible text are never read.
var desktopWindowCallback = windows.NewCallback(func(hwnd windows.HWND, data unsafe.Pointer) uintptr {
	if windows.IsWindowVisible(hwnd) {
		var pid uint32
		windows.GetWindowThreadProcessId(hwnd, &pid)
		pids := *(*[]desktopPIDEntry)(data)
		for i := range pids {
			if pids[i].pid == pid {
				pids[i].visible = true
			}
		}
	}
	return 1
})

func scanDesktopPIDs() ([]desktopPIDEntry, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil, err
	}
	var out []desktopPIDEntry
	for {
		name := windows.UTF16ToString(pe.ExeFile[:])
		if isDesktopCandidateExeName(name) {
			out = append(out, desktopPIDEntry{
				pid:       pe.ProcessID,
				parentPID: pe.ParentProcessID,
				name:      name,
			})
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			if err != windows.ERROR_NO_MORE_FILES {
				return nil, err
			}
			break
		}
	}
	if len(out) > 0 {
		if err := windows.EnumWindows(desktopWindowCallback, unsafe.Pointer(&out)); err != nil {
			return out, err
		}
	}
	return out, nil
}

type winProcessCmd struct {
	ProcessId   int    `json:"ProcessId"`
	Name        string `json:"Name"`
	CommandLine string `json:"CommandLine"`
}

func encodePowerShellUTF16LE(script string) string {
	u16 := utf16.Encode([]rune(script))
	raw := make([]byte, len(u16)*2)
	for i, v := range u16 {
		raw[i*2] = byte(v)
		raw[i*2+1] = byte(v >> 8)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func queryDesktopCommandLines() ([]winProcessCmd, error) {
	return queryDesktopCommandLinesForPIDs(snapshotDesktopPIDs())
}

func queryDesktopCommandLinesForPIDs(pids []desktopPIDEntry) ([]winProcessCmd, error) {
	if len(pids) == 0 {
		return nil, nil
	}
	// Fast native path: read each process command line directly via NtQueryInformationProcess (~0.2ms, no subprocess).
	nativeByPID := make(map[int]winProcessCmd, len(pids))
	var nativeList []winProcessCmd
	missingDesktop := false
	for _, p := range pids {
		if cmdLine, ok := queryProcessCommandLineWin32(p.pid); ok && strings.TrimSpace(cmdLine) != "" {
			item := winProcessCmd{
				ProcessId:   int(p.pid),
				Name:        p.name,
				CommandLine: cmdLine,
			}
			nativeByPID[item.ProcessId] = item
			nativeList = append(nativeList, item)
		} else if isDesktopExeName(p.name) || p.visible {
			missingDesktop = true
		}
	}
	if len(nativeList) > 0 && !missingDesktop {
		return nativeList, nil
	}

	// Fallback: PowerShell -EncodedCommand (immune to command-line quote stripping)
	// when native Win32 inspection missed one or more Desktop processes (e.g., AV/360
	// blocking OpenProcess on ChatGPT.exe while allowing standalone codex.exe).
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	script := `try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch {}; $p = @(Get-CimInstance Win32_Process -Filter "Name='ChatGPT.exe' OR Name='chatgpt-desktop.exe' OR Name='Codex.exe'" -ErrorAction SilentlyContinue | Select-Object ProcessId, Name, CommandLine); if ($p.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject $p -Compress }`
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encodePowerShellUTF16LE(script))
	cmd.SysProcAttr = &windows.SysProcAttr{HideWindow: true}
	raw, err := cmd.Output()
	if err != nil {
		if len(nativeList) > 0 {
			return nativeList, nil
		}
		return nil, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "[]" {
		return nativeList, nil
	}
	var psList []winProcessCmd
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &psList); err != nil {
			if len(nativeList) > 0 {
				return nativeList, nil
			}
			return nil, err
		}
	} else {
		var single winProcessCmd
		if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
			if len(nativeList) > 0 {
				return nativeList, nil
			}
			return nil, err
		}
		psList = []winProcessCmd{single}
	}
	// Merge PowerShell results for any PIDs that native Win32 could not read.
	merged := append([]winProcessCmd(nil), nativeList...)
	for _, item := range psList {
		if _, exists := nativeByPID[item.ProcessId]; exists {
			continue
		}
		if strings.TrimSpace(item.CommandLine) == "" {
			continue
		}
		merged = append(merged, item)
	}
	return merged, nil
}

// Codex Desktop and its CLI can have the same filename. Restrict the
// additional match to an actual window owner or a packaged app entry point.
func codexWindow(p desktopPIDEntry, cmd string) bool {
	if !strings.EqualFold(p.name, "codex.exe") {
		return false
	}
	args, err := windows.DecomposeCommandLine(cmd)
	if err != nil || len(args) == 0 {
		return p.visible
	}
	exe := strings.ToLower(strings.ReplaceAll(args[0], "/", `\`))
	if strings.Contains(exe, `\resources\`) || strings.Contains(exe, `\node_modules\`) {
		return false
	}
	if len(args) > 1 {
		switch strings.ToLower(args[1]) {
		case "app-server", "exec", "mcp-server", "resume", "--version", "-v", "--help", "-h":
			return false
		}
	}
	if p.visible {
		return true
	}
	const marker = `\windowsapps\`
	_, rest, ok := strings.Cut(exe, marker)
	if !ok {
		return false
	}
	pkg, app, ok := strings.Cut(rest, `\`)
	return ok && app == `app\codex.exe` && (pkg == "openai.codex" || strings.HasPrefix(pkg, "openai.codex_") || strings.HasPrefix(pkg, "openai.codexbeta_"))
}

func classifyWindowsDesktopInstances(pids []desktopPIDEntry, procs []winProcessCmd) []DesktopInstanceInfo {
	if len(pids) == 0 {
		return nil
	}
	entries := make(map[int]desktopPIDEntry, len(pids))
	desktopPIDSet := make(map[uint32]bool, len(pids))
	parentByPID := make(map[int]int, len(pids))
	for _, p := range pids {
		entries[int(p.pid)] = p
		if isDesktopExeName(p.name) || p.visible {
			desktopPIDSet[p.pid] = true
		}
		parentByPID[int(p.pid)] = int(p.parentPID)
	}

	inspectedPIDs := make(map[int]bool, len(procs))
	managedMains := make(map[int]bool)
	for _, p := range procs {
		if entry, ok := entries[p.ProcessId]; !ok || !strings.EqualFold(entry.name, p.Name) {
			continue
		}
		if strings.TrimSpace(p.CommandLine) != "" {
			inspectedPIDs[p.ProcessId] = true
		}
		if _, managed := extractManagedDesktopProxyAddr(p.CommandLine); managed {
			managedMains[p.ProcessId] = true
		}
	}

	var mains []DesktopInstanceInfo
	for _, p := range procs {
		if !inspectedPIDs[p.ProcessId] || !strings.EqualFold(entries[p.ProcessId].name, p.Name) {
			continue
		}
		// Skip Electron/Owl child and crashpad helper processes.
		if isDesktopHelperCommandLine(p.CommandLine) {
			continue
		}
		proxyAddr, managed := extractManagedDesktopProxyAddr(p.CommandLine)
		// Skip non-main helper children spawned by an already-managed Desktop process.
		if !managed && len(managedMains) > 0 && isOwnedByManagedDesktop(p.ProcessId, managedMains, parentByPID) {
			continue
		}
		if !isDesktopExeName(p.Name) && !managed && !codexWindow(entries[p.ProcessId], p.CommandLine) {
			continue
		}
		mains = append(mains, DesktopInstanceInfo{
			PID:         p.ProcessId,
			ProcessName: p.Name,
			Managed:     managed,
			ProxyAddr:   proxyAddr,
		})
	}

	// Preserve any running Desktop root process whose command line could not be
	// inspected (e.g., AV/360 blocked ChatGPT.exe inspection even though standalone
	// codex.exe succeeded) as Uninspectable instead of silently dropping it.
	var uninspectableRoots []DesktopInstanceInfo
	var uninspectableAny *DesktopInstanceInfo
	for _, p := range pids {
		if !isDesktopExeName(p.name) && !p.visible {
			continue
		}
		pidInt := int(p.pid)
		if inspectedPIDs[pidInt] {
			continue
		}
		if len(managedMains) > 0 && isOwnedByManagedDesktop(pidInt, managedMains, parentByPID) {
			continue
		}
		info := DesktopInstanceInfo{
			PID:           pidInt,
			ProcessName:   p.name,
			Managed:       false,
			Uninspectable: true,
		}
		if uninspectableAny == nil {
			cp := info
			uninspectableAny = &cp
		}
		if desktopPIDSet[p.parentPID] {
			continue
		}
		uninspectableRoots = append(uninspectableRoots, info)
	}
	mains = append(mains, uninspectableRoots...)

	if len(mains) == 0 && uninspectableAny != nil {
		mains = append(mains, *uninspectableAny)
	}
	return mains
}

// ScanDesktopInstances distinguishes an incomplete scan from an empty desktop.
func ScanDesktopInstances() ([]DesktopInstanceInfo, error) {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return nil, nil
	}
	pids, err := scanDesktopPIDs()
	if len(pids) == 0 {
		return nil, err
	}
	procs, _ := queryDesktopCommandLinesForPIDs(pids)
	return classifyWindowsDesktopInstances(pids, procs), err
}

func inspectRunningDesktopInstancesPlatform() []DesktopInstanceInfo {
	instances, _ := ScanDesktopInstances()
	return instances
}

func terminatePID(pid int) error {
	if pid <= 0 {
		return nil
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err := windows.TerminateProcess(h, 1); err != nil {
		return err
	}
	_, _ = windows.WaitForSingleObject(h, 1500)
	return nil
}

func isOwnedByManagedDesktop(pid int, managedMains map[int]bool, parentByPID map[int]int) bool {
	cur := pid
	for depth := 0; depth < 8 && cur > 0; depth++ {
		if managedMains[cur] {
			return true
		}
		parent, ok := parentByPID[cur]
		if !ok || parent <= 0 || parent == cur {
			break
		}
		cur = parent
	}
	return false
}

func terminateUnmanagedDesktopPlatform() (int, error) {
	unmanaged := FindUnmanagedDesktopInstances()
	if len(unmanaged) == 0 {
		return 0, nil
	}
	killed := 0
	for _, inst := range unmanaged {
		if inst.Uninspectable {
			continue
		}
		if err := terminatePID(inst.PID); err == nil {
			killed++
		}
	}
	// Also clean up any lingering unmanaged helper processes if the main process died.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(FindUnmanagedDesktopInstances()) == 0 {
			return killed, nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	// Final sweep for stubborn unmanaged processes, strictly sparing any managed
	// main instance and all of its Electron child processes (renderer/gpu/utility).
	if procs, err := queryDesktopCommandLines(); err == nil {
		parentByPID := make(map[int]int)
		for _, entry := range snapshotDesktopPIDs() {
			parentByPID[int(entry.pid)] = int(entry.parentPID)
		}
		managedMains := make(map[int]bool)
		for _, p := range procs {
			if !strings.Contains(strings.ToLower(p.CommandLine), "--type=") && isManagedDesktopCommandLine(p.CommandLine) {
				managedMains[p.ProcessId] = true
			}
		}
		for _, p := range procs {
			if !isDesktopExeName(p.Name) || isManagedDesktopCommandLine(p.CommandLine) || isOwnedByManagedDesktop(p.ProcessId, managedMains, parentByPID) {
				continue
			}
			_ = terminatePID(p.ProcessId)
		}
	}
	time.Sleep(250 * time.Millisecond)
	return killed, nil
}

func terminateManagedDesktopPlatform(proxyAddr string) (int, error) {
	all := InspectRunningDesktopInstances()
	targetMains := make(map[int]bool)
	var targets []DesktopInstanceInfo
	for _, inst := range all {
		if managedInstanceMatchesProxy(inst, proxyAddr) {
			targetMains[inst.PID] = true
			targets = append(targets, inst)
		}
	}
	if len(targets) == 0 {
		return 0, nil
	}

	// Snapshot process tree BEFORE terminating main processes so we can also stop
	// any Electron renderer/utility or child `codex.exe` app-server inheriting dead
	// proxy/local-HTTPS env vars or holding OAuth callback ports.
	parentByPID, nameByPID := snapshotAllParentPIDs()
	var childPIDs []int
	for pid, name := range nameByPID {
		if targetMains[pid] || !isManagedDesktopChildExeName(name) {
			continue
		}
		if isOwnedByManagedDesktop(pid, targetMains, parentByPID) {
			childPIDs = append(childPIDs, pid)
		}
	}

	killed := 0
	for _, inst := range targets {
		if err := terminatePID(inst.PID); err == nil {
			killed++
		}
	}
	for _, pid := range childPIDs {
		_ = terminatePID(pid)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		remaining := 0
		for _, inst := range InspectRunningDesktopInstances() {
			if managedInstanceMatchesProxy(inst, proxyAddr) {
				remaining++
			}
		}
		if remaining == 0 {
			return killed, nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return killed, nil
}

func terminateTransparentDesktopPlatform() (int, error) {
	unmanaged := FindUnmanagedDesktopInstances()
	if len(unmanaged) == 0 {
		return 0, nil
	}
	targetMains := make(map[int]bool, len(unmanaged))
	for _, inst := range unmanaged {
		if inst.Uninspectable {
			continue
		}
		targetMains[inst.PID] = true
	}
	parentByPID, nameByPID := snapshotAllParentPIDs()
	var childPIDs []int
	for pid, name := range nameByPID {
		if targetMains[pid] || !isManagedDesktopChildExeName(name) {
			continue
		}
		if isOwnedByManagedDesktop(pid, targetMains, parentByPID) {
			childPIDs = append(childPIDs, pid)
		}
	}
	killed := 0
	for _, inst := range unmanaged {
		if inst.Uninspectable {
			continue
		}
		if err := terminatePID(inst.PID); err == nil {
			killed++
		}
	}
	for _, pid := range childPIDs {
		_ = terminatePID(pid)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(FindUnmanagedDesktopInstances()) == 0 {
			return killed, nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return killed, nil
}

func isWindowsWebBrowserExeName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	return low == "chrome.exe" || low == "msedge.exe" || low == "chromium.exe"
}

func terminateManagedWebBrowserPlatform(browserProfileDir, proxyAddr string) (int, error) {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" || strings.TrimSpace(browserProfileDir) == "" {
		return 0, nil
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0, nil
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return 0, nil
	}
	parentByPID := make(map[int]int, 256)
	var browserPIDs []desktopPIDEntry
	for {
		name := windows.UTF16ToString(pe.ExeFile[:])
		parentByPID[int(pe.ProcessID)] = int(pe.ParentProcessID)
		if isWindowsWebBrowserExeName(name) {
			browserPIDs = append(browserPIDs, desktopPIDEntry{
				pid:       pe.ProcessID,
				parentPID: pe.ParentProcessID,
				name:      name,
			})
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	if len(browserPIDs) == 0 {
		return 0, nil
	}

	targetMains := make(map[int]bool)
	for _, p := range browserPIDs {
		cmdLine, ok := queryProcessCommandLineWin32(p.pid)
		if !ok {
			continue
		}
		if isManagedWebBrowserCommandLine(cmdLine, browserProfileDir, proxyAddr) {
			targetMains[int(p.pid)] = true
		}
	}
	if len(targetMains) == 0 {
		return 0, nil
	}

	var childPIDs []int
	for _, p := range browserPIDs {
		pid := int(p.pid)
		if targetMains[pid] {
			continue
		}
		if isOwnedByManagedDesktop(pid, targetMains, parentByPID) {
			childPIDs = append(childPIDs, pid)
		}
	}
	killed := 0
	for pid := range targetMains {
		if err := terminatePID(pid); err == nil {
			killed++
		}
	}
	for _, pid := range childPIDs {
		_ = terminatePID(pid)
	}
	return killed, nil
}

func isProcessAlivePlatform(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}

// Verify process creation and terminate through the same handle so a reused
// PID cannot turn a stale launcher record into a personal-window shutdown.
func stopLeasedDesktop(pid int, started time.Time) error {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var created, exited, kernel, user windows.Filetime
	if err = windows.GetProcessTimes(h, &created, &exited, &kernel, &user); err != nil {
		return err
	}
	launched := time.Unix(0, created.Nanoseconds())
	if launched.Before(started.Add(-time.Second)) || launched.After(started.Add(2*time.Minute)) {
		return windows.ERROR_INVALID_PARAMETER
	}
	if err = windows.TerminateProcess(h, 0); err != nil {
		return err
	}
	status, err := windows.WaitForSingleObject(h, 3000)
	if err == nil && status != windows.WAIT_OBJECT_0 {
		return windows.ERROR_TIMEOUT
	}
	return err
}
