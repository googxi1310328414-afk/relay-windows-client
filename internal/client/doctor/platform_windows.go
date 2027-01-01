//go:build windows

package doctor

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	hkeyClassesRoot  = syscall.Handle(0x80000000)
	hkeyCurrentUser  = syscall.Handle(0x80000001)
	hkeyLocalMachine = syscall.Handle(0x80000002)
	regQueryValue    = 0x0001
	regSetValue      = 0x0002
	regCreateSubKey  = 0x0004
	regKeyWrite      = 0x20006
	regSZ            = 1
	regDword         = 4
)

var (
	advapi32            = syscall.NewLazyDLL("advapi32.dll")
	procRegCreateKeyExW = advapi32.NewProc("RegCreateKeyExW")
	procRegSetValueExW  = advapi32.NewProc("RegSetValueExW")
)

func checkSecureDNSDoH(fix bool) CheckResult {
	res := CheckResult{
		ID:      "secure_dns_doh",
		Name:    "Secure DNS (DoH) / NRPT Bypass",
		Fixable: true,
	}

	var findings []string
	var browserPoliciesMissingOff []string

	// 1. Check Chrome & Edge GPO/Policy + Local State
	browsers := []struct {
		name           string
		policySubkey   string
		localStatePath string
	}{
		{
			name:           "Chrome",
			policySubkey:   `SOFTWARE\Policies\Google\Chrome`,
			localStatePath: filepath.Join(os.Getenv("LOCALAPPDATA"), "Google", "Chrome", "User Data", "Local State"),
		},
		{
			name:           "Edge",
			policySubkey:   `SOFTWARE\Policies\Microsoft\Edge`,
			localStatePath: filepath.Join(os.Getenv("LOCALAPPDATA"), "Microsoft", "Edge", "User Data", "Local State"),
		},
	}

	inspectBrowsers := func() {
		findings = nil
		browserPoliciesMissingOff = nil
		for _, br := range browsers {
			polMode, hasPol := readRegString(hkeyLocalMachine, br.policySubkey, "DnsOverHttpsMode")
			if !hasPol {
				polMode, hasPol = readRegString(hkeyCurrentUser, br.policySubkey, "DnsOverHttpsMode")
			}
			polMode = strings.ToLower(strings.TrimSpace(polMode))
			if hasPol && polMode == "off" {
				continue // Explicitly disabled via enterprise policy -> safe.
			}
			if hasPol && (polMode == "secure" || polMode == "automatic") {
				findings = append(findings, fmt.Sprintf("%s policy DnsOverHttpsMode=%q", br.name, polMode))
				browserPoliciesMissingOff = append(browserPoliciesMissingOff, br.policySubkey)
				continue
			}
			if raw, err := os.ReadFile(br.localStatePath); err == nil {
				if mode, risky := inspectBrowserLocalStateDoH(raw); risky {
					findings = append(findings, fmt.Sprintf("%s Local State Secure DNS mode=%q (may bypass Windows NRPT)", br.name, mode))
					browserPoliciesMissingOff = append(browserPoliciesMissingOff, br.policySubkey)
				}
			}
		}

		// 2. Check Windows OS DNS Client Auto-DoH
		if autoDoh, ok := readRegDWORD(hkeyLocalMachine, `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters`, "EnableAutoDoh"); ok && autoDoh > 0 {
			findings = append(findings, fmt.Sprintf("Windows Dnscache EnableAutoDoh=%d (OS-level DoH may bypass NRPT)", autoDoh))
		}
	}

	inspectBrowsers()

	if fix && len(browserPoliciesMissingOff) > 0 {
		var fixedPols []string
		var errs []string
		for _, subkey := range browserPoliciesMissingOff {
			if err := writeRegString(hkeyLocalMachine, subkey, "DnsOverHttpsMode", "off"); err != nil {
				errs = append(errs, subkey+": "+err.Error())
			} else {
				fixedPols = append(fixedPols, subkey)
			}
		}
		if len(fixedPols) > 0 {
			res.Fixed = true
			res.FixAction = fmt.Sprintf("set DnsOverHttpsMode=off for %s (restart browser to apply)", strings.Join(fixedPols, ", "))
			inspectBrowsers()
		}
		if len(errs) > 0 {
			res.FixError = "setting browser DnsOverHttpsMode policy requires Administrator: " + strings.Join(errs, "; ")
		}
	}

	res.Metadata = map[string]any{"findings": findings}
	if len(findings) == 0 {
		res.Status = StatusOK
		res.Detail = "no conflicting Chrome/Edge/OS Secure DNS (DoH) NRPT bypass detected"
		return res
	}
	res.Status = StatusWarn
	res.Detail = strings.Join(findings, "; ")
	res.Remediation = "Disable 'Use secure DNS' in Chrome/Edge settings (or run `relay-client doctor --fix` as Administrator) so external browser OAuth callbacks follow Windows NRPT"
	return res
}

func checkCodexProtocolRegistration() CheckResult {
	res := CheckResult{
		ID:   "codex_protocol_handler",
		Name: "codex:// Protocol Registration",
	}

	// Check HKCU\Software\Classes\codex first, then HKCR\codex (includes MSIX packaged protocol extensions).
	roots := []struct {
		label string
		root  syscall.Handle
		path  string
	}{
		{"HKCU\\Software\\Classes\\codex", hkeyCurrentUser, `Software\Classes\codex`},
		{"HKCR\\codex", hkeyClassesRoot, `codex`},
	}

	for _, r := range roots {
		if regKeyExists(r.root, r.path) {
			cmd, _ := readRegString(r.root, r.path+`\shell\open\command`, "")
			res.Status = StatusOK
			if cmd != "" {
				res.Detail = fmt.Sprintf("codex:// registered (%s -> %s)", r.label, cmd)
			} else {
				res.Detail = fmt.Sprintf("codex:// URI protocol registered (%s)", r.label)
			}
			res.Metadata = map[string]any{"registry_key": r.label, "command": cmd}
			return res
		}
	}

	res.Status = StatusWarn
	res.Detail = "codex:// URI protocol handler not registered (needed for external browser Connector OAuth callbacks back to OpenAI.Codex)"
	res.Remediation = "Install or launch official OpenAI.Codex desktop MSIX once so Windows registers the codex:// protocol"
	return res
}

func regKeyExists(root syscall.Handle, subkey string) bool {
	subPtr, err := syscall.UTF16PtrFromString(subkey)
	if err != nil {
		return false
	}
	var hKey syscall.Handle
	if err := syscall.RegOpenKeyEx(root, subPtr, 0, regQueryValue, &hKey); err != nil {
		return false
	}
	_ = syscall.RegCloseKey(hKey)
	return true
}

func readRegDWORD(root syscall.Handle, subkey, valueName string) (uint32, bool) {
	subPtr, err := syscall.UTF16PtrFromString(subkey)
	if err != nil {
		return 0, false
	}
	var hKey syscall.Handle
	if err := syscall.RegOpenKeyEx(root, subPtr, 0, regQueryValue, &hKey); err != nil {
		return 0, false
	}
	defer syscall.RegCloseKey(hKey)

	valPtr, err := syscall.UTF16PtrFromString(valueName)
	if err != nil {
		return 0, false
	}
	var typ uint32
	var buf [4]byte
	bufLen := uint32(len(buf))
	if err := syscall.RegQueryValueEx(hKey, valPtr, nil, &typ, &buf[0], &bufLen); err != nil {
		return 0, false
	}
	if typ != regDword || bufLen < 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(buf[:]), true
}

func readRegString(root syscall.Handle, subkey, valueName string) (string, bool) {
	subPtr, err := syscall.UTF16PtrFromString(subkey)
	if err != nil {
		return "", false
	}
	var hKey syscall.Handle
	if err := syscall.RegOpenKeyEx(root, subPtr, 0, regQueryValue, &hKey); err != nil {
		return "", false
	}
	defer syscall.RegCloseKey(hKey)

	var valPtr *uint16
	if valueName != "" {
		valPtr, err = syscall.UTF16PtrFromString(valueName)
		if err != nil {
			return "", false
		}
	}
	var typ uint32
	var bufLen uint32
	if err := syscall.RegQueryValueEx(hKey, valPtr, nil, &typ, nil, &bufLen); err != nil || bufLen == 0 || bufLen > 16384 {
		return "", false
	}
	buf := make([]uint16, bufLen/2+1)
	if err := syscall.RegQueryValueEx(hKey, valPtr, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &bufLen); err != nil {
		return "", false
	}
	return syscall.UTF16ToString(buf), true
}

func writeRegString(root syscall.Handle, subkey, valueName, val string) error {
	subPtr, err := syscall.UTF16PtrFromString(subkey)
	if err != nil {
		return err
	}
	var hKey syscall.Handle
	var disp uint32
	r1, _, _ := procRegCreateKeyExW.Call(
		uintptr(root),
		uintptr(unsafe.Pointer(subPtr)),
		0, 0, 0,
		uintptr(regKeyWrite|regSetValue|regCreateSubKey),
		0,
		uintptr(unsafe.Pointer(&hKey)),
		uintptr(unsafe.Pointer(&disp)),
	)
	if r1 != 0 {
		return syscall.Errno(r1)
	}
	defer syscall.RegCloseKey(hKey)

	valPtr, err := syscall.UTF16PtrFromString(valueName)
	if err != nil {
		return err
	}
	u16, err := syscall.UTF16FromString(val)
	if err != nil {
		return err
	}
	r1, _, _ = procRegSetValueExW.Call(
		uintptr(hKey),
		uintptr(unsafe.Pointer(valPtr)),
		0,
		uintptr(regSZ),
		uintptr(unsafe.Pointer(&u16[0])),
		uintptr(len(u16)*2),
	)
	if r1 != 0 {
		return syscall.Errno(r1)
	}
	return nil
}

func inspectSystemProxyPlatform() []string {
	var findings []string
	const inetSettings = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	if enabled, ok := readRegDWORD(hkeyCurrentUser, inetSettings, "ProxyEnable"); ok && enabled != 0 {
		if srv, ok2 := readRegString(hkeyCurrentUser, inetSettings, "ProxyServer"); ok2 && strings.TrimSpace(srv) != "" {
			findings = append(findings, "WinINET 系统代理 "+sanitizeProxyEndpoint(srv))
		} else {
			findings = append(findings, "WinINET 系统代理已开启")
		}
	}
	if pac, ok := readRegString(hkeyCurrentUser, inetSettings, "AutoConfigURL"); ok && strings.TrimSpace(pac) != "" {
		findings = append(findings, "WinINET 自动代理脚本 PAC ("+sanitizeProxyEndpoint(pac)+")")
	}
	for _, envKey := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		if v, ok := readRegString(hkeyCurrentUser, `Environment`, envKey); ok && strings.TrimSpace(v) != "" {
			findings = append(findings, "用户注册表环境变量 HKCU\\Environment\\"+envKey+"="+sanitizeProxyEndpoint(v))
		}
	}
	return findings
}
