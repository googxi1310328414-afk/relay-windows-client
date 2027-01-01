//go:build windows

package catrust

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

const (
	hkeyLocalMachine = syscall.Handle(0x80000002)
	keyQueryValue    = 0x0001
	keySetValue      = 0x0002
	keyCreateSubKey  = 0x0004
	keyWrite         = 0x20006
	regDword         = 4

	firefoxPolicyRegPath = `SOFTWARE\Policies\Mozilla\Firefox\Certificates`
)

var (
	advapi32DLL         = syscall.NewLazyDLL("advapi32.dll")
	procRegCreateKeyExW = advapi32DLL.NewProc("RegCreateKeyExW")
	procRegSetValueExW  = advapi32DLL.NewProc("RegSetValueExW")
)

// CheckFirefoxEnterpriseRoots checks whether Firefox is installed on Windows and
// whether ImportEnterpriseRoots is enabled via HKLM policy or distribution/policies.json.
func CheckFirefoxEnterpriseRoots() FirefoxTrustStatus {
	st := FirefoxTrustStatus{}
	installDir := findWindowsFirefoxInstallDir()
	if installDir != "" {
		st.Installed = true
		st.InstallPath = filepath.Join(installDir, "firefox.exe")
	}

	// 1. Check HKLM\SOFTWARE\Policies\Mozilla\Firefox\Certificates\ImportEnterpriseRoots == 1
	if val, ok := readHKLMDWORD(firefoxPolicyRegPath, "ImportEnterpriseRoots"); ok && val == 1 {
		st.ImportEnterpriseRoots = true
		st.Source = "registry"
		st.PolicyPath = `HKLM\` + firefoxPolicyRegPath
		return st
	}

	// 2. Check distribution\policies.json in Firefox install directory
	if installDir != "" {
		polPath := filepath.Join(installDir, "distribution", "policies.json")
		if firefoxPoliciesJSONHasEnterpriseRoots(polPath) {
			st.ImportEnterpriseRoots = true
			st.Source = "policies.json"
			st.PolicyPath = polPath
			return st
		}
	}
	return st
}

// EnableFirefoxEnterpriseRoots configures Firefox ImportEnterpriseRoots via HKLM policy
// (and falls back to distribution/policies.json if registry write is denied).
func EnableFirefoxEnterpriseRoots() error {
	if err := writeHKLMDWORD(firefoxPolicyRegPath, "ImportEnterpriseRoots", 1); err == nil {
		return nil
	} else {
		installDir := findWindowsFirefoxInstallDir()
		if installDir == "" {
			return fmt.Errorf("catrust: enable Firefox ImportEnterpriseRoots registry policy failed (run as Administrator): %w", err)
		}
		polPath := filepath.Join(installDir, "distribution", "policies.json")
		if perr := writeFirefoxPoliciesJSON(polPath); perr == nil {
			return nil
		}
		return fmt.Errorf("catrust: enable Firefox ImportEnterpriseRoots failed (run as Administrator): %w", err)
	}
}

func findWindowsFirefoxInstallDir() string {
	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles"), "Mozilla Firefox"),
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Mozilla Firefox"),
		filepath.Join(os.Getenv("LOCALAPPDATA"), "Mozilla Firefox"),
	}
	for _, dir := range candidates {
		if dir == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, "firefox.exe")); err == nil {
			return dir
		}
	}
	return ""
}

func readHKLMDWORD(subkey, valueName string) (uint32, bool) {
	subPtr, err := syscall.UTF16PtrFromString(subkey)
	if err != nil {
		return 0, false
	}
	var hKey syscall.Handle
	if err := syscall.RegOpenKeyEx(hkeyLocalMachine, subPtr, 0, keyQueryValue, &hKey); err != nil {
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

func writeHKLMDWORD(subkey, valueName string, val uint32) error {
	subPtr, err := syscall.UTF16PtrFromString(subkey)
	if err != nil {
		return err
	}
	var hKey syscall.Handle
	var disp uint32
	r1, _, _ := procRegCreateKeyExW.Call(
		uintptr(hkeyLocalMachine),
		uintptr(unsafe.Pointer(subPtr)),
		0,
		0,
		0,
		uintptr(keyWrite|keySetValue|keyCreateSubKey),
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
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], val)
	r1, _, _ = procRegSetValueExW.Call(
		uintptr(hKey),
		uintptr(unsafe.Pointer(valPtr)),
		0,
		uintptr(regDword),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	if r1 != 0 {
		return syscall.Errno(r1)
	}
	return nil
}

func firefoxPoliciesJSONHasEnterpriseRoots(polPath string) bool {
	raw, err := os.ReadFile(polPath)
	if err != nil {
		return false
	}
	var doc struct {
		Policies struct {
			Certificates struct {
				ImportEnterpriseRoots bool `json:"ImportEnterpriseRoots"`
			} `json:"Certificates"`
		} `json:"policies"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false
	}
	return doc.Policies.Certificates.ImportEnterpriseRoots
}

func writeFirefoxPoliciesJSON(polPath string) error {
	doc := map[string]any{}
	if raw, err := os.ReadFile(polPath); err == nil {
		_ = json.Unmarshal(raw, &doc)
	}
	policies, _ := doc["policies"].(map[string]any)
	if policies == nil {
		policies = map[string]any{}
	}
	certs, _ := policies["Certificates"].(map[string]any)
	if certs == nil {
		certs = map[string]any{}
	}
	certs["ImportEnterpriseRoots"] = true
	policies["Certificates"] = certs
	doc["policies"] = policies
	if err := os.MkdirAll(filepath.Dir(polPath), 0o755); err != nil {
		return err
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(polPath, out, 0o644)
}
