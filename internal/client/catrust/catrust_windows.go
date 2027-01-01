//go:build windows

package catrust

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

var (
	catrustKernel32            = syscall.NewLazyDLL("kernel32.dll")
	catrustGetOEMCP            = catrustKernel32.NewProc("GetOEMCP")
	catrustGetACP              = catrustKernel32.NewProc("GetACP")
	catrustMultiByteToWideChar = catrustKernel32.NewProc("MultiByteToWideChar")
)

func decodeCodePageBytes(raw []byte, cp uint32, flags uint32) (string, bool) {
	if len(raw) == 0 || cp == 0 {
		return "", false
	}
	n, _, _ := catrustMultiByteToWideChar.Call(
		uintptr(cp),
		uintptr(flags),
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		0,
		0,
	)
	runtime.KeepAlive(raw)
	if n == 0 {
		return "", false
	}
	u16 := make([]uint16, n)
	r, _, _ := catrustMultiByteToWideChar.Call(
		uintptr(cp),
		uintptr(flags),
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		uintptr(unsafe.Pointer(&u16[0])),
		n,
	)
	runtime.KeepAlive(raw)
	runtime.KeepAlive(u16)
	if r == 0 {
		return "", false
	}
	return string(utf16.Decode(u16[:r])), true
}

// decodeWindowsConsoleOutput converts native Windows CLI output (e.g. certutil.exe,
// which emits OEM/ANSI CP936/GBK bytes on Chinese Windows even under chcp 65001)
// into valid UTF-8 so error messages never turn into U+FFFD mojibake in JSON/logs.
func decodeWindowsConsoleOutput(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if utf8.Valid(raw) {
		return string(raw)
	}
	const mbErrInvalidChars = 0x00000008
	oemCP, _, _ := catrustGetOEMCP.Call()
	acp, _, _ := catrustGetACP.Call()
	for _, cp := range []uint32{uint32(oemCP), uint32(acp)} {
		if cp == 0 || cp == 65001 {
			continue
		}
		if s, ok := decodeCodePageBytes(raw, cp, mbErrInvalidChars); ok {
			return s
		}
	}
	if cp := uint32(oemCP); cp != 0 && cp != 65001 {
		if s, ok := decodeCodePageBytes(raw, cp, 0); ok {
			return s
		}
	}
	return string(raw)
}

// InstallCert installs the PEM/CRT certificate at certPath into the Windows Root store.
// When machineScope is false, installs into CurrentUser\Root (no elevation required);
// when machineScope is true, installs into LocalMachine\Root (requires Administrator).
func InstallCert(certPath string, machineScope bool) error {
	args := []string{}
	if !machineScope {
		args = append(args, "-user")
	}
	args = append(args, "-addstore", "-f", "Root", certPath)
	cmd := exec.Command("certutil.exe", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("catrust: certutil addstore failed: %w (%s)", err, strings.TrimSpace(decodeWindowsConsoleOutput(out)))
	}
	return nil
}

// UninstallCert removes a certificate identified by SHA-1 thumbprint from the Windows Root store.
func UninstallCert(certPath string, machineScope bool) error {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	cert, err := ParseCertPEM(raw)
	if err != nil {
		return err
	}
	thumb := ThumbprintSHA1(cert)
	args := []string{}
	if !machineScope {
		args = append(args, "-user")
	}
	args = append(args, "-delstore", "Root", thumb)
	cmd := exec.Command("certutil.exe", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("catrust: certutil delstore failed: %w (%s)", err, strings.TrimSpace(decodeWindowsConsoleOutput(out)))
	}
	return nil
}

// IsInstalled checks if the certificate at certPath is present in the Windows Root store.
func IsInstalled(certPath string, machineScope bool) (bool, error) {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return false, err
	}
	cert, err := ParseCertPEM(raw)
	if err != nil {
		return false, err
	}
	thumb := ThumbprintSHA1(cert)
	args := []string{}
	if !machineScope {
		args = append(args, "-user")
	}
	args = append(args, "-verifystore", "Root", thumb)
	cmd := exec.Command("certutil.exe", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	err = cmd.Run()
	return err == nil, nil
}

// ExportSystemRootsPEM enumerates the Windows ROOT store via Go's stdlib syscall CryptoAPI bindings
// to build a complete PEM CA bundle for OpenSSL/Rust/Python/Node runtimes.
func ExportSystemRootsPEM() []byte {
	storeName, err := syscall.UTF16PtrFromString("ROOT")
	if err != nil {
		return nil
	}
	hStore, err := syscall.CertOpenSystemStore(0, storeName)
	if err != nil {
		return nil
	}
	defer syscall.CertCloseStore(hStore, 0)

	var buf bytes.Buffer
	var prev *syscall.CertContext
	for {
		curr, err := syscall.CertEnumCertificatesInStore(hStore, prev)
		if err != nil || curr == nil {
			break
		}
		if curr.EncodedCert != nil && curr.Length > 0 {
			der := make([]byte, curr.Length)
			copy(der, unsafe.Slice(curr.EncodedCert, curr.Length))
			_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
		}
		prev = curr
	}
	return buf.Bytes()
}
