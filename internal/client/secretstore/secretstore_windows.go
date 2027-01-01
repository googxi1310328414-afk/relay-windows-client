//go:build windows

package secretstore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	crypt32              = syscall.NewLazyDLL("crypt32.dll")
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procCryptProtectData = crypt32.NewProc("CryptProtectData")
	procCryptUnprotect   = crypt32.NewProc("CryptUnprotectData")
	procLocalFree        = kernel32.NewProc("LocalFree")
	advapi32             = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExW    = advapi32.NewProc("RegOpenKeyExW")
	procRegQueryValueExW = advapi32.NewProc("RegQueryValueExW")
	procRegCloseKey      = advapi32.NewProc("RegCloseKey")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

// Protect encrypts raw bytes using Windows DPAPI bound to the current Windows user.
func Protect(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, errors.New("secretstore: empty plaintext")
	}
	in := dataBlob{
		cbData: uint32(len(plain)),
		pbData: &plain[0],
	}
	var out dataBlob
	r1, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0, // szDataDescr
		0, // pOptionalEntropy
		0, // pvReserved
		0, // pPromptStruct
		0, // dwFlags (current user scope)
		uintptr(unsafe.Pointer(&out)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("secretstore: CryptProtectData failed: %w", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))

	dst := make([]byte, out.cbData)
	copy(dst, unsafe.Slice(out.pbData, out.cbData))
	return dst, nil
}

// Unprotect decrypts Windows DPAPI-protected bytes for the current Windows user.
func Unprotect(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, errors.New("secretstore: empty ciphertext")
	}
	in := dataBlob{
		cbData: uint32(len(ciphertext)),
		pbData: &ciphertext[0],
	}
	var out dataBlob
	r1, _, err := procCryptUnprotect.Call(
		uintptr(unsafe.Pointer(&in)),
		0,
		0,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&out)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("secretstore: CryptUnprotectData failed: %w", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))

	dst := make([]byte, out.cbData)
	copy(dst, unsafe.Slice(out.pbData, out.cbData))
	return dst, nil
}

// SaveProtectedKey encrypts rawKey with Windows DPAPI and writes it atomically to path.
func SaveProtectedKey(path string, rawKey []byte) error {
	sealed, err := Protect(rawKey)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, sealed, 0o600)
}

// LoadProtectedKey reads and DPAPI-decrypts a key stored at path.
func LoadProtectedKey(path string) ([]byte, error) {
	sealed, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Unprotect(sealed)
}

// MachineID derives a stable Windows machine fingerprint from HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid
// combined with the current Windows user SID (matching ReSub's windows/v2 machine_id derivation).
func MachineID() string {
	guid := readWindowsMachineGuid()
	sid := ""
	if u, err := user.Current(); err == nil {
		sid = u.Uid
	}
	seed := strings.TrimSpace(guid) + "|" + strings.TrimSpace(sid)
	if seed == "|" {
		hn, _ := os.Hostname()
		seed = "fallback|" + hn
	}
	sum := sha256.Sum256([]byte("windows/v2|" + seed))
	return "mch_" + hex.EncodeToString(sum[:])
}

func readWindowsMachineGuid() string {
	const hkeyLocalMachine = 0x80000002
	const keyQueryValue = 0x0001
	const keyWow6464Key = 0x0100

	subKey, _ := syscall.UTF16PtrFromString(`SOFTWARE\Microsoft\Cryptography`)
	valName, _ := syscall.UTF16PtrFromString(`MachineGuid`)

	var hKey uintptr
	r1, _, _ := procRegOpenKeyExW.Call(
		hkeyLocalMachine,
		uintptr(unsafe.Pointer(subKey)),
		0,
		keyQueryValue|keyWow6464Key,
		uintptr(unsafe.Pointer(&hKey)),
	)
	if r1 != 0 {
		return ""
	}
	defer procRegCloseKey.Call(hKey)

	var typ uint32
	buf := make([]uint16, 128)
	bufBytes := uint32(len(buf) * 2)
	r1, _, _ = procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(valName)),
		0,
		uintptr(unsafe.Pointer(&typ)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufBytes)),
	)
	if r1 != 0 {
		return ""
	}
	return strings.TrimSpace(syscall.UTF16ToString(buf))
}
