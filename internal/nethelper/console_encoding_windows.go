//go:build windows

package nethelper

import (
	"runtime"
	"syscall"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

var (
	nhKernel32            = syscall.NewLazyDLL("kernel32.dll")
	nhGetOEMCP            = nhKernel32.NewProc("GetOEMCP")
	nhGetACP              = nhKernel32.NewProc("GetACP")
	nhMultiByteToWideChar = nhKernel32.NewProc("MultiByteToWideChar")
)

func decodeCodePageBytes(raw []byte, cp uint32, flags uint32) (string, bool) {
	if len(raw) == 0 || cp == 0 {
		return "", false
	}
	n, _, _ := nhMultiByteToWideChar.Call(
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
	r, _, _ := nhMultiByteToWideChar.Call(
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

// decodeWindowsConsoleOutput converts raw output from Windows native utilities
// (CheckNetIsolation.exe, powershell.exe) into valid UTF-8 so CP936/GBK system
// messages on Chinese Windows never corrupt into U+FFFD when serialized to JSON/logs.
func decodeWindowsConsoleOutput(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if utf8.Valid(raw) {
		return string(raw)
	}
	const mbErrInvalidChars = 0x00000008
	oemCP, _, _ := nhGetOEMCP.Call()
	acp, _, _ := nhGetACP.Call()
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
