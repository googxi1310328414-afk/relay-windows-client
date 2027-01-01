//go:build windows

package launcher

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ErrFolderPickerUnsupported = errors.New("folder picker is unavailable in this environment")
	ErrFolderPickerBusy        = errors.New("folder picker dialog is already open")

	folderPickerInFlight atomic.Bool
)

var (
	ole32DLL                        = windows.NewLazySystemDLL("ole32.dll")
	shell32DLL                      = windows.NewLazySystemDLL("shell32.dll")
	procCoInitializeEx              = ole32DLL.NewProc("CoInitializeEx")
	procCoUninitialize              = ole32DLL.NewProc("CoUninitialize")
	procCoCreateInstance            = ole32DLL.NewProc("CoCreateInstance")
	procCoTaskMemFree               = ole32DLL.NewProc("CoTaskMemFree")
	procSHCreateItemFromParsingName = shell32DLL.NewProc("SHCreateItemFromParsingName")
)

const (
	coinitApartmentThreaded = 0x2
	coinitDisableOLE1DDE    = 0x4
	clsctxInprocServer      = 0x1

	fosPickFolders     = 0x00000020
	fosForceFileSystem = 0x00000040
	fosPathMustExist   = 0x00000800

	sigdnFileSysPath = 0x80058000

	hrErrorCancelled = 0x800704C7
	sOK              = 0x00000000
	sFalse           = 0x00000001
	rpcEChangedMode  = 0x80010106
)

var (
	clsidFileOpenDialog = windows.GUID{
		Data1: 0xDC1C5A9C,
		Data2: 0xE88A,
		Data3: 0x4DDE,
		Data4: [8]byte{0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7},
	}
	iidIFileOpenDialog = windows.GUID{
		Data1: 0xD57C7288,
		Data2: 0xD4AD,
		Data3: 0x4768,
		Data4: [8]byte{0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60},
	}
	iidIShellItem = windows.GUID{
		Data1: 0x43826D1E,
		Data2: 0xE718,
		Data3: 0x42EE,
		Data4: [8]byte{0xBC, 0x55, 0xA1, 0xE2, 0x61, 0xC3, 0x7B, 0xFE},
	}
)

type comObject struct {
	vtbl *[32]uintptr
}

func (o *comObject) release() {
	if o != nil && o.vtbl != nil {
		_, _, _ = syscall.SyscallN(o.vtbl[2], uintptr(unsafe.Pointer(o)))
	}
}

// PickDirectory opens the native Windows folder picker dialog (IFileOpenDialog with FOS_PICKFOLDERS).
// Returns (selectedDir, cancelled, err). Refuses GUI interaction under CHATGPT_RELAY_REGISTRY_TEST=1
// and rejects concurrent invocations with ErrFolderPickerBusy.
func PickDirectory(title, initialDir string) (string, bool, error) {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return "", false, ErrFolderPickerUnsupported
	}
	if !folderPickerInFlight.CompareAndSwap(false, true) {
		return "", false, ErrFolderPickerBusy
	}
	defer folderPickerInFlight.Store(false)

	type pickResult struct {
		dir       string
		cancelled bool
		err       error
	}
	ch := make(chan pickResult, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		dir, cancelled, err := pickDirectorySTA(title, initialDir)
		ch <- pickResult{dir: dir, cancelled: cancelled, err: err}
	}()
	res := <-ch
	return res.dir, res.cancelled, res.err
}

func resolvePickerInitialDir(initialDir string) string {
	resolved, err := ResolveCodexWorkDir(initialDir)
	if err != nil {
		return ""
	}
	return resolved
}

func shellItemDisplayName(item *comObject) (string, error) {
	if item == nil || item.vtbl == nil {
		return "", errors.New("folder picker: nil IShellItem")
	}
	var pathPtr *uint16
	hr, _, _ := syscall.SyscallN(item.vtbl[5], uintptr(unsafe.Pointer(item)), sigdnFileSysPath, uintptr(unsafe.Pointer(&pathPtr)))
	if int32(hr) < 0 || pathPtr == nil {
		return "", fmt.Errorf("folder picker: GetDisplayName failed (0x%08x)", uint32(hr))
	}
	defer procCoTaskMemFree.Call(uintptr(unsafe.Pointer(pathPtr)))
	return filepath.Clean(windows.UTF16PtrToString(pathPtr)), nil
}

// prepareFileOpenDialogSTA initializes COM STA, instantiates CLSID_FileOpenDialog,
// applies FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST, sets title, and
// optionally binds initialDir via SHCreateItemFromParsingName + SetFolder.
// Callers must run on a locked OS thread and invoke cleanup() before returning.
func prepareFileOpenDialogSTA(title, initialDir string) (dlg *comObject, appliedInitPath string, cleanup func(), err error) {
	hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded|coinitDisableOLE1DDE)
	comInit := uint32(hr) == sOK || uint32(hr) == sFalse
	if !comInit {
		if uint32(hr) == rpcEChangedMode {
			return nil, "", nil, errors.New("folder picker: thread COM apartment is incompatible with STA dialog (RPC_E_CHANGED_MODE)")
		}
		return nil, "", nil, fmt.Errorf("folder picker: CoInitializeEx failed (0x%08x)", uint32(hr))
	}
	uninit := func() { procCoUninitialize.Call() }

	hr, _, _ = procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidFileOpenDialog)),
		0,
		clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidIFileOpenDialog)),
		uintptr(unsafe.Pointer(&dlg)),
	)
	if int32(hr) < 0 || dlg == nil {
		uninit()
		return nil, "", nil, fmt.Errorf("folder picker: CoCreateInstance failed (0x%08x)", uint32(hr))
	}
	cleanup = func() {
		dlg.release()
		uninit()
	}

	// GetOptions (vtable[10]) -> SetOptions (vtable[9])
	var opts uint32
	hr, _, _ = syscall.SyscallN(dlg.vtbl[10], uintptr(unsafe.Pointer(dlg)), uintptr(unsafe.Pointer(&opts)))
	if int32(hr) < 0 {
		cleanup()
		return nil, "", nil, fmt.Errorf("folder picker: GetOptions failed (0x%08x)", uint32(hr))
	}
	opts |= fosPickFolders | fosForceFileSystem | fosPathMustExist
	hr, _, _ = syscall.SyscallN(dlg.vtbl[9], uintptr(unsafe.Pointer(dlg)), uintptr(opts))
	if int32(hr) < 0 {
		cleanup()
		return nil, "", nil, fmt.Errorf("folder picker: SetOptions failed (0x%08x)", uint32(hr))
	}

	// SetTitle (vtable[17])
	if t := strings.TrimSpace(title); t != "" {
		if titlePtr, terr := windows.UTF16PtrFromString(t); terr == nil {
			_, _, _ = syscall.SyscallN(dlg.vtbl[17], uintptr(unsafe.Pointer(dlg)), uintptr(unsafe.Pointer(titlePtr)))
		}
	}

	// SetFolder (vtable[12]) if initialDir resolves to an existing local directory
	if d := resolvePickerInitialDir(initialDir); d != "" {
		if dirPtr, derr := windows.UTF16PtrFromString(d); derr == nil {
			var initItem *comObject
			hrInit, _, _ := procSHCreateItemFromParsingName.Call(
				uintptr(unsafe.Pointer(dirPtr)),
				0,
				uintptr(unsafe.Pointer(&iidIShellItem)),
				uintptr(unsafe.Pointer(&initItem)),
			)
			if int32(hrInit) >= 0 && initItem != nil {
				if name, nerr := shellItemDisplayName(initItem); nerr == nil {
					appliedInitPath = name
				}
				_, _, _ = syscall.SyscallN(dlg.vtbl[12], uintptr(unsafe.Pointer(dlg)), uintptr(unsafe.Pointer(initItem)))
				initItem.release()
			}
		}
	}

	return dlg, appliedInitPath, cleanup, nil
}

func pickDirectorySTA(title, initialDir string) (string, bool, error) {
	dlg, _, cleanup, err := prepareFileOpenDialogSTA(title, initialDir)
	if err != nil {
		return "", false, err
	}
	defer cleanup()

	// Show (vtable[3])
	hr, _, _ := syscall.SyscallN(dlg.vtbl[3], uintptr(unsafe.Pointer(dlg)), 0)
	if uint32(hr) == hrErrorCancelled {
		return "", true, nil
	}
	if int32(hr) < 0 {
		return "", false, fmt.Errorf("folder picker: Show failed (0x%08x)", uint32(hr))
	}

	// GetResult (vtable[20])
	var item *comObject
	hr, _, _ = syscall.SyscallN(dlg.vtbl[20], uintptr(unsafe.Pointer(dlg)), uintptr(unsafe.Pointer(&item)))
	if int32(hr) < 0 || item == nil {
		return "", false, fmt.Errorf("folder picker: GetResult failed (0x%08x)", uint32(hr))
	}
	defer item.release()

	selected, err := shellItemDisplayName(item)
	if err != nil {
		return "", false, err
	}
	if selected == "" {
		return "", true, nil
	}
	return selected, false, nil
}
