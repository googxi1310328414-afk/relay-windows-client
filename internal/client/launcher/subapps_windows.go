package launcher

import (
	"errors"
	"os/exec"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

func createProcessDirPtr(dir string) (*uint16, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return nil, nil
	}
	return windows.UTF16PtrFromString(trimmed)
}

// A GUI/daemon process has no terminal to inherit. Let Windows create the
// console and all three stdio handles; do not invoke cmd.exe or a script.
func startSubAppTerminal(cmd *exec.Cmd) error {
	exe, err := windows.UTF16PtrFromString(cmd.Path)
	if err != nil {
		return err
	}
	args, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(cmd.Args))
	if err != nil {
		return err
	}
	curDir, err := createProcessDirPtr(cmd.Dir)
	if err != nil {
		return err
	}
	env := utf16.Encode([]rune(strings.Join(cmd.Env, "\x00") + "\x00\x00"))
	var startup windows.StartupInfo
	startup.Cb = uint32(unsafe.Sizeof(startup))
	var info windows.ProcessInformation
	if err := windows.CreateProcess(exe, args, nil, nil, false, windows.CREATE_NEW_CONSOLE|windows.CREATE_UNICODE_ENVIRONMENT, &env[0], curDir, &startup, &info); err != nil {
		return errors.New("无法打开 Codex 终端，请检查原生可执行文件与工作目录")
	}
	windows.CloseHandle(info.Thread)
	windows.CloseHandle(info.Process)
	return nil
}
