//go:build windows

package main

import (
	"sync"
	"syscall"
)

var (
	consoleCtrlKernel32       = syscall.NewLazyDLL("kernel32.dll")
	procSetConsoleCtrlHandler = consoleCtrlKernel32.NewProc("SetConsoleCtrlHandler")
	consoleCtrlMu             sync.Mutex
	consoleCtrlOnClose        func()
	consoleCtrlCallbackOnce   sync.Once
	consoleCtrlCallbackPtr    uintptr
)

// registerWindowsConsoleCloseHandler intercepts CTRL_CLOSE_EVENT (2), CTRL_LOGOFF_EVENT (5),
// and CTRL_SHUTDOWN_EVENT (6) so closing a Windows console window or logging off runs
// daemon cleanup (restoring HKCU\Environment and ~/.codex/auth.json) before process exit.
func registerWindowsConsoleCloseHandler(onClose func()) func() {
	if onClose == nil {
		return func() {}
	}
	consoleCtrlCallbackOnce.Do(func() {
		consoleCtrlCallbackPtr = syscall.NewCallback(func(ctrlType uint32) uintptr {
			const (
				ctrlCloseEvent    = 2
				ctrlLogoffEvent   = 5
				ctrlShutdownEvent = 6
			)
			if ctrlType == ctrlCloseEvent || ctrlType == ctrlLogoffEvent || ctrlType == ctrlShutdownEvent {
				consoleCtrlMu.Lock()
				fn := consoleCtrlOnClose
				consoleCtrlMu.Unlock()
				if fn != nil {
					fn()
				}
				return 1
			}
			return 0
		})
	})

	consoleCtrlMu.Lock()
	consoleCtrlOnClose = onClose
	consoleCtrlMu.Unlock()
	_, _, _ = procSetConsoleCtrlHandler.Call(consoleCtrlCallbackPtr, 1)

	return func() {
		consoleCtrlMu.Lock()
		consoleCtrlOnClose = nil
		consoleCtrlMu.Unlock()
		_, _, _ = procSetConsoleCtrlHandler.Call(consoleCtrlCallbackPtr, 0)
	}
}
