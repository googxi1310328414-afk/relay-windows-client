package nethelper

import "errors"

const (
	// WindowsServiceName is the SCM service name for the LocalSystem net helper.
	WindowsServiceName = "ChatGPTRelayNetHelper"
	// WindowsServiceDisplayName is shown in Windows Services (services.msc).
	WindowsServiceDisplayName = "ChatGPT Relay Network Helper"
	// WindowsServiceDescription describes the privileged LocalSystem service.
	WindowsServiceDescription = "Privileged transparent DNS/NRPT, MSIX CheckNetIsolation, and loopback TLS capture helper for ChatGPT Relay."
	// ControlPipeName is the SDDL-restricted local Windows named pipe IPC endpoint.
	ControlPipeName = `\\.\pipe\ChatGPTRelayNetHelper`
	// ControlPipeSDDL restricts pipe access to LocalSystem (Full), Built-in Administrators (Full),
	// and local Authenticated Users (Read/Write), paired with PIPE_REJECT_REMOTE_CLIENTS.
	ControlPipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)"
)

// ErrNamedPipeUnsupported is returned on platforms without Windows named pipe IPC.
var ErrNamedPipeUnsupported = errors.New("nethelper: Windows named pipe IPC is not supported on this OS")

// ErrWindowsServiceUnsupported is returned when SCM operations are invoked on non-Windows OSes.
var ErrWindowsServiceUnsupported = errors.New("nethelper: Windows Service Manager is only supported on Windows")

// ErrNotServiceProcess is returned by RunWindowsService when the process was not started by
// the Windows Service Control Manager (Win32 ERROR_FAILED_SERVICE_CONTROLLER_CONNECT = 1063).
var ErrNotServiceProcess = errors.New("nethelper: process was not started by Windows Service Control Manager")

// WindowsServiceConfig configures installation of the LocalSystem Windows Service.
type WindowsServiceConfig struct {
	ExePath         string // Defaults to os.Executable()
	ControlAddr     string // Defaults to 127.0.0.1:19825
	PipeName        string // Defaults to ControlPipeName
	DNSListenAddr   string // Defaults to 127.0.0.1:53
	TLSListenAddr   string // Defaults to 127.0.0.1:443
	TransparentAddr string // Defaults to 127.0.0.1:9443
	StateDir        string // Defaults to DefaultServiceStateDir()
	AutoEnable      bool   // Starts DNS/NRPT + 443->9443 capture immediately on service boot
	AllowOpenAIAPI  bool
}

// WindowsServiceStatus reports the current state of the ChatGPTRelayNetHelper Windows Service.
type WindowsServiceStatus struct {
	Installed  bool   `json:"installed"`
	Running    bool   `json:"running"`
	State      string `json:"state"`
	PID        uint32 `json:"pid,omitempty"`
	BinaryPath string `json:"binary_path,omitempty"`
	PipeReady  bool   `json:"pipe_ready,omitempty"`
}
