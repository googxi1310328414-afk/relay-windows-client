//go:build windows

package nethelper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	// SCM & Service access rights
	scManagerAllAccess = 0xF003F
	scManagerConnect   = 0x0001
	serviceAllAccess   = 0xF01FF
	serviceQueryStatus = 0x0004
	serviceQueryConfig = 0x0001
	serviceStartRight  = 0x0010
	serviceStopRight   = 0x0020

	// Service types, start types, error control
	serviceWin32OwnProcess            = 0x00000010
	serviceAutoStart                  = 0x00000002
	serviceErrorNormal                = 0x00000001
	serviceConfigDescr                = 1
	serviceNoChange                   = 0xFFFFFFFF
	scStatusProcessInfo               = 0
	serviceControlStop                = 0x00000001
	serviceControlInterr              = 0x00000004
	serviceControlShutdown            = 0x00000005
	serviceAcceptStop                 = 0x00000001
	serviceAcceptShutdown             = 0x00000004
	serviceStopped                    = 0x00000001
	serviceStartPending               = 0x00000002
	serviceStopPending                = 0x00000003
	serviceRunning                    = 0x00000004
	serviceContinuePending            = 0x00000005
	servicePausePending               = 0x00000006
	servicePaused                     = 0x00000007
	errServiceDoesNotExist            = syscall.Errno(1060)
	errServiceAlreadyActive           = syscall.Errno(1056)
	errServiceNotActive               = syscall.Errno(1062)
	errFailedServiceControllerConnect = syscall.Errno(1063)
	errInsufficientBuffer             = syscall.Errno(122)

	// Named pipe & OVERLAPPED constants
	pipeAccessDuplex        = 0x00000003
	fileFlagOverlapped      = 0x40000000
	pipeTypeByte            = 0x00000000
	pipeReadModeByte        = 0x00000000
	pipeWait                = 0x00000000
	pipeRejectRemoteClients = 0x00000008
	pipeUnlimitedInstances  = 255
	sddlRevision1           = 1
	waitObject0             = 0x00000000
	waitTimeout             = 0x00000102
	waitInfinite            = 0xFFFFFFFF
	errPipeConnected        = syscall.Errno(535)
	errPipeBusy             = syscall.Errno(231)
	errBrokenPipe           = syscall.Errno(109)
	errNoData               = syscall.Errno(232)
	errPipeNotConnected     = syscall.Errno(233)
	errOperationAborted     = syscall.Errno(995)
)

var (
	modAdvapi32 = syscall.NewLazyDLL("advapi32.dll")
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")

	procOpenSCManagerW               = modAdvapi32.NewProc("OpenSCManagerW")
	procCreateServiceW               = modAdvapi32.NewProc("CreateServiceW")
	procOpenServiceW                 = modAdvapi32.NewProc("OpenServiceW")
	procDeleteService                = modAdvapi32.NewProc("DeleteService")
	procStartServiceW                = modAdvapi32.NewProc("StartServiceW")
	procControlService               = modAdvapi32.NewProc("ControlService")
	procQueryServiceStatusEx         = modAdvapi32.NewProc("QueryServiceStatusEx")
	procQueryServiceConfigW          = modAdvapi32.NewProc("QueryServiceConfigW")
	procChangeServiceConfigW         = modAdvapi32.NewProc("ChangeServiceConfigW")
	procChangeServiceConfig2W        = modAdvapi32.NewProc("ChangeServiceConfig2W")
	procCloseServiceHandle           = modAdvapi32.NewProc("CloseServiceHandle")
	procStartServiceCtrlDispatcherW  = modAdvapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandlerEx = modAdvapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus             = modAdvapi32.NewProc("SetServiceStatus")
	procConvertStringSDToSDW         = modAdvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")

	procCreateNamedPipeW       = modKernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe       = modKernel32.NewProc("ConnectNamedPipe")
	procDisconnectNamedPipe    = modKernel32.NewProc("DisconnectNamedPipe")
	procWaitNamedPipeW         = modKernel32.NewProc("WaitNamedPipeW")
	procCreateEventW           = modKernel32.NewProc("CreateEventW")
	procSetEvent               = modKernel32.NewProc("SetEvent")
	procResetEvent             = modKernel32.NewProc("ResetEvent")
	procWaitForMultipleObjects = modKernel32.NewProc("WaitForMultipleObjects")
	procGetOverlappedResult    = modKernel32.NewProc("GetOverlappedResult")
	procCancelIoEx             = modKernel32.NewProc("CancelIoEx")
	procProcessIdToSessionId   = modKernel32.NewProc("ProcessIdToSessionId")
)

type securityAttributes struct {
	Length             uint32
	SecurityDescriptor uintptr
	InheritHandle      uint32
}

type serviceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

type serviceStatusProcess struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
	ProcessId               uint32
	ServiceFlags            uint32
}

type serviceTableEntry struct {
	Name *uint16
	Proc uintptr
}

type serviceDescription struct {
	Description *uint16
}

type queryServiceConfig struct {
	ServiceType      uint32
	StartType        uint32
	ErrorControl     uint32
	BinaryPathName   *uint16
	LoadOrderGroup   *uint16
	TagId            uint32
	Dependencies     *uint16
	ServiceStartName *uint16
	DisplayName      *uint16
}

// DefaultServiceStateDir returns the machine-scoped state directory for LocalSystem service runs.
func DefaultServiceStateDir() string {
	pd := strings.TrimSpace(os.Getenv("ProgramData"))
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "ChatGPTRelay", "nethelper")
}

// BuildWindowsServiceCommandLine formats the binary path and arguments passed to SCM.
func BuildWindowsServiceCommandLine(cfg WindowsServiceConfig) (string, error) {
	exe := strings.TrimSpace(cfg.ExePath)
	if exe == "" {
		p, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("nethelper: resolve executable: %w", err)
		}
		exe = p
	}
	if abs, err := filepath.Abs(exe); err == nil {
		exe = abs
	}
	stateDir := strings.TrimSpace(cfg.StateDir)
	if stateDir == "" {
		stateDir = DefaultServiceStateDir()
	}
	ctrl := strings.TrimSpace(cfg.ControlAddr)
	if ctrl == "" {
		ctrl = "127.0.0.1:19825"
	}
	pipe := strings.TrimSpace(cfg.PipeName)
	if pipe == "" {
		pipe = ControlPipeName
	}
	dns := strings.TrimSpace(cfg.DNSListenAddr)
	if dns == "" {
		dns = "127.0.0.1:53"
	}
	tlsAddr := strings.TrimSpace(cfg.TLSListenAddr)
	if tlsAddr == "" {
		tlsAddr = "127.0.0.1:443"
	}
	transp := strings.TrimSpace(cfg.TransparentAddr)
	if transp == "" {
		transp = "127.0.0.1:9443"
	}

	args := []string{
		quoteWinArg(exe),
		"run",
		"--service",
		"--state-dir", quoteWinArg(stateDir),
		"--control", quoteWinArg(ctrl),
		"--pipe", quoteWinArg(pipe),
		"--dns", quoteWinArg(dns),
		"--tls", quoteWinArg(tlsAddr),
		"--transparent", quoteWinArg(transp),
	}
	if cfg.AutoEnable {
		args = append(args, "--auto-enable=true")
	} else {
		args = append(args, "--auto-enable=false")
	}
	if cfg.AllowOpenAIAPI {
		args = append(args, "--allow-openai-api=true")
	}
	return strings.Join(args, " "), nil
}

func quoteWinArg(s string) string {
	// Trim any trailing backslashes on directory paths so \" never escapes the closing quote.
	if len(s) > 3 || (len(s) > 1 && !strings.HasSuffix(s, `:\`)) {
		s = strings.TrimRight(s, `\`)
	}
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

func openSCM(access uint32) (syscall.Handle, error) {
	r1, _, err := procOpenSCManagerW.Call(0, 0, uintptr(access))
	if r1 == 0 {
		return 0, fmt.Errorf("nethelper: OpenSCManagerW failed (run as Administrator): %w", err)
	}
	return syscall.Handle(r1), nil
}

func closeServiceHandle(h syscall.Handle) {
	if h != 0 {
		_, _, _ = procCloseServiceHandle.Call(uintptr(h))
	}
}

func openRelayService(scm syscall.Handle, access uint32) (syscall.Handle, error) {
	namePtr, err := syscall.UTF16PtrFromString(WindowsServiceName)
	if err != nil {
		return 0, err
	}
	r1, _, callErr := procOpenServiceW.Call(uintptr(scm), uintptr(unsafe.Pointer(namePtr)), uintptr(access))
	if r1 == 0 {
		return 0, callErr
	}
	return syscall.Handle(r1), nil
}

// InstallWindowsService installs (or updates) ChatGPTRelayNetHelper as an automatic LocalSystem service.
func InstallWindowsService(cfg WindowsServiceConfig) error {
	cmdLine, err := BuildWindowsServiceCommandLine(cfg)
	if err != nil {
		return err
	}
	stateDir := strings.TrimSpace(cfg.StateDir)
	if stateDir == "" {
		stateDir = DefaultServiceStateDir()
	}
	_ = os.MkdirAll(stateDir, 0o700)

	scm, err := openSCM(scManagerAllAccess)
	if err != nil {
		return err
	}
	defer closeServiceHandle(scm)

	namePtr, _ := syscall.UTF16PtrFromString(WindowsServiceName)
	dispPtr, _ := syscall.UTF16PtrFromString(WindowsServiceDisplayName)
	binPtr, _ := syscall.UTF16PtrFromString(cmdLine)
	descPtr, _ := syscall.UTF16PtrFromString(WindowsServiceDescription)

	var svc syscall.Handle
	wasRunning := false
	if existing, oerr := openRelayService(scm, serviceAllAccess); oerr == nil {
		svc = existing
		var ssp serviceStatusProcess
		var needed uint32
		if rQ, _, _ := procQueryServiceStatusEx.Call(
			uintptr(svc),
			uintptr(scStatusProcessInfo),
			uintptr(unsafe.Pointer(&ssp)),
			uintptr(unsafe.Sizeof(ssp)),
			uintptr(unsafe.Pointer(&needed)),
		); rQ != 0 && (ssp.CurrentState == serviceRunning || ssp.CurrentState == serviceStartPending) {
			wasRunning = true
			var st serviceStatus
			_, _, _ = procControlService.Call(uintptr(svc), uintptr(serviceControlStop), uintptr(unsafe.Pointer(&st)))
			stopCtx, stopCancel := context.WithTimeout(context.Background(), 15*time.Second)
			_ = waitServiceState(stopCtx, svc, serviceStopped)
			stopCancel()
		}
		r1, _, cerr := procChangeServiceConfigW.Call(
			uintptr(svc),
			uintptr(serviceWin32OwnProcess),
			uintptr(serviceAutoStart),
			uintptr(serviceErrorNormal),
			uintptr(unsafe.Pointer(binPtr)),
			0, 0, 0,
			0, // LocalSystem unchanged
			0,
			uintptr(unsafe.Pointer(dispPtr)),
		)
		if r1 == 0 {
			closeServiceHandle(svc)
			return fmt.Errorf("nethelper: ChangeServiceConfigW failed: %w", cerr)
		}
	} else {
		r1, _, cerr := procCreateServiceW.Call(
			uintptr(scm),
			uintptr(unsafe.Pointer(namePtr)),
			uintptr(unsafe.Pointer(dispPtr)),
			uintptr(serviceAllAccess),
			uintptr(serviceWin32OwnProcess),
			uintptr(serviceAutoStart),
			uintptr(serviceErrorNormal),
			uintptr(unsafe.Pointer(binPtr)),
			0, 0, 0,
			0, // lpServiceStartName = NULL => LocalSystem
			0,
		)
		if r1 == 0 {
			return fmt.Errorf("nethelper: CreateServiceW failed (run as Administrator): %w", cerr)
		}
		svc = syscall.Handle(r1)
	}
	defer closeServiceHandle(svc)

	desc := serviceDescription{Description: descPtr}
	_, _, _ = procChangeServiceConfig2W.Call(uintptr(svc), uintptr(serviceConfigDescr), uintptr(unsafe.Pointer(&desc)))
	if wasRunning {
		// Restart so the updated binary path and startup flags take effect immediately.
		rStart, _, serr := procStartServiceW.Call(uintptr(svc), 0, 0)
		if rStart == 0 && !errors.Is(serr, errServiceAlreadyActive) {
			return fmt.Errorf("nethelper: restart updated service failed: %w", serr)
		}
		startCtx, startCancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := waitServiceState(startCtx, svc, serviceRunning)
		startCancel()
		if err != nil {
			return formatServiceStartError(err, stateDir)
		}
	}
	return nil
}

// UninstallWindowsService stops (if running) and deletes ChatGPTRelayNetHelper from SCM.
func UninstallWindowsService() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	_ = StopWindowsService(ctx)
	cancel()

	scm, err := openSCM(scManagerAllAccess)
	if err != nil {
		return err
	}
	defer closeServiceHandle(scm)

	svc, err := openRelayService(scm, serviceAllAccess)
	if err != nil {
		if errors.Is(err, errServiceDoesNotExist) {
			return nil
		}
		return fmt.Errorf("nethelper: OpenServiceW failed: %w", err)
	}
	defer closeServiceHandle(svc)

	r1, _, derr := procDeleteService.Call(uintptr(svc))
	if r1 == 0 {
		return fmt.Errorf("nethelper: DeleteService failed: %w", derr)
	}
	return nil
}

// StartWindowsService starts the installed ChatGPTRelayNetHelper service and waits until RUNNING.
func StartWindowsService(ctx context.Context) error {
	scm, err := openSCM(scManagerConnect)
	if err != nil {
		return err
	}
	defer closeServiceHandle(scm)

	svc, err := openRelayService(scm, serviceStartRight|serviceQueryStatus)
	if err != nil {
		return fmt.Errorf("nethelper: open service for start: %w", err)
	}
	defer closeServiceHandle(svc)

	r1, _, serr := procStartServiceW.Call(uintptr(svc), 0, 0)
	if r1 == 0 && !errors.Is(serr, errServiceAlreadyActive) {
		return formatServiceStartError(fmt.Errorf("nethelper: StartServiceW failed: %w", serr), DefaultServiceStateDir())
	}
	if err := waitServiceState(ctx, svc, serviceRunning); err != nil {
		return formatServiceStartError(err, DefaultServiceStateDir())
	}
	return nil
}

// StopWindowsService requests SERVICE_CONTROL_STOP and waits until STOPPED.
func StopWindowsService(ctx context.Context) error {
	scm, err := openSCM(scManagerConnect)
	if err != nil {
		return err
	}
	defer closeServiceHandle(scm)

	svc, err := openRelayService(scm, serviceStopRight|serviceQueryStatus)
	if err != nil {
		if errors.Is(err, errServiceDoesNotExist) {
			return nil
		}
		return fmt.Errorf("nethelper: open service for stop: %w", err)
	}
	defer closeServiceHandle(svc)

	var st serviceStatus
	r1, _, cerr := procControlService.Call(uintptr(svc), uintptr(serviceControlStop), uintptr(unsafe.Pointer(&st)))
	if r1 == 0 && !errors.Is(cerr, errServiceNotActive) {
		return fmt.Errorf("nethelper: ControlService(STOP) failed: %w", cerr)
	}
	return waitServiceState(ctx, svc, serviceStopped)
}

func waitServiceState(ctx context.Context, svc syscall.Handle, want uint32) error {
	if _, hasDL := ctx.Deadline(); !hasDL {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}
	sawPending := false
	for {
		var ssp serviceStatusProcess
		var needed uint32
		r1, _, err := procQueryServiceStatusEx.Call(
			uintptr(svc),
			uintptr(scStatusProcessInfo),
			uintptr(unsafe.Pointer(&ssp)),
			uintptr(unsafe.Sizeof(ssp)),
			uintptr(unsafe.Pointer(&needed)),
		)
		if r1 == 0 {
			return fmt.Errorf("nethelper: QueryServiceStatusEx: %w", err)
		}
		if ssp.CurrentState == want {
			return nil
		}
		if want == serviceRunning {
			if ssp.CurrentState == serviceStartPending {
				sawPending = true
			} else if sawPending && ssp.CurrentState == serviceStopped {
				return fmt.Errorf("nethelper: service exited during startup (state: stopped, win32_exit=%d, svc_exit=%d)", ssp.Win32ExitCode, ssp.ServiceSpecificExitCode)
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("nethelper: timed out waiting for service state %s (current: %s)", formatServiceState(want), formatServiceState(ssp.CurrentState))
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// QueryWindowsServiceStatus queries installation state, running PID, binary path, and pipe readiness.
func QueryWindowsServiceStatus() (WindowsServiceStatus, error) {
	st := WindowsServiceStatus{
		State:     "not_installed",
		PipeReady: isNamedPipeAvailable(ControlPipeName),
	}
	scm, err := openSCM(scManagerConnect)
	if err != nil {
		return st, err
	}
	defer closeServiceHandle(scm)

	svc, err := openRelayService(scm, serviceQueryStatus|serviceQueryConfig)
	if err != nil {
		if errors.Is(err, errServiceDoesNotExist) {
			return st, nil
		}
		return st, fmt.Errorf("nethelper: OpenServiceW: %w", err)
	}
	defer closeServiceHandle(svc)

	st.Installed = true
	var ssp serviceStatusProcess
	var needed uint32
	r1, _, qerr := procQueryServiceStatusEx.Call(
		uintptr(svc),
		uintptr(scStatusProcessInfo),
		uintptr(unsafe.Pointer(&ssp)),
		uintptr(unsafe.Sizeof(ssp)),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r1 == 0 {
		return st, fmt.Errorf("nethelper: QueryServiceStatusEx: %w", qerr)
	}
	st.State = formatServiceState(ssp.CurrentState)
	st.Running = ssp.CurrentState == serviceRunning
	st.PID = ssp.ProcessId

	// Best-effort query binary path.
	var cfgNeeded uint32
	_, _, _ = procQueryServiceConfigW.Call(uintptr(svc), 0, 0, uintptr(unsafe.Pointer(&cfgNeeded)))
	if cfgNeeded > 0 && cfgNeeded < 64*1024 {
		buf := make([]byte, cfgNeeded)
		r2, _, _ := procQueryServiceConfigW.Call(uintptr(svc), uintptr(unsafe.Pointer(&buf[0])), uintptr(cfgNeeded), uintptr(unsafe.Pointer(&cfgNeeded)))
		if r2 != 0 {
			qcfg := (*queryServiceConfig)(unsafe.Pointer(&buf[0]))
			if qcfg.BinaryPathName != nil {
				st.BinaryPath = utf16PtrToString(qcfg.BinaryPathName)
			}
		}
	}
	return st, nil
}

func formatServiceState(state uint32) string {
	switch state {
	case serviceStopped:
		return "stopped"
	case serviceStartPending:
		return "start_pending"
	case serviceStopPending:
		return "stop_pending"
	case serviceRunning:
		return "running"
	case serviceContinuePending:
		return "continue_pending"
	case servicePausePending:
		return "pause_pending"
	case servicePaused:
		return "paused"
	default:
		return "unknown"
	}
}

func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	var out []uint16
	for i := uintptr(0); i < 4096; i++ {
		v := *(*uint16)(unsafe.Pointer(uintptr(unsafe.Pointer(p)) + i*2))
		if v == 0 {
			break
		}
		out = append(out, v)
	}
	return syscall.UTF16ToString(out)
}

// IsRunningAsWindowsService reports whether the current process was started by the
// Windows Service Control Manager (Session 0 AND parent process is services.exe).
// Non-SCM Session 0 contexts (such as vmrun, OpenSSH, or Task Scheduler) return false.
func IsRunningAsWindowsService() bool {
	pid := uint32(os.Getpid())
	var sessionID uint32
	r1, _, _ := procProcessIdToSessionId.Call(uintptr(pid), uintptr(unsafe.Pointer(&sessionID)))
	if r1 == 0 || sessionID != 0 {
		return false
	}
	parentExe, ok := parentProcessExeName(pid)
	return ok && strings.EqualFold(parentExe, "services.exe")
}

func parentProcessExeName(pid uint32) (string, bool) {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil || snap == syscall.InvalidHandle {
		return "", false
	}
	defer syscall.CloseHandle(snap)

	var pe syscall.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := syscall.Process32First(snap, &pe); err != nil {
		return "", false
	}

	var parentPID uint32
	var foundSelf bool
	exeByPID := make(map[uint32]string, 128)
	for {
		exeByPID[pe.ProcessID] = syscall.UTF16ToString(pe.ExeFile[:])
		if pe.ProcessID == pid {
			parentPID = pe.ParentProcessID
			foundSelf = true
		}
		if err := syscall.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	if !foundSelf || parentPID == 0 {
		return "", false
	}
	name, ok := exeByPID[parentPID]
	return name, ok
}

var (
	activeServiceMu   sync.Mutex
	activeServiceRun  func(ctx context.Context) error
	activeServiceDone chan error
)

// RunWindowsService connects to the Windows Service Control Manager via StartServiceCtrlDispatcherW
// and runs the provided lifecycle function until STOP/SHUTDOWN is signaled by Windows.
func RunWindowsService(run func(ctx context.Context) error) error {
	if run == nil {
		return errors.New("nethelper: RunWindowsService requires a non-nil run function")
	}
	activeServiceMu.Lock()
	activeServiceRun = run
	activeServiceDone = make(chan error, 1)
	activeServiceMu.Unlock()

	namePtr, err := syscall.UTF16PtrFromString(WindowsServiceName)
	if err != nil {
		return err
	}

	serviceMainCB := syscall.NewCallback(func(argc uint32, argv **uint16) uintptr {
		ctx, cancel := context.WithCancel(context.Background())
		var statusHandle syscall.Handle

		reportStatus := func(state, controls, waitHint, exitCode uint32) {
			if statusHandle == 0 {
				return
			}
			st := serviceStatus{
				ServiceType:      serviceWin32OwnProcess,
				CurrentState:     state,
				ControlsAccepted: controls,
				Win32ExitCode:    exitCode,
				WaitHint:         waitHint,
			}
			_, _, _ = procSetServiceStatus.Call(uintptr(statusHandle), uintptr(unsafe.Pointer(&st)))
		}

		ctrlHandler := syscall.NewCallback(func(control, eventType uint32, eventData, ctxPtr uintptr) uintptr {
			switch control {
			case serviceControlStop, serviceControlShutdown:
				reportStatus(serviceStopPending, 0, 5000, 0)
				cancel()
			case serviceControlInterr:
				// Current status already tracked by SCM.
			}
			return 0
		})

		h, _, _ := procRegisterServiceCtrlHandlerEx.Call(uintptr(unsafe.Pointer(namePtr)), ctrlHandler, 0)
		statusHandle = syscall.Handle(h)
		if statusHandle == 0 {
			cancel()
			return 0
		}

		reportStatus(serviceStartPending, 0, 5000, 0)

		activeServiceMu.Lock()
		fn := activeServiceRun
		doneCh := activeServiceDone
		activeServiceMu.Unlock()

		runDone := make(chan error, 1)
		go func() {
			runDone <- fn(ctx)
		}()

		reportStatus(serviceRunning, serviceAcceptStop|serviceAcceptShutdown, 0, 0)

		var runErr error
		select {
		case runErr = <-runDone:
			cancel()
		case <-ctx.Done():
			select {
			case runErr = <-runDone:
			case <-time.After(10 * time.Second):
				runErr = errors.New("service shutdown timed out")
			}
		}

		exitCode := uint32(0)
		if runErr != nil {
			exitCode = 1
		}
		reportStatus(serviceStopped, 0, 0, exitCode)
		select {
		case doneCh <- runErr:
		default:
		}
		return 0
	})

	table := []serviceTableEntry{
		{Name: namePtr, Proc: serviceMainCB},
		{Name: nil, Proc: 0},
	}
	r1, _, derr := procStartServiceCtrlDispatcherW.Call(uintptr(unsafe.Pointer(&table[0])))
	if r1 == 0 {
		if errors.Is(derr, errFailedServiceControllerConnect) {
			return fmt.Errorf("%w: %w", ErrNotServiceProcess, derr)
		}
		return fmt.Errorf("nethelper: StartServiceCtrlDispatcherW failed: %w", derr)
	}
	select {
	case runErr := <-activeServiceDone:
		return runErr
	default:
		return nil
	}
}

// ----- SDDL-Restricted Windows Named Pipe IPC (net.Listener + net.Conn) -----

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type namedPipeListener struct {
	name       string
	sddl       string
	closeEvent syscall.Handle
	closed     atomic.Bool

	mu       sync.Mutex
	nextPipe syscall.Handle
}

// ListenNamedPipe opens an SDDL-restricted local-only Windows Named Pipe listener
// enforcing PIPE_REJECT_REMOTE_CLIENTS and returning a standard net.Listener.
func ListenNamedPipe(pipeName, sddl string) (net.Listener, error) {
	if strings.TrimSpace(pipeName) == "" {
		pipeName = ControlPipeName
	}
	if strings.TrimSpace(sddl) == "" {
		sddl = ControlPipeSDDL
	}
	closeEv, err := createManualResetEvent()
	if err != nil {
		return nil, fmt.Errorf("nethelper: create pipe close event: %w", err)
	}
	firstPipe, err := createNamedPipeInstance(pipeName, sddl)
	if err != nil {
		_ = syscall.CloseHandle(closeEv)
		return nil, err
	}
	return &namedPipeListener{
		name:       pipeName,
		sddl:       sddl,
		closeEvent: closeEv,
		nextPipe:   firstPipe,
	}, nil
}

func createManualResetEvent() (syscall.Handle, error) {
	r1, _, err := procCreateEventW.Call(0, 1, 0, 0)
	if r1 == 0 {
		return 0, err
	}
	return syscall.Handle(r1), nil
}

func createNamedPipeInstance(pipeName, sddl string) (syscall.Handle, error) {
	namePtr, err := syscall.UTF16PtrFromString(pipeName)
	if err != nil {
		return 0, err
	}
	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return 0, err
	}
	var sd uintptr
	r1, _, serr := procConvertStringSDToSDW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		uintptr(sddlRevision1),
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	if r1 == 0 {
		return 0, fmt.Errorf("nethelper: parse pipe SDDL %q: %w", sddl, serr)
	}
	defer syscall.LocalFree(syscall.Handle(sd))

	sa := securityAttributes{
		Length:             uint32(unsafe.Sizeof(securityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}

	h, _, perr := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(pipeAccessDuplex|fileFlagOverlapped),
		uintptr(pipeTypeByte|pipeReadModeByte|pipeWait|pipeRejectRemoteClients),
		uintptr(pipeUnlimitedInstances),
		65536,
		65536,
		0,
		uintptr(unsafe.Pointer(&sa)),
	)
	if syscall.Handle(h) == syscall.InvalidHandle {
		return 0, fmt.Errorf("nethelper: CreateNamedPipeW %s failed: %w", pipeName, perr)
	}
	return syscall.Handle(h), nil
}

func (l *namedPipeListener) Accept() (net.Conn, error) {
	for {
		if l.closed.Load() {
			return nil, net.ErrClosed
		}
		l.mu.Lock()
		h := l.nextPipe
		l.nextPipe = 0
		l.mu.Unlock()

		if h == 0 {
			var err error
			h, err = createNamedPipeInstance(l.name, l.sddl)
			if err != nil {
				if l.closed.Load() {
					return nil, net.ErrClosed
				}
				return nil, err
			}
		}

		ev, err := createManualResetEvent()
		if err != nil {
			_ = syscall.CloseHandle(h)
			return nil, err
		}
		ol := syscall.Overlapped{HEvent: ev}
		r1, _, cerr := procConnectNamedPipe.Call(uintptr(h), uintptr(unsafe.Pointer(&ol)))
		connected := false
		if r1 != 0 || errors.Is(cerr, errPipeConnected) {
			connected = true
		} else if errors.Is(cerr, syscall.ERROR_IO_PENDING) {
			handles := [2]syscall.Handle{ev, l.closeEvent}
			wr, _, _ := procWaitForMultipleObjects.Call(2, uintptr(unsafe.Pointer(&handles[0])), 0, uintptr(waitInfinite))
			switch wr {
			case waitObject0:
				var transferred uint32
				gr, _, gerr := procGetOverlappedResult.Call(uintptr(h), uintptr(unsafe.Pointer(&ol)), uintptr(unsafe.Pointer(&transferred)), 0)
				if gr != 0 || errors.Is(gerr, errPipeConnected) {
					connected = true
				}
			default:
				// Listener closing: MUST cancel and wait for OVERLAPPED completion before returning!
				_, _, _ = procCancelIoEx.Call(uintptr(h), uintptr(unsafe.Pointer(&ol)))
				var transferred uint32
				_, _, _ = procGetOverlappedResult.Call(uintptr(h), uintptr(unsafe.Pointer(&ol)), uintptr(unsafe.Pointer(&transferred)), 1)
				_ = syscall.CloseHandle(ev)
				_ = syscall.CloseHandle(h)
				return nil, net.ErrClosed
			}
		}
		_ = syscall.CloseHandle(ev)

		if !connected {
			_ = syscall.CloseHandle(h)
			if l.closed.Load() {
				return nil, net.ErrClosed
			}
			continue
		}

		// Pre-create next pipe instance immediately so concurrent clients never hit PIPE_BUSY.
		if !l.closed.Load() {
			if nextH, nerr := createNamedPipeInstance(l.name, l.sddl); nerr == nil {
				l.mu.Lock()
				if !l.closed.Load() && l.nextPipe == 0 {
					l.nextPipe = nextH
				} else {
					_ = syscall.CloseHandle(nextH)
				}
				l.mu.Unlock()
			}
		}

		return newPipeConn(h, l.name, true)
	}
}

func (l *namedPipeListener) Close() error {
	if !l.closed.CompareAndSwap(false, true) {
		return nil
	}
	_, _, _ = procSetEvent.Call(uintptr(l.closeEvent))
	l.mu.Lock()
	if l.nextPipe != 0 {
		_ = syscall.CloseHandle(l.nextPipe)
		l.nextPipe = 0
	}
	l.mu.Unlock()
	_ = syscall.CloseHandle(l.closeEvent)
	return nil
}

func (l *namedPipeListener) Addr() net.Addr { return pipeAddr(l.name) }

// DialNamedPipe connects to a local SDDL-restricted Windows named pipe.
func DialNamedPipe(ctx context.Context, pipeName string) (net.Conn, error) {
	if strings.TrimSpace(pipeName) == "" {
		pipeName = ControlPipeName
	}
	namePtr, err := syscall.UTF16PtrFromString(pipeName)
	if err != nil {
		return nil, err
	}
	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		h, cerr := syscall.CreateFile(
			namePtr,
			syscall.GENERIC_READ|syscall.GENERIC_WRITE,
			0,
			nil,
			syscall.OPEN_EXISTING,
			fileFlagOverlapped,
			0,
		)
		if cerr == nil && h != syscall.InvalidHandle {
			return newPipeConn(h, pipeName, false)
		}
		if errors.Is(cerr, errPipeBusy) {
			_, _, _ = procWaitNamedPipeW.Call(uintptr(unsafe.Pointer(namePtr)), 200)
			continue
		}
		return nil, fmt.Errorf("nethelper: dial named pipe %s: %w", pipeName, cerr)
	}
}

func isNamedPipeAvailable(pipeName string) bool {
	namePtr, err := syscall.UTF16PtrFromString(pipeName)
	if err != nil {
		return false
	}
	r1, _, _ := procWaitNamedPipeW.Call(uintptr(unsafe.Pointer(namePtr)), 10)
	return r1 != 0
}

type pipeConn struct {
	h          syscall.Handle
	name       string
	isServer   bool
	closeEvent syscall.Handle
	closed     atomic.Bool
	closeOnce  sync.Once

	readMu        sync.Mutex
	readEvent     syscall.Handle
	readDeadline  atomic.Int64
	writeMu       sync.Mutex
	writeEvent    syscall.Handle
	writeDeadline atomic.Int64
}

func newPipeConn(h syscall.Handle, name string, isServer bool) (*pipeConn, error) {
	closeEv, err := createManualResetEvent()
	if err != nil {
		_ = syscall.CloseHandle(h)
		return nil, err
	}
	readEv, err := createManualResetEvent()
	if err != nil {
		_ = syscall.CloseHandle(closeEv)
		_ = syscall.CloseHandle(h)
		return nil, err
	}
	writeEv, err := createManualResetEvent()
	if err != nil {
		_ = syscall.CloseHandle(readEv)
		_ = syscall.CloseHandle(closeEv)
		_ = syscall.CloseHandle(h)
		return nil, err
	}
	return &pipeConn{
		h:          h,
		name:       name,
		isServer:   isServer,
		closeEvent: closeEv,
		readEvent:  readEv,
		writeEvent: writeEv,
	}, nil
}

func (c *pipeConn) waitOverlapped(ev syscall.Handle, ol *syscall.Overlapped, deadlineUnixNano int64) (uint32, error) {
	timeoutMs := uint32(waitInfinite)
	if deadlineUnixNano > 0 {
		rem := time.Until(time.Unix(0, deadlineUnixNano))
		if rem <= 0 {
			_, _, _ = procCancelIoEx.Call(uintptr(c.h), uintptr(unsafe.Pointer(ol)))
			var n uint32
			_, _, _ = procGetOverlappedResult.Call(uintptr(c.h), uintptr(unsafe.Pointer(ol)), uintptr(unsafe.Pointer(&n)), 1)
			return 0, os.ErrDeadlineExceeded
		}
		ms := rem.Milliseconds()
		if ms < 1 {
			ms = 1
		}
		if ms < int64(waitInfinite-1) {
			timeoutMs = uint32(ms)
		}
	}

	handles := [2]syscall.Handle{ev, c.closeEvent}
	wr, _, _ := procWaitForMultipleObjects.Call(2, uintptr(unsafe.Pointer(&handles[0])), 0, uintptr(timeoutMs))
	switch wr {
	case waitObject0:
		var n uint32
		r1, _, err := procGetOverlappedResult.Call(uintptr(c.h), uintptr(unsafe.Pointer(ol)), uintptr(unsafe.Pointer(&n)), 0)
		if r1 == 0 {
			if errors.Is(err, errBrokenPipe) || errors.Is(err, errNoData) || errors.Is(err, errPipeNotConnected) {
				return n, io.EOF
			}
			return n, err
		}
		return n, nil
	case waitTimeout:
		_, _, _ = procCancelIoEx.Call(uintptr(c.h), uintptr(unsafe.Pointer(ol)))
		var n uint32
		_, _, _ = procGetOverlappedResult.Call(uintptr(c.h), uintptr(unsafe.Pointer(ol)), uintptr(unsafe.Pointer(&n)), 1)
		return 0, os.ErrDeadlineExceeded
	default:
		_, _, _ = procCancelIoEx.Call(uintptr(c.h), uintptr(unsafe.Pointer(ol)))
		var n uint32
		_, _, _ = procGetOverlappedResult.Call(uintptr(c.h), uintptr(unsafe.Pointer(ol)), uintptr(unsafe.Pointer(&n)), 1)
		return 0, net.ErrClosed
	}
}

func (c *pipeConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	_, _, _ = procResetEvent.Call(uintptr(c.readEvent))
	ol := syscall.Overlapped{HEvent: c.readEvent}
	var n uint32
	err := syscall.ReadFile(c.h, b, &n, &ol)
	if err == nil {
		if n == 0 {
			return 0, io.EOF
		}
		return int(n), nil
	}
	if errors.Is(err, syscall.ERROR_IO_PENDING) {
		got, werr := c.waitOverlapped(c.readEvent, &ol, c.readDeadline.Load())
		if werr == nil && got == 0 {
			return 0, io.EOF
		}
		return int(got), werr
	}
	if errors.Is(err, errBrokenPipe) || errors.Is(err, errNoData) || errors.Is(err, errPipeNotConnected) {
		return 0, io.EOF
	}
	if errors.Is(err, errOperationAborted) && c.closed.Load() {
		return 0, net.ErrClosed
	}
	return int(n), err
}

func (c *pipeConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	total := 0
	for total < len(b) {
		_, _, _ = procResetEvent.Call(uintptr(c.writeEvent))
		ol := syscall.Overlapped{HEvent: c.writeEvent}
		var n uint32
		err := syscall.WriteFile(c.h, b[total:], &n, &ol)
		if err == nil {
			total += int(n)
			continue
		}
		if errors.Is(err, syscall.ERROR_IO_PENDING) {
			got, werr := c.waitOverlapped(c.writeEvent, &ol, c.writeDeadline.Load())
			total += int(got)
			if werr != nil {
				return total, werr
			}
			continue
		}
		return total, err
	}
	return total, nil
}

func (c *pipeConn) Close() error {
	var closeErr error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		_, _, _ = procSetEvent.Call(uintptr(c.closeEvent))
		// Acquire read/write locks briefly so any pending OVERLAPPED CancelIoEx + GetOverlappedResult
		// finishes cleanly before closing the pipe and event handles.
		c.readMu.Lock()
		c.writeMu.Lock()
		if c.isServer {
			_, _, _ = procDisconnectNamedPipe.Call(uintptr(c.h))
		}
		closeErr = syscall.CloseHandle(c.h)
		_ = syscall.CloseHandle(c.readEvent)
		_ = syscall.CloseHandle(c.writeEvent)
		_ = syscall.CloseHandle(c.closeEvent)
		c.writeMu.Unlock()
		c.readMu.Unlock()
	})
	return closeErr
}

func (c *pipeConn) LocalAddr() net.Addr  { return pipeAddr(c.name) }
func (c *pipeConn) RemoteAddr() net.Addr { return pipeAddr(c.name) }

func (c *pipeConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	_ = c.SetWriteDeadline(t)
	return nil
}

func (c *pipeConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readDeadline.Store(0)
	} else {
		c.readDeadline.Store(t.UnixNano())
	}
	return nil
}

func (c *pipeConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.writeDeadline.Store(0)
	} else {
		c.writeDeadline.Store(t.UnixNano())
	}
	return nil
}
