package nethelper

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"chatgpt-relay/internal/client/catrust"
	"chatgpt-relay/internal/protocol/egress"
	"chatgpt-relay/internal/protocol/wire"
)

type ctxKeyPipePeer struct{}

// Options configures the privileged transparent network capture helper.
type Options struct {
	ControlAddr     string // e.g., 127.0.0.1:19825
	PipeName        string // Windows SDDL named pipe (e.g. \\.\pipe\ChatGPTRelayNetHelper)
	PipeSDDL        string // Optional SDDL override (defaults to ControlPipeSDDL)
	EnableNamedPipe bool   // On Windows, serve SDDL named pipe using PipeName or default ControlPipeName
	DNSListenAddr   string // e.g., 127.0.0.1:53
	TLSListenAddr   string // e.g., 127.0.0.1:443
	TransparentAddr string // e.g., 127.0.0.1:9443 (local daemon SNI listener)
	StateDir        string // directory for nrpt-journal.json and helper-control.token
	Policy          egress.Policy
	SkipOSDNS       bool // true for testing DNS + 443->9443 without modifying OS NRPT / CheckNetIsolation
	// DaemonWatchdogInterval, when > 0, periodically probes TransparentAddr while
	// transparent capture is active and automatically rolls back capture if the local
	// daemon disappears (preventing orphaned NRPT rules from blocking official OpenAI login).
	DaemonWatchdogInterval     time.Duration
	DaemonWatchdogFailCount    int                                         // consecutive probe failures before auto-disable (default 3)
	DaemonWatchdogStartupGrace time.Duration                               // if > 0 and daemon never becomes reachable, auto-disable after grace
	DaemonProbeFunc            func(ctx context.Context, addr string) bool // injectable for tests
}

// Service coordinates local DNS capture, OS DNS redirection (NRPT), MSIX CheckNetIsolation,
// LocalMachine\Root CA trust install, and raw 443->9443 forwarding over both SDDL-restricted
// Windows named pipe IPC and authenticated loopback HTTP control.
type Service struct {
	opts         Options
	controlToken string

	mu         sync.Mutex
	enabled    bool
	generation uint64
	dnsSrv     *DNSServer
	forwarder  *TCPForwarder
	activeTLS  string
	cancelAct  context.CancelFunc
	ctrlSrv    *http.Server
	pipeSrv    *http.Server
	pipeName   string
}

func NewService(opts Options) (*Service, error) {
	if opts.ControlAddr == "" {
		opts.ControlAddr = "127.0.0.1:19825"
	}
	if opts.DNSListenAddr == "" {
		opts.DNSListenAddr = "127.0.0.1:53"
	}
	if opts.TLSListenAddr == "" {
		opts.TLSListenAddr = DefaultTLSListener
	}
	if opts.TransparentAddr == "" {
		opts.TransparentAddr = "127.0.0.1:9443"
	}
	tok, err := wire.RandomHex(24)
	if err != nil {
		return nil, err
	}
	return &Service{
		opts:         opts,
		controlToken: tok,
	}, nil
}

func (s *Service) ControlToken() string { return s.controlToken }

// PipeName returns the active Windows SDDL named pipe path if listening, or "".
func (s *Service) PipeName() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pipeName
}

func (s *Service) journalPath() string {
	if s.opts.StateDir == "" {
		return ""
	}
	return filepath.Join(s.opts.StateDir, "nrpt-journal.json")
}

func (s *Service) tokenPath() string {
	if s.opts.StateDir == "" {
		return ""
	}
	return filepath.Join(s.opts.StateDir, "helper-control.token")
}

// InstallMachineCATrust installs a validated CA PEM certificate into the machine-wide Root store
// (LocalMachine\Root on Windows, System.keychain on macOS, /usr/local/share/ca-certificates on Linux).
func InstallMachineCATrust(certPEM []byte) error {
	return catrust.InstallMachineCertPEM(certPEM)
}

// IsTransparentTargetReachable probes whether the local daemon's transparent SNI TLS
// listener is currently accepting loopback TCP connections.
func IsTransparentTargetReachable(ctx context.Context, addr string) bool {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return false
	}
	d := net.Dialer{Timeout: 500 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// Enable starts the local DNS server, raw 443->9443 forwarder, OS DNS capture rules,
// and (on Windows) best-effort MSIX CheckNetIsolation LoopbackExempt for OpenAI.Codex / ChatGPT-Desktop.
func (s *Service) Enable(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enabled {
		return nil
	}

	actCtx, cancel := context.WithCancel(ctx)
	// Reserve the actual TLS listener before publishing its address to DNS.
	// Never move a custom listener or retry a permission failure.
	tlsAddr := s.opts.TLSListenAddr
	fwd := NewTCPForwarder(tlsAddr, s.opts.TransparentAddr)
	bound, err := fwd.Start(actCtx)
	if s.canUseAlternateTLS() && IsAddressInUse(err) {
		tlsAddr = AlternateTLSListener
		fwd = NewTCPForwarder(tlsAddr, s.opts.TransparentAddr)
		bound, err = fwd.Start(actCtx)
	}
	if err != nil {
		cancel()
		return err
	}
	targetIP := net.IPv4(127, 0, 0, 1)
	if tlsAddr == AlternateTLSListener {
		targetIP = net.IPv4(127, 0, 0, 2)
	}
	dnsSrv := NewDNSServer(s.opts.DNSListenAddr, targetIP, s.opts.Policy)
	dnsBound, _, err := dnsSrv.Start(actCtx)
	if err != nil {
		cancel()
		_ = fwd.Close()
		return err
	}

	if !s.opts.SkipOSDNS {
		if err := EnableOSDNSCapture(s.journalPath(), s.opts.Policy.ManagedDNSZones(), "127.0.0.1"); err != nil {
			cancel()
			_ = fwd.Close()
			_ = dnsSrv.Close()
			return err
		}
		// Best-effort MSIX LoopbackExempt for OpenAI.Codex_* / OpenAI.ChatGPT-Desktop_*.
		_, _ = EnableLoopbackExemptions()
	}

	s.generation++
	gen := s.generation
	s.dnsSrv = dnsSrv
	s.forwarder = fwd
	s.activeTLS = bound
	s.cancelAct = cancel
	s.enabled = true
	log.Printf("Transparent capture ACTIVE: DNS=%s, RawTLS=%s -> Daemon=%s", dnsBound, bound, s.opts.TransparentAddr)
	if s.opts.DaemonWatchdogInterval > 0 {
		go s.runDaemonWatchdog(actCtx, gen)
	}
	return nil
}

func (s *Service) runDaemonWatchdog(ctx context.Context, gen uint64) {
	interval := s.opts.DaemonWatchdogInterval
	if interval <= 0 {
		return
	}
	failLimit := s.opts.DaemonWatchdogFailCount
	if failLimit <= 0 {
		failLimit = 3
	}
	probe := s.opts.DaemonProbeFunc
	if probe == nil {
		probe = IsTransparentTargetReachable
	}
	startedAt := time.Now()
	sawAlive := false
	consecFailures := 0

	checkOnce := func() bool {
		if probe(ctx, s.opts.TransparentAddr) {
			sawAlive = true
			consecFailures = 0
			return false
		}
		if sawAlive || s.opts.DaemonWatchdogStartupGrace <= 0 {
			consecFailures++
			if consecFailures >= failLimit {
				log.Printf("nethelper watchdog: local daemon %s unreachable (%d consecutive checks); rolling back transparent capture", s.opts.TransparentAddr, consecFailures)
				_ = s.disableIfGeneration(gen)
				return true
			}
		} else if time.Since(startedAt) >= s.opts.DaemonWatchdogStartupGrace {
			log.Printf("nethelper watchdog: local daemon %s never became reachable within %v; rolling back transparent capture", s.opts.TransparentAddr, s.opts.DaemonWatchdogStartupGrace)
			_ = s.disableIfGeneration(gen)
			return true
		}
		return false
	}

	if checkOnce() {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if checkOnce() {
				return
			}
		}
	}
}

func (s *Service) disableIfGeneration(gen uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.generation != gen {
		return nil
	}
	return s.disableLocked()
}

// Disable cleanly removes OS DNS capture rules (including any stale rules left behind
// from an earlier run) and stops DNS + TCP forwarder.
func (s *Service) Disable() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.disableLocked()
}

func (s *Service) disableLocked() error {
	wasEnabled := s.enabled
	if s.cancelAct != nil {
		s.cancelAct()
		s.cancelAct = nil
	}
	if s.forwarder != nil {
		_ = s.forwarder.Close()
		s.forwarder = nil
	}
	if s.dnsSrv != nil {
		_ = s.dnsSrv.Close()
		s.dnsSrv = nil
	}
	s.activeTLS = ""
	s.enabled = false
	s.generation++
	if !s.opts.SkipOSDNS {
		shouldClean := wasEnabled
		if !shouldClean {
			if runtime.GOOS == "linux" {
				if active, _, err := CheckOSDNSCaptureStatus(); err == nil && active {
					shouldClean = true
				}
			} else {
				// Windows & macOS DisableOSDNSCapture fast-path when clean (<1ms).
				shouldClean = true
			}
		}
		if shouldClean {
			return DisableOSDNSCapture(s.journalPath())
		}
	}
	return nil
}

// ServeControl starts the loopback authenticated control API (and on Windows, the
// SDDL-restricted named pipe IPC server when PipeName or EnableNamedPipe is set).
func (s *Service) ServeControl(ctx context.Context) (string, error) {
	ln, err := net.Listen("tcp", s.opts.ControlAddr)
	if err != nil {
		return "", fmt.Errorf("nethelper: listen control %s: %w", s.opts.ControlAddr, err)
	}

	var pipeLn net.Listener
	wantPipe := strings.TrimSpace(s.opts.PipeName)
	if wantPipe == "" && s.opts.EnableNamedPipe && runtime.GOOS == "windows" {
		wantPipe = ControlPipeName
	}
	if wantPipe != "" {
		pln, perr := ListenNamedPipe(wantPipe, s.opts.PipeSDDL)
		if perr != nil {
			_ = ln.Close()
			return "", fmt.Errorf("nethelper: listen named pipe %s: %w", wantPipe, perr)
		}
		pipeLn = pln
	}

	wroteToken := false
	if tp := s.tokenPath(); tp != "" {
		if err := os.MkdirAll(filepath.Dir(tp), 0o700); err != nil {
			_ = ln.Close()
			if pipeLn != nil {
				_ = pipeLn.Close()
			}
			return "", err
		}
		if err := os.WriteFile(tp, []byte(s.controlToken), 0o600); err != nil {
			_ = ln.Close()
			if pipeLn != nil {
				_ = pipeLn.Close()
			}
			return "", err
		}
		wroteToken = true
	}

	mux := s.buildControlMux(ctx)

	s.mu.Lock()
	s.ctrlSrv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	if pipeLn != nil {
		s.pipeName = wantPipe
		s.pipeSrv = &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
			ConnContext: func(cctx context.Context, _ net.Conn) context.Context {
				return context.WithValue(cctx, ctxKeyPipePeer{}, true)
			},
		}
	}
	s.mu.Unlock()

	go func() {
		_ = s.ctrlSrv.Serve(ln)
	}()
	if pipeLn != nil {
		go func() {
			_ = s.pipeSrv.Serve(pipeLn)
		}()
	}

	go func() {
		<-ctx.Done()
		_ = s.Disable()
		c, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = s.ctrlSrv.Shutdown(c)
		if s.pipeSrv != nil {
			_ = s.pipeSrv.Shutdown(c)
		}
		if wroteToken {
			if tp := s.tokenPath(); tp != "" {
				_ = os.Remove(tp)
			}
		}
	}()
	return ln.Addr().String(), nil
}

func (s *Service) buildControlMux(ctx context.Context) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		if !s.requireControl(w, r) {
			return
		}
		s.mu.Lock()
		en := s.enabled
		pName := s.pipeName
		tlsListen := s.opts.TLSListenAddr
		if en {
			tlsListen = s.activeTLS
		}
		s.mu.Unlock()
		transport := "http"
		if isPipePeer(r) {
			transport = "named_pipe"
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(HelperStatus{
			Version:             wire.Version,
			Enabled:             en,
			WatchdogEnabled:     s.opts.DaemonWatchdogInterval > 0,
			DNSListen:           s.opts.DNSListenAddr,
			TLSListen:           tlsListen,
			TLSLoopbackFallback: s.canUseAlternateTLS(),
			TransparentAddr:     s.opts.TransparentAddr,
			PipeName:            pName,
			Transport:           transport,
		})
	})
	mux.HandleFunc("/enable", func(w http.ResponseWriter, r *http.Request) {
		if !s.requireControl(w, r) {
			return
		}
		if err := s.Enable(ctx); err != nil {
			http.Error(w, captureFailure(err).Code, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{"enabled": true})
	})
	mux.HandleFunc("/disable", func(w http.ResponseWriter, r *http.Request) {
		if !s.requireControl(w, r) {
			return
		}
		if err := s.Disable(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{"enabled": false})
	})
	mux.HandleFunc("/loopback/status", func(w http.ResponseWriter, r *http.Request) {
		if !s.requireControl(w, r) {
			return
		}
		st, err := GetLoopbackStatus()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(st)
	})
	mux.HandleFunc("/loopback/enable", func(w http.ResponseWriter, r *http.Request) {
		if !s.requireControl(w, r) {
			return
		}
		var req struct {
			PFNs []string `json:"pfns"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req)
		}
		if _, err := EnableLoopbackExemptions(req.PFNs...); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		st, _ := GetLoopbackStatus()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(st)
	})
	mux.HandleFunc("/loopback/disable", func(w http.ResponseWriter, r *http.Request) {
		if !s.requireControl(w, r) {
			return
		}
		var req struct {
			PFNs []string `json:"pfns"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req)
		}
		if _, err := DisableLoopbackExemptions(req.PFNs...); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		st, _ := GetLoopbackStatus()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(st)
	})
	mux.HandleFunc("/ca/install", func(w http.ResponseWriter, r *http.Request) {
		if !s.requireControl(w, r) {
			return
		}
		var req struct {
			CertPEM string `json:"cert_pem"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid JSON payload", http.StatusBadRequest)
			return
		}
		if err := InstallMachineCATrust([]byte(req.CertPEM)); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, os.ErrInvalid) || strings.Contains(err.Error(), "invalid") || strings.Contains(err.Error(), "not a CA") {
				status = http.StatusBadRequest
			}
			http.Error(w, err.Error(), status)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{"installed": true})
	})
	return mux
}

func isPipePeer(r *http.Request) bool {
	if r == nil {
		return false
	}
	v, _ := r.Context().Value(ctxKeyPipePeer{}).(bool)
	return v
}

func (s *Service) requireControl(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Origin") != "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return false
	}
	// Requests arriving over the kernel SDDL-restricted local named pipe (PIPE_REJECT_REMOTE_CLIENTS)
	// are authenticated by the OS DACL (LocalSystem / Administrators / local Authenticated Users)
	// and cannot be forged by browsers or remote peers.
	if isPipePeer(r) {
		return true
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || !ip.IsLoopback() {
		http.Error(w, "loopback required", http.StatusForbidden)
		return false
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(r.Header.Get(wire.HeaderLocalControl))), []byte(s.controlToken)) != 1 {
		http.Error(w, "invalid token", http.StatusForbidden)
		return false
	}
	return true
}
