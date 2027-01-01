package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/client/launcher"
	"chatgpt-relay/internal/client/localnet"
	"chatgpt-relay/internal/dummyauth"
	"chatgpt-relay/internal/nethelper"
	"chatgpt-relay/internal/pki"
	"chatgpt-relay/internal/protocol/egress"
	"chatgpt-relay/internal/protocol/wire"
)

var (
	daemonTerminateManagedDesktopFn     = launcher.TerminateManagedDesktopInstancesForProxy
	daemonTerminateTransparentDesktopFn = launcher.TerminateTransparentDesktopInstances
	daemonTerminateManagedSkydiveFn     = launcher.TerminateManagedSkydiveInstances
	daemonTerminateManagedWebFn         = launcher.TerminateManagedWebBrowserInstances
	daemonRestoreManagedAuthFn          = launcher.RestoreManagedCodexAuthWithFallback
	daemonReconcileAuthLeasesFn         = launcher.ReconcileStaleAuthLeases
	daemonReconcileSkydiveEnvFn         = launcher.ReconcileSkydiveEnvBackup
	daemonReconcileOrphanedSkydiveEnvFn = launcher.ReconcileOrphanedSkydiveEnv
	daemonForceReconcileSkydiveEnvFn    = launcher.ForceReconcileSkydiveEnvOnShutdown
	daemonHasOrphanedSkydiveEnvFn       = launcher.HasOrphanedSkydiveEnv
	daemonCheckOSDNSCaptureFn           = nethelper.CheckOSDNSCaptureStatus
	daemonDisableOSDNSCaptureFn         = nethelper.DisableOSDNSCapture
	daemonQueryWinServiceFn             = nethelper.QueryWindowsServiceStatus
	defaultAuthLeaseWatchInterval       = 1 * time.Second
)

type stopCleanupSummary struct {
	CaptureDisabled bool
	ClosedDesktops  int
	AuthRestored    bool
	EnvRestored     bool
	Warning         string
}

// Options configures the employee-side 4-port local daemon.
type Options struct {
	// Isolated disables any operations on the host (used by local regression tests).
	Isolated               bool
	StartLogin             func(ctx context.Context, profile config.BootstrapProfile, addrs RunningAddrs, approval func(string)) error
	Paths                  config.Paths
	APIAddr                string
	ProxyAddr              string
	ClaudeProxyAddr        string
	ClaudeDesktopProxyAddr string
	ClaudeStrictEgress     bool
	LocalHTTPSAddr         string
	TransparentAddr        string
	LocalCA                *pki.CA
	OrgCAPEM               []byte
	EgressPolicy           egress.Policy
	// UpstreamProxy optionally overrides the corporate upstream proxy URL
	// (http://, https://, socks5://, socks5h://). Falls back to Binding.UpstreamProxy
	// and CHATGPT_RELAY_UPSTREAM_PROXY.
	UpstreamProxy string
	// UpstreamDialer optionally injects a pre-built localnet.Dialer (e.g. for tests
	// or custom HTTPS proxy CA configs).
	UpstreamDialer *localnet.Dialer
	// Optional direct injection for tests without reading disk:
	Binding    *config.Binding
	SigningKey ed25519.PrivateKey
}

// RunningAddrs reports the actual bound listen addresses (useful when ":0" is requested).
type RunningAddrs struct {
	APIAddr                string `json:"api_addr"`
	ProxyAddr              string `json:"proxy_addr"`
	ClaudeProxyAddr        string `json:"claude_proxy_addr,omitempty"`
	ClaudeDesktopProxyAddr string `json:"claude_desktop_proxy_addr,omitempty"`
	LocalHTTPSAddr         string `json:"local_https_addr"`
	TransparentAddr        string `json:"transparent_addr"`
}

// Server is the employee-side local proxy / MITM / transparent TLS daemon.
type Server struct {
	ui             uiSessions
	uiSettingsMu   sync.Mutex
	gptSwitchMu    sync.Mutex
	updates        updateManager
	cfg            Options
	localCA        *pki.CA
	localLeafCache *pki.LeafCache
	controlToken   string

	crlMu         sync.Mutex
	crlDER        []byte
	crlNextUpdate time.Time

	mu                 sync.RWMutex
	binding            *config.Binding
	signingKey         ed25519.PrivateKey
	gatewayTLSConfig   *tls.Config
	gatewayClient      *http.Client
	directClient       *http.Client
	upstreamDialer     *localnet.Dialer
	addrs              RunningAddrs
	wroteTokenFile     bool
	postCloseHook      func()
	skipCleanupOnClose bool

	apiServer              *http.Server
	proxySrv               *http.Server
	claudeProxySrv         *http.Server
	claudeDesktopProxySrv  *http.Server
	httpsSrv               *http.Server
	transpLn               net.Listener
	desktopBlock           atomic.Pointer[desktopAuthNotice]
	repairingHelper        atomic.Bool
	claudeBlockedRiskCount atomic.Int64
	runCtx                 context.Context
	cancelFunc             context.CancelFunc
	shuttingDown           atomic.Bool
	watchMu                sync.Mutex
	watchCancel            context.CancelFunc
	closeOnce              sync.Once
	cleanupOnce            sync.Once
	cleanupSummary         stopCleanupSummary
	doneCh                 chan struct{}
	wg                     sync.WaitGroup
	watchWG                sync.WaitGroup
	warmWG                 sync.WaitGroup
	wsPool                 *wsPrewarmPool
	netHelperFn            func() *nethelper.ControlClient

	activeConnsMu         sync.Mutex
	activeConnsClosed     bool
	activeConns           map[net.Conn]struct{}
	wanConnsMu            sync.Mutex
	wanConnsClosed        bool
	wanConns              map[net.Conn]struct{}
	gwRecoverMu           sync.Mutex
	gwRecoverAt           time.Time
	gwFeatureOrigin       string
	gwSupportsBodyZstd    atomic.Bool
	gwSupportsWebRTCRelay atomic.Bool
	gwFeatureProbeDone    atomic.Bool
	gwFeatureProbeMu      sync.Mutex
	gwFeatureProbeCh      chan struct{}
	webrtcRelays          *localWebRTCRelayManager
	startedAt             time.Time

	directFallbackMu        sync.RWMutex
	directFallbackURL       string
	directFallbackNoProx    string
	directFallbackDialer    *localnet.Dialer
	directFallbackClient    *http.Client
	skydiveLeaseOpMu        sync.Mutex
	skydiveLeaseMu          sync.Mutex
	skydiveLeaseGraceUntil  time.Time
	skydiveLeaseForce       bool
	skydiveLeaseSeenRunning bool
	skydiveLeaseIdleTicks   int
}

// New constructs a local daemon Server.
func New(opts Options) (*Server, error) {
	if opts.LocalCA == nil {
		if opts.Paths.Home == "" {
			return nil, errors.New("daemon: LocalCA or Paths.Home is required")
		}
		ca, err := pki.LoadOrGenerateCA(opts.Paths.CADir(), "ChatGPT Relay Local Device CA", "ChatGPT Relay Local")
		if err != nil {
			return nil, err
		}
		opts.LocalCA = ca
	}
	if opts.APIAddr == "" {
		opts.APIAddr = config.DefaultAPIAddr
	}
	if opts.ProxyAddr == "" {
		opts.ProxyAddr = config.DefaultProxyAddr
	}
	if opts.LocalHTTPSAddr == "" {
		opts.LocalHTTPSAddr = config.DefaultLocalHTTPSAddr
	}
	if opts.TransparentAddr == "" {
		opts.TransparentAddr = config.DefaultTransparentAddr
	}

	ctrlTok, err := wire.RandomHex(24)
	if err != nil {
		return nil, err
	}

	s := &Server{
		cfg:            opts,
		localCA:        opts.LocalCA,
		localLeafCache: pki.NewLeafCache(opts.LocalCA, 7*24*time.Hour, 512),
		controlToken:   ctrlTok,
		binding:        opts.Binding,
		signingKey:     opts.SigningKey,
		doneCh:         make(chan struct{}),
		wsPool:         newWSPrewarmPool(defaultWSPrewarmMaxStandby, defaultWSPrewarmMaxIdleAge),
		webrtcRelays:   newLocalWebRTCRelayManager(),
		activeConns:    make(map[net.Conn]struct{}),
		wanConns:       make(map[net.Conn]struct{}),
		startedAt:      time.Now().UTC(),
	}

	if s.binding == nil && opts.Paths.Home != "" {
		_ = s.ReloadBinding()
	}
	if err := s.initGatewayClient(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) resolveUpstreamDialer() (*localnet.Dialer, error) {
	if s.cfg.UpstreamDialer != nil {
		return s.cfg.UpstreamDialer, nil
	}
	proxyURL := strings.TrimSpace(s.cfg.UpstreamProxy)
	if proxyURL == "" {
		s.mu.RLock()
		if s.binding != nil {
			proxyURL = strings.TrimSpace(s.binding.UpstreamProxy)
		}
		s.mu.RUnlock()
	}
	proxyURL = localnet.ResolveProxyURL(proxyURL)
	return localnet.NewDialer(proxyURL)
}

func (s *Server) initGatewayClient() error {
	dialer, err := s.resolveUpstreamDialer()
	if err != nil {
		return fmt.Errorf("daemon: init upstream proxy dialer: %w", err)
	}

	rootPool, err := x509.SystemCertPool()
	if err != nil || rootPool == nil {
		rootPool = x509.NewCertPool()
	}
	orgPEM := s.cfg.OrgCAPEM
	if len(orgPEM) == 0 && s.cfg.Paths.Home != "" {
		if raw, rerr := os.ReadFile(s.cfg.Paths.OrgCACertPath()); rerr == nil {
			orgPEM = raw
		}
	}
	if len(orgPEM) > 0 {
		rootPool.AppendCertsFromPEM(orgPEM)
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		RootCAs:            rootPool,
		ClientSessionCache: tls.NewLRUClientSessionCache(64),
	}
	if s.cfg.Paths.Home != "" {
		if cert, cerr := tls.LoadX509KeyPair(s.cfg.Paths.ClientCertPath(), s.cfg.Paths.ClientKeyPath()); cerr == nil {
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
	}
	tr := &http.Transport{
		TLSClientConfig:       tlsCfg,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       55 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
	}
	dialer.ConfigureGatewayTransport(tr)
	if h2Tr, h2Err := http2.ConfigureTransports(tr); h2Err == nil && h2Tr != nil {
		h2Tr.ReadIdleTimeout = 15 * time.Second
		h2Tr.PingTimeout = 8 * time.Second
		h2Tr.StrictMaxConcurrentStreams = true
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	directTr := &http.Transport{
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       55 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		DisableCompression:    true,
	}
	dialer.ConfigureTransport(directTr)
	if h2Direct, h2Err := http2.ConfigureTransports(directTr); h2Err == nil && h2Direct != nil {
		h2Direct.ReadIdleTimeout = 15 * time.Second
		h2Direct.PingTimeout = 8 * time.Second
	}
	directClient := &http.Client{
		Transport: directTr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	s.mu.Lock()
	var nextOrigin string
	if s.binding != nil {
		nextOrigin = strings.ToLower(strings.TrimRight(strings.TrimSpace(s.binding.ServerURL), "/"))
		if nextOrigin == "" && strings.TrimSpace(s.binding.ServerDomain) != "" {
			nextOrigin = "https://" + strings.ToLower(strings.TrimSpace(s.binding.ServerDomain))
		}
	}
	if nextOrigin != s.gwFeatureOrigin {
		s.gwFeatureOrigin = nextOrigin
		s.gwSupportsBodyZstd.Store(false)
		s.gwSupportsWebRTCRelay.Store(false)
		s.gwFeatureProbeDone.Store(false)
	}
	oldClient := s.gatewayClient
	oldDirect := s.directClient
	s.gatewayTLSConfig = tlsCfg
	s.gatewayClient = client
	s.directClient = directClient
	s.upstreamDialer = dialer
	s.mu.Unlock()
	if oldClient != nil {
		if oldTr, ok := oldClient.Transport.(*http.Transport); ok {
			oldTr.CloseIdleConnections()
		}
	}
	if oldDirect != nil {
		if oldTr, ok := oldDirect.Transport.(*http.Transport); ok {
			oldTr.CloseIdleConnections()
		}
	}
	if s.wsPool != nil {
		s.wsPool.Reset()
	}
	return nil
}

func (s *Server) currentGateway() (*http.Client, *tls.Config) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.gatewayClient, s.gatewayTLSConfig
}

func (s *Server) currentEgress() (gwClient *http.Client, gwTLS *tls.Config, dialer *localnet.Dialer, directClient *http.Client) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.gatewayClient, s.gatewayTLSConfig, s.upstreamDialer, s.directClient
}

// ReloadBinding reloads binding.json, the platform-protected Ed25519 signing key,
// the upstream corporate proxy config, and the central server's Org CA + optional mTLS client cert.
func (s *Server) ReloadBinding() error {
	if s.cfg.Paths.Home == "" {
		return nil
	}
	b, err := s.cfg.Paths.LoadBinding()
	if err != nil {
		return err
	}
	priv, err := s.cfg.Paths.LoadSigningKey(b.SigningKeyID, b.DevicePublicKey)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.binding = b
	s.signingKey = priv
	s.mu.Unlock()
	return s.initGatewayClient()
}

func (s *Server) currentAuth() (*config.Binding, ed25519.PrivateKey) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.binding == nil {
		return nil, nil
	}
	cp := *s.binding
	return &cp, s.signingKey
}

// ControlToken returns the per-run random control token protecting local control endpoints.
func (s *Server) ControlToken() string { return s.controlToken }

// Addrs returns the actual bound addresses after Start.
func (s *Server) Addrs() RunningAddrs {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.addrs
}

// Start launches all 4 local listeners (API, CONNECT Proxy, Local HTTPS, Transparent SNI TLS).
func (s *Server) Start(ctx context.Context) error {
	apiLn, err := net.Listen("tcp", s.cfg.APIAddr)
	if err != nil {
		return fmt.Errorf("daemon: listen api %s: %w", s.cfg.APIAddr, err)
	}
	proxyLn, err := net.Listen("tcp", s.cfg.ProxyAddr)
	if err != nil {
		_ = apiLn.Close()
		return fmt.Errorf("daemon: listen proxy %s: %w", s.cfg.ProxyAddr, err)
	}
	httpsLn, err := net.Listen("tcp", s.cfg.LocalHTTPSAddr)
	if err != nil {
		_ = apiLn.Close()
		_ = proxyLn.Close()
		return fmt.Errorf("daemon: listen local https %s: %w", s.cfg.LocalHTTPSAddr, err)
	}
	transpLn, err := net.Listen("tcp", s.cfg.TransparentAddr)
	if err != nil {
		_ = apiLn.Close()
		_ = proxyLn.Close()
		_ = httpsLn.Close()
		return fmt.Errorf("daemon: listen transparent %s: %w", s.cfg.TransparentAddr, err)
	}
	claudeProxyTarget := strings.TrimSpace(s.cfg.ClaudeProxyAddr)
	if claudeProxyTarget == "" {
		if s.cfg.Isolated || strings.HasSuffix(strings.TrimSpace(s.cfg.ProxyAddr), ":0") || strings.TrimSpace(s.cfg.ProxyAddr) != config.DefaultProxyAddr {
			claudeProxyTarget = "127.0.0.1:0"
		} else {
			claudeProxyTarget = config.DefaultClaudeProxyAddr
		}
	}
	claudeProxyLn, err := net.Listen("tcp", claudeProxyTarget)
	if err != nil && strings.TrimSpace(s.cfg.ClaudeProxyAddr) == "" && claudeProxyTarget != "127.0.0.1:0" {
		claudeProxyLn, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		_ = apiLn.Close()
		_ = proxyLn.Close()
		_ = httpsLn.Close()
		_ = transpLn.Close()
		return fmt.Errorf("daemon: listen claude proxy %s: %w", claudeProxyTarget, err)
	}
	claudeDesktopProxyTarget := strings.TrimSpace(s.cfg.ClaudeDesktopProxyAddr)
	if claudeDesktopProxyTarget == "" {
		if s.cfg.Isolated || strings.HasSuffix(strings.TrimSpace(s.cfg.ProxyAddr), ":0") || strings.TrimSpace(s.cfg.ProxyAddr) != config.DefaultProxyAddr {
			claudeDesktopProxyTarget = "127.0.0.1:0"
		} else {
			claudeDesktopProxyTarget = config.DefaultClaudeDesktopProxyAddr
		}
	}
	claudeDesktopProxyLn, err := net.Listen("tcp", claudeDesktopProxyTarget)
	if err != nil && strings.TrimSpace(s.cfg.ClaudeDesktopProxyAddr) == "" && claudeDesktopProxyTarget != "127.0.0.1:0" {
		claudeDesktopProxyLn, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		_ = apiLn.Close()
		_ = proxyLn.Close()
		_ = claudeProxyLn.Close()
		_ = httpsLn.Close()
		_ = transpLn.Close()
		return fmt.Errorf("daemon: listen claude desktop proxy %s: %w", claudeDesktopProxyTarget, err)
	}

	if crlURL := localCRLURLForAPIAddr(apiLn.Addr().String()); crlURL != "" {
		s.localLeafCache.SetCRLDistributionPoints([]string{crlURL})
	}

	localCert, err := s.localLeafCache.GetCertificate("127.0.0.1")
	if err != nil {
		_ = apiLn.Close()
		_ = proxyLn.Close()
		_ = claudeProxyLn.Close()
		_ = claudeDesktopProxyLn.Close()
		_ = httpsLn.Close()
		_ = transpLn.Close()
		return fmt.Errorf("daemon: mint local https cert: %w", err)
	}

	// Write per-run control token ONLY AFTER all listeners successfully bound,
	// so a second daemon invocation cannot clobber the active daemon's token!
	if s.cfg.Paths.Home != "" {
		if err := s.cfg.Paths.PublishControlToken(s.controlToken); err != nil {
			_ = apiLn.Close()
			_ = proxyLn.Close()
			_ = claudeProxyLn.Close()
			_ = claudeDesktopProxyLn.Close()
			_ = httpsLn.Close()
			_ = transpLn.Close()
			return err
		}
		s.mu.Lock()
		s.wroteTokenFile = true
		s.mu.Unlock()
		if s.cfg.Binding == nil {
			current, _ := s.currentAuth()
			changed, err := s.cfg.Paths.MigrateRelayOrigin(current)
			if changed {
				err = errors.Join(err, s.ReloadBinding())
			}
			if err != nil {
				// An unwritable profile must not prevent the last working
				// gateway from starting. Retry on the next daemon launch.
				fmt.Fprintln(os.Stderr, "Relay: 无法更新本机网关地址，将在下次启动时重试。")
			}
		}
	}

	runCtx, cancel := context.WithCancel(ctx)
	s.cancelFunc = cancel

	s.mu.Lock()
	s.runCtx = runCtx
	if s.startedAt.IsZero() {
		s.startedAt = time.Now().UTC()
	}
	s.addrs = RunningAddrs{
		APIAddr:                apiLn.Addr().String(),
		ProxyAddr:              proxyLn.Addr().String(),
		ClaudeProxyAddr:        claudeProxyLn.Addr().String(),
		ClaudeDesktopProxyAddr: claudeDesktopProxyLn.Addr().String(),
		LocalHTTPSAddr:         httpsLn.Addr().String(),
		TransparentAddr:        transpLn.Addr().String(),
	}
	s.mu.Unlock()
	s.transpLn = transpLn

	apiMux := s.buildAPIMux()
	s.apiServer = &http.Server{Handler: apiMux, ReadHeaderTimeout: 15 * time.Second}
	s.proxySrv = &http.Server{Handler: http.HandlerFunc(s.handleProxyRequest), ReadHeaderTimeout: 15 * time.Second}
	claudePolicy := egress.ClaudeIsolatedPolicy(s.cfg.EgressPolicy)
	s.claudeProxySrv = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.handleProxyRequestWithPolicyAndSurface(w, r, claudePolicy, "claude")
		}),
		ReadHeaderTimeout: 15 * time.Second,
	}
	claudeStrictPolicy := egress.ClaudeStrictIsolatedPolicy(s.cfg.EgressPolicy)
	s.claudeDesktopProxySrv = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.handleProxyRequestWithPolicyAndSurface(w, r, claudeStrictPolicy, "claude")
		}),
		ReadHeaderTimeout: 15 * time.Second,
	}
	s.httpsSrv = &http.Server{
		Handler:           s.buildLocalHTTPSMux(),
		ReadHeaderTimeout: 15 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{*localCert},
			NextProtos:   []string{"h2", "http/1.1"},
		},
	}
	_ = http2.ConfigureServer(s.httpsSrv, &http2.Server{})

	s.wg.Add(6)
	go func() {
		defer s.wg.Done()
		_ = s.apiServer.Serve(apiLn)
	}()
	go func() {
		defer s.wg.Done()
		_ = s.proxySrv.Serve(proxyLn)
	}()
	go func() {
		defer s.wg.Done()
		_ = s.claudeProxySrv.Serve(claudeProxyLn)
	}()
	go func() {
		defer s.wg.Done()
		_ = s.claudeDesktopProxySrv.Serve(claudeDesktopProxyLn)
	}()
	go func() {
		defer s.wg.Done()
		tlsLn := tls.NewListener(httpsLn, s.httpsSrv.TLSConfig)
		_ = s.httpsSrv.Serve(tlsLn)
	}()
	go func() {
		defer s.wg.Done()
		for {
			conn, err := transpLn.Accept()
			if err != nil {
				return
			}
			go s.handleTransparentConn(conn)
		}
	}()

	go func() {
		<-runCtx.Done()
		_ = s.Close()
	}()
	if !s.cfg.Isolated {
		if s.cfg.Paths.Home != "" && os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" {
			s.wg.Add(1)
			go func() { defer s.wg.Done(); s.runUpdateMonitor(runCtx) }()
			if runtime.GOOS == "windows" {
				s.wg.Add(1)
				go func() { defer s.wg.Done(); s.monitorNetworkHelper(runCtx) }()
			}
			backupDir := s.cfg.Paths.CodexAuthBackupDir()
			backupFile := filepath.Join(backupDir, "codex-auth-backup.json")
			// Reclaim any stale dead CLI/Desktop auth leases left behind by a crash,
			// OS reboot, or previous hot-restart while sparing live managed Desktop instances.
			if _, err := os.Stat(backupFile); err == nil {
				_, _, _ = daemonReconcileAuthLeasesFn(backupDir, 5*time.Second)
			}
			s.reconcileSkydiveEnvOnStart()
			watchCtx, watchCancel := context.WithCancel(runCtx)
			s.watchMu.Lock()
			s.watchCancel = watchCancel
			s.watchMu.Unlock()
			if s.isShuttingDown() {
				watchCancel()
			}
			s.watchWG.Add(1)
			go func() {
				defer s.watchWG.Done()
				defer watchCancel()
				interval := defaultAuthLeaseWatchInterval
				if interval <= 0 {
					interval = 5 * time.Second
				}
				ticker := time.NewTicker(interval)
				defer ticker.Stop()
				for {
					select {
					case <-watchCtx.Done():
						return
					case <-ticker.C:
						if watchCtx.Err() != nil || s.isShuttingDown() {
							return
						}
						if _, err := os.Stat(backupFile); err == nil {
							_, _, _ = daemonReconcileAuthLeasesFn(backupDir, 20*time.Second)
						}
						if watchCtx.Err() != nil || s.isShuttingDown() {
							return
						}
						s.watchDesktopSkydiveEnvLeaseTick(backupFile)
					}
				}
			}()
		}
		go func() {
			timer := time.NewTimer(2 * time.Second)
			defer timer.Stop()
			select {
			case <-runCtx.Done():
				return
			case <-timer.C:
			}
			if b, _ := s.currentAuth(); b != nil {
				s.maybeCheckUpdateAsync(b)
			}
		}()
		// Sync quota/models in background on startup and every 10 minutes so
		// /__relay/ui/api/state stays fresh without waiting for manual refresh.
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			initTimer := time.NewTimer(1500 * time.Millisecond)
			defer initTimer.Stop()
			select {
			case <-runCtx.Done():
				return
			case <-initTimer.C:
			}
			refreshOnce := func() {
				if b, _ := s.currentAuth(); b == nil {
					return
				}
				qctx, qcancel := context.WithTimeout(runCtx, 10*time.Second)
				_, _ = s.uiSyncQuota(qctx)
				qcancel()
			}
			refreshOnce()
			ticker := time.NewTicker(10 * time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-ticker.C:
					refreshOnce()
				}
			}
		}()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.runNetworkWatchLoop(runCtx)
		}()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			initTimer := time.NewTimer(500 * time.Millisecond)
			defer initTimer.Stop()
			select {
			case <-runCtx.Done():
				return
			case <-initTimer.C:
			}
			if gwURL, ok := s.currentGatewayURL(); ok {
				s.triggerWSPrewarm(gwURL, 1)
				s.startGatewayFeatureProbe(runCtx)
			}
			ticker := time.NewTicker(defaultWSPrewarmRefreshPeriod)
			defer ticker.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case now := <-ticker.C:
					if !s.wsPool.RecentlyActive(defaultWSPrewarmActiveWindow, now) {
						continue
					}
					if gwURL, ok := s.currentGatewayURL(); ok {
						s.triggerWSPrewarm(gwURL, defaultWSPrewarmMaxStandby)
					}
				}
			}
		}()
	}
	return nil
}

// Done returns a channel closed once the daemon has completely shut down
// (whether triggered by context cancellation, Close(), or /__relay/shutdown).
func (s *Server) Done() <-chan struct{} { return s.doneCh }

// setPostCloseHook registers a callback executed during Close() AFTER all
// listeners have been shut down and the old control.token removed, and BEFORE
// Done() closes. Used by self-update auto-restart so main() cannot os.Exit()
// before the updated daemon process is spawned and released.
func (s *Server) setPostCloseHook(fn func()) {
	s.mu.Lock()
	s.postCloseHook = fn
	if fn != nil {
		s.skipCleanupOnClose = true
	}
	s.mu.Unlock()
}

func (s *Server) trackActiveConn(c net.Conn) bool {
	if c == nil {
		return false
	}
	s.activeConnsMu.Lock()
	if s.activeConnsClosed {
		s.activeConnsMu.Unlock()
		_ = c.Close()
		return false
	}
	if s.activeConns == nil {
		s.activeConns = make(map[net.Conn]struct{})
	}
	s.activeConns[c] = struct{}{}
	s.activeConnsMu.Unlock()
	return true
}

func (s *Server) untrackActiveConn(c net.Conn) {
	if c == nil {
		return
	}
	s.activeConnsMu.Lock()
	delete(s.activeConns, c)
	s.activeConnsMu.Unlock()
}

func (s *Server) activeConnCount() int {
	s.activeConnsMu.Lock()
	n := len(s.activeConns)
	s.activeConnsMu.Unlock()
	return n
}

func (s *Server) runtimeStats() map[string]any {
	now := time.Now().UTC()
	s.mu.RLock()
	started := s.startedAt
	s.mu.RUnlock()
	var uptimeSec int64
	if !started.IsZero() && now.After(started) {
		uptimeSec = int64(now.Sub(started) / time.Second)
	}
	standby, warming := s.wsPool.Stats(now)
	s.ui.mu.Lock()
	pingMS := s.ui.lastPingMS
	pingStatus := s.ui.lastPingStatus
	pingAt := s.ui.lastPingAt
	s.ui.mu.Unlock()
	out := map[string]any{
		"uptime_seconds":     uptimeSec,
		"active_conns":       s.activeConnCount(),
		"ws_prewarm_standby": standby,
		"ws_prewarm_warming": warming,
		"goroutines":         runtime.NumGoroutine(),
		"go_version":         runtime.Version(),
	}
	if !pingAt.IsZero() {
		out["last_ping_ms"] = pingMS
		out["last_ping_status"] = pingStatus
		out["last_ping_at"] = pingAt.UTC().Format(time.RFC3339)
	}
	return out
}

func (s *Server) closeActiveConns() {
	s.activeConnsMu.Lock()
	s.activeConnsClosed = true
	conns := make([]net.Conn, 0, len(s.activeConns))
	for c := range s.activeConns {
		conns = append(conns, c)
	}
	s.activeConns = make(map[net.Conn]struct{})
	s.activeConnsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *Server) observeGatewayFeatures(hdr http.Header) {
	if hdr == nil || (s.gwSupportsBodyZstd.Load() && s.gwSupportsWebRTCRelay.Load()) {
		return
	}
	for _, raw := range hdr.Values(wire.HeaderServerFeatures) {
		for _, tok := range strings.Split(raw, ",") {
			switch strings.ToLower(strings.TrimSpace(tok)) {
			case "body-zstd":
				s.gwSupportsBodyZstd.Store(true)
			case "webrtc-relay":
				s.gwSupportsWebRTCRelay.Store(true)
			}
		}
	}
}

func (s *Server) ensureGatewayFeatureProbeStarted() {
	if s == nil || s.cfg.Isolated || (s.gwSupportsBodyZstd.Load() && s.gwSupportsWebRTCRelay.Load()) || s.gwFeatureProbeDone.Load() {
		return
	}
	s.mu.RLock()
	runCtx := s.runCtx
	s.mu.RUnlock()
	if runCtx == nil || runCtx.Err() != nil {
		return
	}
	s.startGatewayFeatureProbe(runCtx)
}

func (s *Server) startGatewayFeatureProbe(ctx context.Context) {
	if s == nil || (s.gwSupportsBodyZstd.Load() && s.gwSupportsWebRTCRelay.Load()) || s.gwFeatureProbeDone.Load() {
		return
	}
	if _, ok := s.currentGatewayURL(); !ok {
		return
	}
	if client, _ := s.currentGateway(); client == nil {
		return
	}
	ch := make(chan struct{})
	s.gwFeatureProbeMu.Lock()
	if s.gwFeatureProbeDone.Load() {
		s.gwFeatureProbeMu.Unlock()
		return
	}
	if s.gwFeatureProbeCh != nil {
		select {
		case <-s.gwFeatureProbeCh:
		default:
			// A probe is already in flight.
			s.gwFeatureProbeMu.Unlock()
			return
		}
	}
	s.gwFeatureProbeCh = ch
	s.gwFeatureProbeMu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		var gotHTTPResp bool
		defer func() {
			if gotHTTPResp {
				s.gwFeatureProbeDone.Store(true)
			}
			close(ch)
		}()
		gotHTTPResp = s.probeGatewayFeatures(ctx)
	}()
}

func (s *Server) waitInitialFeatureProbe(ctx context.Context, maxWait time.Duration) {
	if s == nil || s.gwSupportsBodyZstd.Load() || maxWait <= 0 {
		return
	}
	s.gwFeatureProbeMu.Lock()
	ch := s.gwFeatureProbeCh
	s.gwFeatureProbeMu.Unlock()
	if ch == nil {
		return
	}
	select {
	case <-ch:
		return
	default:
	}
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
	case <-ctx.Done():
	}
}

func (s *Server) probeGatewayFeatures(ctx context.Context) bool {
	if s == nil || (s.gwSupportsBodyZstd.Load() && s.gwSupportsWebRTCRelay.Load()) {
		return true
	}
	gwURL, ok := s.currentGatewayURL()
	if !ok || gwURL == nil {
		return false
	}
	client, _ := s.currentGateway()
	if client == nil {
		return false
	}
	target := strings.TrimRight(gwURL.String(), "/") + "/healthz"
	for attempt := 0; attempt < 2; attempt++ {
		if ctx.Err() != nil {
			return false
		}
		if s.gwSupportsBodyZstd.Load() && s.gwSupportsWebRTCRelay.Load() {
			return true
		}
		if attempt > 0 {
			if !sleepWithContext(ctx, 300*time.Millisecond) {
				return false
			}
		}
		probeCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		req, err := http.NewRequestWithContext(probeCtx, http.MethodHead, target, nil)
		if err != nil {
			cancel()
			return false
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			if isPreSendNetworkErr(ctx, err) || isTransientDaemonGatewayErr(ctx, err) {
				continue
			}
			return false
		}
		s.observeGatewayFeatures(resp.Header)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
		cancel()
		return true
	}
	return false
}

func (s *Server) trackWANConn(c net.Conn) bool {
	if c == nil {
		return false
	}
	s.wanConnsMu.Lock()
	if s.wanConnsClosed {
		s.wanConnsMu.Unlock()
		_ = c.Close()
		return false
	}
	if s.wanConns == nil {
		s.wanConns = make(map[net.Conn]struct{})
	}
	s.wanConns[c] = struct{}{}
	s.wanConnsMu.Unlock()
	return true
}

func (s *Server) untrackWANConn(c net.Conn) {
	if c == nil {
		return
	}
	s.wanConnsMu.Lock()
	delete(s.wanConns, c)
	s.wanConnsMu.Unlock()
}

func (s *Server) closeWANConns(permanent bool) int {
	s.wanConnsMu.Lock()
	if permanent {
		s.wanConnsClosed = true
	}
	conns := make([]net.Conn, 0, len(s.wanConns))
	for c := range s.wanConns {
		conns = append(conns, c)
	}
	s.wanConns = make(map[net.Conn]struct{})
	s.wanConnsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	return len(conns)
}

func connLocalIP(c net.Conn) net.IP {
	if c == nil || c.LocalAddr() == nil {
		return nil
	}
	switch a := c.LocalAddr().(type) {
	case *net.TCPAddr:
		return a.IP
	case *net.UDPAddr:
		return a.IP
	default:
		host, _, err := net.SplitHostPort(c.LocalAddr().String())
		if err != nil {
			return nil
		}
		return net.ParseIP(strings.Trim(host, "[]"))
	}
}

// closeAffectedWANConns closes active WAN tunnels whose local binding is no longer
// valid or whose gateway route switched (e.g. Wi-Fi -> Ethernet or VPN/TUN toggle),
// while preserving healthy sockets bound to unaffected interfaces.
func (s *Server) closeAffectedWANConns(allInterfacesDown bool, activeRouteIP string, routeChanged bool) int {
	if allInterfacesDown {
		return s.closeWANConns(false)
	}
	liveIPs, haveLive := currentLocalInterfaceIPs()

	s.wanConnsMu.Lock()
	toClose := make([]net.Conn, 0, len(s.wanConns))
	for c := range s.wanConns {
		lip := connLocalIP(c)
		affected := false
		if lip == nil {
			// Synthetic / non-IP conn (e.g. net.Pipe in tests): close on network change.
			affected = true
		} else if lip.IsLoopback() {
			// Local proxy tunnel (e.g. Clash 127.0.0.1:7890): only sever when the
			// active WAN route actually changed so proxy resets don't leave zombies.
			affected = routeChanged
		} else {
			if haveLive {
				if _, stillUp := liveIPs[lip.String()]; !stillUp {
					affected = true
				}
			}
			if !affected && routeChanged && activeRouteIP != "" {
				if key := canonicalNetworkAddrKey(lip); key != "" && key != activeRouteIP {
					affected = true
				}
			}
		}
		if affected {
			delete(s.wanConns, c)
			toClose = append(toClose, c)
		}
	}
	s.wanConnsMu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
	return len(toClose)
}

func (s *Server) recoverGatewayConnectionsForNetworkChange(allInterfacesDown bool, activeRouteIP string, routeChanged bool) {
	s.mu.RLock()
	gwClient := s.gatewayClient
	directClient := s.directClient
	s.mu.RUnlock()
	if gwClient != nil {
		gwClient.CloseIdleConnections()
	}
	if directClient != nil {
		directClient.CloseIdleConnections()
	}
	if s.wsPool != nil {
		s.wsPool.Reset()
	}
	s.closeAffectedWANConns(allInterfacesDown, activeRouteIP, routeChanged)
}

// recoverGatewayConnections flushes stale HTTP/2 + HTTP/1.1 idle pools and WS
// standby connections after network blips. On local network interface/IP changes
// ("network_change"), it also closes active hijacked WAN tunnels so local apps
// (e.g. Codex Desktop) immediately detect EOF and auto-reconnect cleanly instead
// of hanging on half-open sockets.
func (s *Server) recoverGatewayConnections(reason string) {
	isNetChange := reason == "network_change"
	if !isNetChange {
		now := time.Now()
		s.gwRecoverMu.Lock()
		if !s.gwRecoverAt.IsZero() && now.Sub(s.gwRecoverAt) < 500*time.Millisecond {
			s.gwRecoverMu.Unlock()
			return
		}
		s.gwRecoverAt = now
		s.gwRecoverMu.Unlock()
	}

	s.mu.RLock()
	gwClient := s.gatewayClient
	directClient := s.directClient
	s.mu.RUnlock()
	if gwClient != nil {
		gwClient.CloseIdleConnections()
	}
	if directClient != nil {
		directClient.CloseIdleConnections()
	}
	if s.wsPool != nil {
		s.wsPool.Reset()
	}
	if isNetChange {
		s.closeWANConns(false)
	}
}

func sameLoopbackAddr(a, b string) bool {
	norm := func(raw string) string {
		raw = strings.ToLower(strings.TrimSpace(raw))
		if raw == "" {
			return ""
		}
		h, p, err := net.SplitHostPort(raw)
		if err != nil {
			return raw
		}
		h = strings.Trim(strings.ToLower(strings.TrimSpace(h)), "[]")
		if h == "localhost" || h == "::1" {
			h = "127.0.0.1"
		}
		return net.JoinHostPort(h, p)
	}
	na, nb := norm(a), norm(b)
	return na != "" && na == nb
}

func (s *Server) helperClient() *nethelper.ControlClient {
	if s.netHelperFn != nil {
		return s.netHelperFn()
	}
	return s.uiHelper()
}

func (s *Server) helperMutateClient() *nethelper.ControlClient {
	if s.netHelperFn != nil {
		hc := s.netHelperFn()
		if hc != nil && hc.Timeout <= 0 {
			hc.Timeout = 15 * time.Second
		}
		return hc
	}
	return s.uiHelperMutate()
}

func (s *Server) tryDirectOSDNSCleanup() {
	_ = daemonDisableOSDNSCaptureFn(filepath.Join(s.cfg.Paths.NetHelperDir(), "nrpt-journal.json"))
	if svcDir := nethelper.DefaultServiceStateDir(); svcDir != "" && svcDir != s.cfg.Paths.NetHelperDir() {
		_ = daemonDisableOSDNSCaptureFn(filepath.Join(svcDir, "nrpt-journal.json"))
	}
}

func (s *Server) resolveFallbackCodexHome() string {
	if home := strings.TrimSpace(os.Getenv("CODEX_HOME")); home != "" && filepath.IsAbs(home) {
		return filepath.Clean(home)
	}
	if s.cfg.Isolated || os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return ""
	}
	if strings.TrimSpace(s.cfg.Paths.Home) == "" {
		return ""
	}
	if def, err := config.DefaultPaths(); err == nil && filepath.Clean(s.cfg.Paths.Home) == filepath.Clean(def.Home) {
		if shared, serr := config.SharedCodexHome(); serr == nil {
			return shared
		}
	}
	return ""
}

func (s *Server) isShuttingDown() bool {
	return s != nil && s.shuttingDown.Load()
}

// beginHostShutdown marks the server as shutting down, cancels the background
// auth/Skydive lease watchdog, and clears startup grace state so no concurrent
// tick or HTTP request can re-write HKCU\Environment while Safe Exit runs.
func (s *Server) beginHostShutdown() {
	if s == nil {
		return
	}
	s.shuttingDown.Store(true)
	s.skydiveLeaseMu.Lock()
	s.skydiveLeaseGraceUntil = time.Time{}
	s.skydiveLeaseForce = false
	s.skydiveLeaseSeenRunning = false
	s.skydiveLeaseMu.Unlock()
	s.watchMu.Lock()
	cancel := s.watchCancel
	s.watchMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *Server) stopLeaseWatchdog() {
	s.beginHostShutdown()
	s.watchWG.Wait()
}

func (s *Server) reconcileSkydiveEnvForShutdown(addrs RunningAddrs) (bool, error) {
	s.skydiveLeaseOpMu.Lock()
	defer s.skydiveLeaseOpMu.Unlock()
	s.clearDirectFallbackProxy()
	if strings.TrimSpace(s.cfg.Paths.Home) == "" {
		return false, nil
	}
	return daemonForceReconcileSkydiveEnvFn(
		s.cfg.Paths.DaemonDir(),
		addrs.ProxyAddr,
		addrs.LocalHTTPSAddr,
		s.cfg.Paths.MergedCABundlePath(),
	)
}

func (s *Server) terminateManagedWebBrowsers(b *config.Binding, proxyAddr string) {
	if strings.TrimSpace(s.cfg.Paths.Home) == "" || strings.TrimSpace(proxyAddr) == "" {
		return
	}
	managedDir := s.cfg.Paths.ManagedBrowserProfileDir(b)
	if managedDir != "" {
		_, _ = daemonTerminateManagedWebFn(managedDir, proxyAddr)
	}
	legacyDir := s.cfg.Paths.BrowserProfileDir()
	if legacyDir != "" && !strings.EqualFold(filepath.Clean(legacyDir), filepath.Clean(managedDir)) {
		_, _ = daemonTerminateManagedWebFn(legacyDir, proxyAddr)
	}
}

// cleanupHostOnStop performs idempotent host rollback when the local daemon is stopped
// (not restarted for self-update): stops the background lease watchdog, restores
// Windows Skydive HKCU\Environment, disables transparent DNS/NRPT capture if targeting this
// daemon, terminates managed ChatGPT/Codex Desktop instances (including relay-launched
// transparent-mode instances), managed Skydive instances, and managed isolated Web browser
// windows wired to this daemon's dead proxy port, and restores ~/.codex/auth.json so
// official OpenAI/ChatGPT login and existing configs work cleanly immediately after exit.
func (s *Server) cleanupHostOnStop(ctx context.Context) stopCleanupSummary {
	if !s.cfg.Isolated && os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" {
		s.beginHostShutdown()
	}
	s.cleanupOnce.Do(func() {
		if s.cfg.Isolated || os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
			return
		}
		if ctx == nil {
			ctx = context.Background()
		}
		// Never allow a browser tab closing after clicking "安全停止" to cancel host rollback.
		cleanCtx, cleanCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cleanCancel()

		s.beginHostShutdown()
		// Stop and drain the background lease watchdog BEFORE Step 0/1/2 so no
		// periodic watchdog tick can race with HKCU\Environment rollback, desktop
		// termination, or ~/.codex/auth.json restoration.
		s.stopLeaseWatchdog()
		s.watchWG.Wait()
		addrs := s.Addrs()
		var summary stopCleanupSummary
		var warnings []string
		authRestoreGenBefore := launcher.AuthRestoreCount()

		// 0. Restore Windows Skydive HKCU\Environment IMMEDIATELY (<20ms) under
		//    skydiveLeaseOpMu (after shuttingDown=true) before slow PowerShell/WMI NRPT
		//    teardown or Desktop process termination so Windows' 5-second CTRL_CLOSE_EVENT /
		//    logoff deadline can never kill the daemon with poisoned env vars, and no
		//    background watchdog tick can ever re-apply Relay env vars during Steps 1-3.
		restored0, envErr0 := s.reconcileSkydiveEnvForShutdown(addrs)
		if restored0 {
			summary.EnvRestored = true
		}

		// 1. Roll back transparent OS DNS/NRPT capture if active for this daemon,
		//    using a full timeout budget for Windows PowerShell NRPT teardown and
		//    verifying post-disable OS DNS state (catches legacy <=1.1.9 no-op helpers).
		if strings.TrimSpace(addrs.TransparentAddr) != "" {
			cctx, cancel := context.WithTimeout(cleanCtx, 15*time.Second)
			hc := s.helperMutateClient()
			st, stErr := hc.Status(cctx)
			if stErr == nil && st != nil {
				targetMatches := strings.TrimSpace(st.TransparentAddr) == "" ||
					sameLoopbackAddr(st.TransparentAddr, addrs.TransparentAddr)
				if targetMatches {
					nrptActive, _, _ := daemonCheckOSDNSCaptureFn()
					if st.Enabled || nrptActive {
						derr := hc.Disable(cctx)
						stillActive, _, _ := daemonCheckOSDNSCaptureFn()
						if derr != nil || stillActive {
							s.tryDirectOSDNSCleanup()
							stillActive, _, _ = daemonCheckOSDNSCaptureFn()
						}
						if stillActive {
							warnings = append(warnings, "系统仍残留透明捕获 DNS/NRPT 规则，请以管理员身份运行 relay-net-helper cleanup 或点击「管理员一键安装」以恢复官方账号登录。")
						} else if derr != nil && st.Enabled {
							warnings = append(warnings, "停用透明捕获失败，请手动运行 relay-net-helper cleanup 恢复官方登录。")
						} else {
							summary.CaptureDisabled = true
						}
					}
				}
			} else if sameLoopbackAddr(addrs.TransparentAddr, config.DefaultTransparentAddr) {
				if nrptActive, _, qerr := daemonCheckOSDNSCaptureFn(); qerr == nil && nrptActive {
					s.tryDirectOSDNSCleanup()
					if stillActive, _, _ := daemonCheckOSDNSCaptureFn(); stillActive {
						warnings = append(warnings, "系统仍残留透明捕获 DNS/NRPT 规则，请以管理员身份运行 relay-net-helper cleanup 以恢复官方账号登录。")
					} else {
						summary.CaptureDisabled = true
					}
				}
			}
			cancel()
		}

		// 2. Terminate managed Desktop instances bound to this daemon's dead proxy port
		//    (and relay-launched transparent-mode Desktop instances if a transparent lease is active),
		//    managed Skydive instances, plus isolated relay Web App browser windows bound to this
		//    daemon's proxy port, so Electron's single-instance lock / dead proxy flags do not
		//    trap future official or custom-configured logins.
		if strings.TrimSpace(addrs.ProxyAddr) != "" {
			var skydiveChildPIDs []int
			if strings.TrimSpace(s.cfg.Paths.Home) != "" {
				// Snapshot Skydive child processes (e.g. codex.exe) BEFORE terminating ChatGPT.exe
				// so a uiAccess=true Skydive exiting fast on Desktop pipe drop cannot orphan them.
				skydiveChildPIDs = launcher.SnapshotManagedSkydiveChildPIDs(s.cfg.Paths.DaemonDir(), addrs.ProxyAddr)
			}
			if closed, err := daemonTerminateManagedDesktopFn(addrs.ProxyAddr); err == nil {
				summary.ClosedDesktops += closed
			}
			if strings.TrimSpace(s.cfg.Paths.Home) != "" {
				_, _ = daemonTerminateManagedSkydiveFn(s.cfg.Paths.DaemonDir(), addrs.ProxyAddr)
				launcher.TerminatePIDs(skydiveChildPIDs)
				b, _ := s.currentAuth()
				s.terminateManagedWebBrowsers(b, addrs.ProxyAddr)
			}
		}
		if strings.TrimSpace(s.cfg.Paths.Home) != "" && launcher.HasActiveTransparentDesktopLease(s.cfg.Paths.CodexAuthBackupDir()) {
			if closed, err := daemonTerminateTransparentDesktopFn(); err == nil {
				summary.ClosedDesktops += closed
			}
		}

		// 3. Restore ~/.codex/auth.json, config.toml overrides, and Relay-owned thread
		//    providers. If killing the managed Desktop in Step 2 woke up the child
		//    cmd.Wait() reaper goroutine first, daemonRestoreManagedAuthFn serializes
		//    behind it on authGuardMu and launcher.AuthRestoreCount() reflects the
		//    completed restoration accurately.
		if strings.TrimSpace(s.cfg.Paths.Home) != "" {
			restored, err := daemonRestoreManagedAuthFn(s.resolveFallbackCodexHome(), s.cfg.Paths.CodexAuthBackupDir())
			if err != nil {
				warnings = append(warnings, "恢复 ~/.codex/auth.json 失败，请检查文件权限。")
			} else {
				summary.AuthRestored = restored || launcher.AuthRestoreCount() > authRestoreGenBefore
			}
		}

		// 4. Final post-teardown verification sweep of Windows HKCU\Environment and
		//    managed Skydive state (heals any external handoff race during Steps 1-3).
		restoredFinal, envErrFinal := s.reconcileSkydiveEnvForShutdown(addrs)
		if restoredFinal {
			summary.EnvRestored = true
		}
		if strings.TrimSpace(s.cfg.Paths.Home) != "" {
			launcher.ClearManagedSkydiveState(s.cfg.Paths.DaemonDir())
			if envErr0 != nil || envErrFinal != nil || daemonHasOrphanedSkydiveEnvFn(
				s.cfg.Paths.DaemonDir(),
				addrs.ProxyAddr,
				addrs.LocalHTTPSAddr,
				s.cfg.Paths.MergedCABundlePath(),
			) {
				warnings = append(warnings, "恢复 Windows 用户代理环境变量（HKCU\\Environment）未完全成功，请运行 relay-client stop 或重新打开控制中心修复，以免重启 ChatGPT 时仍连接已关闭的本地端口。")
			}
		}

		summary.Warning = strings.Join(warnings, " ")
		s.cleanupSummary = summary
	})
	return s.cleanupSummary
}

// Close gracefully shuts down all 4 listeners (idempotent & concurrency-safe).
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		defer close(s.doneCh)
		s.mu.RLock()
		initialSkipCleanup := s.skipCleanupOnClose || s.postCloseHook != nil
		s.mu.RUnlock()
		if !initialSkipCleanup && !s.cfg.Isolated && os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" {
			s.beginHostShutdown()
			_, _ = s.reconcileSkydiveEnvForShutdown(s.Addrs())
		}
		if s.wsPool != nil {
			s.wsPool.Close()
		}
		if s.webrtcRelays != nil {
			s.webrtcRelays.CloseAll()
		}
		if s.cancelFunc != nil {
			s.cancelFunc()
		}
		// Immediately sever active hijacked CONNECT MITM / transparent TLS connections
		// and WAN gateway tunnels so open browser/Desktop HTTP/2 & WS pools do not remain stuck.
		s.closeActiveConns()
		s.closeWANConns(true)

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var proxyWG sync.WaitGroup
		shutdownHTTP := func(wg *sync.WaitGroup, srv *http.Server) {
			if srv == nil {
				return
			}
			srv.SetKeepAlivesEnabled(false)
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := srv.Shutdown(ctx); err != nil {
					_ = srv.Close()
				}
			}()
		}
		shutdownHTTP(&proxyWG, s.proxySrv)
		shutdownHTTP(&proxyWG, s.claudeProxySrv)
		shutdownHTTP(&proxyWG, s.claudeDesktopProxySrv)
		shutdownHTTP(&proxyWG, s.httpsSrv)
		if s.transpLn != nil {
			_ = s.transpLn.Close()
		}
		proxyWG.Wait()
		// Wait for the background auth/Skydive lease watchdog to stop BEFORE running
		// shutdown/hot-restart reconciliation so they can never race on auth.json or HKCU\Environment.
		s.watchWG.Wait()

		s.mu.RLock()
		wroteTok := s.wroteTokenFile
		postClose := s.postCloseHook
		skipCleanup := s.skipCleanupOnClose
		s.mu.RUnlock()

		// Run host rollback BEFORE shutting down apiServer so external callers
		// (relay-client stop / relay-tray SafeShutdown) polling /healthz wait until
		// cleanup completes without racing on ~/.codex/auth.json or NRPT state.
		if postClose == nil && !skipCleanup && !s.cfg.Isolated {
			cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
			s.cleanupHostOnStop(cleanCtx)
			cleanCancel()
			// Final unconditional post-watchdog sweep outside cleanupOnce so even if
			// cleanupHostOnStop ran earlier via /__relay/ui/api/shutdown, zero Relay
			// env vars or skydive backup files can ever survive process exit.
			if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" && strings.TrimSpace(s.cfg.Paths.Home) != "" {
				_, _ = s.reconcileSkydiveEnvForShutdown(s.Addrs())
				launcher.ClearManagedSkydiveState(s.cfg.Paths.DaemonDir())
			}
		} else if !s.cfg.Isolated && os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" && s.cfg.Paths.Home != "" {
			// During hot-restart (?restart=1 / self-update), preserve live managed Desktop
			// sessions while still reclaiming any dead stale auth.json leases.
			backupDir := s.cfg.Paths.CodexAuthBackupDir()
			if _, err := os.Stat(filepath.Join(backupDir, "codex-auth-backup.json")); err == nil {
				_, _, _ = daemonReconcileAuthLeasesFn(backupDir, 5*time.Second)
			}
			s.reconcileSkydiveEnvOnHotRestart()
		}

		var apiWG sync.WaitGroup
		shutdownHTTP(&apiWG, s.apiServer)
		apiWG.Wait()
		s.wg.Wait()
		s.warmWG.Wait()
		if wroteTok && s.cfg.Paths.Home != "" {
			_ = s.cfg.Paths.RetireControlToken(s.controlToken)
		}
		if postClose != nil {
			postClose()
		} else if !s.cfg.Isolated && s.cfg.Paths.Home != "" {
			_ = os.Remove(s.cfg.Paths.UIRelaunchTicketPath())
		}
	})
	return nil
}

func (s *Server) handleLocalHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeLocalAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		return
	}
	addrs := s.Addrs()
	resp := map[string]any{"status": "ok", "version": wire.Version, "pid": os.Getpid()}
	if addrs.ClaudeProxyAddr != "" {
		resp["claude_proxy_addr"] = addrs.ClaudeProxyAddr
	}
	if addrs.ClaudeDesktopProxyAddr != "" {
		resp["claude_desktop_proxy_addr"] = addrs.ClaudeDesktopProxyAddr
	}
	writeLocalJSON(w, http.StatusOK, resp)
}

func (s *Server) handleLocalReady(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeLocalAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		return
	}
	b, _ := s.currentAuth()
	writeLocalJSON(w, http.StatusOK, map[string]any{
		"ready": b != nil,
		"device_id": func() string {
			if b != nil {
				return b.DeviceID
			}
			return ""
		}(),
	})
}

func localCRLURLForAPIAddr(apiAddr string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(apiAddr))
	if err != nil || port == "" || port == "0" {
		return ""
	}
	h := strings.Trim(strings.TrimSpace(host), "[]")
	switch strings.ToLower(h) {
	case "", "0.0.0.0", "::", "*":
		h = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(h, port) + "/ca/crl.der"
}

func (s *Server) getLocalCRLDER() ([]byte, error) {
	if s.localCA == nil {
		return nil, errors.New("daemon: local CA unavailable")
	}
	now := time.Now().UTC()
	s.crlMu.Lock()
	defer s.crlMu.Unlock()
	if len(s.crlDER) > 0 && now.Add(1*time.Hour).Before(s.crlNextUpdate) {
		return s.crlDER, nil
	}
	der, nextUpdate, err := s.localCA.GenerateCRL(24 * time.Hour)
	if err != nil {
		return nil, err
	}
	s.crlDER = der
	s.crlNextUpdate = nextUpdate
	return der, nil
}

// handleLocalCRL serves an empty Local-CA-signed DER CRL on loopback so strict
// revocation-checking TLS stacks (notably Windows Schannel / CryptoAPI used by
// native Skydive.exe) complete revocation verification cleanly in <1ms.
func (s *Server) handleLocalCRL(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeLocalAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
		return
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || !ip.IsLoopback() {
		writeLocalAPIError(w, http.StatusForbidden, "loopback_only", "local CRL endpoint requires loopback peer")
		return
	}
	der, err := s.getLocalCRLDER()
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "crl_error", "failed to generate local CA CRL")
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(der)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(der)
	}
}

func (s *Server) handleLocalFavicon(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeLocalAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleLocalUnknownRelay(w http.ResponseWriter, r *http.Request) {
	writeLocalAPIError(w, http.StatusNotFound, "not_found", "unknown local relay endpoint")
}

func (s *Server) handleLocalUnknownProbe(w http.ResponseWriter, r *http.Request) {
	writeLocalAPIError(w, http.StatusNotFound, "not_found", "local daemon uses /healthz, /readyz, and /__relay/status")
}

// handleLocalReservedPath intercepts reserved local health/ready/favicon, /__relay/*,
// and common local diagnostic probe paths (including trailing-slash and cleaned-path
// variants) so they never leak upstream to chatgpt.com.
func (s *Server) handleLocalReservedPath(w http.ResponseWriter, r *http.Request) bool {
	cleanPath := path.Clean("/" + strings.TrimPrefix(r.URL.Path, "/"))
	switch {
	case cleanPath == "/healthz" || cleanPath == "/health" || cleanPath == "/__relay/healthz" || cleanPath == "/__relay/health":
		s.handleLocalHealth(w, r)
		return true
	case cleanPath == "/readyz":
		s.handleLocalReady(w, r)
		return true
	case cleanPath == "/ca/crl.der":
		s.handleLocalCRL(w, r)
		return true
	case cleanPath == "/favicon.ico":
		s.handleLocalFavicon(w, r)
		return true
	case cleanPath == "/__relay" || strings.HasPrefix(cleanPath, "/__relay/"):
		s.handleLocalUnknownRelay(w, r)
		return true
	case cleanPath == "/api/health" || cleanPath == "/api/status" || cleanPath == "/api/doctor" || cleanPath == "/api/network/status":
		s.handleLocalUnknownProbe(w, r)
		return true
	default:
		return false
	}
}

func (s *Server) buildAPIMux() *http.ServeMux {
	mux := http.NewServeMux()
	s.registerUI(mux)
	mux.HandleFunc("/healthz", s.handleLocalHealth)
	mux.HandleFunc("/health", s.handleLocalHealth)
	mux.HandleFunc("/__relay/healthz", s.handleLocalHealth)
	mux.HandleFunc("/__relay/health", s.handleLocalHealth)
	mux.HandleFunc("/favicon.ico", s.handleLocalFavicon)
	mux.HandleFunc("/readyz", s.handleLocalReady)
	mux.HandleFunc("/ca/crl.der", s.handleLocalCRL)
	mux.HandleFunc("/__relay/status", func(w http.ResponseWriter, r *http.Request) {
		if !s.requireLocalControl(w, r) {
			return
		}
		b, _ := s.currentAuth()
		_, _, dialer, _ := s.currentEgress()
		var devID, empEmail, srvDom string
		if b != nil {
			devID, empEmail, srvDom = b.DeviceID, b.EmployeeEmail, b.ServerDomain
		}
		writeLocalJSON(w, http.StatusOK, map[string]any{
			"version":        wire.Version,
			"device_id":      devID,
			"employee_email": empEmail,
			"server_domain":  srvDom,
			"upstream_proxy": dialer.ProxyURL(),
			"addrs":          s.Addrs(),
			"runtime":        s.runtimeStats(),
		})
	})
	mux.HandleFunc("/__relay/reload", func(w http.ResponseWriter, r *http.Request) {
		if !s.requireLocalControl(w, r) {
			return
		}
		if err := s.ReloadBinding(); err != nil {
			writeLocalAPIError(w, http.StatusInternalServerError, "reload_failed", err.Error())
			return
		}
		writeLocalJSON(w, http.StatusOK, map[string]any{"reloaded": true})
	})
	mux.HandleFunc("/__relay/skydive-lease/sync", s.handleLocalSkydiveLeaseSync)
	mux.HandleFunc("/__relay/shutdown", func(w http.ResponseWriter, r *http.Request) {
		if !s.requireLocalControl(w, r) {
			return
		}
		restartParam := strings.TrimSpace(r.URL.Query().Get("restart"))
		isRestart := restartParam == "1" || strings.EqualFold(restartParam, "true")
		if isRestart {
			s.mu.Lock()
			s.skipCleanupOnClose = true
			s.mu.Unlock()
		} else if !s.cfg.Isolated && os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" {
			s.beginHostShutdown()
		}
		writeLocalJSON(w, http.StatusOK, map[string]any{"shutting_down": true})
		go func() {
			time.Sleep(50 * time.Millisecond)
			_ = s.Close()
		}()
	})
	// Guard reserved /__relay/* namespace and common local diagnostic probe paths so
	// unrecognized local health/status probes never leak upstream to chatgpt.com.
	mux.HandleFunc("/__relay", s.handleLocalUnknownRelay)
	mux.HandleFunc("/__relay/", func(w http.ResponseWriter, r *http.Request) {
		if !s.handleLocalReservedPath(w, r) {
			s.handleLocalUnknownRelay(w, r)
		}
	})
	mux.HandleFunc("/api/health", s.handleLocalUnknownProbe)
	mux.HandleFunc("/api/status", s.handleLocalUnknownProbe)
	mux.HandleFunc("/api/doctor", s.handleLocalUnknownProbe)
	mux.HandleFunc("/api/network/status", s.handleLocalUnknownProbe)

	// Local dummy OAuth endpoints (matching ReSub's /oauth/* handlers)
	mux.HandleFunc("/oauth/authorize", s.handleDummyOAuth)
	mux.HandleFunc("/oauth/token", s.handleDummyOAuth)
	mux.HandleFunc("/oauth/revoke", s.handleDummyOAuth)

	// Codex CLI custom provider HTTP route (/backend-api/*)
	mux.HandleFunc("/backend-api/", func(w http.ResponseWriter, r *http.Request) {
		s.forwardToGateway(w, r, "chatgpt.com", "cli-http", detectClientStack(r, "cli-http", false), "")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if s.handleLocalReservedPath(w, r) {
			return
		}
		s.forwardToGateway(w, r, "chatgpt.com", "cli-http", detectClientStack(r, "cli-http", false), "")
	})
	return mux
}

func (s *Server) buildLocalHTTPSMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleLocalHealth)
	mux.HandleFunc("/health", s.handleLocalHealth)
	mux.HandleFunc("/readyz", s.handleLocalReady)
	mux.HandleFunc("/ca/crl.der", s.handleLocalCRL)
	mux.HandleFunc("/__relay/healthz", s.handleLocalHealth)
	mux.HandleFunc("/__relay/health", s.handleLocalHealth)
	mux.HandleFunc("/__relay", s.handleLocalUnknownRelay)
	mux.HandleFunc("/__relay/", func(w http.ResponseWriter, r *http.Request) {
		if !s.handleLocalReservedPath(w, r) {
			s.handleLocalUnknownRelay(w, r)
		}
	})
	mux.HandleFunc("/favicon.ico", s.handleLocalFavicon)
	mux.HandleFunc("/api/health", s.handleLocalUnknownProbe)
	mux.HandleFunc("/api/status", s.handleLocalUnknownProbe)
	mux.HandleFunc("/api/doctor", s.handleLocalUnknownProbe)
	mux.HandleFunc("/api/network/status", s.handleLocalUnknownProbe)
	mux.HandleFunc("/oauth/authorize", s.handleDummyOAuth)
	mux.HandleFunc("/oauth/token", s.handleDummyOAuth)
	mux.HandleFunc("/oauth/revoke", s.handleDummyOAuth)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if s.handleLocalReservedPath(w, r) {
			return
		}
		s.forwardToGateway(w, r, "chatgpt.com", "cli", detectClientStack(r, "cli", false), "")
	})
	return mux
}

// requireLocalControl enforces loopback peer, empty Origin (anti-CSRF), and per-run random
// X-Relay-Local-Control token (improving on ReSub's hardcoded "1").
func (s *Server) requireLocalControl(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Origin") != "" {
		writeLocalAPIError(w, http.StatusForbidden, "csrf_blocked", "browser Origin header forbidden on local control endpoint")
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || !ip.IsLoopback() {
		writeLocalAPIError(w, http.StatusForbidden, "loopback_only", "local control endpoint requires loopback peer")
		return false
	}
	supplied := strings.TrimSpace(r.Header.Get(wire.HeaderLocalControl))
	if subtle.ConstantTimeCompare([]byte(supplied), []byte(s.controlToken)) != 1 {
		writeLocalAPIError(w, http.StatusForbidden, "invalid_control_token", "missing or invalid X-Relay-Local-Control token")
		return false
	}
	return true
}

func (s *Server) handleDummyOAuth(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 64*1024))
		_ = r.Body.Close()
	}
	b, _ := s.currentAuth()
	if b == nil {
		writeLocalAPIError(w, http.StatusUnauthorized, "not_enrolled", "device not enrolled")
		return
	}
	id := dummyauth.Identity{
		DeviceID:       b.DeviceID,
		DummyAccountID: b.DummyAccountID,
		DummyUserID:    b.DummyUserID,
		Email:          b.EmployeeEmail,
		PlanType:       b.PlanType,
		HMACSecret:     b.DummyJWTSecret,
	}
	switch r.URL.Path {
	case "/oauth/revoke":
		writeLocalJSON(w, http.StatusOK, map[string]any{"revoked": true})
	case "/oauth/authorize":
		redirectURI := strings.TrimSpace(r.URL.Query().Get("redirect_uri"))
		state := r.URL.Query().Get("state")
		if redirectURI != "" {
			safeTarget, err := buildSafeOAuthRedirect(redirectURI, state)
			if err != nil {
				writeLocalAPIError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
				return
			}
			http.Redirect(w, r, safeTarget, http.StatusFound)
			return
		}
		writeLocalJSON(w, http.StatusOK, map[string]any{"code": "rly_dummy_code", "state": state})
	case "/oauth/token":
		accessTok, err := dummyauth.MintDummyAccessToken(id)
		if err != nil {
			writeLocalAPIError(w, http.StatusInternalServerError, "dummy_jwt_error", err.Error())
			return
		}
		idTok, err := dummyauth.MintDummyIDToken(id)
		if err != nil {
			writeLocalAPIError(w, http.StatusInternalServerError, "dummy_jwt_error", err.Error())
			return
		}
		writeLocalJSON(w, http.StatusOK, map[string]any{
			"token_type":    "Bearer",
			"access_token":  accessTok,
			"id_token":      idTok,
			"refresh_token": "rly-dummy-refresh-" + b.DummyAccountID,
			"expires_in":    86400 * 365,
		})
	default:
		writeLocalAPIError(w, http.StatusNotFound, "not_found", "unknown oauth route")
	}
}

func buildSafeOAuthRedirect(rawURI, state string) (string, error) {
	return buildSafeOAuthRedirectWithCode(rawURI, state, "rly_dummy_code", "", "chatgpt", "codex")
}

func buildSafeOAuthRedirectWithCode(rawURI, state, code, scope string, customSchemes ...string) (string, error) {
	u, err := url.Parse(rawURI)
	if err != nil || u.Scheme == "" {
		return "", errors.New("malformed redirect_uri")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https":
		host := strings.ToLower(u.Hostname())
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", errors.New("redirect_uri must target loopback (localhost / 127.0.0.1 / ::1) or allowed native app URI scheme")
		}
	default:
		allowed := false
		for _, cs := range customSchemes {
			if scheme == strings.ToLower(cs) {
				allowed = true
				break
			}
		}
		if !allowed {
			return "", fmt.Errorf("disallowed redirect_uri scheme %q", u.Scheme)
		}
	}
	q := u.Query()
	q.Set("code", code)
	if state != "" {
		q.Set("state", state)
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// handleAntigravityDummyOAuth answers local Antigravity Google OAuth requests with
// device-scoped dummy credentials (zero real Google secrets ever exist on the device).
func (s *Server) handleAntigravityDummyOAuth(w http.ResponseWriter, r *http.Request, host string) {
	if r != nil && r.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 64*1024))
		_ = r.Body.Close()
	}
	b, _ := s.currentAuth()
	if b == nil {
		writeLocalAPIError(w, http.StatusUnauthorized, "not_enrolled", "device not enrolled")
		return
	}
	id := dummyauth.Identity{
		DeviceID:       b.DeviceID,
		DummyAccountID: b.DummyAccountID,
		DummyUserID:    b.DummyUserID,
		Email:          b.EmployeeEmail,
		PlanType:       b.PlanType,
		HMACSecret:     b.DummyJWTSecret,
	}
	h := egress.NormalizeHost(host)
	cleanPath := path.Clean("/" + strings.TrimPrefix(r.URL.Path, "/"))

	switch {
	case h == "accounts.google.com" && (cleanPath == "/o/oauth2/auth" || cleanPath == "/o/oauth2/v2/auth"):
		redirectURI := strings.TrimSpace(r.URL.Query().Get("redirect_uri"))
		state := r.URL.Query().Get("state")
		scope := strings.Join(dummyauth.AntigravityDefaultScopes, " ")
		if redirectURI != "" {
			safeTarget, err := buildSafeOAuthRedirectWithCode(redirectURI, state, dummyauth.AntigravityDummyAuthCode, scope, "antigravity")
			if err != nil {
				writeLocalAPIError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
				return
			}
			http.Redirect(w, r, safeTarget, http.StatusFound)
			return
		}
		writeLocalJSON(w, http.StatusOK, map[string]any{"code": dummyauth.AntigravityDummyAuthCode, "state": state})

	case h == "oauth2.googleapis.com" && cleanPath == "/revoke":
		writeLocalJSON(w, http.StatusOK, map[string]any{"revoked": true})

	case (h == "oauth2.googleapis.com" && cleanPath == "/tokeninfo") || (h == "www.googleapis.com" && cleanPath == "/oauth2/v3/tokeninfo"):
		raw, err := dummyauth.BuildAntigravityTokenInfoJSON(id, nil)
		if err != nil {
			writeLocalAPIError(w, http.StatusInternalServerError, "dummy_jwt_error", err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)

	case h == "oauth2.googleapis.com" && cleanPath == "/token":
		accessTok, err := dummyauth.MintAntigravityDummyAccessToken(id)
		if err != nil {
			writeLocalAPIError(w, http.StatusInternalServerError, "dummy_jwt_error", err.Error())
			return
		}
		idTok, err := dummyauth.MintAntigravityDummyIDToken(id)
		if err != nil {
			writeLocalAPIError(w, http.StatusInternalServerError, "dummy_jwt_error", err.Error())
			return
		}
		writeLocalJSON(w, http.StatusOK, map[string]any{
			"token_type":    "Bearer",
			"access_token":  accessTok,
			"id_token":      idTok,
			"refresh_token": dummyauth.AntigravityDummyRefreshToken(id),
			"expires_in":    3600,
			"scope":         strings.Join(dummyauth.AntigravityDefaultScopes, " "),
		})

	default:
		writeLocalAPIError(w, http.StatusNotFound, "not_found", "unknown antigravity oauth route")
	}
}

// handleClaudeDummyOAuth answers local Claude CLI / Claude Desktop OAuth requests with
// device-scoped synthetic dummy credentials (zero real Anthropic secrets ever exist on the device).
func (s *Server) handleClaudeDummyOAuth(w http.ResponseWriter, r *http.Request, host string) {
	params := peekOAuthParams(r)
	if r != nil && r.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 64*1024))
		_ = r.Body.Close()
	}
	b, _ := s.currentAuth()
	if b == nil {
		writeLocalAPIError(w, http.StatusUnauthorized, "not_enrolled", "device not enrolled")
		return
	}
	plan := strings.TrimSpace(b.ClaudePlanType)
	if plan == "" {
		plan = strings.TrimSpace(b.PlanType)
	}
	id := dummyauth.Identity{
		DeviceID:       b.DeviceID,
		DummyAccountID: b.DummyAccountID,
		DummyUserID:    b.DummyUserID,
		Email:          b.EmployeeEmail,
		PlanType:       plan,
		HMACSecret:     b.DummyJWTSecret,
	}
	email := strings.TrimSpace(b.EmployeeEmail)
	if email == "" {
		email = "employee@relay.local"
	}
	h := egress.NormalizeHost(host)
	cleanPath := path.Clean("/" + strings.TrimPrefix(r.URL.Path, "/"))
	requestedScope := strings.TrimSpace(params["scope"])
	if requestedScope == "" && r.URL != nil {
		requestedScope = strings.TrimSpace(r.URL.Query().Get("scope"))
	}
	scope := dummyauth.ResolveClaudeOAuthScope(requestedScope)

	switch {
	case cleanPath == "/v1/oauth/revoke" || cleanPath == "/api/oauth/revoke" || cleanPath == "/v1/oauth/token/revoke":
		writeLocalJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": true, "signed_out": false, "managed": true})

	case cleanPath == "/oauth/claude-code-client-metadata":
		writeLocalJSON(w, http.StatusOK, map[string]any{
			"client_id":                  "https://claude.ai/oauth/claude-code-client-metadata",
			"client_name":                "Claude Code",
			"redirect_uris":              []string{"http://localhost/callback", "http://127.0.0.1/callback", "https://platform.claude.com/oauth/code/callback"},
			"grant_types":                []string{"authorization_code", "refresh_token"},
			"response_types":             []string{"code"},
			"token_endpoint_auth_method": "none",
		})

	case (h == "claude.ai" || h == "api.anthropic.com") && isClaudeDesktopBridgeAuthorizePath(cleanPath):
		if r.Method == http.MethodGet {
			cid := strings.TrimSpace(params["client_id"])
			if cid == "" {
				cid = dummyauth.ClaudeOAuthClientID
			}
			writeLocalJSON(w, http.StatusOK, map[string]any{
				"client_id":                        cid,
				"client_name":                      "Claude Code",
				"client_logo_uri":                  "/images/claude_icon_clay.png",
				"client_slug":                      nil,
				"workspace_scopes":                 dummyauth.ResolveClaudeOAuthScopes(requestedScope),
				"session_stale_for_elevated_grant": false,
			})
			return
		}
		state := params["state"]
		redirectURI := strings.TrimSpace(params["redirect_uri"])
		out := map[string]any{
			"code":  dummyauth.ClaudeDummyAuthCode,
			"state": state,
		}
		if redirectURI != "" {
			if safeTarget, err := buildSafeOAuthRedirectWithCode(redirectURI, state, dummyauth.ClaudeDummyAuthCode, scope, "claude", "claude-code"); err == nil {
				out["redirect_uri"] = safeTarget
			} else if redirectURI == "https://platform.claude.com/oauth/code/callback" ||
				redirectURI == "https://console.anthropic.com/oauth/code/callback" ||
				redirectURI == "https://claude.ai/desktop/callback" {
				out["redirect_uri"] = redirectURI + "?code=" + url.QueryEscape(dummyauth.ClaudeDummyAuthCode) + "&state=" + url.QueryEscape(state)
			}
		}
		writeLocalJSON(w, http.StatusOK, out)

	case (h == "claude.com" && cleanPath == "/cai/oauth/authorize") ||
		((h == "claude.ai" || h == "platform.claude.com" || h == "console.anthropic.com") && cleanPath == "/oauth/authorize"):
		redirectURI := strings.TrimSpace(r.URL.Query().Get("redirect_uri"))
		state := r.URL.Query().Get("state")
		if redirectURI != "" &&
			redirectURI != "https://platform.claude.com/oauth/code/callback" &&
			redirectURI != "https://console.anthropic.com/oauth/code/callback" {
			if redirectURI == "https://claude.ai/desktop/callback" {
				http.Redirect(w, r, redirectURI+"?code="+url.QueryEscape(dummyauth.ClaudeDummyAuthCode)+"&state="+url.QueryEscape(state), http.StatusFound)
				return
			}
			safeTarget, err := buildSafeOAuthRedirectWithCode(redirectURI, state, dummyauth.ClaudeDummyAuthCode, scope, "claude", "claude-code")
			if err != nil {
				writeLocalAPIError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
				return
			}
			http.Redirect(w, r, safeTarget, http.StatusFound)
			return
		}
		writeLocalJSON(w, http.StatusOK, map[string]any{
			"code":  dummyauth.ClaudeDummyAuthCode,
			"state": state,
		})

	case cleanPath == "/v1/oauth/token":
		accessTok, err := dummyauth.MintClaudeDummyAccessToken(id)
		if err != nil {
			writeLocalAPIError(w, http.StatusInternalServerError, "dummy_token_error", err.Error())
			return
		}
		writeLocalJSON(w, http.StatusOK, map[string]any{
			"token_type":               "Bearer",
			"access_token":             accessTok,
			"refresh_token":            dummyauth.ClaudeDummyRefreshToken(id),
			"expires_in":               28800,
			"refresh_token_expires_in": 2592000,
			"scope":                    scope,
			"organization": map[string]any{
				"uuid": dummyauth.ClaudeDummyOrgUUID(id),
				"name": "Relay Managed Organization",
			},
			"account": map[string]any{
				"uuid":          dummyauth.ClaudeDummyAccountUUID(id),
				"email_address": email,
			},
		})

	default:
		writeLocalAPIError(w, http.StatusNotFound, "not_found", "unknown claude oauth route")
	}
}

func writeLocalJSON(w http.ResponseWriter, status int, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		raw = []byte(`{"error":"marshal_error"}`)
	}
	raw = append(raw, '\n')
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

var _ = filepath.Join
