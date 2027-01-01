package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/nethelper"
	"chatgpt-relay/internal/protocol/egress"
	"chatgpt-relay/internal/protocol/wire"
)

func main() {
	os.Exit(runMain(os.Args[1:]))
}

func runMain(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 0
	}
	paths, err := config.DefaultPaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve home path: %v\n", err)
		return 1
	}
	defaultStateDir := filepath.Join(paths.Home, "nethelper")

	switch args[0] {
	case "run":
		if err := cmdRun(defaultStateDir, args[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		return 0

	case "service":
		if err := cmdService(args[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		return 0

	case "loopback":
		if err := cmdLoopback(args[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		return 0

	case "cleanup":
		if err := cmdCleanup(defaultStateDir, args[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "cleanup failed: %v\n", err)
			return 1
		}
		fmt.Println("Cleaned up OS DNS / NRPT capture rules.")
		return 0

	case "version", "-v", "--version":
		fmt.Printf("relay-net-helper %s (%s/%s)\n", wire.Version, runtime.GOOS, runtime.GOARCH)
		return 0

	case "help", "-h", "--help":
		printUsage()
		return 0

	default:
		printUsage()
		return 2
	}
}

type runFlags struct {
	ServiceMode     bool
	ControlAddr     string
	PipeName        string
	NoPipe          bool
	StateDir        string
	DNSListenAddr   string
	TLSListenAddr   string
	TransparentAddr string
	AutoEnable      bool
	SkipOSDNS       bool
	AllowOpenAIAPI  bool
}

func parseRunFlags(args []string) (runFlags, error) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	var cfg runFlags
	fs.BoolVar(&cfg.ServiceMode, "service", false, "Run as Windows Service via SCM")
	fs.StringVar(&cfg.ControlAddr, "control", config.DefaultNetHelperAddr, "Authenticated local control listen address")
	fs.StringVar(&cfg.PipeName, "pipe", defaultPipeName(), "Windows SDDL-restricted named pipe IPC endpoint")
	fs.BoolVar(&cfg.NoPipe, "no-pipe", false, "Disable Windows named pipe IPC control server")
	fs.StringVar(&cfg.StateDir, "state-dir", "", "Directory for nethelper token and NRPT journal")
	fs.StringVar(&cfg.DNSListenAddr, "dns", "127.0.0.1:53", "Local DNS responder listen address")
	fs.StringVar(&cfg.TLSListenAddr, "tls", "127.0.0.1:443", "Local raw TLS listen address to forward")
	fs.StringVar(&cfg.TransparentAddr, "transparent", config.DefaultTransparentAddr, "Local daemon transparent SNI TLS target address")
	fs.BoolVar(&cfg.AutoEnable, "auto-enable", true, "Immediately activate DNS + NRPT + 443->9443 capture on startup")
	fs.BoolVar(&cfg.SkipOSDNS, "skip-os-dns", false, "Skip modifying OS DNS/NRPT rules (for testing)")
	fs.BoolVar(&cfg.AllowOpenAIAPI, "allow-openai-api", false, "Include api.openai.com in MITM/DNS capture")
	if err := fs.Parse(args); err != nil {
		return runFlags{}, err
	}
	if cfg.NoPipe {
		cfg.PipeName = ""
	}
	return cfg, nil
}

func cmdRun(defaultStateDir string, args []string) error {
	cfg, err := parseRunFlags(args)
	if err != nil {
		return err
	}

	runningAsSvc := cfg.ServiceMode || nethelper.IsRunningAsWindowsService()
	resolvedStateDir := strings.TrimSpace(cfg.StateDir)
	if resolvedStateDir == "" {
		if runningAsSvc {
			resolvedStateDir = nethelper.DefaultServiceStateDir()
		} else {
			resolvedStateDir = defaultStateDir
		}
	}

	var logFile *os.File
	if runningAsSvc && resolvedStateDir != "" {
		if f, _, lerr := nethelper.OpenServiceLogFile(resolvedStateDir); lerr == nil {
			logFile = f
			defer logFile.Close()
			log.SetFlags(log.LstdFlags | log.LUTC)
			log.SetOutput(io.MultiWriter(os.Stderr, logFile))
			log.Printf("ChatGPT Relay Net Helper v%s starting in Windows service mode (control=%s, stateDir=%s)", wire.Version, cfg.ControlAddr, resolvedStateDir)
		}
	}
	logFatalErr := func(err error) error {
		if err != nil && logFile != nil {
			log.Printf("FATAL: %v", err)
			_ = logFile.Sync()
		}
		return err
	}

	policy := egress.DefaultPolicy()
	policy.AllowOpenAIAPIMITM = cfg.AllowOpenAIAPI

	svc, err := nethelper.NewService(nethelper.Options{
		ControlAddr:                cfg.ControlAddr,
		PipeName:                   strings.TrimSpace(cfg.PipeName),
		EnableNamedPipe:            !cfg.NoPipe && runtime.GOOS == "windows",
		DNSListenAddr:              cfg.DNSListenAddr,
		TLSListenAddr:              cfg.TLSListenAddr,
		TransparentAddr:            cfg.TransparentAddr,
		StateDir:                   resolvedStateDir,
		Policy:                     policy,
		SkipOSDNS:                  cfg.SkipOSDNS,
		DaemonWatchdogInterval:     2 * time.Second,
		DaemonWatchdogFailCount:    3,
		DaemonWatchdogStartupGrace: 10 * time.Second,
	})
	if err != nil {
		return logFatalErr(fmt.Errorf("init nethelper: %w", err))
	}

	serveLoop := func(ctx context.Context) error {
		ctrlBound, err := svc.ServeControl(ctx)
		if err != nil {
			return logFatalErr(fmt.Errorf("start control server: %w", err))
		}
		if pn := svc.PipeName(); pn != "" {
			log.Printf("ChatGPT Relay Net Helper v%s control listening on pipe %s and http://%s", wire.Version, pn, ctrlBound)
		} else {
			log.Printf("ChatGPT Relay Net Helper v%s control listening on http://%s", wire.Version, ctrlBound)
		}

		shouldEnable := cfg.AutoEnable
		if shouldEnable && !cfg.SkipOSDNS && !nethelper.IsTransparentTargetReachable(ctx, cfg.TransparentAddr) {
			shouldEnable = false
			log.Printf("Local daemon %s is not running; keeping transparent capture in standby until enabled.", cfg.TransparentAddr)
		}
		if shouldEnable {
			if err := svc.Enable(ctx); err != nil {
				return logFatalErr(fmt.Errorf("enable transparent capture: %w", err))
			}
		} else if !cfg.SkipOSDNS {
			// Clean up any stale OS DNS/NRPT rules left over from an ungraceful previous exit.
			if cerr := nethelper.DisableOSDNSCapture(filepath.Join(resolvedStateDir, "nrpt-journal.json")); cerr != nil {
				log.Printf("warning cleaning stale OS DNS/NRPT capture rules on startup: %v", cerr)
			}
		}

		<-ctx.Done()
		log.Printf("Shutting down nethelper and rolling back OS DNS/NRPT rules...")
		_ = svc.Disable()
		return nil
	}

	if runningAsSvc {
		err := nethelper.RunWindowsService(serveLoop)
		if !errors.Is(err, nethelper.ErrNotServiceProcess) {
			return logFatalErr(err)
		}
		log.Printf("SCM dispatcher unavailable (%v); falling back to foreground run mode", err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return logFatalErr(serveLoop(ctx))
}

func cmdService(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: relay-net-helper service install|uninstall|start|stop|status [flags]")
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	switch action {
	case "install":
		fs := flag.NewFlagSet("service install", flag.ContinueOnError)
		controlAddr := fs.String("control", config.DefaultNetHelperAddr, "Authenticated local control listen address")
		pipeName := fs.String("pipe", nethelper.ControlPipeName, "Windows SDDL-restricted named pipe IPC endpoint")
		dnsAddr := fs.String("dns", "127.0.0.1:53", "Local DNS responder listen address")
		tlsAddr := fs.String("tls", "127.0.0.1:443", "Local raw TLS listen address to forward")
		transparentAddr := fs.String("transparent", config.DefaultTransparentAddr, "Local daemon transparent SNI TLS target address")
		stateDir := fs.String("state-dir", nethelper.DefaultServiceStateDir(), "Service state directory")
		autoEnable := fs.Bool("auto-enable", false, "Automatically enable transparent capture when service starts (only if local daemon is running)")
		allowOpenAIAPI := fs.Bool("allow-openai-api", false, "Include api.openai.com in MITM/DNS capture")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		cfg := nethelper.WindowsServiceConfig{
			ControlAddr:     *controlAddr,
			PipeName:        *pipeName,
			DNSListenAddr:   *dnsAddr,
			TLSListenAddr:   *tlsAddr,
			TransparentAddr: *transparentAddr,
			StateDir:        *stateDir,
			AutoEnable:      *autoEnable,
			AllowOpenAIAPI:  *allowOpenAIAPI,
		}
		if err := nethelper.InstallWindowsService(cfg); err != nil {
			return err
		}
		fmt.Printf("Installed Windows service %s (%s).\n", nethelper.WindowsServiceName, nethelper.WindowsServiceDisplayName)
		return nil

	case "uninstall":
		if err := nethelper.UninstallWindowsService(); err != nil {
			return err
		}
		fmt.Printf("Uninstalled Windows service %s.\n", nethelper.WindowsServiceName)
		return nil

	case "start":
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := nethelper.StartWindowsService(ctx); err != nil {
			return err
		}
		fmt.Printf("Started Windows service %s.\n", nethelper.WindowsServiceName)
		return nil

	case "stop":
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := nethelper.StopWindowsService(ctx); err != nil {
			return err
		}
		fmt.Printf("Stopped Windows service %s.\n", nethelper.WindowsServiceName)
		return nil

	case "status":
		fs := flag.NewFlagSet("service status", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "Output status as JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		st, err := nethelper.QueryWindowsServiceStatus()
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		fmt.Printf("Service   : %s\n", nethelper.WindowsServiceName)
		fmt.Printf("Installed : %v\n", st.Installed)
		fmt.Printf("Running   : %v (%s)\n", st.Running, st.State)
		if st.PID > 0 {
			fmt.Printf("PID       : %d\n", st.PID)
		}
		if st.BinaryPath != "" {
			fmt.Printf("Command   : %s\n", st.BinaryPath)
		}
		fmt.Printf("PipeReady : %v (%s)\n", st.PipeReady, nethelper.ControlPipeName)
		return nil

	default:
		return fmt.Errorf("unknown service action %q (expected install|uninstall|start|stop|status)", action)
	}
}

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	if s := strings.TrimSpace(v); s != "" {
		*m = append(*m, s)
	}
	return nil
}

func cmdLoopback(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: relay-net-helper loopback enable|disable|status [--pfn <pfn>] [--json]")
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	fs := flag.NewFlagSet("loopback "+action, flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Output status as JSON")
	var pfns multiStringFlag
	fs.Var(&pfns, "pfn", "Optional explicit MSIX PackageFamilyName (repeatable)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	switch action {
	case "status":
		st, err := nethelper.GetLoopbackStatus()
		if err != nil {
			return err
		}
		return printLoopbackStatus(st, *asJSON)

	case "enable":
		applied, err := nethelper.EnableLoopbackExemptions(pfns...)
		if err != nil {
			return err
		}
		st, serr := nethelper.GetLoopbackStatus()
		if serr == nil {
			return printLoopbackStatus(st, *asJSON)
		}
		fmt.Printf("Enabled loopback exemptions: %s\n", formatPFNList(applied))
		return nil

	case "disable":
		removed, err := nethelper.DisableLoopbackExemptions(pfns...)
		if err != nil {
			return err
		}
		st, serr := nethelper.GetLoopbackStatus()
		if serr == nil {
			return printLoopbackStatus(st, *asJSON)
		}
		fmt.Printf("Removed loopback exemptions: %s\n", formatPFNList(removed))
		return nil

	default:
		return fmt.Errorf("unknown loopback action %q (expected enable|disable|status)", action)
	}
}

func printLoopbackStatus(st nethelper.LoopbackStatus, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}
	fmt.Printf("Installed OpenAI MSIX PFNs : %s\n", formatPFNList(st.InstalledPFNs))
	fmt.Printf("Loopback Exempt PFNs       : %s\n", formatPFNList(st.ExemptPFNs))
	fmt.Printf("Missing Exemption PFNs     : %s\n", formatPFNList(st.MissingPFNs))
	return nil
}

func formatPFNList(items []string) string {
	if len(items) == 0 {
		return "(none)"
	}
	return strings.Join(items, ", ")
}

func cmdCleanup(defaultStateDir string, args []string) error {
	fs := flag.NewFlagSet("cleanup", flag.ContinueOnError)
	stateDir := fs.String("state-dir", "", "Optional explicit state directory containing nrpt-journal.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dirs := []string{}
	if strings.TrimSpace(*stateDir) != "" {
		dirs = append(dirs, strings.TrimSpace(*stateDir))
	} else {
		dirs = append(dirs, defaultStateDir)
		svcDir := nethelper.DefaultServiceStateDir()
		if svcDir != "" && svcDir != defaultStateDir {
			dirs = append(dirs, svcDir)
		}
	}
	var firstErr error
	for _, d := range dirs {
		if err := nethelper.DisableOSDNSCapture(filepath.Join(d, "nrpt-journal.json")); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func defaultPipeName() string {
	if runtime.GOOS == "windows" {
		return nethelper.ControlPipeName
	}
	return ""
}

func printUsage() {
	fmt.Println(`relay-net-helper - Privileged Transparent Capture Helper (NRPT/DNS + 443->9443 + Windows Service)

Usage:
  relay-net-helper run      [--auto-enable] [--dns 127.0.0.1:53] [--tls 127.0.0.1:443] [--transparent 127.0.0.1:9443]
  relay-net-helper service  install|uninstall|start|stop|status [--json]
  relay-net-helper loopback enable|disable|status [--pfn <PackageFamilyName>] [--json]
  relay-net-helper cleanup  [--state-dir <dir>]
  relay-net-helper version`)
}
