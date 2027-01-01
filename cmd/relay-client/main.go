package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"chatgpt-relay/internal/client/catrust"
	"chatgpt-relay/internal/client/cliinstall"
	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/client/daemon"
	"chatgpt-relay/internal/client/doctor"
	"chatgpt-relay/internal/client/launcher"
	"chatgpt-relay/internal/client/localnet"
	"chatgpt-relay/internal/client/secretstore"
	"chatgpt-relay/internal/nethelper"
	"chatgpt-relay/internal/pki"
	"chatgpt-relay/internal/protocol/egress"
	"chatgpt-relay/internal/protocol/wire"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		if paths, err := config.DefaultPaths(); err == nil {
			if handled, herr := handleExplorerNoArgsLaunch(paths); handled {
				if herr != nil {
					return 1
				}
				return 0
			}
		}
		printUsage()
		return 0
	}
	paths, err := config.DefaultPaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error resolving home path: %v\n", err)
		return 1
	}

	sub := args[0]
	rest := args[1:]
	switch sub {
	case "setup":
		err = cmdSetup(paths, rest)
	case "ui":
		err = cmdUI(paths, rest)
	case "uri-handler":
		err = cmdProtocol(paths, rest)
	case "open-uri":
		err = cmdOpenURI(paths, rest)
	case "launch":
		err = cmdLaunch(paths, rest)
	case "subapps":
		err = cmdSubapps(paths, rest)
	case "login":
		err = cmdLogin(paths, rest)
	case "enroll":
		err = cmdEnroll(paths, rest)
	case "doctor":
		err = cmdDoctor(paths, rest)
	case "update":
		err = cmdUpdate(paths, rest)
	case "cert":
		err = cmdCert(paths, rest)
	case "daemon":
		err = cmdDaemon(paths, rest)
	case "codex":
		err = cmdCodex(paths, rest)
	case "claude":
		err = cmdClaude(paths, rest)
	case "claude-desktop":
		err = cmdClaudeDesktop(paths, rest)
	case "browser":
		err = cmdFingerprintBrowser(paths, rest)
	case "_fp-cdp-guard":
		err = cmdFingerprintCDPGuard(rest)
	case "cli":
		err = cmdCLI(paths, rest)
	case "desktop":
		err = cmdDesktop(paths, rest)
	case "skydive":
		err = cmdLaunch(paths, append([]string{"--target", "skydive"}, rest...))
	case "antigravity":
		err = cmdAntigravity(paths, rest)
	case "status":
		err = cmdStatus(paths, rest)
	case "stop":
		err = cmdStop(paths, rest)
	case "logout":
		err = cmdLogout(paths)
	case "version", "-v", "--version":
		fmt.Printf("relay-client %s (%s/%s)\n", wire.Version, runtime.GOOS, runtime.GOARCH)
		return 0
	case "help", "-h", "--help":
		printUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", sub)
		printUsage()
		return 2
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func printUsage() {
	fmt.Println(`relay-client - Employee Client for ChatGPT Relay (ReSub-style architecture)

Usage:
  relay-client setup    [--bootstrap <file>] [--server https://<domain> --ca-fingerprint <sha256>] [--token <code>] [--no-elevate] [--no-uri-handler] [--no-cli-path] [--no-ui] [--relogin]
  relay-client ui       [--no-browser] [--tab setup|subapps|mcp|network|doctor|maintenance]
  relay-client launch      --target desktop|chatgpt|codex|skydive|antigravity|claude-cli|claude-desktop|fingerprint-browser|cli|web [--dir <path>] [--restart]
  relay-client subapps     [--json]
  relay-client cli         install [--no-path] [--context-menu] | uninstall | status [--json] | context-menu install|uninstall|status
  relay-client uri-handler install|uninstall|status
  relay-client open-uri    <uri>
  relay-client login       --server https://<domain> [--ca-fingerprint <sha256>] [--upstream-proxy <url>] [--no-browser] [--mtls]
  relay-client enroll      --server https://<domain> --token <enr_...> [--ca-fingerprint <sha256>] [--upstream-proxy <url>] [--mtls]
  relay-client doctor      [--fix] [--json] [--upstream-proxy <url>] [--net-helper 127.0.0.1:19825]
  relay-client update      [--check] [--server https://<domain>] [--upstream-proxy <url>]
  relay-client cert        install|uninstall|status [--machine]
  relay-client daemon      [--api 127.0.0.1:19820] [--proxy 127.0.0.1:19821] [--https 127.0.0.1:19822] [--transparent 127.0.0.1:9443] [--upstream-proxy <url>]
  relay-client codex       [--dir|-C <path>] [--provider openai|custom] [--codex-bin <path>] [--allow-remote] [--no-proxy] [--no-saved-prefs] [-- <codex args...>]
  relay-client claude      [--dir|-C <path>] [--claude-bin <path>] [--model <model>] [--no-saved-prefs] [-- <claude args...>]
  relay-client claude-desktop [--app-path <path>] [-- <claude-desktop args...>]
  relay-client browser     [--engine auto|chromium|adspower] [--url https://claude.ai|https://chatgpt.com] [--timezone <IANA>] [--adspower-api <url>] [--adspower-profile <id>] [--browser-bin <path>]
  relay-client antigravity [--app-path <path>] [-- <antigravity args...>]
  relay-client desktop     [--target desktop|chatgpt|codex|antigravity|claude-desktop|web] [--mode auto|proxy|transparent] [--app-path <path>] [--restart]
  relay-client skydive     [--restart]
  relay-client status   [--upstream-proxy <url>]
  relay-client stop     [--api 127.0.0.1:19820]
  relay-client logout
  relay-client version

Shortcut (codex / claude style):
  Run "relay-client cli install" once, then launch Codex CLI or Claude CLI in any directory via:
    rcodex / rclaude                  (current working directory)
    rcodex / rclaude <project-dir>    (or "-C <project-dir>", "--dir <project-dir>")`)
}

// cmdLogin runs browser-assisted employee device login (POST /api/cli/auth/start -> browser approval -> GET /api/cli/auth/poll).
// If --token is explicitly provided, it seamlessly delegates to one-time token enrollment.
func cmdLogin(paths config.Paths, args []string) error {
	return runLogin(context.Background(), paths, args, nil, nil)
}

func runLogin(parent context.Context, paths config.Paths, args []string, running *daemon.RunningAddrs, approval func(string)) error {
	if parent == nil {
		parent = context.Background()
	}
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	token := fs.String("token", "", "One-time registration code instead of browser approval")
	bootstrap := fs.String("bootstrap", "", "Path to relay-bootstrap.json")
	serverURL := fs.String("server", "", "Central server URL (e.g. https://relay.hanhegufei.online)")
	caFingerprint := fs.String("ca-fingerprint", "", "Expected SHA-256 fingerprint of Central Org Root CA (optional if server uses public TLS CA)")
	insecureTOFU := fs.Bool("insecure-tofu", false, "Allow downloading Org Root CA from self-signed server without pinning --ca-fingerprint")
	reqMTLS := fs.Bool("mtls", true, "Request per-device mTLS client certificate for direct server SNI MITM")
	upstreamProxy := fs.String("upstream-proxy", "", "Corporate upstream proxy URL (http://, https://, socks5://, socks5h://)")
	noBrowser := fs.Bool("no-browser", false, "Do not automatically open the approval URL in a web browser")
	timeout := fs.Duration("timeout", 10*time.Minute, "Maximum time to wait for browser approval")
	if err := fs.Parse(args); err != nil {
		return err
	}

	srv := strings.TrimRight(strings.TrimSpace(*serverURL), "/")
	if err := resolveProfile(paths, *bootstrap, &srv, caFingerprint); err != nil {
		return err
	}
	if srv == "" {
		if existing, err := paths.LoadBinding(); err == nil && strings.TrimSpace(existing.ServerURL) != "" {
			srv = strings.TrimRight(strings.TrimSpace(existing.ServerURL), "/")
		} else {
			srv = strings.TrimRight(strings.TrimSpace(os.Getenv("RELAY_SERVER_URL")), "/")
		}
	}
	if srv == "" {
		return errors.New("--server is required (e.g. --server https://relay.hanhegufei.online)")
	}

	if _, err := config.BootstrapHost(srv); err != nil {
		return err
	}
	if *token != "" {
		return cmdEnroll(paths, []string{"--server", srv, "--ca-fingerprint", *caFingerprint, "--token", *token,
			fmt.Sprintf("--mtls=%t", *reqMTLS), fmt.Sprintf("--insecure-tofu=%t", *insecureTOFU), "--upstream-proxy", *upstreamProxy})
	}
	proxyURL := resolveEffectiveUpstreamProxy(*upstreamProxy, paths)
	if proxyURL != "" {
		if _, err := localnet.ParseProxyURL(proxyURL); err != nil {
			return fmt.Errorf("invalid --upstream-proxy: %w", err)
		}
	}

	client, orgFP, err := bootstrapOrgAndLocalCA(parent, paths, srv, *caFingerprint, *insecureTOFU, proxyURL)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	keyID, err := wire.RandomHex(16)
	if err != nil {
		return err
	}
	if err := paths.SaveSigningKey(keyID, priv); err != nil {
		return fmt.Errorf("save Ed25519 signing key: %w", err)
	}

	hostname, _ := os.Hostname()
	startReq := wire.CLIAuthStartRequest{
		MachineID:       secretstore.MachineID(),
		Hostname:        hostname,
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		ClientVersion:   wire.Version,
		DevicePublicKey: base64.StdEncoding.EncodeToString(pub),
		RequestMTLS:     *reqMTLS,
	}
	rawBody, _ := json.Marshal(startReq)
	httpReq, err := http.NewRequestWithContext(parent, http.MethodPost, srv+"/api/cli/auth/start", bytes.NewReader(rawBody))
	if err != nil {
		return fmt.Errorf("build browser login start request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("start browser login failed: %w", err)
	}
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("browser login start rejected (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	var startResp wire.CLIAuthStartResponse
	if err := json.Unmarshal(respBytes, &startResp); err != nil || strings.TrimSpace(startResp.State) == "" {
		return fmt.Errorf("invalid browser login start response: %w", err)
	}
	if err := parent.Err(); err != nil {
		return fmt.Errorf("browser login cancelled: %w", err)
	}

	// Never open a URL supplied by the server. The already verified
	// organization identity permits only our known legacy-to-public move.
	approvalTarget := config.Binding{ServerURL: srv, OrgCAFingerprint: orgFP}
	approvalTarget.PreferRelayOrigin()
	authURL := approvalTarget.ServerURL + "/portal/authorize#state=" + url.QueryEscape(startResp.State)
	userCode := strings.TrimSpace(startResp.UserCode)
	if userCode == "" {
		userCode = wire.CLIAuthUserCodeFromState(startResp.State)
	}
	if approval != nil {
		approval(authURL)
	} else {
		fmt.Printf("Open the following URL in your browser and approve this device:\n  %s\n", authURL)
		if userCode != "" {
			fmt.Printf("Or enter this device approval code in your already-logged-in Portal (My Devices):\n  %s\n", userCode)
		}
		if !*noBrowser {
			if berr := openSystemBrowser(authURL); berr != nil {
				fmt.Fprintf(os.Stderr, "note: could not auto-open browser (%v); please copy the URL above manually.\n", berr)
			}
		}
		fmt.Printf("Waiting for browser approval (expires %s)...\n", startResp.ExpiresAt)
	}

	pollInterval := time.Duration(startResp.PollIntervalSec) * time.Second
	if pollInterval < 500*time.Millisecond {
		pollInterval = 2 * time.Second
	}
	if pollInterval > 10*time.Second {
		pollInterval = 10 * time.Second
	}

	ctx, cancel := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if *timeout > 0 {
		var tCancel context.CancelFunc
		ctx, tCancel = context.WithTimeout(ctx, *timeout)
		defer tCancel()
	}

	pollURL := srv + "/api/cli/auth/poll"
	failures := 0
	for {
		pollResp, retryAfter, perr := pollCLIAuthOnce(ctx, client, pollURL, startResp.State)
		if perr != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("browser login cancelled or timed out: %w", ctx.Err())
			}
			// Retry only a read of this flow. Never replay start, approval
			// or enrollment, and never retry certificate or policy failures.
			if retryAfter == 0 || failures >= 6 {
				return perr
			}
			delay := max(retryAfter, min(12*time.Second, pollInterval<<failures))
			failures++
			select {
			case <-ctx.Done():
				return fmt.Errorf("browser login cancelled or timed out: %w", ctx.Err())
			case <-time.After(delay):
				continue
			}
		}
		failures = 0
		if pollResp.State != startResp.State {
			return errors.New("browser login response does not match the current request")
		}
		switch pollResp.Status {
		case "pending":
			// keep polling
		case "approved":
			if pollResp.Enrollment == nil {
				return errors.New("server approved login but returned empty enrollment payload")
			}
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("browser login cancelled before saving enrollment: %w", err)
			}
			return saveEnrollment(paths, srv, orgFP, proxyURL, keyID, pub, *pollResp.Enrollment, running)
		case "denied":
			return errors.New("browser login request was denied in portal")
		case "expired":
			return errors.New("browser login request expired; run `relay-client login` again")
		case "consumed":
			return errors.New("browser login response was already consumed")
		default:
			return fmt.Errorf("unexpected browser login status %q", pollResp.Status)
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("browser login cancelled or timed out: %w", ctx.Err())
		case <-time.After(pollInterval):
		}
	}
}

func pollCLIAuthOnce(ctx context.Context, client *http.Client, pollURL, state string) (*wire.CLIAuthPollResponse, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pollURL, nil)
	if err != nil {
		return nil, 0, errors.New("invalid browser login poll URL")
	}
	req.Header.Set(wire.HeaderCLIFlow, state)
	resp, err := client.Do(req)
	if err != nil {
		// Transport failures must not include credentials in command output.
		var cert *tls.CertificateVerificationError
		if errors.As(err, &cert) {
			return nil, 0, errors.New("browser login TLS certificate verification failed")
		}
		return nil, time.Second, errors.New("browser login poll temporarily unavailable")
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var retry time.Duration
		switch resp.StatusCode {
		case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusInternalServerError,
			http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			retry = time.Second
			h := resp.Header.Get("Retry-After")
			if sec, e := strconv.ParseUint(h, 10, 32); e == nil {
				retry = max(retry, time.Duration(sec)*time.Second)
			} else if at, e := http.ParseTime(h); e == nil {
				retry = max(retry, time.Until(at))
			}
		}
		return nil, retry, fmt.Errorf("browser login poll rejected (HTTP %d)", resp.StatusCode)
	}
	if readErr != nil {
		return nil, time.Second, errors.New("browser login poll interrupted")
	}
	var out wire.CLIAuthPollResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, 0, errors.New("invalid browser login poll response")
	}
	return &out, 0, nil
}

func cmdEnroll(paths config.Paths, args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	bootstrap := fs.String("bootstrap", "", "Path to relay-bootstrap.json")
	serverURL := fs.String("server", "", "Central server URL (e.g. https://relay.corp.local:8443)")
	token := fs.String("token", "", "One-time enrollment token issued by administrator")
	caFingerprint := fs.String("ca-fingerprint", "", "Expected SHA-256 fingerprint of Central Org Root CA (recommended)")
	insecureTOFU := fs.Bool("insecure-tofu", false, "Allow downloading Org Root CA without pinning --ca-fingerprint")
	reqMTLS := fs.Bool("mtls", true, "Request per-device mTLS client certificate for direct server SNI MITM")
	upstreamProxy := fs.String("upstream-proxy", "", "Corporate upstream proxy URL (http://, https://, socks5://, socks5h://)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	srv := strings.TrimRight(strings.TrimSpace(*serverURL), "/")
	if err := resolveProfile(paths, *bootstrap, &srv, caFingerprint); err != nil {
		return err
	}
	if srv == "" || strings.TrimSpace(*token) == "" {
		return errors.New("--server and --token are required")
	}
	proxyURL := resolveEffectiveUpstreamProxy(*upstreamProxy, paths)
	if proxyURL != "" {
		if _, err := localnet.ParseProxyURL(proxyURL); err != nil {
			return fmt.Errorf("invalid --upstream-proxy: %w", err)
		}
	}

	pinnedClient, orgFP, err := bootstrapOrgAndLocalCA(context.Background(), paths, srv, *caFingerprint, *insecureTOFU, proxyURL)
	if err != nil {
		return err
	}
	defer pinnedClient.CloseIdleConnections()

	// Generate Ed25519 signing keypair and persist via platform secretstore (DPAPI on Windows).
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	keyID, err := wire.RandomHex(16)
	if err != nil {
		return err
	}
	if err := paths.SaveSigningKey(keyID, priv); err != nil {
		return fmt.Errorf("save Ed25519 signing key: %w", err)
	}

	// Enroll over TLS verified strictly against the pinned Org Root CA (+ system roots).
	hostname, _ := os.Hostname()
	enrollPayload := wire.EnrollRequest{
		EnrollmentToken: strings.TrimSpace(*token),
		MachineID:       secretstore.MachineID(),
		Hostname:        hostname,
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		ClientVersion:   wire.Version,
		DevicePublicKey: base64.StdEncoding.EncodeToString(pub),
		RequestMTLS:     *reqMTLS,
	}
	bodyBytes, _ := json.Marshal(enrollPayload)
	resp, err := pinnedClient.Post(srv+"/api/cli/enroll", "application/json", bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("enroll request failed: %w", err)
	}
	defer resp.Body.Close()
	respRaw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("enrollment rejected (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respRaw)))
	}

	var er wire.EnrollResponse
	if err := json.Unmarshal(respRaw, &er); err != nil {
		return fmt.Errorf("parse enroll response: %w", err)
	}

	return finalizeDeviceEnrollment(paths, srv, orgFP, proxyURL, keyID, pub, er)
}

func bootstrapOrgAndLocalCA(parent context.Context, paths config.Paths, srv, caFingerprint string, insecureTOFU bool, upstreamProxy string) (*http.Client, string, error) {
	ctx, cancel := context.WithTimeout(parent, 25*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv+"/api/ca/root.crt", nil)
	if err != nil {
		return nil, "", err
	}
	sysClient, err := newPinnedServerClientWithProxy(nil, upstreamProxy)
	if err != nil {
		return nil, "", err
	}
	defer sysClient.CloseIdleConnections()
	if upstreamProxy == "" {
		// A new setup attempt should not inherit a previous network's route.
		localnet.ResetGatewayPreference()
	}
	allowPin := strings.TrimSpace(caFingerprint) != "" || insecureTOFU
	caPEM, err := downloadOrgCA(sysClient, req, allowPin)
	// On networks where IPv4 accepts TCP but resets HTTPS, try the other
	// family only for this public GET. Never replay login or enrollment.
	recoveredIPv6 := false
	if localnet.IsConnectionClose(err) && ctx.Err() == nil && upstreamProxy == "" && net.ParseIP(req.URL.Hostname()) == nil {
		alt := sysClient.Transport.(*http.Transport).Clone()
		alt.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp6", addr)
		}
		sysClient.CloseIdleConnections()
		sysClient.Transport = alt
		body, retryErr := downloadOrgCA(sysClient, req, allowPin)
		var op *net.OpError
		if !errors.As(retryErr, &op) || op.Op != "dial" {
			caPEM, err = body, retryErr
			recoveredIPv6 = retryErr == nil
		}
	}
	if err != nil {
		return nil, "", err
	}
	orgCert, err := catrust.VerifyCertFingerprint(caPEM, caFingerprint)
	if err != nil {
		return nil, "", err
	}
	// Trust exactly the certificate whose fingerprint was checked.
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: orgCert.Raw})
	orgFP := pki.CertFingerprintSHA256(orgCert)

	if err := os.MkdirAll(paths.CADir(), 0o700); err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(paths.OrgCACertPath(), caPEM, 0o644); err != nil {
		return nil, "", err
	}

	localCA, err := pki.LoadOrGenerateCA(paths.CADir(), "ChatGPT Relay Local Device CA", "ChatGPT Relay Local")
	if err != nil {
		return nil, "", err
	}
	if _, err := catrust.WriteCABundles(paths.CADir(), localCA.CertPEM, caPEM); err != nil {
		return nil, "", err
	}
	client, err := newPinnedServerClientWithProxy(caPEM, upstreamProxy)
	if err != nil {
		return nil, "", err
	}
	if recoveredIPv6 {
		port := req.URL.Port()
		if port == "" {
			port = "443"
		}
		localnet.RememberIPv6Gateway(net.JoinHostPort(req.URL.Hostname(), port))
	}
	return client, orgFP, nil
}

func downloadOrgCA(client *http.Client, req *http.Request, allowPin bool) ([]byte, error) {
	resp, err := localnet.DoPublicGET(client, req)
	var verification *tls.CertificateVerificationError
	if errors.As(err, &verification) {
		if !allowPin {
			return nil, fmt.Errorf("server TLS certificate is not trusted by OS roots; provide --ca-fingerprint <sha256>: %w", err)
		}
		// Only self-hosted TLS bootstrap may rely on the supplied pin (or
		// explicit legacy TOFU). A reset or HTTP error never relaxes TLS.
		tr := client.Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.InsecureSkipVerify = true
		defer tr.CloseIdleConnections()
		pinned := *client
		pinned.Transport = tr
		resp, err = localnet.DoPublicGET(&pinned, req)
	}
	if err != nil {
		return nil, fmt.Errorf("download Org Root CA: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download Org Root CA failed (HTTP %d)", resp.StatusCode)
	}
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("download Org Root CA: %w", err)
	}
	if len(body) > limit {
		return nil, errors.New("download Org Root CA: response too large")
	}
	return body, nil
}

func finalizeDeviceEnrollment(paths config.Paths, srv, orgFP, upstreamProxy, keyID string, pub ed25519.PublicKey, er wire.EnrollResponse) error {
	return saveEnrollment(paths, srv, orgFP, upstreamProxy, keyID, pub, er, nil)
}

func saveEnrollment(paths config.Paths, srv, orgFP, upstreamProxy, keyID string, pub ed25519.PublicKey, er wire.EnrollResponse, running *daemon.RunningAddrs) error {
	hasMTLS := false
	if er.ClientCertPEM != "" && er.ClientKeyPEM != "" {
		if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(paths.ClientCertPath(), []byte(er.ClientCertPEM), 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(paths.ClientKeyPath(), []byte(er.ClientKeyPEM), 0o600); err != nil {
			return err
		}
		hasMTLS = true
	}

	b := &config.Binding{
		Subscription:             er.Subscription,
		Permissions:              er.Permissions,
		DeviceID:                 er.DeviceID,
		EmployeeID:               er.EmployeeID,
		EmployeeEmail:            er.EmployeeEmail,
		EmployeeName:             er.EmployeeName,
		SK:                       er.SK,
		SigningKeyID:             keyID,
		DevicePublicKey:          base64.StdEncoding.EncodeToString(pub),
		DummyAccountID:           er.DummyAccountID,
		DummyUserID:              er.DummyUserID,
		DummyJWTSecret:           er.DummyJWTSecret,
		PlanType:                 er.PlanType,
		DefaultModel:             er.DefaultModel,
		AvailableModels:          er.AvailableModels,
		ModelsUpdatedAt:          er.ModelsUpdatedAt,
		AntigravityBindingActive: er.AntigravityBindingActive,
		AntigravityAccountActive: er.AntigravityAccountActive,
		AntigravityPlanType:      er.AntigravityPlanType,
		ClaudeBindingActive:      er.ClaudeBindingActive,
		ClaudeAccountActive:      er.ClaudeAccountActive,
		ClaudePlanType:           er.ClaudePlanType,
		ClaudeSubscription:       er.ClaudeSubscription,
		ClaudeAccountEpoch:       strings.TrimSpace(er.ClaudeAccountEpoch),
		ClaudeEgressTimezone:     strings.TrimSpace(er.ClaudeEgressTimezone),
		ServerURL:                srv,
		ServerDomain:             er.ServerDomain,
		OrgCAFingerprint:         orgFP,
		HasMTLS:                  hasMTLS,
		UpstreamProxy:            upstreamProxy,
	}
	b.PreferRelayOrigin()
	if running != nil {
		b.DaemonAPIAddr = running.APIAddr
		b.DaemonProxyAddr = running.ProxyAddr
		b.ClaudeProxyAddr = running.ClaudeProxyAddr
		b.ClaudeDesktopProxyAddr = running.ClaudeDesktopProxyAddr
		b.LocalHTTPSAddr = running.LocalHTTPSAddr
		b.TransparentAddr = running.TransparentAddr
		return paths.SaveBinding(b)
	}
	if err := paths.SaveBinding(b); err != nil {
		return err
	}

	if daemonHealthy(b.DaemonAPIAddr) {
		if err := reloadRunningDaemon(paths, b.DaemonAPIAddr); err != nil {
			fmt.Fprintf(os.Stderr, "warning: local daemon reload failed (%v); restart daemon with `relay-client stop`\n", err)
		} else {
			fmt.Printf("Reloaded running local daemon with new enrollment.\n")
		}
	}

	fmt.Printf("Enrolled successfully!\n")
	fmt.Printf("  Device ID       : %s\n", b.DeviceID)
	fmt.Printf("  Employee        : %s (%s)\n", b.EmployeeName, b.EmployeeEmail)
	fmt.Printf("  Central Server  : %s (%s)\n", b.ServerURL, b.ServerDomain)
	fmt.Printf("  Org CA SHA-256  : %s\n", orgFP)
	fmt.Printf("  Dummy Account   : %s\n", b.DummyAccountID)
	fmt.Printf("  mTLS Cert Saved : %v\n", hasMTLS)
	if upstreamProxy != "" {
		fmt.Println("  Upstream Proxy  : configured")
	}
	fmt.Printf("\nRun `relay-client ui` to open the local control center.\n")
	return nil
}

func cmdDoctor(paths config.Paths, args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fix := fs.Bool("fix", false, "Automatically apply safe fixes for failing/warning checks")
	asJSON := fs.Bool("json", false, "Output structured JSON report")
	upstreamProxy := fs.String("upstream-proxy", "", "Corporate upstream proxy URL override")
	netHelperAddr := fs.String("net-helper", config.DefaultNetHelperAddr, "relay-net-helper HTTP fallback address")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	report, err := doctor.Run(ctx, doctor.Options{
		Paths:         paths,
		NetHelperAddr: *netHelperAddr,
		UpstreamProxy: resolveEffectiveUpstreamProxy(*upstreamProxy, paths),
		Fix:           *fix,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		fmt.Print(doctor.FormatReport(report))
	}
	if !report.OK {
		return fmt.Errorf("doctor found %d failing check(s)", report.Summary.Fail)
	}
	return nil
}

func cmdUpdate(paths config.Paths, args []string) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	checkOnly := fs.Bool("check", false, "Check whether a newer release is available without modifying binaries")
	serverURL := fs.String("server", "", "Central server URL override")
	upstreamProxy := fs.String("upstream-proxy", "", "Corporate upstream proxy URL override")
	assetName := fs.String("asset", "", "Optional explicit release asset filename from checksums.txt")
	targetBin := fs.String("target", "", "Optional explicit binary path to replace (defaults to current executable)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	srv := strings.TrimRight(strings.TrimSpace(*serverURL), "/")
	if srv == "" {
		if b, err := paths.LoadBinding(); err == nil && strings.TrimSpace(b.ServerURL) != "" {
			srv = strings.TrimRight(strings.TrimSpace(b.ServerURL), "/")
		} else {
			srv = strings.TrimRight(strings.TrimSpace(os.Getenv("RELAY_SERVER_URL")), "/")
		}
	}
	if srv == "" {
		return errors.New("central server URL unknown; enroll/login first or pass --server https://<domain>")
	}

	orgPEM, _ := os.ReadFile(paths.OrgCACertPath())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	res, err := config.CheckAndUpdate(ctx, config.UpdateOptions{
		ServerURL:      srv,
		CurrentVersion: wire.Version,
		AssetName:      strings.TrimSpace(*assetName),
		TargetBinary:   strings.TrimSpace(*targetBin),
		OrgCAPEM:       orgPEM,
		UpstreamProxy:  resolveEffectiveUpstreamProxy(*upstreamProxy, paths),
		CheckOnly:      *checkOnly,
	})
	if err != nil {
		return err
	}

	if !res.UpdateAvailable {
		fmt.Printf("Already up to date (current=%s, latest=%s).\n", res.CurrentVersion, res.LatestVersion)
		return nil
	}
	if *checkOnly {
		fmt.Printf("Update available: %s -> %s (asset=%s, sha256=%s)\n", res.CurrentVersion, res.LatestVersion, res.AssetName, res.SHA256)
		fmt.Println("Run `relay-client update` to download, verify SHA-256, and install.")
		return nil
	}
	fmt.Printf("Updated successfully: %s -> %s\n", res.CurrentVersion, res.LatestVersion)
	fmt.Printf("  Asset   : %s\n", res.AssetName)
	fmt.Printf("  SHA-256 : %s\n", res.SHA256)
	fmt.Printf("  Target  : %s\n", res.TargetBinary)
	if len(res.UpdatedBinaries) > 0 {
		fmt.Printf("  Synced  : %s\n", strings.Join(res.UpdatedBinaries, ", "))
	}
	if len(res.SkippedBinaries) > 0 {
		fmt.Printf("  Skipped : %s (may require administrator restart)\n", strings.Join(res.SkippedBinaries, ", "))
	}
	if res.BackupPath != "" {
		fmt.Printf("  Backup  : %s\n", res.BackupPath)
	}
	if serr := cliinstall.SyncIfInstalled(paths, res.TargetBinary); serr != nil {
		fmt.Fprintf(os.Stderr, "warning syncing global rcodex command: %v\n", serr)
	}
	if res.RestartRequired {
		fmt.Println("Restart running relay-client / relay-tray processes to use the new version.")
	}
	return nil
}

func cmdCert(paths config.Paths, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: relay-client cert install|uninstall|status [--machine]")
	}
	action := args[0]
	fs := flag.NewFlagSet("cert", flag.ContinueOnError)
	machine := fs.Bool("machine", false, "Install into LocalMachine/System Root store (requires admin/root or running nethelper service)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	localCA, err := pki.LoadOrGenerateCA(paths.CADir(), "ChatGPT Relay Local Device CA", "ChatGPT Relay Local")
	if err != nil {
		return err
	}
	certsToManage := []struct {
		label string
		path  string
		pem   []byte
	}{
		{"Local Device CA", paths.LocalCACertPath(), localCA.CertPEM},
	}
	if orgPEM, err := os.ReadFile(paths.OrgCACertPath()); err == nil && len(orgPEM) > 0 {
		certsToManage = append(certsToManage, struct {
			label string
			path  string
			pem   []byte
		}{"Organization Root CA", paths.OrgCACertPath(), orgPEM})
	}

	switch action {
	case "install":
		var pems [][]byte
		for _, c := range certsToManage {
			pems = append(pems, c.pem)
			if err := catrust.InstallCert(c.path, *machine); err != nil {
				// Fallback: delegate LocalMachine\Root install to running LocalSystem relay-net-helper service.
				if *machine && runtime.GOOS == "windows" {
					hc := nethelper.NewControlClient("", config.DefaultNetHelperAddr, paths.NetHelperTokenPath())
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					ipcErr := hc.InstallMachineCA(ctx, c.pem)
					cancel()
					if ipcErr == nil {
						fmt.Printf("Installed %s via relay-net-helper service (%s)\n", c.label, c.path)
						continue
					}
				}
				return fmt.Errorf("install %s: %w", c.label, err)
			}
			fmt.Printf("Installed %s (%s)\n", c.label, c.path)
		}
		bundles, err := catrust.WriteCABundles(paths.CADir(), pems...)
		if err != nil {
			return err
		}
		fmt.Printf("Generated CA bundles:\n  NODE_EXTRA_CA_CERTS = %s\n  SSL_CERT_FILE       = %s\n", bundles.ExtraCAPath, bundles.MergedBundlePath)
		return nil

	case "uninstall":
		for _, c := range certsToManage {
			if err := catrust.UninstallCert(c.path, *machine); err != nil {
				fmt.Fprintf(os.Stderr, "warning removing %s: %v\n", c.label, err)
			} else {
				fmt.Printf("Removed %s\n", c.label)
			}
		}
		return nil

	case "status":
		machineExplicit := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "machine" {
				machineExplicit = true
			}
		})
		for _, c := range certsToManage {
			var status string
			if machineExplicit {
				ok, err := catrust.IsInstalled(c.path, *machine)
				status = "NOT INSTALLED"
				if err != nil {
					status = "ERROR: " + err.Error()
				} else if ok {
					if *machine {
						status = "TRUSTED (machine)"
					} else {
						status = "TRUSTED (user)"
					}
				}
			} else {
				status = formatCertTrustStatus(catrust.CheckTrustStatus(c.path))
			}
			fmt.Printf("%-22s : %s (%s)\n", c.label, status, c.path)
		}
		return nil

	default:
		return fmt.Errorf("unknown cert action %q (use install|uninstall|status)", action)
	}
}

func formatCertTrustStatus(st catrust.TrustStatus) string {
	if st.Error != "" {
		return "ERROR: " + st.Error
	}
	switch {
	case st.UserTrusted && st.MachineTrusted:
		return "TRUSTED (user+machine)"
	case st.MachineTrusted:
		return "TRUSTED (machine)"
	case st.UserTrusted:
		return "TRUSTED (user)"
	default:
		return "NOT INSTALLED"
	}
}

func resolveDaemonListenAddrs(
	paths config.Paths,
	explicitFlags map[string]bool,
	apiAddr, proxyAddr, httpsAddr, transpAddr string,
) (string, string, string, string) {
	if paths.Home != "" {
		if b, err := paths.LoadBinding(); err == nil && b != nil {
			if !explicitFlags["api"] && strings.TrimSpace(b.DaemonAPIAddr) != "" {
				apiAddr = strings.TrimSpace(b.DaemonAPIAddr)
			}
			if !explicitFlags["proxy"] && strings.TrimSpace(b.DaemonProxyAddr) != "" {
				proxyAddr = strings.TrimSpace(b.DaemonProxyAddr)
			}
			if !explicitFlags["https"] && strings.TrimSpace(b.LocalHTTPSAddr) != "" {
				httpsAddr = strings.TrimSpace(b.LocalHTTPSAddr)
			}
			if !explicitFlags["transparent"] && strings.TrimSpace(b.TransparentAddr) != "" {
				transpAddr = strings.TrimSpace(b.TransparentAddr)
			}
		}
	}
	return apiAddr, proxyAddr, httpsAddr, transpAddr
}

func cmdDaemon(paths config.Paths, args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	isolated := fs.Bool("isolated", false, "Disable host actions for isolated local regression tests")
	waitRestart := fs.Bool("wait-restart", false, "Retry binding local ports briefly while previous daemon exits during self-update restart")
	apiAddr := fs.String("api", config.DefaultAPIAddr, "Local API/control listen address")
	proxyAddr := fs.String("proxy", config.DefaultProxyAddr, "Local HTTP/CONNECT MITM proxy address")
	claudeProxyAddr := fs.String("claude-proxy", "", "Local Claude-isolated HTTP/CONNECT MITM proxy address (defaults to 127.0.0.1:19823)")
	claudeDesktopProxyAddr := fs.String("claude-desktop-proxy", "", "Local Claude Desktop fail-closed strict HTTP/CONNECT MITM proxy address (defaults to 127.0.0.1:19824)")
	httpsAddr := fs.String("https", config.DefaultLocalHTTPSAddr, "Local HTTPS address for Codex CLI")
	transpAddr := fs.String("transparent", config.DefaultTransparentAddr, "Local transparent SNI TLS listener")
	upstreamProxy := fs.String("upstream-proxy", "", "Corporate upstream proxy URL (http://, https://, socks5://, socks5h://)")
	allowOpenAIAPI := fs.Bool("allow-openai-api", false, "Allow MITM forwarding to api.openai.com")
	denyUnmanaged := fs.Bool("deny-unmanaged", false, "Block unlisted destinations on the daemon proxy instead of connecting directly")
	claudeStrictEgress := fs.Bool("claude-strict-egress", false, "Enforce Claude-isolated egress deny policy on the main --proxy listener as well")
	if err := fs.Parse(args); err != nil {
		return err
	}
	explicitFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		explicitFlags[f.Name] = true
	})
	resolvedAPI, resolvedProxy, resolvedHTTPS, resolvedTransp := resolveDaemonListenAddrs(
		paths, explicitFlags, *apiAddr, *proxyAddr, *httpsAddr, *transpAddr,
	)
	resolvedClaudeProxy := strings.TrimSpace(*claudeProxyAddr)
	resolvedClaudeDesktopProxy := strings.TrimSpace(*claudeDesktopProxyAddr)
	if (!explicitFlags["claude-proxy"] || !explicitFlags["claude-desktop-proxy"]) && paths.Home != "" {
		if b, err := paths.LoadBinding(); err == nil && b != nil {
			if !explicitFlags["claude-proxy"] && strings.TrimSpace(b.ClaudeProxyAddr) != "" {
				resolvedClaudeProxy = strings.TrimSpace(b.ClaudeProxyAddr)
			}
			if !explicitFlags["claude-desktop-proxy"] && strings.TrimSpace(b.ClaudeDesktopProxyAddr) != "" {
				resolvedClaudeDesktopProxy = strings.TrimSpace(b.ClaudeDesktopProxyAddr)
			}
		}
	}
	if !*isolated {
		if exe, err := os.Executable(); err == nil {
			config.CleanupStaleBackups(exe)
			if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" {
				_ = cliinstall.SyncIfInstalled(paths, config.StripOldBackupSuffix(exe))
			}
		}
	}

	policy := egress.DefaultPolicy()
	policy.AllowOpenAIAPIMITM = *allowOpenAIAPI
	policy.DenyUnmanaged = *denyUnmanaged
	if *claudeStrictEgress {
		policy = egress.ClaudeIsolatedPolicy(policy)
	}
	effProxy := strings.TrimSpace(*upstreamProxy)

	srv, err := daemon.New(daemon.Options{
		Isolated: *isolated,
		StartLogin: func(ctx context.Context, p config.BootstrapProfile, addrs daemon.RunningAddrs, approve func(string)) error {
			return runLogin(ctx, paths, []string{"--server", p.ServerURL, "--ca-fingerprint", p.OrgCAFingerprint, "--upstream-proxy", effProxy, "--no-browser"}, &addrs, approve)
		},
		Paths:                  paths,
		APIAddr:                resolvedAPI,
		ProxyAddr:              resolvedProxy,
		ClaudeProxyAddr:        resolvedClaudeProxy,
		ClaudeDesktopProxyAddr: resolvedClaudeDesktopProxy,
		ClaudeStrictEgress:     *claudeStrictEgress,
		LocalHTTPSAddr:         resolvedHTTPS,
		TransparentAddr:        resolvedTransp,
		UpstreamProxy:          effProxy,
		EgressPolicy:           policy,
	})
	if err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if !*isolated {
		unregisterCtrl := registerWindowsConsoleCloseHandler(func() {
			cancel()
			_ = srv.Close()
		})
		defer unregisterCtrl()
	}

	startErr := srv.Start(ctx)
	if startErr != nil && *waitRestart && isAddrInUseError(startErr) {
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(150 * time.Millisecond):
			}
			startErr = srv.Start(ctx)
			if startErr == nil || !isAddrInUseError(startErr) {
				break
			}
		}
	}
	if startErr != nil {
		return startErr
	}
	addrs := srv.Addrs()
	fmt.Printf("ChatGPT Relay Local Daemon v%s running:\n", wire.Version)
	fmt.Printf("  Control / HTTP API : http://%s\n", addrs.APIAddr)
	fmt.Printf("  CONNECT MITM Proxy : http://%s\n", addrs.ProxyAddr)
	if addrs.ClaudeProxyAddr != "" {
		fmt.Printf("  Claude MITM Proxy  : http://%s\n", addrs.ClaudeProxyAddr)
	}
	if addrs.ClaudeDesktopProxyAddr != "" {
		fmt.Printf("  Claude Desktop Str : http://%s (fail-closed)\n", addrs.ClaudeDesktopProxyAddr)
	}
	fmt.Printf("  Codex Local HTTPS  : https://%s\n", addrs.LocalHTTPSAddr)
	fmt.Printf("  Transparent SNI    : %s (pair with relay-net-helper 443->9443)\n", addrs.TransparentAddr)
	if effProxy != "" {
		fmt.Println("  Upstream Proxy     : configured")
	}

	select {
	case <-ctx.Done():
		_ = srv.Close()
	case <-srv.Done():
	}
	return nil
}

type codexInvocation struct {
	provider      string
	explicitBin   string
	workDir       string
	modelOverride string
	allowRemote   bool
	disableProxy  bool
	pauseOnError  bool
	passthrough   []string
}

var knownCodexSubcommands = map[string]struct{}{
	"agents":           {},
	"exec":             {},
	"e":                {},
	"review":           {},
	"login":            {},
	"logout":           {},
	"mcp":              {},
	"plugin":           {},
	"app-server":       {},
	"remote-control":   {},
	"app":              {},
	"completion":       {},
	"update":           {},
	"doctor":           {},
	"sandbox":          {},
	"debug":            {},
	"resume":           {},
	"queue":            {},
	"archive":          {},
	"delete":           {},
	"migrate-rollouts": {},
	"migrate-nfs-db":   {},
	"unarchive":        {},
	"fork":             {},
	"exec-server":      {},
	"features":         {},
	"help":             {},
}

func looksLikeDirPath(arg string) bool {
	if arg == "" || strings.HasPrefix(arg, "-") {
		return false
	}
	if arg == "." || arg == ".." || arg == "~" {
		return true
	}
	if strings.HasPrefix(arg, "./") || strings.HasPrefix(arg, "../") ||
		strings.HasPrefix(arg, `.\`) || strings.HasPrefix(arg, `..\`) ||
		strings.HasPrefix(arg, "~/") || strings.HasPrefix(arg, `~\`) ||
		filepath.IsAbs(arg) {
		return true
	}
	return strings.ContainsAny(arg, `/\`)
}

var knownCodexValueFlags = map[string]struct{}{
	"-c":                      {},
	"--config":                {},
	"--enable":                {},
	"--disable":               {},
	"--remote":                {},
	"--remote-auth-token-env": {},
	"--env":                   {},
	"-i":                      {},
	"--image":                 {},
	"-m":                      {},
	"--model":                 {},
	"--local-provider":        {},
	"-p":                      {},
	"--profile":               {},
	"-s":                      {},
	"--sandbox":               {},
	"--add-dir":               {},
	"-a":                      {},
	"--ask-for-approval":      {},
}

var knownCodexBoolFlags = map[string]struct{}{
	"--strict-config":  {},
	"--cloud":          {},
	"--oss":            {},
	"--approve-for-me": {},
	"--full-auto":      {},
	"--dangerously-bypass-approvals-and-sandbox": {},
	"--dangerously-bypass-hook-trust":            {},
	"--worktree":                                 {},
	"--search":                                   {},
	"--no-alt-screen":                            {},
	"--no-daemon":                                {},
	"-V":                                         {},
	"--version":                                  {},
	"-h":                                         {},
	"--help":                                     {},
}

func hasPauseOnErrorFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "--pause-on-error" {
			return true
		}
	}
	return false
}

func isKnownCodexEqFlag(arg string) bool {
	eq := strings.IndexByte(arg, '=')
	if eq <= 0 {
		return false
	}
	name := arg[:eq]
	if _, ok := knownCodexValueFlags[name]; ok {
		return true
	}
	_, ok := knownCodexBoolFlags[name]
	return ok
}

func parseCodexCLIArgs(args []string, saved config.SubAppConfig) (codexInvocation, error) {
	inv := codexInvocation{
		provider: launcher.ProviderOpenAI,
	}
	var (
		providerSet     bool
		explicitBinSet  bool
		allowRemoteSet  bool
		disableProxySet bool
		noSavedPrefs    bool
		explicitWorkDir bool
	)

	// Parse relay-client / directory flags before the first subcommand or positional argument,
	// allowing them to be interleaved with standard top-level Codex options (e.g. `rcodex -m o3 --dir D:\proj`).
	// Everything after `--` or after a subcommand (e.g. `exec -C ...`) is forwarded verbatim.
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			inv.passthrough = append(inv.passthrough, args[i+1:]...)
			i = len(args)
			break
		}
		if a == "--provider" {
			if i+1 >= len(args) {
				return codexInvocation{}, errors.New("--provider requires a value (openai or custom)")
			}
			inv.provider = args[i+1]
			providerSet = true
			i += 2
			continue
		}
		if strings.HasPrefix(a, "--provider=") {
			inv.provider = strings.TrimPrefix(a, "--provider=")
			providerSet = true
			i++
			continue
		}
		if a == "--codex-bin" {
			if i+1 >= len(args) {
				return codexInvocation{}, errors.New("--codex-bin requires a binary path")
			}
			inv.explicitBin = args[i+1]
			explicitBinSet = true
			i += 2
			continue
		}
		if strings.HasPrefix(a, "--codex-bin=") {
			inv.explicitBin = strings.TrimPrefix(a, "--codex-bin=")
			explicitBinSet = true
			i++
			continue
		}
		if a == "--dir" || a == "--cwd" || a == "-C" || a == "--cd" {
			if i+1 >= len(args) {
				return codexInvocation{}, fmt.Errorf("%s requires a directory path", a)
			}
			inv.workDir = args[i+1]
			explicitWorkDir = true
			i += 2
			continue
		}
		if strings.HasPrefix(a, "--dir=") {
			inv.workDir = strings.TrimPrefix(a, "--dir=")
			explicitWorkDir = true
			i++
			continue
		}
		if strings.HasPrefix(a, "--cwd=") {
			inv.workDir = strings.TrimPrefix(a, "--cwd=")
			explicitWorkDir = true
			i++
			continue
		}
		if strings.HasPrefix(a, "--cd=") {
			inv.workDir = strings.TrimPrefix(a, "--cd=")
			explicitWorkDir = true
			i++
			continue
		}
		if strings.HasPrefix(a, "-C=") {
			inv.workDir = strings.TrimPrefix(a, "-C=")
			explicitWorkDir = true
			i++
			continue
		}
		if a == "--allow-remote" {
			inv.allowRemote = true
			allowRemoteSet = true
			i++
			continue
		}
		if a == "--no-allow-remote" {
			inv.allowRemote = false
			allowRemoteSet = true
			i++
			continue
		}
		if a == "--no-proxy" {
			inv.disableProxy = true
			disableProxySet = true
			i++
			continue
		}
		if a == "--proxy" {
			inv.disableProxy = false
			disableProxySet = true
			i++
			continue
		}
		if a == "--no-saved-prefs" {
			noSavedPrefs = true
			i++
			continue
		}
		if a == "--pause-on-error" {
			inv.pauseOnError = true
			i++
			continue
		}
		if _, ok := knownCodexValueFlags[a]; ok {
			inv.passthrough = append(inv.passthrough, a)
			if i+1 < len(args) {
				inv.passthrough = append(inv.passthrough, args[i+1])
				i += 2
			} else {
				i++
			}
			continue
		}
		if _, ok := knownCodexBoolFlags[a]; ok || isKnownCodexEqFlag(a) {
			inv.passthrough = append(inv.passthrough, a)
			i++
			continue
		}
		break
	}

	if providerSet {
		inv.provider = strings.ToLower(strings.TrimSpace(inv.provider))
		if inv.provider != launcher.ProviderOpenAI && inv.provider != launcher.ProviderCustom {
			return codexInvocation{}, fmt.Errorf("invalid --provider %q (expected openai or custom)", inv.provider)
		}
	}

	// Positional directory shorthand (gcodex-like ergonomics):
	// `rcodex .`, `rcodex ./app`, `rcodex D:\work\project`, `rcodex ~/repo "fix tests"`.
	if !explicitWorkDir && i < len(args) {
		cand := args[i]
		if _, isSub := knownCodexSubcommands[strings.ToLower(cand)]; !isSub && looksLikeDirPath(cand) {
			if resolved, err := launcher.ResolveCodexWorkDir(cand); err == nil && resolved != "" {
				inv.workDir = resolved
				i++
			}
		}
	}

	if i < len(args) {
		inv.passthrough = append(inv.passthrough, args[i:]...)
	}

	if explicitWorkDir {
		resolved, err := launcher.ResolveCodexWorkDir(inv.workDir)
		if err != nil {
			return codexInvocation{}, err
		}
		inv.workDir = resolved
	}

	if !noSavedPrefs {
		if !providerSet && (saved.Provider == launcher.ProviderOpenAI || saved.Provider == launcher.ProviderCustom) {
			inv.provider = saved.Provider
		}
		if !explicitBinSet && strings.TrimSpace(saved.CLIPath) != "" {
			inv.explicitBin = strings.TrimSpace(saved.CLIPath)
		}
		if !disableProxySet {
			inv.disableProxy = !saved.UseCLIProxy()
		}
		if !allowRemoteSet {
			inv.allowRemote = saved.AllowRemote
		}
		if strings.TrimSpace(saved.Model) != "" {
			inv.modelOverride = strings.TrimSpace(saved.Model)
		}
	}
	return inv, nil
}

func isInteractiveTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

func cmdCodex(paths config.Paths, args []string) error {
	pauseRequested := hasPauseOnErrorFlag(args)
	var saved config.SubAppConfig
	if loaded, err := (config.SubAppStore{Paths: paths}).Load(); err == nil {
		saved = loaded
	}
	inv, err := parseCodexCLIArgs(args, saved)
	if err == nil {
		pauseRequested = pauseRequested || inv.pauseOnError
		err = launchCodexFlow(paths, inv)
	}
	if err != nil && pauseRequested && isInteractiveTerminal(os.Stdin) {
		fmt.Fprintf(os.Stderr, "\nCodex CLI 启动失败: %v\n按回车键关闭窗口...", err)
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
	return err
}

func launchCodexFlow(paths config.Paths, inv codexInvocation) error {
	b, err := paths.LoadBinding()
	if err != nil {
		return fmt.Errorf("device not enrolled (run `relay-client login` first): %w", err)
	}

	// Best-effort refresh & active-binding check against central server.
	if err := refreshAndValidateBootstrap(paths, b); err != nil {
		return err
	}
	if b.GPTSelection != nil && b.GPTSelection.Required {
		return errors.New("请先在本地控制台选择本机 GPT 订阅")
	}
	if err := ensureDaemonRunning(paths, b); err != nil {
		return err
	}
	bundles, err := ensureCABundles(paths)
	if err != nil {
		return err
	}

	// PrepareCodexCLILaunch shares ~/.codex (preserving config.toml, [mcp_servers.*], XAA, skills/),
	// atomically backs up & writes auth.json, sets useProxy=true by default (CLI /dot WS & codex cloud),
	// and injects CODEX_CA_CERTIFICATE.
	launch, err := launcher.PrepareCodexCLILaunch(launcher.CodexLaunchOptions{
		ProviderMode:    inv.provider,
		ExplicitBin:     inv.explicitBin,
		Paths:           paths,
		Binding:         b,
		Bundles:         bundles,
		WorkDir:         inv.workDir,
		ModelOverride:   inv.modelOverride,
		DisableProxy:    inv.disableProxy,
		AllowRemote:     inv.allowRemote,
		PassthroughArgs: inv.passthrough,
	})
	if err != nil {
		return err
	}
	if launch.AuthSession != nil {
		defer func() {
			if _, rerr := launch.AuthSession.Release(); rerr != nil {
				fmt.Fprintf(os.Stderr, "warning releasing ~/.codex/auth.json: %v\n", rerr)
			}
		}()
	}

	launch.Cmd.Stdin = os.Stdin
	launch.Cmd.Stdout = os.Stdout
	launch.Cmd.Stderr = os.Stderr

	// Let the interactive Codex CLI child handle Ctrl+C while we wait to cleanly restore ~/.codex/auth.json.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)

	if err := launch.Cmd.Start(); err != nil {
		return err
	}
	if dir := strings.TrimSpace(launch.WorkDir); dir != "" {
		_, _ = (config.SubAppStore{Paths: paths}).RecordCLIRecentDir(dir)
	}
	return launch.Cmd.Wait()
}

type claudeInvocation struct {
	explicitBin   string
	workDir       string
	modelOverride string
	pauseOnError  bool
	passthrough   []string
}

var knownClaudeSubcommands = map[string]struct{}{
	"config":      {},
	"mcp":         {},
	"doctor":      {},
	"update":      {},
	"install":     {},
	"uninstall":   {},
	"auth":        {},
	"login":       {},
	"logout":      {},
	"setup-token": {},
	"migrate":     {},
	"plugin":      {},
	"agents":      {},
	"help":        {},
}

func parseClaudeCLIArgs(args []string, saved config.SubAppConfig) (claudeInvocation, error) {
	var (
		inv             claudeInvocation
		explicitBinSet  bool
		explicitWorkDir bool
		modelSet        bool
		noSavedPrefs    bool
	)

	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			inv.passthrough = append(inv.passthrough, args[i+1:]...)
			i = len(args)
			break
		}
		if a == "--claude-bin" {
			if i+1 >= len(args) {
				return claudeInvocation{}, errors.New("--claude-bin requires a binary path")
			}
			inv.explicitBin = args[i+1]
			explicitBinSet = true
			i += 2
			continue
		}
		if strings.HasPrefix(a, "--claude-bin=") {
			inv.explicitBin = strings.TrimPrefix(a, "--claude-bin=")
			explicitBinSet = true
			i++
			continue
		}
		if a == "--dir" || a == "--cwd" || a == "-C" || a == "--cd" {
			if i+1 >= len(args) {
				return claudeInvocation{}, fmt.Errorf("%s requires a directory path", a)
			}
			inv.workDir = args[i+1]
			explicitWorkDir = true
			i += 2
			continue
		}
		if strings.HasPrefix(a, "--dir=") {
			inv.workDir = strings.TrimPrefix(a, "--dir=")
			explicitWorkDir = true
			i++
			continue
		}
		if strings.HasPrefix(a, "--cwd=") {
			inv.workDir = strings.TrimPrefix(a, "--cwd=")
			explicitWorkDir = true
			i++
			continue
		}
		if strings.HasPrefix(a, "--cd=") {
			inv.workDir = strings.TrimPrefix(a, "--cd=")
			explicitWorkDir = true
			i++
			continue
		}
		if strings.HasPrefix(a, "-C=") {
			inv.workDir = strings.TrimPrefix(a, "-C=")
			explicitWorkDir = true
			i++
			continue
		}
		if a == "--no-saved-prefs" {
			noSavedPrefs = true
			i++
			continue
		}
		if a == "--pause-on-error" {
			inv.pauseOnError = true
			i++
			continue
		}
		if a == "--model" || a == "-m" {
			modelSet = true
			inv.passthrough = append(inv.passthrough, a)
			if i+1 < len(args) {
				inv.passthrough = append(inv.passthrough, args[i+1])
				i += 2
			} else {
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--model=") || strings.HasPrefix(a, "-m=") {
			modelSet = true
			inv.passthrough = append(inv.passthrough, a)
			i++
			continue
		}
		break
	}

	if !explicitWorkDir && i < len(args) {
		cand := args[i]
		if _, isSub := knownClaudeSubcommands[strings.ToLower(cand)]; !isSub && looksLikeDirPath(cand) {
			if resolved, err := launcher.ResolveCodexWorkDir(cand); err == nil && resolved != "" {
				inv.workDir = resolved
				i++
			}
		}
	}

	if i < len(args) {
		inv.passthrough = append(inv.passthrough, args[i:]...)
	}

	if explicitWorkDir {
		resolved, err := launcher.ResolveCodexWorkDir(inv.workDir)
		if err != nil {
			return claudeInvocation{}, err
		}
		inv.workDir = resolved
	}

	if !noSavedPrefs {
		if !explicitBinSet && strings.TrimSpace(saved.ClaudeCLIPath) != "" {
			inv.explicitBin = strings.TrimSpace(saved.ClaudeCLIPath)
		}
		if !modelSet && strings.TrimSpace(saved.ClaudeModel) != "" {
			inv.modelOverride = strings.TrimSpace(saved.ClaudeModel)
		}
	}
	return inv, nil
}

func cmdClaude(paths config.Paths, args []string) error {
	pauseRequested := hasPauseOnErrorFlag(args)
	var saved config.SubAppConfig
	if loaded, err := (config.SubAppStore{Paths: paths}).Load(); err == nil {
		saved = loaded
	}
	inv, err := parseClaudeCLIArgs(args, saved)
	if err == nil {
		pauseRequested = pauseRequested || inv.pauseOnError
		err = launchClaudeFlow(paths, inv)
	}
	if err != nil && pauseRequested && isInteractiveTerminal(os.Stdin) {
		fmt.Fprintf(os.Stderr, "\nClaude CLI 启动失败: %v\n按回车键关闭窗口...", err)
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
	return err
}

func launchClaudeFlow(paths config.Paths, inv claudeInvocation) error {
	b, err := paths.LoadBinding()
	if err != nil {
		return fmt.Errorf("device not enrolled (run `relay-client login` first): %w", err)
	}
	if err := refreshAndValidateBootstrap(paths, b); err != nil {
		return err
	}
	if err := ensureDaemonRunning(paths, b); err != nil {
		return err
	}
	if b.ClaudeProxyAddr = queryDaemonClaudeProxyAddr(b.DaemonAPIAddr); b.ClaudeProxyAddr == "" {
		return errors.New("未能确认 Claude 专用代理，请检查本地 Relay 的运行状态后重试")
	}
	bundles, err := ensureCABundles(paths)
	if err != nil {
		return err
	}

	launch, err := launcher.PrepareClaudeCLILaunch(launcher.ClaudeCLILaunchOptions{
		ExplicitBin:     inv.explicitBin,
		Paths:           paths,
		Binding:         b,
		Bundles:         bundles,
		WorkDir:         inv.workDir,
		ModelOverride:   inv.modelOverride,
		PassthroughArgs: inv.passthrough,
	})
	if err != nil {
		return err
	}
	launch.Cmd.Stdin = os.Stdin
	launch.Cmd.Stdout = os.Stdout
	launch.Cmd.Stderr = os.Stderr

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)

	return launch.Cmd.Run()
}

func cmdClaudeDesktop(paths config.Paths, args []string) error {
	fs := flag.NewFlagSet("claude-desktop", flag.ContinueOnError)
	appPath := fs.String("app-path", "", "Optional explicit path to Claude Desktop executable")
	if err := fs.Parse(args); err != nil {
		return err
	}
	explicitAppPath := strings.TrimSpace(*appPath)
	if explicitAppPath == "" {
		if subCfg, serr := (config.SubAppStore{Paths: paths}).Load(); serr == nil {
			explicitAppPath = strings.TrimSpace(subCfg.ClaudeDesktopPath)
		}
	}
	b, err := paths.LoadBinding()
	if err != nil {
		return fmt.Errorf("device not enrolled (run `relay-client login` first): %w", err)
	}
	if err := refreshAndValidateBootstrap(paths, b); err != nil {
		return err
	}
	if err := ensureDaemonRunning(paths, b); err != nil {
		return err
	}
	claudeCLIAddr, claudeDesktopAddr := queryDaemonClaudeProxyAddrs(b.DaemonAPIAddr)
	if claudeCLIAddr == "" {
		return errors.New("未能确认 Claude 专用代理，请检查本地 Relay 的运行状态后重试")
	}
	b.ClaudeProxyAddr = claudeCLIAddr
	if claudeDesktopAddr != "" {
		b.ClaudeDesktopProxyAddr = claudeDesktopAddr
	}
	bundles, err := ensureCABundles(paths)
	if err != nil {
		return err
	}
	claudeProxyAddr := strings.TrimSpace(b.ClaudeDesktopProxyAddr)
	if claudeProxyAddr == "" {
		claudeProxyAddr = strings.TrimSpace(b.ClaudeProxyAddr)
	}
	launch, err := launcher.PrepareClaudeDesktopLaunch(launcher.ClaudeDesktopLaunchOptions{
		ExplicitAppPath: explicitAppPath,
		ProxyURL:        "http://" + claudeProxyAddr,
		Bundles:         bundles,
		Paths:           paths,
		Binding:         b,
		ExtraArgs:       fs.Args(),
	})
	if err != nil {
		return err
	}
	fmt.Printf("Launching Claude Desktop (%s) in isolated Relay profile %s via daemon %s...\n", launch.Description, launch.ProfileDir, claudeProxyAddr)
	return launch.Cmd.Start()
}

func cmdFingerprintBrowser(paths config.Paths, args []string) error {
	fs := flag.NewFlagSet("browser", flag.ContinueOnError)
	engine := fs.String("engine", "", "Fingerprint browser engine: auto | chromium | adspower")
	siteURL := fs.String("url", "", "Start URL: https://claude.ai | https://chatgpt.com")
	tz := fs.String("timezone", "", "Optional IANA timezone override (e.g. America/New_York, Asia/Taipei)")
	browserBin := fs.String("browser-bin", "", "Optional explicit Chromium/Chrome/Edge executable path")
	adsAPI := fs.String("adspower-api", "", "Optional loopback AdsPower Local API URL (default http://127.0.0.1:50325)")
	adsProfile := fs.String("adspower-profile", "", "Optional AdsPower profile ID to reuse")
	if err := fs.Parse(args); err != nil {
		return err
	}
	subCfg, _ := (config.SubAppStore{Paths: paths}).Load()
	effEngine := strings.TrimSpace(*engine)
	if effEngine == "" {
		effEngine = subCfg.FingerprintEngine
	}
	effURL := strings.TrimSpace(*siteURL)
	if effURL == "" {
		effURL = subCfg.FingerprintURL
	}
	effTZ := strings.TrimSpace(*tz)
	if effTZ == "" {
		effTZ = subCfg.FingerprintTimezone
	}
	effBin := strings.TrimSpace(*browserBin)
	if effBin == "" {
		effBin = subCfg.BrowserPath
	}
	effAdsAPI := strings.TrimSpace(*adsAPI)
	if effAdsAPI == "" {
		effAdsAPI = subCfg.AdsPowerAPIURL
	}
	effAdsProfile := strings.TrimSpace(*adsProfile)
	if effAdsProfile == "" {
		effAdsProfile = subCfg.AdsPowerProfileID
	}

	b, err := paths.LoadBinding()
	if err != nil {
		return fmt.Errorf("device not enrolled (run `relay-client login` first): %w", err)
	}
	if err := refreshAndValidateBootstrap(paths, b); err != nil {
		return err
	}
	if err := ensureDaemonRunning(paths, b); err != nil {
		return err
	}
	if addr := queryDaemonClaudeProxyAddr(b.DaemonAPIAddr); addr != "" {
		b.ClaudeProxyAddr = addr
	}
	bundles, err := ensureCABundles(paths)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	exe, _ := os.Executable()
	exe = config.StripOldBackupSuffix(exe)
	launch, err := launcher.LaunchFingerprintBrowser(ctx, launcher.FingerprintBrowserLaunchOptions{
		Engine:            effEngine,
		StartURL:          effURL,
		Timezone:          effTZ,
		ExplicitBrowser:   effBin,
		AdsPowerAPIURL:    effAdsAPI,
		AdsPowerProfileID: effAdsProfile,
		Bundles:           bundles,
		Paths:             paths,
		Binding:           b,
		ClientBin:         exe,
	})
	if err != nil {
		return err
	}
	activeProxy := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(launch.ProxyURL), "http://"), "https://")
	if activeProxy == "" {
		activeProxy = b.DaemonProxyAddr
	}
	fmt.Printf("Launched fingerprint browser [engine=%s] (%s) -> %s via daemon %s (profile=%s, tz=%s)\n",
		launch.Engine, launch.Description, launch.StartURL, activeProxy, launch.ProfileDir, launch.Fingerprint.Timezone)
	return nil
}

func cmdFingerprintCDPGuard(args []string) error {
	fs := flag.NewFlagSet("_fp-cdp-guard", flag.ContinueOnError)
	userDataDir := fs.String("user-data-dir", "", "Isolated Chromium user-data directory")
	fpFile := fs.String("fp-file", "", "Path to fingerprint.json")
	startURL := fs.String("start-url", "", "Initial URL to navigate to after shields attach")
	cdpPort := fs.Int("cdp-port", 0, "Optional explicit CDP port")
	openNewTab := fs.Bool("open-new-tab", false, "Create a new shielded tab after attaching to an existing browser")
	if err := fs.Parse(args); err != nil {
		return err
	}
	raw, err := os.ReadFile(strings.TrimSpace(*fpFile))
	if err != nil {
		return err
	}
	var fp launcher.DeviceFingerprint
	if err := json.Unmarshal(raw, &fp); err != nil {
		return err
	}
	return launcher.RunFingerprintCDPGuardWithOptions(context.Background(), strings.TrimSpace(*userDataDir), *cdpPort, fp, strings.TrimSpace(*startURL), *openNewTab)
}

func cmdCLI(paths config.Paths, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: relay-client cli install [--no-path] [--context-menu] | uninstall | status [--json] | context-menu install|uninstall|status")
	}
	exe, _ := os.Executable()
	exe = config.StripOldBackupSuffix(exe)
	switch args[0] {
	case "install":
		fs := flag.NewFlagSet("cli install", flag.ContinueOnError)
		noPath := fs.Bool("no-path", false, "Do not add ~/.chatgpt-relay/bin to user PATH")
		ctxMenu := fs.Bool("context-menu", false, "Also register Windows Explorer folder right-click menu")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("cli install accepts named options only")
		}
		st, err := cliinstall.Install(paths, exe, cliinstall.InstallOptions{
			SkipPath:    *noPath,
			ContextMenu: *ctxMenu,
		})
		if err != nil {
			return err
		}
		fmt.Printf("Installed global CLI command `%s`: %s\n", st.Name, st.BinPath)
		if st.PathConfigured {
			fmt.Printf("User PATH configured (%s). Open a new terminal and run:\n", st.BinDir)
		} else {
			fmt.Printf("Add %s to your PATH (or re-run without --no-path), then run:\n", st.BinDir)
		}
		fmt.Println("  rcodex                  (current directory)")
		fmt.Println("  rcodex <project-dir>    (or `rcodex -C <project-dir>`)")
		if st.ContextMenuInstalled {
			fmt.Println("Windows Explorer folder right-click menu installed: 在此处打开 Codex CLI (Relay)")
		}
		return nil

	case "uninstall":
		if len(args) != 1 {
			return errors.New("usage: relay-client cli uninstall")
		}
		if err := cliinstall.Uninstall(paths); err != nil {
			return err
		}
		fmt.Println("Uninstalled global `rcodex` CLI command and PATH/context-menu entries.")
		return nil

	case "status":
		fs := flag.NewFlagSet("cli status", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("cli status accepts named options only")
		}
		st := cliinstall.Status(paths, exe)
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		fmt.Printf("Command       : %s\n", st.Name)
		fmt.Printf("Installed     : %t\n", st.Installed)
		fmt.Printf("Bin Path      : %s\n", st.BinPath)
		fmt.Printf("PATH Ready    : %t (%s)\n", st.PathConfigured, st.BinDir)
		if st.RelayClientPath != "" {
			fmt.Printf("Relay Client  : %s\n", st.RelayClientPath)
		}
		if st.ContextMenuSupported {
			fmt.Printf("Context Menu  : %t\n", st.ContextMenuInstalled)
		}
		return nil

	case "context-menu":
		if len(args) != 2 {
			return errors.New("usage: relay-client cli context-menu install|uninstall|status")
		}
		switch args[1] {
		case "install":
			st := cliinstall.Status(paths, exe)
			rcodexBin := st.BinPath
			if !st.Installed {
				sib := filepath.Join(filepath.Dir(exe), cliinstall.BinaryFilename())
				rcodexBin = sib
			}
			if err := cliinstall.InstallContextMenu(rcodexBin, exe); err != nil {
				return err
			}
			fmt.Println("Installed Windows Explorer folder right-click menu: 在此处打开 Codex CLI (Relay)")
			return nil
		case "uninstall":
			if err := cliinstall.UninstallContextMenu(); err != nil {
				return err
			}
			fmt.Println("Removed Windows Explorer folder right-click menu.")
			return nil
		case "status":
			ok, err := cliinstall.ContextMenuStatus()
			if err != nil {
				return err
			}
			if ok {
				fmt.Println("installed")
			} else {
				fmt.Println("not-installed")
			}
			return nil
		default:
			return errors.New("usage: relay-client cli context-menu install|uninstall|status")
		}

	default:
		return errors.New("usage: relay-client cli install [--no-path] [--context-menu] | uninstall | status [--json] | context-menu install|uninstall|status")
	}
}

func cmdDesktop(paths config.Paths, args []string) error {
	fs := flag.NewFlagSet("desktop", flag.ContinueOnError)
	target := fs.String("target", "desktop", "Desktop surface: desktop | chatgpt | codex | antigravity | web")
	mode := fs.String("mode", "auto", "Capture mode: auto (direct proxy when alias/exe available, transparent fallback) | proxy | transparent")
	appPath := fs.String("app-path", "", "Optional explicit path to ChatGPT/Codex/Browser executable")
	restart := fs.Bool("restart", false, "Close running unmanaged ChatGPT/Codex Desktop instances before launching")
	unlockWinSkydive := fs.Bool("unlock-windows-skydive", true, "Inject CODEX_ELECTRON_ENABLE_WINDOWS_COMPUTER_USE=1 on Windows Desktop launches")
	netHelperAddr := fs.String("net-helper", config.DefaultNetHelperAddr, "relay-net-helper control address for transparent mode")
	skipHelperCheck := fs.Bool("skip-helper-check", false, "Skip verifying/enabling relay-net-helper in transparent mode")
	if err := fs.Parse(args); err != nil {
		return err
	}
	unlockSkydiveExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "unlock-windows-skydive" {
			unlockSkydiveExplicit = true
		}
	})

	modeNorm := strings.ToLower(strings.TrimSpace(*mode))
	switch modeNorm {
	case "auto", "proxy", "transparent":
	default:
		return fmt.Errorf("unsupported --mode %q (expected auto, proxy, or transparent)", *mode)
	}

	desktopTarget := launcher.DesktopTarget(strings.ToLower(strings.TrimSpace(*target)))
	switch desktopTarget {
	case launcher.TargetDesktop, launcher.TargetChatGPTDesktop, launcher.TargetCodexDesktop, launcher.TargetWebApp, launcher.TargetAntigravity, launcher.TargetClaudeDesktop:
	default:
		return fmt.Errorf("unsupported --target %q (expected desktop, chatgpt, codex, antigravity, claude-desktop, or web)", *target)
	}
	if desktopTarget == launcher.TargetAntigravity {
		var agyArgs []string
		if strings.TrimSpace(*appPath) != "" {
			agyArgs = append(agyArgs, "--app-path", strings.TrimSpace(*appPath))
		}
		return cmdAntigravity(paths, agyArgs)
	}
	if desktopTarget == launcher.TargetClaudeDesktop {
		var claudeArgs []string
		if strings.TrimSpace(*appPath) != "" {
			claudeArgs = append(claudeArgs, "--app-path", strings.TrimSpace(*appPath))
		}
		return cmdClaudeDesktop(paths, claudeArgs)
	}

	explicitAppPath := strings.TrimSpace(*appPath)
	var savedSubCfg *config.SubAppConfig
	if desktopTarget != launcher.TargetWebApp {
		if subCfg, serr := (config.SubAppStore{Paths: paths}).Load(); serr == nil {
			savedSubCfg = &subCfg
			if explicitAppPath == "" {
				explicitAppPath = subCfg.EffectiveDesktopPath()
				if desktopTarget == launcher.TargetCodexDesktop && strings.TrimSpace(subCfg.DesktopPath) == "" && strings.TrimSpace(subCfg.CodexPath) != "" {
					explicitAppPath = strings.TrimSpace(subCfg.CodexPath)
				}
			}
		}
	}
	effectiveUnlockSkydive := resolveDesktopUnlockWindowsSkydive(desktopTarget, savedSubCfg, *unlockWinSkydive, unlockSkydiveExplicit)

	// Prefer direct proxy launch whenever Windows AppExecutionAlias (chatgpt-desktop.exe)
	// or explicit/saved Desktop app path is available so Clash/WinINET/TUN proxies never hijack Desktop.
	transparent := modeNorm == "transparent"
	if modeNorm == "auto" {
		if runtime.GOOS == "windows" && explicitAppPath == "" && desktopTarget != launcher.TargetWebApp && launcher.DiscoverWindowsDesktopAlias() == "" {
			transparent = true
			modeNorm = "transparent"
		} else {
			transparent = false
			modeNorm = "proxy"
		}
	}

	b, err := paths.LoadBinding()
	if err != nil {
		return fmt.Errorf("device not enrolled (run `relay-client login` first): %w", err)
	}

	// Best-effort refresh & active-binding check against central server before starting daemon or app.
	if err := refreshAndValidateBootstrap(paths, b); err != nil {
		return err
	}
	if b.GPTSelection != nil && b.GPTSelection.Required {
		return errors.New("请先在本地控制台选择本机 GPT 订阅")
	}

	if desktopTarget != launcher.TargetWebApp {
		if err := launcher.CheckAndResolveDesktopConflict(*restart); err != nil {
			return err
		}
	}

	if err := ensureDaemonRunning(paths, b); err != nil {
		return err
	}
	bundles, err := ensureCABundles(paths)
	if err != nil {
		return err
	}

	if transparent && !*skipHelperCheck {
		if err := ensureNetHelperEnabled(paths, *netHelperAddr); err != nil {
			return fmt.Errorf("transparent mode requires relay-net-helper: %w\nInstall/start the privileged service as Administrator: `relay-net-helper service install && relay-net-helper service start` (or `relay-net-helper run`)", err)
		}
		fmt.Printf("Verified relay-net-helper transparent capture is ACTIVE (%s).\n", *netHelperAddr)
	}

	activateSkydiveLease := runtime.GOOS == "windows" && desktopTarget != launcher.TargetWebApp && effectiveUnlockSkydive
	if activateSkydiveLease {
		forceSkydiveLease := (unlockSkydiveExplicit && effectiveUnlockSkydive) || (savedSubCfg != nil && savedSubCfg.Mode == "native")
		syncDaemonSkydiveLease(paths, b.DaemonAPIAddr, "activate", forceSkydiveLease)
	}

	launch, err := launcher.PrepareDesktopLaunch(launcher.DesktopLaunchOptions{
		Target:               desktopTarget,
		ExplicitAppPath:      explicitAppPath,
		ProxyURL:             "http://" + b.DaemonProxyAddr,
		TransparentMode:      transparent,
		Bundles:              bundles,
		Paths:                paths,
		Binding:              b,
		UnlockWindowsSkydive: effectiveUnlockSkydive,
	})
	if err != nil {
		if activateSkydiveLease {
			syncDaemonSkydiveLease(paths, b.DaemonAPIAddr, "reconcile", false)
		}
		return err
	}
	warnIfWindowsMSIXProxyMode(os.Stderr, desktopTarget, transparent, launch.Description, launch.Cmd)
	warnIfWindowsSkydiveExplorerLaunch(os.Stderr, runtime.GOOS, desktopTarget, effectiveUnlockSkydive, launch.Description, launch.Cmd)
	viaAddr := b.DaemonProxyAddr
	if transparent {
		viaAddr = b.TransparentAddr
	}
	fmt.Printf("Launching %s (%s mode via daemon %s)...\n", launch.Description, modeNorm, viaAddr)
	if err := launch.Cmd.Start(); err != nil {
		if launch.AuthSession != nil {
			_, _ = launch.AuthSession.Release()
		}
		if activateSkydiveLease {
			syncDaemonSkydiveLease(paths, b.DaemonAPIAddr, "reconcile", false)
		}
		return err
	}
	launcher.RecordDesktopLaunchProcess(launch.Cmd, launch.AuthSession)
	return nil
}

func resolveDesktopUnlockWindowsSkydive(target launcher.DesktopTarget, subCfg *config.SubAppConfig, flagVal, flagExplicit bool) bool {
	if target == launcher.TargetWebApp || target == launcher.TargetAntigravity || target == launcher.TargetClaudeDesktop {
		return false
	}
	if flagExplicit {
		return flagVal
	}
	if subCfg != nil {
		return subCfg.ShouldUnlockWindowsSkydive()
	}
	return flagVal
}

func warnIfWindowsSkydiveExplorerLaunch(w io.Writer, goos string, target launcher.DesktopTarget, unlockSkydive bool, desc string, cmd *exec.Cmd) bool {
	if w == nil || goos != "windows" || !unlockSkydive {
		return false
	}
	if !isWindowsMSIXExplorerLaunch(target, desc, cmd) {
		return false
	}
	fmt.Fprintf(w,
		"NOTE: explorer.exe (%s) does not inherit %s=1 for Electron's main process; enable the chatgpt-desktop.exe AppExecutionAlias or pass --app-path for full Windows Skydive / Computer Use unlocking.\n",
		desc, launcher.EnvWindowsComputerUse,
	)
	return true
}

func cmdAntigravity(paths config.Paths, args []string) error {
	fs := flag.NewFlagSet("antigravity", flag.ContinueOnError)
	appPath := fs.String("app-path", "", "Optional explicit path to Antigravity executable")
	if err := fs.Parse(args); err != nil {
		return err
	}
	explicitAppPath := strings.TrimSpace(*appPath)
	if explicitAppPath == "" {
		if subCfg, serr := (config.SubAppStore{Paths: paths}).Load(); serr == nil {
			explicitAppPath = strings.TrimSpace(subCfg.AntigravityPath)
		}
	}
	b, err := paths.LoadBinding()
	if err != nil {
		return fmt.Errorf("device not enrolled (run `relay-client login` first): %w", err)
	}
	if err := refreshAndValidateBootstrap(paths, b); err != nil {
		return err
	}
	if err := ensureDaemonRunning(paths, b); err != nil {
		return err
	}
	bundles, err := ensureCABundles(paths)
	if err != nil {
		return err
	}
	launch, err := launcher.PrepareAntigravityLaunch(launcher.AntigravityLaunchOptions{
		ExplicitAppPath: explicitAppPath,
		ProxyURL:        "http://" + b.DaemonProxyAddr,
		Bundles:         bundles,
		Paths:           paths,
		Binding:         b,
		ExtraArgs:       fs.Args(),
	})
	if err != nil {
		return err
	}
	fmt.Printf("Launching Antigravity (%s) in isolated Relay profile %s via daemon %s...\n", launch.Description, launch.ProfileDir, b.DaemonProxyAddr)
	return launch.Cmd.Start()
}

func isWindowsMSIXExplorerLaunch(target launcher.DesktopTarget, desc string, cmd *exec.Cmd) bool {
	if target != launcher.TargetDesktop && target != launcher.TargetChatGPTDesktop && target != launcher.TargetCodexDesktop {
		return false
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(desc)), `shell:appsfolder\`) {
		return true
	}
	if cmd != nil {
		for _, arg := range cmd.Args {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(arg)), `shell:appsfolder\`) {
				return true
			}
		}
	}
	return false
}

func warnIfWindowsMSIXProxyMode(w io.Writer, target launcher.DesktopTarget, transparent bool, desc string, cmd *exec.Cmd) bool {
	if transparent || !isWindowsMSIXExplorerLaunch(target, desc, cmd) {
		return false
	}
	fmt.Fprintf(w,
		"WARNING: Windows Store/MSIX apps launched via explorer.exe (%s) do not inherit child HTTP_PROXY/HTTPS_PROXY environment variables.\n"+
			"  Traffic from %s may bypass the local proxy in --mode proxy.\n"+
			"  Recommended:\n"+
			"    - Transparent mode (requires admin + relay-net-helper): relay-client desktop --target %s --mode transparent\n"+
			"    - Non-admin isolated browser window:                  relay-client desktop --target web --mode proxy\n",
		desc, target, target,
	)
	return true
}

func cmdStatus(paths config.Paths, args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	upstreamProxy := fs.String("upstream-proxy", "", "Corporate upstream proxy URL override")
	if err := fs.Parse(args); err != nil {
		return err
	}
	b, err := paths.LoadBinding()
	if err != nil {
		fmt.Printf("Enrollment : NOT ENROLLED (%v)\n", err)
		return nil
	}
	if p := strings.TrimSpace(*upstreamProxy); p != "" {
		b.UpstreamProxy = p
	}
	fmt.Printf("Device ID      : %s\n", b.DeviceID)
	fmt.Printf("Employee       : %s (%s)\n", b.EmployeeName, b.EmployeeEmail)
	fmt.Printf("Central Server : %s (%s)\n", b.ServerURL, b.ServerDomain)
	fmt.Printf("Dummy Account  : %s\n", b.DummyAccountID)
	if b.UpstreamProxy != "" {
		fmt.Println("Upstream Proxy : configured")
	}
	daemonRunning := daemonHealthy(b.DaemonAPIAddr)
	if !daemonRunning && runtime.GOOS == "windows" && os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" && strings.TrimSpace(paths.Home) != "" {
		if restored, _ := launcher.ReconcileDeadOwnerSkydiveEnv(
			paths.DaemonDir(),
			b.DaemonProxyAddr,
			b.LocalHTTPSAddr,
			paths.MergedCABundlePath(),
		); restored {
			fmt.Println("Env Cleanup    : restored orphaned Windows HKCU\\Environment proxy settings")
		}
	}
	fmt.Printf("Daemon Status  : %s\n", func() string {
		if daemonRunning {
			return "RUNNING (" + b.DaemonAPIAddr + ")"
		}
		return "STOPPED"
	}())
	if boot, err := fetchBootstrap(paths, b); err == nil {
		plan := boot.PlanType
		if boot.Quota != nil && boot.Quota.PlanType != "" {
			plan = boot.Quota.PlanType
		}
		fmt.Printf("Server Binding : active=%v, upstream_account_active=%v, plan=%s, model=%s\n",
			boot.BindingActive, boot.AccountActive, plan, boot.DefaultModel)
		if boot.AntigravityBindingActive {
			fmt.Printf("Antigravity    : active=%v, upstream_account_active=%v, plan=%s (proxy-only, no API)\n",
				boot.AntigravityBindingActive, boot.AntigravityAccountActive, boot.AntigravityPlanType)
		}
		if boot.ClaudeBindingActive {
			fmt.Printf("Claude         : active=%v, upstream_account_active=%v, plan=%s (CLI + Desktop)\n",
				boot.ClaudeBindingActive, boot.ClaudeAccountActive, boot.ClaudePlanType)
		}
		if summary := formatQuotaStatusLine(boot.Quota); summary != "" {
			fmt.Printf("Account Quota  : %s\n", summary)
		}
	} else {
		fmt.Printf("Server Check   : FAILED (%v)\n", err)
		if summary := formatQuotaStatusLine(b.Quota); summary != "" {
			fmt.Printf("Cached Quota   : %s\n", summary)
		}
	}
	return nil
}

func formatQuotaStatusLine(q *wire.AccountQuota) string {
	if q == nil {
		return ""
	}
	var parts []string
	if q.RateLimit != nil {
		if q.RateLimit.LimitReached || !q.RateLimit.Allowed {
			parts = append(parts, "已触发限流")
		}
		if w := q.RateLimit.PrimaryWindow; w != nil {
			parts = append(parts, fmt.Sprintf("%s 剩余 %.0f%%", shortWindowLabel(w.LimitWindowSeconds, "5h"), w.RemainingPercent))
		}
		if w := q.RateLimit.SecondaryWindow; w != nil {
			parts = append(parts, fmt.Sprintf("%s 剩余 %.0f%%", shortWindowLabel(w.LimitWindowSeconds, "7d"), w.RemainingPercent))
		}
	}
	if q.Credits != nil {
		if q.Credits.Unlimited {
			parts = append(parts, "无限额度")
		} else if q.Credits.HasCredits && strings.TrimSpace(q.Credits.Balance) != "" {
			parts = append(parts, "余额 "+strings.TrimSpace(q.Credits.Balance))
		}
	}
	if len(parts) == 0 && strings.TrimSpace(q.Error) != "" {
		return "不可用 (" + strings.TrimSpace(q.Error) + ")"
	}
	return strings.Join(parts, " · ")
}

func shortWindowLabel(secs int64, fallback string) string {
	switch {
	case secs == 18000:
		return "5h"
	case secs == 604800:
		return "7d"
	case secs >= 86400 && secs%86400 == 0:
		return fmt.Sprintf("%dd", secs/86400)
	case secs >= 3600 && secs%3600 == 0:
		return fmt.Sprintf("%dh", secs/3600)
	case secs >= 60:
		return fmt.Sprintf("%dm", secs/60)
	default:
		return fallback
	}
}

var (
	stopTerminateManagedDesktopFn     = launcher.TerminateManagedDesktopInstancesForProxy
	stopTerminateTransparentDesktopFn = launcher.TerminateTransparentDesktopInstances
	stopTerminateManagedSkydiveFn     = launcher.TerminateManagedSkydiveInstances
	stopTerminateManagedWebFn         = launcher.TerminateManagedWebBrowserInstances
	stopReconcileSkydiveEnvFn         = launcher.ForceReconcileSkydiveEnvOnShutdown
	stopHasOrphanedSkydiveEnvFn       = launcher.HasOrphanedSkydiveEnv
	stopRestoreManagedAuthFn          = launcher.RestoreManagedCodexAuthWithFallback
	stopCheckOSDNSCaptureFn           = nethelper.CheckOSDNSCaptureStatus
	stopDisableOSDNSCaptureFn         = nethelper.DisableOSDNSCapture
	stopNewHelperClientFn             = func(paths config.Paths, controlAddr string) *nethelper.ControlClient {
		hc := nethelper.NewControlClient("", controlAddr, paths.NetHelperTokenPath())
		hc.Timeout = 15 * time.Second
		return hc
	}
)

type localStopSummary struct {
	DaemonStopped      bool
	DaemonStillRunning bool
	CaptureDisabled    bool
	ClosedDesktops     int
	ClosedWebBrowsers  int
	AuthRestored       bool
	EnvRestored        bool
	Warnings           []string
}

func sameLoopbackAddr(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if strings.EqualFold(a, b) {
		return true
	}
	ha, pa, ea := net.SplitHostPort(a)
	hb, pb, eb := net.SplitHostPort(b)
	if ea != nil || eb != nil || pa != pb {
		return false
	}
	isLoop := func(h string) bool {
		h = strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]"))
		return h == "127.0.0.1" || h == "localhost" || h == "::1"
	}
	return isLoop(ha) && isLoop(hb)
}

func resolveClientFallbackCodexHome(paths config.Paths) string {
	if home := strings.TrimSpace(os.Getenv("CODEX_HOME")); home != "" && filepath.IsAbs(home) {
		return filepath.Clean(home)
	}
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return ""
	}
	if def, err := config.DefaultPaths(); err == nil && filepath.Clean(paths.Home) == filepath.Clean(def.Home) {
		if shared, serr := config.SharedCodexHome(); serr == nil {
			return shared
		}
	}
	return ""
}

func tryDirectClientOSDNSCleanup(paths config.Paths) {
	_ = stopDisableOSDNSCaptureFn(filepath.Join(paths.NetHelperDir(), "nrpt-journal.json"))
	if svcDir := nethelper.DefaultServiceStateDir(); svcDir != "" && svcDir != paths.NetHelperDir() {
		_ = stopDisableOSDNSCaptureFn(filepath.Join(svcDir, "nrpt-journal.json"))
	}
}

func stopAndRestoreLocalEnvironment(paths config.Paths, apiFlag, netHelperAddr string) (localStopSummary, error) {
	b, berr := paths.LoadBinding()
	apiAddr := strings.TrimSpace(apiFlag)
	proxyAddr := config.DefaultProxyAddr
	transparentAddr := config.DefaultTransparentAddr
	if berr == nil && b != nil {
		b.FillDefaults()
		if apiAddr == "" && b.DaemonAPIAddr != "" {
			apiAddr = b.DaemonAPIAddr
		}
		if b.DaemonProxyAddr != "" {
			proxyAddr = b.DaemonProxyAddr
		}
		if b.TransparentAddr != "" {
			transparentAddr = b.TransparentAddr
		}
	}
	if apiAddr == "" {
		apiAddr = config.DefaultAPIAddr
	}
	if !validUIAddr(apiAddr) {
		return localStopSummary{}, errors.New("invalid loopback API address")
	}
	if strings.TrimSpace(netHelperAddr) == "" {
		netHelperAddr = config.DefaultNetHelperAddr
	}

	var summary localStopSummary
	registryTest := os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1"

	// 1. Stop running local daemon FIRST via authenticated loopback control endpoint
	//    so its 1s background lease watchdog cannot race with external fallback cleanup,
	//    and wait up to 15s (matching cleanupHostOnStop's full NRPT/process/thread budget).
	//    Probe daemon health BEFORE reading control.token so a missing token while the daemon is
	//    still running produces an explicit warning instead of falsely reporting "not running".
	if daemonHealthy(apiAddr) {
		tokBytes, err := os.ReadFile(paths.ControlTokenPath())
		if err != nil || len(bytes.TrimSpace(tokBytes)) == 0 {
			summary.DaemonStillRunning = true
			summary.Warnings = append(summary.Warnings, fmt.Sprintf("local daemon is still running on %s, but control.token is missing or unreadable; stop relay-client from Task Manager or local UI", apiAddr))
		} else {
			req, _ := http.NewRequest(http.MethodPost, "http://"+apiAddr+"/__relay/shutdown", nil)
			req.Header.Set(wire.HeaderLocalControl, strings.TrimSpace(string(tokBytes)))
			resp, derr := localControlClient.Do(req)
			if derr != nil {
				summary.DaemonStillRunning = daemonHealthy(apiAddr)
				summary.Warnings = append(summary.Warnings, fmt.Sprintf("daemon shutdown request failed: %v", derr))
			} else {
				raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					summary.DaemonStillRunning = daemonHealthy(apiAddr)
					summary.Warnings = append(summary.Warnings, fmt.Sprintf("daemon shutdown rejected (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw))))
				} else {
					summary.DaemonStopped = true
					deadline := time.Now().Add(15 * time.Second)
					// Older releases removed their token after releasing the ports.
					// Wait for retirement, but do not wait on a new daemon's token.
					for time.Now().Before(deadline) {
						current, readErr := os.ReadFile(paths.ControlTokenPath())
						if readErr == nil && !bytes.Equal(current, tokBytes) {
							// A replacement is already starting. Its auth and proxy
							// leases belong to it and must not be rolled back here.
							summary.DaemonStillRunning = true
							summary.Warnings = append(summary.Warnings, "a replacement daemon started during shutdown")
							return summary, nil
						}
						if errors.Is(readErr, os.ErrNotExist) && !daemonHealthy(apiAddr) {
							break
						}
						time.Sleep(100 * time.Millisecond)
					}
					if daemonHealthy(apiAddr) {
						summary.DaemonStillRunning = true
						summary.Warnings = append(summary.Warnings, fmt.Sprintf("local daemon on %s did not exit within 15s after shutdown request", apiAddr))
					}
				}
			}
		}
	}

	// 2. Fallback verification/rollback of transparent OS DNS/NRPT capture so official
	//    OpenAI/ChatGPT login resolves real DNS even if the daemon was dead/older/hung.
	if !registryTest {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		hc := stopNewHelperClientFn(paths, netHelperAddr)
		st, stErr := hc.Status(ctx)
		if stErr == nil && st != nil {
			targetMatches := strings.TrimSpace(st.TransparentAddr) == "" ||
				sameLoopbackAddr(st.TransparentAddr, transparentAddr)
			if targetMatches {
				nrptActive, _, _ := stopCheckOSDNSCaptureFn()
				if st.Enabled || nrptActive {
					derr := hc.Disable(ctx)
					stillActive, _, _ := stopCheckOSDNSCaptureFn()
					if derr != nil || stillActive {
						// Fallback catches both IPC errors and legacy (<= 1.1.9) helpers whose
						// /disable returned 200 OK as a no-op when !s.enabled despite stale NRPT rules.
						tryDirectClientOSDNSCleanup(paths)
						stillActive, _, _ = stopCheckOSDNSCaptureFn()
						if stillActive {
							if derr != nil {
								summary.Warnings = append(summary.Warnings, fmt.Sprintf("net-helper disable failed (%v) and OS DNS/NRPT capture rules are still active; run `relay-net-helper cleanup` as Administrator", derr))
							} else {
								summary.Warnings = append(summary.Warnings, "OS DNS/NRPT capture rules remain active after net-helper disable (outdated helper service?); run `relay-net-helper cleanup` as Administrator and upgrade service via 管理员一键安装")
							}
						} else {
							summary.CaptureDisabled = true
						}
					} else {
						summary.CaptureDisabled = true
					}
				}
			}
		} else if nrptActive, _, qerr := stopCheckOSDNSCaptureFn(); qerr == nil && nrptActive {
			tryDirectClientOSDNSCleanup(paths)
			if stillActive, _, _ := stopCheckOSDNSCaptureFn(); stillActive {
				summary.Warnings = append(summary.Warnings, "OS DNS/NRPT capture rules are still active; run `relay-net-helper cleanup` as Administrator to restore official OpenAI login")
			} else {
				summary.CaptureDisabled = true
			}
		}
		cancel()
	}

	// 3. Fallback termination of any remaining managed ChatGPT/Codex Desktop (proxy &
	//    transparent-leased), managed Skydive (plus snapshotted child codex.exe), and
	//    isolated Web browser instances so Electron's single-instance lock / dead proxy
	//    flags do not trap official or custom-configured logins.
	if !registryTest && strings.TrimSpace(proxyAddr) != "" {
		var skydiveChildPIDs []int
		if strings.TrimSpace(paths.Home) != "" {
			skydiveChildPIDs = launcher.SnapshotManagedSkydiveChildPIDs(paths.DaemonDir(), proxyAddr)
		}
		if closed, err := stopTerminateManagedDesktopFn(proxyAddr); err != nil {
			summary.Warnings = append(summary.Warnings, fmt.Sprintf("stop managed desktop failed: %v", err))
		} else {
			summary.ClosedDesktops += closed
		}
		if strings.TrimSpace(paths.Home) != "" {
			if _, err := stopTerminateManagedSkydiveFn(paths.DaemonDir(), proxyAddr); err != nil {
				summary.Warnings = append(summary.Warnings, fmt.Sprintf("stop managed skydive failed: %v", err))
			}
			launcher.TerminatePIDs(skydiveChildPIDs)
		}
		if launcher.HasActiveTransparentDesktopLease(paths.CodexAuthBackupDir()) {
			if closed, err := stopTerminateTransparentDesktopFn(); err != nil {
				summary.Warnings = append(summary.Warnings, fmt.Sprintf("stop transparent desktop failed: %v", err))
			} else {
				summary.ClosedDesktops += closed
			}
		}
		managedWebDir := paths.ManagedBrowserProfileDir(b)
		if closedWeb, err := stopTerminateManagedWebFn(managedWebDir, proxyAddr); err != nil {
			summary.Warnings = append(summary.Warnings, fmt.Sprintf("stop managed web browser failed: %v", err))
		} else {
			summary.ClosedWebBrowsers += closedWeb
		}
		legacyWebDir := paths.BrowserProfileDir()
		if legacyWebDir != "" && !strings.EqualFold(filepath.Clean(legacyWebDir), filepath.Clean(managedWebDir)) {
			if closedWeb, err := stopTerminateManagedWebFn(legacyWebDir, proxyAddr); err != nil {
				summary.Warnings = append(summary.Warnings, fmt.Sprintf("stop legacy managed web browser failed: %v", err))
			} else {
				summary.ClosedWebBrowsers += closedWeb
			}
		}
	}

	// 4. Restore original ~/.codex/auth.json (or remove orphaned relay dummy auth.json)
	//    and reconcile any leftover Windows Skydive HKCU\Environment backup or orphaned keys.
	if !registryTest && strings.TrimSpace(paths.Home) != "" {
		httpsAddr := config.DefaultLocalHTTPSAddr
		if b != nil && strings.TrimSpace(b.LocalHTTPSAddr) != "" {
			httpsAddr = b.LocalHTTPSAddr
		}
		if restoredEnv, serr := stopReconcileSkydiveEnvFn(
			paths.DaemonDir(),
			proxyAddr,
			httpsAddr,
			paths.MergedCABundlePath(),
		); serr != nil {
			summary.Warnings = append(summary.Warnings, fmt.Sprintf("restore Windows Skydive HKCU\\Environment failed: %v", serr))
		} else if restoredEnv {
			summary.EnvRestored = true
		}
		launcher.ClearManagedSkydiveState(paths.DaemonDir())
		if stopHasOrphanedSkydiveEnvFn(
			paths.DaemonDir(),
			proxyAddr,
			httpsAddr,
			paths.MergedCABundlePath(),
		) {
			summary.Warnings = append(summary.Warnings, "Windows HKCU\\Environment still contains Relay proxy variables after stop; retry relay-client stop or repair in local console")
		}
	}
	if restored, err := stopRestoreManagedAuthFn(resolveClientFallbackCodexHome(paths), paths.CodexAuthBackupDir()); err != nil {
		summary.Warnings = append(summary.Warnings, fmt.Sprintf("restore ~/.codex/auth.json failed: %v", err))
	} else {
		summary.AuthRestored = restored
	}

	return summary, nil
}

func cmdStop(paths config.Paths, args []string) error {
	fs := flag.NewFlagSet("stop", flag.ContinueOnError)
	apiFlag := fs.String("api", "", "Optional local daemon API address override")
	netHelperAddr := fs.String("net-helper", config.DefaultNetHelperAddr, "Optional relay-net-helper HTTP fallback address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	summary, err := stopAndRestoreLocalEnvironment(paths, *apiFlag, *netHelperAddr)
	if err != nil {
		return err
	}
	if summary.DaemonStopped {
		fmt.Println("Local daemon shutdown requested.")
	} else if summary.DaemonStillRunning {
		fmt.Println("Local daemon is still running; see warnings below.")
	} else {
		fmt.Println("Local daemon is not running; verified cleanup state.")
	}
	if summary.CaptureDisabled {
		fmt.Println("Transparent OS DNS/NRPT capture rolled back.")
	}
	if summary.ClosedDesktops > 0 {
		fmt.Printf("Closed %d managed ChatGPT/Codex Desktop instance(s) to release single-instance lock.\n", summary.ClosedDesktops)
	}
	if summary.ClosedWebBrowsers > 0 {
		fmt.Printf("Closed %d managed isolated Web browser window(s).\n", summary.ClosedWebBrowsers)
	}
	if summary.AuthRestored {
		fmt.Println("Restored ~/.codex/auth.json for official account login.")
	}
	if summary.EnvRestored {
		fmt.Println("Restored Windows HKCU\\Environment proxy settings.")
	}
	for _, w := range summary.Warnings {
		fmt.Fprintf(os.Stderr, "warning: %s\n", w)
	}
	if len(summary.Warnings) > 0 {
		return errors.New(strings.Join(summary.Warnings, "; "))
	}
	return nil
}

func cmdLogout(paths config.Paths) error {
	summary, _ := stopAndRestoreLocalEnvironment(paths, "", config.DefaultNetHelperAddr)
	for _, w := range summary.Warnings {
		fmt.Fprintf(os.Stderr, "warning: %s\n", w)
	}
	b, err := paths.LoadBinding()
	if err == nil && b.SigningKeyID != "" {
		_ = os.Remove(paths.SigningKeyPath(b.SigningKeyID))
	}
	_ = os.Remove(paths.BindingPath())
	_ = os.Remove(paths.ClientCertPath())
	_ = os.Remove(paths.ClientKeyPath())
	_, _ = stopRestoreManagedAuthFn(resolveClientFallbackCodexHome(paths), paths.CodexAuthBackupDir())
	fmt.Println("Local device enrollment cleared and network/auth state rolled back.")
	return nil
}

func resolveEffectiveUpstreamProxy(explicit string, paths config.Paths) string {
	if p := localnet.ResolveProxyURL(explicit); p != "" {
		return p
	}
	if b, err := paths.LoadBinding(); err == nil && strings.TrimSpace(b.UpstreamProxy) != "" {
		return strings.TrimSpace(b.UpstreamProxy)
	}
	return ""
}

func isClientBrowserLaunchSuppressed() bool {
	return config.IsBrowserLaunchSuppressed()
}

func validateClientBrowserURL(targetURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil || u.Host == "" || u.User != nil || u.Opaque != "" {
		return "", errors.New("refused to open invalid browser URL")
	}
	switch u.Scheme {
	case "http":
		// Local Control Center UI is the only allowed plaintext HTTP target, strictly on loopback.
		if !validUIAddr(u.Host) || u.Path != "/ui" || u.RawPath != "" || u.EscapedPath() != "/ui" {
			return "", errors.New("refused to open non-local HTTP URL in system browser")
		}
	case "https":
		host, herr := config.BootstrapHost("https://" + u.Host)
		if herr != nil {
			return "", errors.New("refused to open unverified HTTPS URL in system browser")
		}
		if config.IsLoopbackOrUnspecifiedHost(host) && !config.AllowLoopbackBrowserLaunch() {
			return "", errors.New("refused to auto-open loopback HTTPS URL in system browser")
		}
		if u.RawPath != "" {
			return "", errors.New("refused to open ambiguous encoded HTTPS path in system browser")
		}
	default:
		return "", errors.New("refused to open non-HTTP(S) URL in system browser")
	}
	return u.String(), nil
}

func openSystemBrowser(targetURL string) error {
	cleanURL, err := validateClientBrowserURL(targetURL)
	if err != nil {
		return err
	}
	if isClientBrowserLaunchSuppressed() {
		return nil
	}
	return openPlatformBrowser(cleanURL)
}

func ensureCABundles(paths config.Paths) (catrust.BundlePaths, error) {
	localCA, err := pki.LoadOrGenerateCA(paths.CADir(), "ChatGPT Relay Local Device CA", "ChatGPT Relay Local")
	if err != nil {
		return catrust.BundlePaths{}, err
	}
	pems := [][]byte{localCA.CertPEM}
	if orgPEM, err := os.ReadFile(paths.OrgCACertPath()); err == nil && len(orgPEM) > 0 {
		pems = append(pems, orgPEM)
	}
	return catrust.WriteCABundles(paths.CADir(), pems...)
}

func daemonHealthy(apiAddr string) bool {
	ok, _ := probeDaemonHealthVersion(apiAddr)
	return ok
}

func probeDaemonHealthVersion(apiAddr string) (bool, string) {
	if !validUIAddr(apiAddr) {
		return false, ""
	}
	resp, err := localControlClient.Get("http://" + apiAddr + "/healthz")
	if err != nil {
		return false, ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, ""
	}
	var doc struct {
		Version string `json:"version"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&doc)
	return true, strings.TrimSpace(doc.Version)
}

func shutdownStaleUnregisteredDaemon(paths config.Paths, apiAddr string) bool {
	tokBytes, err := os.ReadFile(paths.ControlTokenPath())
	if err != nil || len(bytes.TrimSpace(tokBytes)) == 0 {
		return false
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+apiAddr+"/__relay/shutdown", nil)
	if err != nil {
		return false
	}
	req.Header.Set(wire.HeaderLocalControl, strings.TrimSpace(string(tokBytes)))
	resp, err := localControlClient.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !daemonHealthy(apiAddr) {
			return true
		}
		time.Sleep(120 * time.Millisecond)
	}
	return !daemonHealthy(apiAddr)
}

func queryDaemonClaudeProxyAddrs(apiAddr string) (cliAddr, desktopAddr string) {
	if !validUIAddr(apiAddr) {
		return "", ""
	}
	resp, err := localControlClient.Get("http://" + apiAddr + "/healthz")
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", ""
	}
	var doc struct {
		ClaudeProxyAddr        string `json:"claude_proxy_addr"`
		ClaudeDesktopProxyAddr string `json:"claude_desktop_proxy_addr"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&doc); err != nil {
		return "", ""
	}
	if addr := strings.TrimSpace(doc.ClaudeProxyAddr); validUIAddr(addr) {
		cliAddr = addr
	}
	if addr := strings.TrimSpace(doc.ClaudeDesktopProxyAddr); validUIAddr(addr) {
		desktopAddr = addr
	}
	return cliAddr, desktopAddr
}

func queryDaemonClaudeProxyAddr(apiAddr string) string {
	cliAddr, _ := queryDaemonClaudeProxyAddrs(apiAddr)
	return cliAddr
}

func buildEnsureDaemonArgs(b *config.Binding) []string {
	args := []string{
		"daemon",
		"--wait-restart",
		"--api", b.DaemonAPIAddr,
		"--proxy", b.DaemonProxyAddr,
		"--https", b.LocalHTTPSAddr,
		"--transparent", b.TransparentAddr,
	}
	if addr := strings.TrimSpace(b.ClaudeProxyAddr); addr != "" {
		args = append(args, "--claude-proxy", addr)
	}
	if addr := strings.TrimSpace(b.ClaudeDesktopProxyAddr); addr != "" {
		args = append(args, "--claude-desktop-proxy", addr)
	}
	return args
}

func ensureDaemonRunning(paths config.Paths, b *config.Binding) error {
	if !validUIAddr(b.DaemonAPIAddr) {
		return errors.New("invalid loopback API address")
	}
	if ok, runningVer := probeDaemonHealthVersion(b.DaemonAPIAddr); ok {
		// If an older unregistered daemon is occupying the port when launching a newer
		// one-click package, replace it cleanly so the new onboarding pipeline is active.
		if (b == nil || strings.TrimSpace(b.DeviceID) == "") &&
			runningVer != "" && config.CompareVersions(wire.Version, runningVer) > 0 &&
			shutdownStaleUnregisteredDaemon(paths, b.DaemonAPIAddr) {
			// Fall through to start the newer binary.
		} else {
			return nil
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe = config.StripOldBackupSuffix(exe)
	daemonArgs := buildEnsureDaemonArgs(b)
	env := replaceEnvVar(os.Environ(), "CHATGPT_RELAY_HOME", paths.Home)
	dir := filepath.Dir(exe)
	var cmd *exec.Cmd
	var startErr error
	for attempt := 0; attempt < 10; attempt++ {
		cmd = exec.Command(exe, daemonArgs...)
		cmd.Dir = dir
		cmd.Env = env
		cmd.Stdin = nil
		cmd.Stdout = nil
		cmd.Stderr = nil
		detachBackgroundDaemon(cmd)
		startErr = cmd.Start()
		if startErr == nil || !isOSTransientExecStartError(startErr) {
			break
		}
		time.Sleep(time.Duration(150+attempt*50) * time.Millisecond)
	}
	if startErr != nil {
		return fmt.Errorf("start background daemon: %w", startErr)
	}
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- cmd.Wait()
	}()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if daemonHealthy(b.DaemonAPIAddr) {
			return nil
		}
		select {
		case exitErr := <-doneCh:
			if daemonHealthy(b.DaemonAPIAddr) {
				return nil
			}
			if exitErr != nil {
				return fmt.Errorf("background daemon exited prematurely: %w", exitErr)
			}
			return errors.New("background daemon exited before becoming ready")
		case <-time.After(100 * time.Millisecond):
		}
	}
	_ = cmd.Process.Kill()
	return errors.New("timed out waiting for local daemon to become ready")
}

func reloadRunningDaemon(paths config.Paths, apiAddr string) error {
	if !validUIAddr(apiAddr) {
		return errors.New("invalid loopback API address")
	}
	tokBytes, err := os.ReadFile(paths.ControlTokenPath())
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+apiAddr+"/__relay/reload", nil)
	if err != nil {
		return err
	}
	req.Header.Set(wire.HeaderLocalControl, strings.TrimSpace(string(tokBytes)))
	resp, err := localControlClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

// syncDaemonSkydiveLease notifies the running local daemon to immediately activate
// or reconcile the Windows Desktop-session Skydive HKCU\Environment lease before
// spawning ChatGPT/Codex Desktop or Skydive from CLI/Tray. Best-effort so talking
// to an older daemon never blocks app launch.
func syncDaemonSkydiveLease(paths config.Paths, apiAddr, action string, force bool) {
	if runtime.GOOS != "windows" || os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return
	}
	if !validUIAddr(apiAddr) {
		return
	}
	tokBytes, err := os.ReadFile(paths.ControlTokenPath())
	if err != nil || len(bytes.TrimSpace(tokBytes)) == 0 {
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"action": action,
		"force":  force,
	})
	req, err := http.NewRequest(http.MethodPost, "http://"+apiAddr+"/__relay/skydive-lease/sync", bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(wire.HeaderLocalControl, strings.TrimSpace(string(tokBytes)))
	resp, err := localControlClient.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}

func ensureNetHelperEnabled(paths config.Paths, controlAddr string) error {
	hc := nethelper.NewControlClient("", controlAddr, paths.NetHelperTokenPath())
	hc.Timeout = 15 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	st, err := hc.Status(ctx)
	if err != nil {
		return fmt.Errorf("cannot reach relay-net-helper (%s): %w", controlAddr, err)
	}
	if st.Enabled {
		return nil
	}
	if err := hc.Enable(ctx); err != nil {
		return fmt.Errorf("enable relay-net-helper failed: %w", err)
	}
	return nil
}

func newPinnedServerClient(orgCAPEM []byte) *http.Client {
	cli, _ := newPinnedServerClientWithProxy(orgCAPEM, "")
	return cli
}

func newPinnedServerClientWithProxy(orgCAPEM []byte, upstreamProxy string) (*http.Client, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if len(orgCAPEM) > 0 {
		pool.AppendCertsFromPEM(orgCAPEM)
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		},
	}
	dialer, err := localnet.NewDialer(upstreamProxy)
	if err != nil {
		return nil, err
	}
	dialer.ConfigureGatewayTransport(tr)
	return &http.Client{
		Timeout:       15 * time.Second,
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

type bootstrapHTTPError struct {
	StatusCode int
	Body       string
}

func (e *bootstrapHTTPError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Body)
}

func refreshAndValidateBootstrap(paths config.Paths, b *config.Binding) error {
	boot, berr := fetchBootstrap(paths, b)
	if berr != nil {
		var httpErr *bootstrapHTTPError
		if errors.As(berr, &httpErr) && (httpErr.StatusCode == http.StatusUnauthorized || httpErr.StatusCode == http.StatusForbidden) {
			return fmt.Errorf("central server rejected this device (revoked or unauthorized): %v", berr)
		}
		return nil
	}
	hasAnyActive := (boot.BindingActive && boot.AccountActive) ||
		(boot.AntigravityBindingActive && boot.AntigravityAccountActive) ||
		(boot.ClaudeBindingActive && boot.ClaudeAccountActive)
	if !hasAnyActive && boot.GPTSelection == nil {
		return errors.New("central server reports this device's 1:1 upstream account binding is inactive or disabled")
	}
	b.AntigravityBindingActive = boot.AntigravityBindingActive
	b.AntigravityAccountActive = boot.AntigravityAccountActive
	b.AntigravityPlanType = boot.AntigravityPlanType
	b.ClaudeBindingActive = boot.ClaudeBindingActive
	b.ClaudeAccountActive = boot.ClaudeAccountActive
	b.ClaudePlanType = boot.ClaudePlanType
	b.ClaudeSubscription = boot.ClaudeSubscription
	if strings.TrimSpace(boot.ClaudeAccountEpoch) != "" {
		b.ClaudeAccountEpoch = strings.TrimSpace(boot.ClaudeAccountEpoch)
	}
	if strings.TrimSpace(boot.ClaudeEgressTimezone) != "" {
		b.ClaudeEgressTimezone = strings.TrimSpace(boot.ClaudeEgressTimezone)
	}
	isClaudeOnly := !boot.BindingActive && strings.TrimSpace(boot.PlanType) == "" && boot.ClaudeBindingActive
	quotaIsClaude := isClaudeOnly || (!boot.AccountActive && boot.ClaudeAccountActive)
	if b.GPTSelection != nil || boot.GPTSelection != nil || b.Subscription != nil || boot.Subscription != nil || isClaudeOnly || strings.HasPrefix(b.DeviceID, wire.ClaudeOnlyDevicePrefix) {
		// Never carry the last subscription's defaults across a change,
		// and never let Claude-only quota plan_type pollute ChatGPT PlanType.
		b.PlanType, b.DefaultModel = "", ""
		b.AvailableModels, b.ModelsUpdatedAt = nil, ""
	}
	b.Subscription = boot.Subscription
	b.GPTSelection = boot.GPTSelection
	if boot.PlanType != "" {
		b.PlanType = boot.PlanType
	}
	if boot.Quota != nil && strings.TrimSpace(boot.Quota.PlanType) != "" {
		if quotaIsClaude {
			b.ClaudePlanType = wire.PreferSpecificClaudePlanType(b.ClaudePlanType, boot.Quota.PlanType)
		} else {
			b.PlanType = strings.TrimSpace(boot.Quota.PlanType)
		}
	}
	if boot.DefaultModel != "" {
		b.DefaultModel = boot.DefaultModel
	} else if len(boot.AvailableModels) > 0 {
		b.DefaultModel = boot.AvailableModels[0].Slug
	}
	if len(boot.AvailableModels) > 0 {
		b.AvailableModels = boot.AvailableModels
		b.ModelsUpdatedAt = boot.ModelsUpdatedAt
	}
	if strings.TrimSpace(boot.LatestClientVersion) != "" {
		b.LatestClientVersion = strings.TrimSpace(boot.LatestClientVersion)
	}
	b.Permissions = boot.Permissions
	b.Quota = boot.Quota
	_ = paths.SaveBinding(b)
	return nil
}

func fetchBootstrap(paths config.Paths, b *config.Binding) (*wire.BootstrapResponse, error) {
	orgPEM, _ := os.ReadFile(paths.OrgCACertPath())
	client, err := newPinnedServerClientWithProxy(orgPEM, localnet.ResolveProxyURL(b.UpstreamProxy))
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(b.ServerURL, "/")+"/api/cli/bootstrap", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(wire.HeaderSK, b.SK)
	req.Header.Set(wire.HeaderClientVersion, wire.Version)
	if b.SigningKeyID != "" {
		key, kerr := paths.LoadSigningKey(b.SigningKeyID, b.DevicePublicKey)
		if kerr != nil {
			return nil, kerr
		}
		req.URL.RawQuery = "gpt_selection=1"
		if err := wire.SignDeviceControl(req, b.DeviceID, b.SK, key); err != nil {
			return nil, err
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, &bootstrapHTTPError{
			StatusCode: resp.StatusCode,
			Body:       strings.TrimSpace(string(raw)),
		}
	}
	var boot wire.BootstrapResponse
	if err := json.NewDecoder(resp.Body).Decode(&boot); err != nil {
		return nil, err
	}
	return &boot, nil
}

func isAddrInUseError(err error) bool {
	if err == nil {
		return false
	}
	if isOSAddrInUseError(err) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "address already in use") ||
		strings.Contains(low, "only one usage of each socket address") ||
		strings.Contains(low, "wsaeaddrinuse")
}

func replaceEnvVar(base []string, key, val string) []string {
	out := make([]string, 0, len(base)+1)
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if ok && ((runtime.GOOS == "windows" && strings.EqualFold(k, key)) || k == key) {
			continue
		}
		out = append(out, entry)
	}
	return append(out, key+"="+val)
}
