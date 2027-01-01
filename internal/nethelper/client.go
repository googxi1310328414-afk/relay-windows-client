package nethelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"chatgpt-relay/internal/protocol/wire"
)

// HelperStatus is the structured response returned by relay-net-helper's /status IPC endpoint.
type HelperStatus struct {
	Version             string `json:"version,omitempty"`
	Enabled             bool   `json:"enabled"`
	WatchdogEnabled     bool   `json:"watchdog_enabled,omitempty"`
	DNSListen           string `json:"dns_listen"`
	TLSListen           string `json:"tls_listen"`
	TLSLoopbackFallback bool   `json:"tls_loopback_fallback,omitempty"`
	TransparentAddr     string `json:"transparent_addr"`
	PipeName            string `json:"pipe_name,omitempty"`
	Transport           string `json:"transport,omitempty"` // "named_pipe" or "http"
}

// ControlClient communicates with relay-net-helper, trying the SDDL-restricted Windows
// named pipe first and transparently falling back to authenticated loopback HTTP control.
type ControlClient struct {
	PipeName    string // Defaults to ControlPipeName on Windows when empty and !DisablePipe
	DisablePipe bool   // Skips named pipe attempt (e.g. testing HTTP fallback)
	ControlAddr string // Fallback HTTP loopback control address (e.g. 127.0.0.1:19825)
	TokenPath   string // Path to helper-control.token for HTTP fallback
	Token       string // Optional explicit control token override
	Timeout     time.Duration
}

// NewControlClient constructs a ControlClient with sensible platform defaults.
func NewControlClient(pipeName, controlAddr, tokenPath string) *ControlClient {
	if controlAddr == "" {
		controlAddr = "127.0.0.1:19825"
	}
	if pipeName == "" && runtime.GOOS == "windows" {
		pipeName = ControlPipeName
	}
	return &ControlClient{
		PipeName:    pipeName,
		ControlAddr: controlAddr,
		TokenPath:   tokenPath,
		Timeout:     8 * time.Second,
	}
}

func (c *ControlClient) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 8 * time.Second
}

func (c *ControlClient) doJSON(ctx context.Context, method, path string, reqBody any, respOut any) (string, error) {
	var bodyBytes []byte
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return "", err
		}
		bodyBytes = raw
	}

	var pipeErr error
	if !c.DisablePipe && runtime.GOOS == "windows" && strings.TrimSpace(c.PipeName) != "" {
		err := c.doViaPipe(ctx, method, path, bodyBytes, respOut)
		if err == nil {
			return "named_pipe", nil
		}
		// A completed enable request must not be replayed over another transport.
		var rejected *CaptureError
		if errors.As(err, &rejected) {
			return "named_pipe", err
		}
		pipeErr = err
	}

	if strings.TrimSpace(c.ControlAddr) == "" {
		if pipeErr != nil {
			return "", pipeErr
		}
		return "", errors.New("nethelper: no named pipe or HTTP control address configured")
	}
	if err := c.doViaHTTP(ctx, method, path, bodyBytes, respOut); err != nil {
		if pipeErr != nil {
			return "", fmt.Errorf("nethelper IPC failed (pipe: %v; http fallback: %w)", pipeErr, err)
		}
		return "", err
	}
	return "http", nil
}

func (c *ControlClient) doViaPipe(ctx context.Context, method, path string, body []byte, respOut any) error {
	tr := &http.Transport{
		DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
			return DialNamedPipe(dctx, c.PipeName)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, Timeout: c.timeout()}

	var r io.Reader
	if len(body) > 0 {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://nethelper.pipe"+path, r)
	if err != nil {
		return err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		if path == "/enable" {
			return controlCaptureError(resp.StatusCode, raw)
		}
		return fmt.Errorf("pipe %s %s rejected (HTTP %d): %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if respOut != nil && len(bytes.TrimSpace(raw)) > 0 {
		return json.Unmarshal(raw, respOut)
	}
	return nil
}

func (c *ControlClient) resolveToken() (string, error) {
	if tok := strings.TrimSpace(c.Token); tok != "" {
		return tok, nil
	}
	candidates := []string{}
	if strings.TrimSpace(c.TokenPath) != "" {
		candidates = append(candidates, c.TokenPath)
	}
	// Also probe the LocalSystem service state directory token if readable.
	svcTok := DefaultServiceStateDir() + string(os.PathSeparator) + "helper-control.token"
	candidates = append(candidates, svcTok)
	var lastErr error
	for _, p := range candidates {
		raw, err := os.ReadFile(p)
		if err == nil {
			if tok := strings.TrimSpace(string(raw)); tok != "" {
				return tok, nil
			}
		} else {
			lastErr = err
		}
	}
	if lastErr != nil {
		return "", fmt.Errorf("read helper-control.token: %w", lastErr)
	}
	return "", errors.New("helper-control.token is empty or missing")
}

func (c *ControlClient) doViaHTTP(ctx context.Context, method, path string, body []byte, respOut any) error {
	tok, err := c.resolveToken()
	if err != nil {
		return err
	}
	var r io.Reader
	if len(body) > 0 {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+c.ControlAddr+path, r)
	if err != nil {
		return err
	}
	req.Header.Set(wire.HeaderLocalControl, tok)
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	cli := &http.Client{Timeout: c.timeout()}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		if path == "/enable" {
			return controlCaptureError(resp.StatusCode, raw)
		}
		return fmt.Errorf("http %s %s rejected (HTTP %d): %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if respOut != nil && len(bytes.TrimSpace(raw)) > 0 {
		return json.Unmarshal(raw, respOut)
	}
	return nil
}

// Status queries relay-net-helper status over named pipe (preferred) or loopback HTTP.
func (c *ControlClient) Status(ctx context.Context) (*HelperStatus, error) {
	var st HelperStatus
	transport, err := c.doJSON(ctx, http.MethodGet, "/status", nil, &st)
	if err != nil {
		return nil, err
	}
	if st.Transport == "" {
		st.Transport = transport
	}
	return &st, nil
}

// Enable activates transparent DNS/NRPT + 443->9443 capture (and MSIX loopback exemptions).
func (c *ControlClient) Enable(ctx context.Context) error {
	_, err := c.doJSON(ctx, http.MethodPost, "/enable", nil, nil)
	return err
}

// Disable stops transparent capture and rolls back OS DNS/NRPT rules.
func (c *ControlClient) Disable(ctx context.Context) error {
	_, err := c.doJSON(ctx, http.MethodPost, "/disable", nil, nil)
	return err
}

// LoopbackStatus queries MSIX CheckNetIsolation LoopbackExempt status via nethelper.
func (c *ControlClient) LoopbackStatus(ctx context.Context) (*LoopbackStatus, error) {
	var st LoopbackStatus
	if _, err := c.doJSON(ctx, http.MethodGet, "/loopback/status", nil, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// EnableLoopback asks nethelper to add CheckNetIsolation LoopbackExempt entries.
func (c *ControlClient) EnableLoopback(ctx context.Context, pfns ...string) (*LoopbackStatus, error) {
	var st LoopbackStatus
	if _, err := c.doJSON(ctx, http.MethodPost, "/loopback/enable", map[string]any{"pfns": pfns}, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// DisableLoopback asks nethelper to remove CheckNetIsolation LoopbackExempt entries.
func (c *ControlClient) DisableLoopback(ctx context.Context, pfns ...string) (*LoopbackStatus, error) {
	var st LoopbackStatus
	if _, err := c.doJSON(ctx, http.MethodPost, "/loopback/disable", map[string]any{"pfns": pfns}, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// InstallMachineCA asks the privileged LocalSystem nethelper service to install certPEM
// into LocalMachine\Root.
func (c *ControlClient) InstallMachineCA(ctx context.Context, certPEM []byte) error {
	_, err := c.doJSON(ctx, http.MethodPost, "/ca/install", map[string]any{"cert_pem": string(certPEM)}, nil)
	return err
}
