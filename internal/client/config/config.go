package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"chatgpt-relay/internal/client/secretstore"
	"chatgpt-relay/internal/protocol/wire"
)

const (
	DefaultAPIAddr                = "127.0.0.1:19820"
	DefaultProxyAddr              = "127.0.0.1:19821"
	DefaultLocalHTTPSAddr         = "127.0.0.1:19822"
	DefaultClaudeProxyAddr        = "127.0.0.1:19823"
	DefaultClaudeDesktopProxyAddr = "127.0.0.1:19824"
	DefaultTransparentAddr        = "127.0.0.1:9443"
	DefaultNetHelperAddr          = "127.0.0.1:19825"
)

// Paths resolves all employee-side configuration, certificate, and state files.
type Paths struct {
	Home string
}

// DefaultPaths returns ~/.chatgpt-relay (or CHATGPT_RELAY_HOME if set).
func DefaultPaths() (Paths, error) {
	if env := strings.TrimSpace(os.Getenv("CHATGPT_RELAY_HOME")); env != "" {
		return Paths{Home: env}, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, err
	}
	return Paths{Home: filepath.Join(home, ".chatgpt-relay")}, nil
}

func (p Paths) ConfigDir() string { return filepath.Join(p.Home, "config") }
func (p Paths) CLIBinDir() string { return filepath.Join(p.Home, "bin") }
func (p Paths) CLILauncherConfigPath() string {
	return filepath.Join(p.ConfigDir(), "cli-launcher.json")
}
func (p Paths) URIOptInPath() string       { return filepath.Join(p.ConfigDir(), "uri-enabled") }
func (p Paths) DeviceKeysDir() string      { return filepath.Join(p.ConfigDir(), "device-keys") }
func (p Paths) BindingPath() string        { return filepath.Join(p.ConfigDir(), "binding.json") }
func (p Paths) CADir() string              { return filepath.Join(p.Home, "ca") }
func (p Paths) LocalCACertPath() string    { return filepath.Join(p.CADir(), "ca.pem") }
func (p Paths) LocalCAKeyPath() string     { return filepath.Join(p.CADir(), "ca.key") }
func (p Paths) OrgCACertPath() string      { return filepath.Join(p.CADir(), "org-ca.pem") }
func (p Paths) MergedCABundlePath() string { return filepath.Join(p.CADir(), "ca-bundle.pem") }
func (p Paths) ClientCertPath() string     { return filepath.Join(p.ConfigDir(), "client.crt") }
func (p Paths) ClientKeyPath() string      { return filepath.Join(p.ConfigDir(), "client.key") }
func (p Paths) DaemonDir() string          { return filepath.Join(p.Home, "daemon") }
func (p Paths) ControlTokenPath() string   { return filepath.Join(p.DaemonDir(), "control.token") }
func (p Paths) UIRelaunchTicketPath() string {
	return filepath.Join(p.DaemonDir(), "ui-relaunch-ticket.json")
}
func (p Paths) RelaunchErrorLogPath() string {
	return filepath.Join(p.DaemonDir(), "relaunch-error.log")
}
func (p Paths) InstallServiceResultPath() string {
	return filepath.Join(p.DaemonDir(), "install-service-result.json")
}
func (p Paths) NetHelperDir() string { return filepath.Join(p.Home, "nethelper") }
func (p Paths) NetHelperTokenPath() string {
	return filepath.Join(p.NetHelperDir(), "helper-control.token")
}
func (p Paths) ManagedCodexHome() string   { return filepath.Join(p.Home, "codex-home") }
func (p Paths) CodexAuthBackupDir() string { return filepath.Join(p.Home, "codex-auth-backup") }
func (p Paths) BrowserProfileDir() string  { return filepath.Join(p.Home, "browser-profile") }
func (p Paths) AntigravityProfileDir() string {
	return filepath.Join(p.Home, "profiles", "antigravity")
}
func (p Paths) ClaudeCLIProfileDir() string {
	return filepath.Join(p.Home, "profiles", "claude-cli")
}
func (p Paths) ClaudeDesktopProfileDir() string {
	return filepath.Join(p.Home, "profiles", "claude-desktop")
}
func (p Paths) FingerprintBrowserProfileDir() string {
	return filepath.Join(p.Home, "profiles", "fingerprint-browser")
}
func (p Paths) SigningKeyPath(keyID string) string {
	return filepath.Join(p.DeviceKeysDir(), keyID)
}

// SharedCodexHome returns the user's shared ~/.codex directory used by both
// OpenAI.Codex desktop and Codex CLI (preserving user config.toml, MCP servers,
// XAA settings, MCP OAuth credentials, and skills/).
func SharedCodexHome() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".codex"), nil
}

// Binding stores the enrolled device's non-upstream-secret identity and central gateway config.
type Binding struct {
	GPTSelection             *wire.GPTDeviceSelection `json:"gpt_selection,omitempty"`
	Subscription             *wire.DeviceSubscription `json:"subscription,omitempty"`
	Permissions              *wire.DevicePermissions  `json:"permissions,omitempty"`
	Quota                    *wire.AccountQuota       `json:"quota,omitempty"`
	DeviceID                 string                   `json:"device_id"`
	EmployeeID               string                   `json:"employee_id"`
	EmployeeEmail            string                   `json:"employee_email"`
	EmployeeName             string                   `json:"employee_name"`
	SK                       string                   `json:"sk"`
	SigningKeyID             string                   `json:"signing_key_id"`
	DevicePublicKey          string                   `json:"device_public_key"`
	DummyAccountID           string                   `json:"dummy_account_id"`
	DummyUserID              string                   `json:"dummy_user_id"`
	DummyJWTSecret           string                   `json:"dummy_jwt_secret"`
	PlanType                 string                   `json:"plan_type"`
	DefaultModel             string                   `json:"default_model"`
	AntigravityBindingActive bool                     `json:"antigravity_binding_active,omitempty"`
	AntigravityAccountActive bool                     `json:"antigravity_account_active,omitempty"`
	AntigravityPlanType      string                   `json:"antigravity_plan_type,omitempty"`
	ClaudeBindingActive      bool                     `json:"claude_binding_active,omitempty"`
	ClaudeAccountActive      bool                     `json:"claude_account_active,omitempty"`
	ClaudePlanType           string                   `json:"claude_plan_type,omitempty"`
	ClaudeSubscription       *wire.DeviceSubscription `json:"claude_subscription,omitempty"`
	ClaudeAccountEpoch       string                   `json:"claude_account_epoch,omitempty"`
	ClaudeEgressTimezone     string                   `json:"claude_egress_timezone,omitempty"`
	AvailableModels          []wire.ModelOption       `json:"available_models,omitempty"`
	ModelsUpdatedAt          string                   `json:"models_updated_at,omitempty"`
	LatestClientVersion      string                   `json:"latest_client_version,omitempty"`
	ServerURL                string                   `json:"server_url"`
	ServerDomain             string                   `json:"server_domain"`
	OrgCAFingerprint         string                   `json:"org_ca_fingerprint"`
	HasMTLS                  bool                     `json:"has_mtls,omitempty"`
	UpstreamProxy            string                   `json:"upstream_proxy,omitempty"`
	DaemonAPIAddr            string                   `json:"daemon_api_addr,omitempty"`
	DaemonProxyAddr          string                   `json:"daemon_proxy_addr,omitempty"`
	ClaudeProxyAddr          string                   `json:"claude_proxy_addr,omitempty"`
	ClaudeDesktopProxyAddr   string                   `json:"claude_desktop_proxy_addr,omitempty"`
	LocalHTTPSAddr           string                   `json:"local_https_addr,omitempty"`
	TransparentAddr          string                   `json:"transparent_addr,omitempty"`
	UpdatedAt                time.Time                `json:"updated_at"`
}

func (b *Binding) FillDefaults() {
	if b.DaemonAPIAddr == "" {
		b.DaemonAPIAddr = DefaultAPIAddr
	}
	if b.DaemonProxyAddr == "" {
		b.DaemonProxyAddr = DefaultProxyAddr
	}
	if b.LocalHTTPSAddr == "" {
		b.LocalHTTPSAddr = DefaultLocalHTTPSAddr
	}
	if b.TransparentAddr == "" {
		b.TransparentAddr = DefaultTransparentAddr
	}
	if b.PlanType == "" && !b.AntigravityBindingActive && !b.ClaudeBindingActive && !strings.HasPrefix(b.DeviceID, wire.ClaudeOnlyDevicePrefix) {
		b.PlanType = "pro"
	}
}

// SaveBinding writes binding.json atomically with 0600 permissions.
func (p Paths) SaveBinding(b *Binding) error {
	if err := os.MkdirAll(p.ConfigDir(), 0o700); err != nil {
		return err
	}
	b.FillDefaults()
	b.UpdatedAt = time.Now().UTC()
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(p.ConfigDir(), ".binding-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	_ = tmp.Chmod(0o600)
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, p.BindingPath()); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// LoadBinding loads binding.json from disk.
func (p Paths) LoadBinding() (*Binding, error) {
	raw, err := os.ReadFile(p.BindingPath())
	if err != nil {
		return nil, err
	}
	var b Binding
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("config: parse binding.json: %w", err)
	}
	b.FillDefaults()
	return &b, nil
}

// SaveSigningKey stores the Ed25519 private key via platform secretstore (DPAPI on Windows).
func (p Paths) SaveSigningKey(keyID string, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("config: invalid ed25519 private key")
	}
	return secretstore.SaveProtectedKey(p.SigningKeyPath(keyID), []byte(priv))
}

// LoadSigningKey loads and validates the Ed25519 signing key against expectedPubB64.
func (p Paths) LoadSigningKey(keyID, expectedPubB64 string) (ed25519.PrivateKey, error) {
	raw, err := secretstore.LoadProtectedKey(p.SigningKeyPath(keyID))
	if err != nil {
		return nil, fmt.Errorf("config: load signing key: %w", err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, errors.New("config: corrupted ed25519 private key length")
	}
	priv := ed25519.PrivateKey(raw)
	if expectedPubB64 != "" {
		actual := base64.StdEncoding.EncodeToString(priv[32:64])
		if actual != expectedPubB64 {
			return nil, errors.New("config: ed25519 keypair mismatch with binding.json")
		}
	}
	return priv, nil
}

// A managed web profile belongs to one upstream binding generation. The
// personal browser and the pre-selector profile remain untouched on disk.
func (p Paths) ManagedBrowserProfileDir(b *Binding) string {
	if b != nil && b.GPTSelection != nil && b.GPTSelection.CurrentID != "" {
		for _, option := range b.GPTSelection.Options {
			if option.ID == b.GPTSelection.CurrentID && option.BindingID != "" && !option.Legacy {
				return filepath.Join(p.Home, "browser-profiles", wire.Hash256(b.EmployeeID + "\x00" + option.ID + "\x00" + option.BindingID)[:32])
			}
		}
	}
	return p.BrowserProfileDir()
}
