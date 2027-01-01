package wire

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	Version = "1.6.230"

	// Server-minted, restricted IDs can never acquire ChatGPT privileges.
	ClaudeOnlyDevicePrefix = "dev_claude_"

	// Envelope and authentication headers (ReSub-compatible protocol shape).
	HeaderSK             = "X-Relay-SK"
	HeaderDeviceID       = "X-Relay-Device-ID"
	HeaderClientVersion  = "X-Relay-Client-Version"
	HeaderTs             = "X-Relay-Ts"
	HeaderNonce          = "X-Relay-Nonce"
	HeaderSignature      = "X-Relay-Signature"
	HeaderTrackingID     = "X-Relay-Tracking-ID"
	HeaderSurface        = "X-Relay-Surface"
	HeaderOriginalHost   = "X-Relay-Original-Host"
	HeaderClientStack    = "X-Relay-Client-Stack"
	HeaderHeaderOrder    = "X-Relay-Header-Order"
	HeaderTargetHost     = "X-Relay-Target-Host"
	HeaderTargetPort     = "X-Relay-Target-Port"
	HeaderLocalControl   = "X-Relay-Local-Control"
	HeaderBodyEncoding   = "X-Relay-Body-Encoding"
	HeaderServerFeatures = "X-Relay-Features"

	// DefaultMaxClockSkew is the ±5 minute window matching ReSub's gateway check.
	DefaultMaxClockSkew = 300 * time.Second

	// Recognized X-Relay-Client-Stack fingerprint profile names.
	ClientStackChromium152             = "chromium-152"
	ClientStackChromium159             = "chromium-159"
	ClientStackCodexRustls             = "codex-rustls"
	ClientStackClaudeCLINode           = "claude-cli-node"
	ClientStackClaudeCLINode21358      = "claude-cli-node-21358"
	ClientStackClaudeCLIAxios          = "claude-cli-axios"
	ClientStackClaudeCLIAxios21358     = "claude-cli-axios-21358"
	ClientStackClaudeDesktopElectron   = "claude-desktop-electron"
	ClientStackClaudeDesktopElectron45 = "claude-desktop-electron-45"
)

// Hash256 returns the lowercase hex SHA-256 digest of s.
func Hash256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// RandomHex returns n random bytes hex-encoded (length 2*n).
func RandomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// NewID generates a prefixed opaque identifier (e.g., "dev_<24 hex>").
func NewID(prefix string) (string, error) {
	h, err := RandomHex(12)
	if err != nil {
		return "", err
	}
	return prefix + "_" + h, nil
}

// NewTrackingID generates a time-ordered 32-hex tracking identifier.
func NewTrackingID() string {
	var b [16]byte
	nowMs := uint64(time.Now().UnixMilli())
	b[0] = byte(nowMs >> 40)
	b[1] = byte(nowMs >> 32)
	b[2] = byte(nowMs >> 24)
	b[3] = byte(nowMs >> 16)
	b[4] = byte(nowMs >> 8)
	b[5] = byte(nowMs)
	_, _ = rand.Read(b[6:])
	b[6] = (b[6] & 0x0f) | 0x70 // UUIDv7 version nibble
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// SignatureMessage constructs the canonical 7-field Ed25519 signing payload:
//
//	UPPER(method)|cleanPath|lower(skHash)|deviceID|clientVersion|ts|nonce
//
// Matching ReSub's protocol/wire.SignatureMessage specification:
//   - rawPath must parse as a request URI with empty scheme and host.
//   - cleanPath is path.Clean("/" + strings.TrimPrefix(u.EscapedPath(), "/")).
//   - None of the 7 fields may be empty or contain '|', '\r', or '\n'.
func SignatureMessage(method, rawPath, skHash, deviceID, clientVersion, ts, nonce string) ([]byte, error) {
	u, err := url.ParseRequestURI(rawPath)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return nil, errors.New("invalid signed request path")
	}
	cleanPath := path.Clean("/" + strings.TrimPrefix(u.EscapedPath(), "/"))
	parts := [7]string{
		strings.ToUpper(method),
		cleanPath,
		strings.ToLower(skHash),
		deviceID,
		clientVersion,
		ts,
		nonce,
	}
	for _, p := range parts {
		if p == "" || strings.IndexAny(p, "|\r\n") >= 0 {
			return nil, errors.New("invalid signed request field")
		}
	}
	return []byte(strings.Join(parts[:], "|")), nil
}

// SignEnvelope signs the 7-field payload with priv and returns Base64(Std).
func SignEnvelope(priv ed25519.PrivateKey, method, rawPath, sk, deviceID, clientVersion, ts, nonce string) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("invalid ed25519 private key length")
	}
	msg, err := SignatureMessage(method, rawPath, Hash256(sk), deviceID, clientVersion, ts, nonce)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, msg)
	return base64.StdEncoding.EncodeToString(sig), nil
}

type NonceStore interface {
	CheckAndMark(string, time.Time) bool
}

// VerifyEnvelope verifies timestamp skew, Ed25519 signature, and anti-replay nonce.
func VerifyEnvelope(
	pub ed25519.PublicKey,
	method, rawPath, skHash, deviceID, clientVersion, tsStr, nonce, sigB64 string,
	now time.Time,
	maxSkew time.Duration,
	nonces NonceStore,
) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid ed25519 public key")
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return errors.New("invalid timestamp")
	}
	if maxSkew <= 0 {
		maxSkew = DefaultMaxClockSkew
	}
	delta := now.Sub(time.Unix(ts, 0))
	if delta < 0 {
		delta = -delta
	}
	if delta > maxSkew {
		return fmt.Errorf("timestamp outside allowed window (%v)", maxSkew)
	}
	if len(nonce) < 16 || len(nonce) > 128 {
		return errors.New("invalid nonce length")
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid signature encoding")
	}
	msg, err := SignatureMessage(method, rawPath, skHash, deviceID, clientVersion, tsStr, nonce)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, sig) {
		return errors.New("signature verification failed")
	}
	if nonces != nil {
		key := deviceID + ":" + nonce
		if !nonces.CheckAndMark(key, now) {
			return errors.New("replayed nonce")
		}
	}
	return nil
}

// NonceCache provides bounded in-memory anti-replay protection with TTL.
type NonceCache struct {
	mu       sync.Mutex
	ttl      time.Duration
	maxItems int
	seen     map[string]time.Time
}

// NewNonceCache creates a NonceCache with the given TTL and capacity cap.
func NewNonceCache(ttl time.Duration, maxItems int) *NonceCache {
	if ttl <= 0 {
		ttl = DefaultMaxClockSkew * 2
	}
	if maxItems <= 0 {
		maxItems = 100_000
	}
	return &NonceCache{
		ttl:      ttl,
		maxItems: maxItems,
		seen:     make(map[string]time.Time),
	}
}

// CheckAndMark returns true if key has not been seen within TTL, marking it seen.
func (c *NonceCache) CheckAndMark(key string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	if exp, ok := c.seen[key]; ok && now.Before(exp) {
		return false
	}
	if len(c.seen) >= c.maxItems {
		for k, exp := range c.seen {
			if !now.Before(exp) {
				delete(c.seen, k)
			}
		}
		// If still full after purging expired entries, evict oldest quarter to prevent OOM.
		if len(c.seen) >= c.maxItems {
			toDelete := c.maxItems / 4
			for k := range c.seen {
				delete(c.seen, k)
				toDelete--
				if toDelete <= 0 {
					break
				}
			}
		}
	}
	c.seen[key] = now.Add(c.ttl)
	return true
}

// ----- Control Plane & Admin API Contract Types -----

type EnrollRequest struct {
	EnrollmentToken string `json:"enrollment_token"`
	MachineID       string `json:"machine_id"`
	Hostname        string `json:"hostname"`
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	ClientVersion   string `json:"client_version"`
	DevicePublicKey string `json:"device_public_key"` // Base64 Std Ed25519 public key
	RequestMTLS     bool   `json:"request_mtls,omitempty"`
}

// DeviceSubscription describes the default for a new device conversation.
// It never contains upstream identifiers, credentials or private route keys.
type DeviceSubscription struct {
	ID         string `json:"id,omitempty"`
	Name       string `json:"name,omitempty"`
	Plan       string `json:"plan"`
	ExpiresAt  string `json:"expires_at,omitempty"`
	Preferred  bool   `json:"preferred,omitempty"`
	MaxDevices int    `json:"max_devices,omitempty"`
}

type EnrollResponse struct {
	Subscription             *DeviceSubscription `json:"subscription,omitempty"`
	Permissions              *DevicePermissions  `json:"permissions,omitempty"`
	DeviceID                 string              `json:"device_id"`
	EmployeeID               string              `json:"employee_id"`
	EmployeeEmail            string              `json:"employee_email"`
	EmployeeName             string              `json:"employee_name"`
	SK                       string              `json:"sk"`
	DummyAccountID           string              `json:"dummy_account_id"`
	DummyUserID              string              `json:"dummy_user_id"`
	DummyJWTSecret           string              `json:"dummy_jwt_secret"`
	PlanType                 string              `json:"plan_type"`
	DefaultModel             string              `json:"default_model"`
	AvailableModels          []ModelOption       `json:"available_models,omitempty"`
	ModelsUpdatedAt          string              `json:"models_updated_at,omitempty"`
	LatestClientVersion      string              `json:"latest_client_version,omitempty"`
	AntigravityBindingActive bool                `json:"antigravity_binding_active,omitempty"`
	AntigravityAccountActive bool                `json:"antigravity_account_active,omitempty"`
	AntigravityPlanType      string              `json:"antigravity_plan_type,omitempty"`
	ClaudeBindingActive      bool                `json:"claude_binding_active,omitempty"`
	ClaudeAccountActive      bool                `json:"claude_account_active,omitempty"`
	ClaudePlanType           string              `json:"claude_plan_type,omitempty"`
	ClaudeSubscription       *DeviceSubscription `json:"claude_subscription,omitempty"`
	ClaudeAccountEpoch       string              `json:"claude_account_epoch,omitempty"`
	ClaudeEgressTimezone     string              `json:"claude_egress_timezone,omitempty"`
	ServerDomain             string              `json:"server_domain"`
	OrgCAFingerprint         string              `json:"org_ca_fingerprint"`
	ClientCertPEM            string              `json:"client_cert_pem,omitempty"`
	ClientKeyPEM             string              `json:"client_key_pem,omitempty"`
}

// ModelPreset describes one live upstream effort/model routing step (e.g. from
// ChatGPT's slider_settings or versions[].intelligence_presets).
type ModelPreset struct {
	ID              string   `json:"id,omitempty"`
	Title           string   `json:"title,omitempty"`            // short label, e.g. "轻度","中","高","极高","最高","Pro","即时"
	SelectedTitle   string   `json:"selected_title,omitempty"`   // pill label suffix, e.g. "轻度","Pro","即时"
	SelectedVersion string   `json:"selected_version,omitempty"` // pill model short name, e.g. "6.3 Astra","6.2 Sol"
	ModelSlug       string   `json:"model_slug"`                 // actual upstream wire slug to send
	ThinkingEffort  string   `json:"thinking_effort,omitempty"`  // canonical effort: "low"|"medium"|"high"|"xhigh"|"max"|"ultra"|""
	Lane            string   `json:"lane,omitempty"`             // "instant"|"thinking"|"thinking_plus_plus"|"pro"|"auto"
	SpeedTiers      []string `json:"speed_tiers,omitempty"`      // allowlisted speed tiers, e.g. ["fast"] or ["fast","ultrafast"]
	HighUsage       bool     `json:"high_usage,omitempty"`       // true for Pro/Ultra high-consumption tier
}

// ModelOption describes one live official model available from OpenAI.
type ModelOption struct {
	Slug                   string        `json:"slug"`
	DisplayName            string        `json:"display_name,omitempty"`
	ShortName              string        `json:"short_name,omitempty"`
	Description            string        `json:"description,omitempty"`
	Visibility             string        `json:"visibility,omitempty"`
	Priority               int           `json:"priority,omitempty"`
	Source                 string        `json:"source,omitempty"`                   // "codex" | "web"
	ModelLane              string        `json:"model_lane,omitempty"`               // allowlisted: "auto"|"instant"|"thinking"|"thinking_mini"|"thinking_plus_plus"|"pro"
	ModelVersion           string        `json:"model_version,omitempty"`            // version identifier, e.g. "6.3" or "6.2"
	Group                  string        `json:"group,omitempty"`                    // "primary" | "legacy"
	DefaultReasoningEffort string        `json:"default_reasoning_effort,omitempty"` // allowlisted: "low"|"medium"|"high"|"xhigh"|"max"|"ultra"|"persistent"
	ReasoningType          string        `json:"reasoning_type,omitempty"`           // allowlisted: "auto"|"none"|"reasoning"|"pro"
	FixedThinkingEffort    string        `json:"fixed_thinking_effort,omitempty"`    // allowlisted single fixed level reported by upstream (e.g. "medium")
	MinimalClientVersion   string        `json:"minimal_client_version,omitempty"`   // e.g. "0.177.0"
	ReasoningEfforts       []string      `json:"reasoning_efforts,omitempty"`        // nil: unknown; ["auto"]: no multi-level manual control.
	SpeedTiers             []string      `json:"speed_tiers,omitempty"`              // allowlisted speed tiers, e.g. ["fast"] or ["fast","ultrafast"]
	SupportedModes         []string      `json:"supported_modes,omitempty"`          // nil: no explicit mode restriction.
	IsDefaultRouter        bool          `json:"is_default_router,omitempty"`        // true for ChatGPT's "默认" effort-driven model router
	DefaultPresetIndex     int           `json:"default_preset_index,omitempty"`     // initial index into Presets when Presets is non-empty
	Presets                []ModelPreset `json:"presets,omitempty"`                  // live upstream effort/model presets (slider_settings / intelligence_presets)
}

// NormalizeClientVersion validates and normalizes a dotted numeric client semver (e.g. "0.177.0").
// Returns "" for empty, malformed, or non-numeric strings so untrusted metadata can never pass through.
func NormalizeClientVersion(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if s == "" || len(s) > 32 {
		return ""
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return ""
	}
	norm := make([]string, len(parts))
	for i, p := range parts {
		if p == "" || len(p) > 8 {
			return ""
		}
		for j := 0; j < len(p); j++ {
			if p[j] < '0' || p[j] > '9' {
				return ""
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return ""
		}
		norm[i] = strconv.Itoa(n)
	}
	return strings.Join(norm, ".")
}

// CompareSemver compares two numeric dotted versions (e.g. "0.174.0" vs "0.177.0").
// Returns -1 if a < b, 0 if a == b, +1 if a > b. Unparseable versions compare equal to "".
func CompareSemver(a, b string) int {
	na := NormalizeClientVersion(a)
	nb := NormalizeClientVersion(b)
	if na == nb {
		return 0
	}
	if na == "" {
		return -1
	}
	if nb == "" {
		return 1
	}
	pa := strings.Split(na, ".")
	pb := strings.Split(nb, ".")
	maxLen := len(pa)
	if len(pb) > maxLen {
		maxLen = len(pb)
	}
	for i := 0; i < maxLen; i++ {
		var va, vb int
		if i < len(pa) {
			va, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			vb, _ = strconv.Atoi(pb[i])
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

// ModelCatalog holds a non-secret live model catalog snapshot synced from OpenAI.
type ModelCatalog struct {
	AccountID     string        `json:"-"` // In-memory catalog ownership only, never sent to clients.
	ClientVersion string        `json:"-"` // Codex client_version used to fetch this catalog, never sent to clients.
	DefaultModel  string        `json:"default_model,omitempty"`
	Models        []ModelOption `json:"models,omitempty"`
	UpdatedAt     time.Time     `json:"updated_at"`
	Source        string        `json:"source,omitempty"`   // "live" | "passive" | "cache"
	Endpoint      string        `json:"endpoint,omitempty"` // "/backend-api/codex/models" | "/backend-api/models"
	Error         string        `json:"error,omitempty"`
}

// QuotaEstimate is the API equivalent at the snapshot time. With status
// "exhausted", the total equals observed spend and there are no projections.
// These amounts never represent a provider credit balance.
type QuotaEstimate struct {
	// Same priced traffic at included-plan speed weights. This remains
	// a reference, not an account balance or a purchased-credit amount.
	PlanUsedUSD        *float64 `json:"plan_used_usd,omitempty"`
	PlanTotalUSD       *float64 `json:"plan_total_usd,omitempty"`
	ImageUnsplitTokens int64    `json:"image_unsplit_tokens,omitempty"`
	// For an admin projection, these tokens are excluded from every USD
	// figure. Missing model prices are never substituted into the ledger.
	UnpricedTokens int64   `json:"unpriced_tokens,omitempty"`
	UsedUSD        float64 `json:"used_usd"`
	TotalUSD       float64 `json:"total_usd"`
	RemainingUSD   float64 `json:"remaining_usd"`
	// Earlier cumulative API equivalents in this exact reset window.
	Checkpoints []QuotaCheckpoint `json:"checkpoints,omitempty"`
}

type QuotaCheckpoint struct {
	UsedPercent float64 `json:"used_percent"`
	UsedUSD     float64 `json:"used_usd"`
	TotalUSD    float64 `json:"total_usd"`
}

type QuotaWindow struct {
	// Only set on display snapshots assembled from independent observations.
	ObservedAt *time.Time `json:"observed_at,omitempty"`
	// A passive provider rejection can precede a rounded utilization of 100%.
	// Bind it to this window only, without changing the measured percentage.
	BlockedUntil       time.Time      `json:"-"`
	Estimate           *QuotaEstimate `json:"estimate,omitempty"`
	EstimateStatus     string         `json:"estimate_status,omitempty"`
	UsedPercent        float64        `json:"used_percent"`
	RemainingPercent   float64        `json:"remaining_percent"`
	LimitWindowSeconds int64          `json:"limit_window_seconds"`
	ResetAfterSeconds  int64          `json:"reset_after_seconds"`
	ResetAt            *time.Time     `json:"reset_at,omitempty"`
}

type QuotaBucket struct {
	Name            string       `json:"name,omitempty"`
	Allowed         bool         `json:"allowed"`
	LimitReached    bool         `json:"limit_reached"`
	PrimaryWindow   *QuotaWindow `json:"primary_window,omitempty"`
	SecondaryWindow *QuotaWindow `json:"secondary_window,omitempty"`
}

type QuotaCredits struct {
	HasCredits bool   `json:"has_credits"`
	Unlimited  bool   `json:"unlimited"`
	Balance    string `json:"balance,omitempty"`
}

type QuotaResetCredits struct {
	AvailableCount int         `json:"available_count"`
	NextExpiresAt  *time.Time  `json:"next_expires_at,omitempty"`
	ExpiresAt      []time.Time `json:"expires_at,omitempty"`
	DetailsFetched bool        `json:"details_fetched,omitempty"`
}

type AccountQuota struct {
	PlanType     string             `json:"plan_type,omitempty"`
	RateLimit    *QuotaBucket       `json:"rate_limit,omitempty"`
	CodeReview   *QuotaBucket       `json:"code_review,omitempty"`
	Additional   []QuotaBucket      `json:"additional,omitempty"`
	Credits      *QuotaCredits      `json:"credits,omitempty"`
	ResetCredits *QuotaResetCredits `json:"reset_credits,omitempty"`
	FetchedAt    time.Time          `json:"fetched_at"`
	Source       string             `json:"source,omitempty"` // "live" | "passive" | "cache"
	Error        string             `json:"error,omitempty"`  // sanitized Chinese error only
}

type DevicePermissions struct {
	AllowDots            bool `json:"allow_dots"`
	AllowThirdPartyOAuth bool `json:"allow_third_party_oauth"`
	WebSingleDevice      bool `json:"web_single_device"`
}

type BootstrapResponse struct {
	GPTSelection             *GPTDeviceSelection `json:"gpt_selection,omitempty"`
	Subscription             *DeviceSubscription `json:"subscription,omitempty"`
	Records                  *RecordPage         `json:"records,omitempty"`
	Usage                    *UsageSnapshot      `json:"usage,omitempty"`
	Permissions              *DevicePermissions  `json:"permissions,omitempty"`
	Quota                    *AccountQuota       `json:"quota,omitempty"`
	DeviceID                 string              `json:"device_id"`
	EmployeeID               string              `json:"employee_id"`
	EmployeeEmail            string              `json:"employee_email"`
	DummyAccountID           string              `json:"dummy_account_id"`
	DummyUserID              string              `json:"dummy_user_id"`
	PlanType                 string              `json:"plan_type"`
	DefaultModel             string              `json:"default_model"`
	AvailableModels          []ModelOption       `json:"available_models,omitempty"`
	ModelsUpdatedAt          string              `json:"models_updated_at,omitempty"`
	LatestClientVersion      string              `json:"latest_client_version,omitempty"`
	ServerDomain             string              `json:"server_domain"`
	GatewayURLs              []string            `json:"gateway_urls"`
	BindingActive            bool                `json:"binding_active"`
	AccountActive            bool                `json:"account_active"`
	AntigravityBindingActive bool                `json:"antigravity_binding_active,omitempty"`
	AntigravityAccountActive bool                `json:"antigravity_account_active,omitempty"`
	AntigravityPlanType      string              `json:"antigravity_plan_type,omitempty"`
	ClaudeBindingActive      bool                `json:"claude_binding_active,omitempty"`
	ClaudeAccountActive      bool                `json:"claude_account_active,omitempty"`
	ClaudePlanType           string              `json:"claude_plan_type,omitempty"`
	ClaudeSubscription       *DeviceSubscription `json:"claude_subscription,omitempty"`
	ClaudeAccountEpoch       string              `json:"claude_account_epoch,omitempty"`
	ClaudeEgressTimezone     string              `json:"claude_egress_timezone,omitempty"`
	OrgCAFingerprint         string              `json:"org_ca_fingerprint"`
	ServerTime               string              `json:"server_time"`
}

// DeviceBootstrapResponse is an alias for BootstrapResponse.
type DeviceBootstrapResponse = BootstrapResponse

type APIError struct {
	Error APIErrorBody `json:"error"`
}

type APIErrorBody struct {
	Code      string `json:"code"`
	Type      string `json:"type"`
	Layer     string `json:"layer"`
	Retryable bool   `json:"retryable"`
	Message   string `json:"message"`
}

// ----- Browser CLI Login Flow Contract Types -----

type CLIAuthStartRequest struct {
	MachineID       string `json:"machine_id"`
	Hostname        string `json:"hostname"`
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	ClientVersion   string `json:"client_version"`
	DevicePublicKey string `json:"device_public_key"` // Base64 Std Ed25519 public key
	RequestMTLS     bool   `json:"request_mtls,omitempty"`
}

type CLIAuthStartResponse struct {
	State           string `json:"state"`
	UserCode        string `json:"user_code,omitempty"`
	AuthorizeURL    string `json:"authorize_url"`
	ExpiresAt       string `json:"expires_at"`
	PollIntervalSec int    `json:"poll_interval_sec"`
}

type CLIAuthPollResponse struct {
	State      string          `json:"state"`
	Status     string          `json:"status"` // pending, approved, consumed, denied, expired
	ExpiresAt  string          `json:"expires_at,omitempty"`
	Enrollment *EnrollResponse `json:"enrollment,omitempty"`
}

// ----- Release Distribution & Auto-Update Contract Types -----

type ReleaseArtifact struct {
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Filename string `json:"filename"`
	URL      string `json:"url"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size,omitempty"`
}

type ReleaseManifest struct {
	Version     string            `json:"version"`
	PublishedAt string            `json:"published_at,omitempty"`
	Notes       string            `json:"notes,omitempty"`
	Artifacts   []ReleaseArtifact `json:"artifacts"`
}
