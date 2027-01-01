package dummyauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// First-party Anthropic OAuth 2.0 client IDs observed empirically in Claude Code CLI
	// and Claude Desktop (v19.x Electron bundle).
	ClaudeOAuthClientID                    = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
	ClaudeDesignOAuthClientID              = "59637612-477b-4836-a601-b0589eda7704"
	ClaudeChatsOAuthClientID               = "00000000-0000-4000-8000-00000000c4a9"
	ClaudeDesktopOAuthClientID             = "a473d7bb-17ac-43a7-abc0-a1343d7c2805"
	ClaudeDesktopInferenceOAuthClientID    = "89355bc3-cbfd-4382-905b-976645cad410"
	ClaudeDesktopConfigOAuthClientID       = "eecb31a3-ffc9-4391-83ba-d63733df2f47"
	ClaudeDesktopAltInferenceOAuthClientID = "c2828930-6f78-4856-b5f2-7aa7e5f40afe"
	ClaudeDesktopWebOAuthClientID          = "3b6a227a-0bc2-4c10-91b0-72226730d013"

	// Unmistakable synthetic dummy credential markers (never real Anthropic secrets).
	ClaudeDummyAuthCode      = "rly_claude_dummy_code"
	ClaudeDummyAccessPrefix  = "sk-ant-oat01-rly-dummy-"
	ClaudeDummyRefreshPrefix = "sk-ant-ort01-rly-dummy-"
	ClaudeDummySessionPrefix = "sk-ant-sid01-rly-dummy-"
	ClaudeDummyAPIKeyPrefix  = "sk-ant-api03-rly-dummy-"
)

// ClaudeDefaultScopes lists the canonical Anthropic OAuth scopes requested by Claude CLI.
var ClaudeDefaultScopes = []string{
	"user:profile",
	"user:inference",
	"user:sessions:claude_code",
	"user:mcp_servers",
	"user:file_upload",
	"user:plugins",
}

// IsClaudeOAuthClientID reports whether clientID is a recognized first-party Claude OAuth client.
func IsClaudeOAuthClientID(clientID string) bool {
	id := strings.TrimSpace(clientID)
	return id == ClaudeOAuthClientID ||
		id == ClaudeDesignOAuthClientID ||
		id == ClaudeChatsOAuthClientID ||
		id == ClaudeDesktopOAuthClientID ||
		id == ClaudeDesktopInferenceOAuthClientID ||
		id == ClaudeDesktopConfigOAuthClientID ||
		id == ClaudeDesktopAltInferenceOAuthClientID ||
		id == ClaudeDesktopWebOAuthClientID
}

// ResolveClaudeOAuthScopes merges safe requested Anthropic OAuth scopes (e.g. org:desktop_config,
// claude_code_settings:read, user:claude_docs, user:projects:read/write) with ClaudeDefaultScopes.
func ResolveClaudeOAuthScopes(requested string) []string {
	out := make([]string, 0, len(ClaudeDefaultScopes)+4)
	seen := make(map[string]struct{}, len(ClaudeDefaultScopes)+4)
	add := func(tok string) {
		tok = strings.TrimSpace(tok)
		if len(tok) < 3 || len(tok) > 64 {
			return
		}
		for i := 0; i < len(tok); i++ {
			c := tok[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ':' || c == '_' || c == '-') {
				return
			}
		}
		low := strings.ToLower(tok)
		if !strings.HasPrefix(low, "user:") && !strings.HasPrefix(low, "org:") && !strings.HasPrefix(low, "claude_code_") {
			return
		}
		if _, dup := seen[tok]; dup {
			return
		}
		seen[tok] = struct{}{}
		out = append(out, tok)
	}
	for _, s := range ClaudeDefaultScopes {
		add(s)
	}
	for _, tok := range strings.Fields(requested) {
		add(tok)
	}
	return out
}

// ResolveClaudeOAuthScope returns a space-separated scope string including any safe requested scopes.
func ResolveClaudeOAuthScope(requested string) string {
	return strings.Join(ResolveClaudeOAuthScopes(requested), " ")
}

func claudeIdentitySeed(id Identity) string {
	_, dummyAcct := ResolveIdentityIDs(id)
	if s := strings.TrimSpace(dummyAcct); s != "" {
		return s
	}
	if s := strings.TrimSpace(id.DeviceID); s != "" {
		return s
	}
	if s := strings.TrimSpace(id.DummyUserID); s != "" {
		return s
	}
	return "device"
}

func deterministicRFC4122UUID(namespace, seed string) string {
	sum := sha256.Sum256([]byte(namespace + ":" + seed))
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x40 // RFC 4122 version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant 10xx
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ClaudeDummyOrgUUID returns a deterministic valid RFC 4122 UUID representing
// the employee device's synthetic Claude organization (zero real upstream org UUIDs).
func ClaudeDummyOrgUUID(id Identity) string {
	return deterministicRFC4122UUID("claude-org", claudeIdentitySeed(id))
}

// ClaudeDummyAccountUUID returns a deterministic valid RFC 4122 UUID representing
// the employee device's synthetic Claude account, strictly distinct from ClaudeDummyOrgUUID.
func ClaudeDummyAccountUUID(id Identity) string {
	return deterministicRFC4122UUID("claude-account", claudeIdentitySeed(id))
}

func sanitizeClaudeTokenSegment(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "device"
	}
	return b.String()
}

// MintClaudeDummyAccessToken mints an unmistakable device-bound synthetic Claude OAuth
// access token prefixed with ClaudeDummyAccessPrefix (zero real Anthropic credentials).
func MintClaudeDummyAccessToken(id Identity) (string, error) {
	devID := strings.TrimSpace(id.DeviceID)
	if devID == "" {
		return "", errors.New("dummyauth: device_id is required")
	}
	_, dummyAcct := ResolveIdentityIDs(id)
	acctSeg := sanitizeClaudeTokenSegment(dummyAcct)

	var nonce [8]byte
	_, _ = rand.Read(nonce[:])
	nonceHex := hex.EncodeToString(nonce[:])

	secret := id.HMACSecret
	if secret == "" {
		secret = "relay-local-unsigned:" + devID
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("claude-access|" + devID + "|" + acctSeg + "|" + nonceHex))
	sigHex := hex.EncodeToString(mac.Sum(nil)[:16])

	return ClaudeDummyAccessPrefix + acctSeg + "-" + nonceHex + "-" + sigHex, nil
}

// ClaudeDummyRefreshToken returns the deterministic synthetic Claude OAuth refresh token for id.
func ClaudeDummyRefreshToken(id Identity) string {
	return ClaudeDummyRefreshPrefix + sanitizeClaudeTokenSegment(claudeIdentitySeed(id))
}

// ClaudeDummySessionKey returns the deterministic synthetic Claude web/desktop sessionKey for id.
func ClaudeDummySessionKey(id Identity) string {
	return ClaudeDummySessionPrefix + sanitizeClaudeTokenSegment(claudeIdentitySeed(id))
}

// IsClaudeDummyToken reports whether tok is a syntactically clean Relay synthetic Claude
// credential (access, refresh, session, API key dummy prefix, or dummy auth code).
// Real Anthropic tokens (sk-ant-oat01-..., sk-ant-ort01-..., sk-ant-sid01-..., sk-ant-api03-...)
// without the `-rly-dummy-` marker ALWAYS return false.
func IsClaudeDummyToken(tok string) bool {
	s := strings.TrimSpace(tok)
	if s == "" || len(s) > 4096 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	if s == ClaudeDummyAuthCode {
		return true
	}
	for _, pfx := range []string{
		ClaudeDummyAccessPrefix,
		ClaudeDummyRefreshPrefix,
		ClaudeDummySessionPrefix,
		ClaudeDummyAPIKeyPrefix,
	} {
		if strings.HasPrefix(s, pfx) && len(s) > len(pfx) {
			return true
		}
	}
	return false
}

func claudePlanFields(rawPlan string) (subscriptionType, rateLimitTier string) {
	s := strings.ToLower(strings.TrimSpace(rawPlan))
	switch s {
	case "max_20x", "default_claude_max_20x":
		return "max", "default_claude_max_20x"
	case "max_5x", "default_claude_max_5x":
		return "max", "default_claude_max_5x"
	case "max", "claude_max", "default_claude_max":
		return "max", "default_claude_max_5x"
	case "team", "claude_team", "default_claude_team":
		return "team", "default_claude_team"
	case "enterprise", "claude_enterprise", "default_claude_enterprise":
		return "enterprise", "default_claude_enterprise"
	case "free", "claude_free", "default_claude_free":
		return "free", "default_claude_free"
	default:
		return "pro", "default_claude_pro"
	}
}

// BuildClaudeCredentialsJSON builds the isolated Claude Code `.credentials.json` payload
// (`claudeAiOauth` schema) as pure UTF-8 JSON without BOM, using only synthetic dummy credentials.
func BuildClaudeCredentialsJSON(id Identity) ([]byte, string, error) {
	accessTok, err := MintClaudeDummyAccessToken(id)
	if err != nil {
		return nil, "", err
	}
	subType, rateTier := claudePlanFields(id.PlanType)
	expMs := time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	scopes := append([]string(nil), ClaudeDefaultScopes...)

	doc := map[string]any{
		"claudeAiOauth": map[string]any{
			"accessToken":      accessTok,
			"refreshToken":     ClaudeDummyRefreshToken(id),
			"expiresAt":        expMs,
			"scopes":           scopes,
			"subscriptionType": subType,
			"rateLimitTier":    rateTier,
		},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, "", err
	}
	return raw, accessTok, nil
}

// BuildClaudeConfigJSON builds the isolated Claude Code `.claude.json` payload as pure UTF-8
// JSON without BOM, pre-marking onboarding complete and populating only synthetic dummy identity.
func BuildClaudeConfigJSON(id Identity) ([]byte, error) {
	if strings.TrimSpace(id.DeviceID) == "" {
		return nil, errors.New("dummyauth: device_id is required")
	}
	email := strings.TrimSpace(id.Email)
	if email == "" {
		email = "employee@relay.local"
	}
	displayName := email
	if local, _, ok := strings.Cut(email, "@"); ok && strings.TrimSpace(local) != "" {
		displayName = strings.TrimSpace(local)
	}
	doc := map[string]any{
		"hasCompletedOnboarding": true,
		"lastOnboardingVersion":  "2.1.310",
		"oauthAccount": map[string]any{
			"accountUuid":      ClaudeDummyAccountUUID(id),
			"emailAddress":     email,
			"organizationUuid": ClaudeDummyOrgUUID(id),
			"organizationName": "Relay Managed Organization",
			"billingType":      "stripe_subscription",
			"displayName":      displayName,
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}
