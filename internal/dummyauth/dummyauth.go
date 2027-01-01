package dummyauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	defaultOpenAIClientID = "app_EMoamEEZ73f0CkXaXp7hrann"
	defaultAPIAudience    = "https://api.openai.com/v1"
)

// Claims represents the decoded fields of a ChatGPT/Codex or Antigravity dummy JWT.
type Claims struct {
	Issuer            string
	Audience          []string
	ClientID          string
	Scope             []string
	JTI               string
	Email             string
	EmailVerified     bool
	Subject           string
	DeviceID          string
	DummyAccountID    string
	Provider          string
	ChatGPTAcctID     string
	ChatGPTUserID     string
	ChatGPTAcctUserID string
	UserID            string
	PlanType          string
	Exp               int64
}

// Identity holds the non-secret employee/device profile used to mint dummy auth artifacts.
type Identity struct {
	DeviceID       string
	DummyAccountID string
	DummyUserID    string
	Email          string
	PlanType       string
	HMACSecret     string // Per-device secret so the gateway can cryptographically verify dummy JWTs.
}

// NormalizePlanType maps plan labels onto valid ChatGPT/Codex plan tiers (matching ReSub's codexPlanType).
func NormalizePlanType(tier string) string {
	s := strings.ToLower(strings.TrimSpace(tier))
	switch s {
	case "dedicated_plus":
		return "plus"
	case "dedicated_pro", "dedicated_pro_100", "dedicated_pro_200":
		return "pro"
	}
	s = strings.TrimPrefix(s, "chatgpt_")
	switch s {
	case "pro", "plus", "team", "promax", "prolite", "business", "enterprise",
		"self_serve_business_prolite", "self_serve_business_usage_based":
		return s
	default:
		return "pro"
	}
}

// MintDummyJWT constructs a locally-decodable OpenAI-shaped access_token JWT signed with HS256.
// If HMACSecret is empty, it uses a deterministic dummy signature (still locally decodable by official CLI).
func MintDummyJWT(id Identity) (string, error) {
	return mintDummyToken(id, false)
}

// MintDummyAccessToken mints an OpenAI-shaped access_token JWT with aud, client_id, scp, jti,
// email/email_verified, and https://api.openai.com/{auth,profile} claims (zero real PII).
func MintDummyAccessToken(id Identity) (string, error) {
	return mintDummyToken(id, false)
}

// MintDummyIDToken mints an OpenAI-shaped OIDC id_token JWT distinct from access_token
// (aud=[app_EMoamEEZ73f0CkXaXp7hrann], auth_time, email, email_verified, jti, auth & profile claims).
func MintDummyIDToken(id Identity) (string, error) {
	return mintDummyToken(id, true)
}

// ResolveIdentityIDs returns the canonical (dummyUserID, dummyAccountID) pair
// used in dummy JWT claims, auth.json, and Desktop owner-shard hashing.
func ResolveIdentityIDs(id Identity) (userID, accountID string) {
	accountID = strings.TrimSpace(id.DummyAccountID)
	if accountID == "" && strings.TrimSpace(id.DeviceID) != "" {
		accountID = "acc_rly_" + strings.ReplaceAll(strings.TrimSpace(id.DeviceID), "-", "")
	}
	userID = strings.TrimSpace(id.DummyUserID)
	if userID == "" && accountID != "" {
		userID = "user-relay-" + accountID
	}
	return userID, accountID
}

func mintDummyToken(id Identity, isIDToken bool) (string, error) {
	if strings.TrimSpace(id.DeviceID) == "" {
		return "", errors.New("dummyauth: device_id is required")
	}
	dummyUser, dummyAcct := ResolveIdentityIDs(id)
	email := strings.TrimSpace(id.Email)
	if email == "" {
		email = "employee@relay.local"
	}
	plan := NormalizePlanType(id.PlanType)

	now := time.Now().UTC()
	exp := time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC)

	var jtiBuf [12]byte
	_, _ = rand.Read(jtiBuf[:])
	jtiPrefix := "rly-at-"
	if isIDToken {
		jtiPrefix = "rly-id-"
	}
	jti := jtiPrefix + hex.EncodeToString(jtiBuf[:])

	header := map[string]any{
		"alg": "HS256",
		"typ": "JWT",
		"kid": "relay-dummy-v1",
	}
	payload := map[string]any{
		"iss":                    "https://auth.openai.com",
		"sub":                    dummyUser,
		"email":                  email,
		"email_verified":         true,
		"iat":                    now.Unix(),
		"exp":                    exp.Unix(),
		"jti":                    jti,
		"relay_device_id":        id.DeviceID,
		"relay_dummy_account_id": dummyAcct,
		"https://api.openai.com/profile": map[string]any{
			"email":          email,
			"email_verified": true,
		},
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id":                dummyAcct,
			"chatgpt_user_id":                   dummyUser,
			"chatgpt_account_user_id":           dummyUser + "__" + dummyAcct,
			"user_id":                           dummyUser,
			"chatgpt_plan_type":                 plan,
			"chatgpt_account_is_fedramp":        false,
			"chatgpt_subscription_active_start": now.Format(time.RFC3339),
			"chatgpt_subscription_active_until": exp.Format(time.RFC3339),
			"organizations": []map[string]any{
				{"id": "org-relay", "is_default": true, "role": "owner"},
			},
		},
	}
	if isIDToken {
		payload["aud"] = []string{defaultOpenAIClientID}
		payload["auth_time"] = now.Unix()
		payload["name"] = email
	} else {
		payload["aud"] = []string{defaultAPIAudience}
		payload["client_id"] = defaultOpenAIClientID
		payload["scp"] = []string{"openid", "profile", "email", "offline_access"}
	}

	hdrBytes, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	payBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)

	secret := id.HMACSecret
	if secret == "" {
		secret = "relay-local-unsigned:" + id.DeviceID
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, nil
}

// ParseUnverifiedClaims decodes the JWT payload without verifying the signature.
func ParseUnverifiedClaims(token string) (*Claims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil, errors.New("dummyauth: malformed jwt")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("dummyauth: decode payload: %w", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("dummyauth: parse payload: %w", err)
	}
	c := &Claims{
		Issuer:         strField(m, "iss"),
		Audience:       strSliceField(m, "aud"),
		ClientID:       strField(m, "client_id"),
		Scope:          strSliceField(m, "scp"),
		JTI:            strField(m, "jti"),
		Email:          strField(m, "email"),
		Subject:        strField(m, "sub"),
		DeviceID:       strField(m, "relay_device_id"),
		DummyAccountID: strField(m, "relay_dummy_account_id"),
		Provider:       strField(m, "relay_provider"),
	}
	if verified, ok := m["email_verified"].(bool); ok {
		c.EmailVerified = verified
	}
	if exp, ok := m["exp"].(float64); ok {
		c.Exp = int64(exp)
	}
	if profileObj, ok := m["https://api.openai.com/profile"].(map[string]any); ok {
		if c.Email == "" {
			c.Email = strField(profileObj, "email")
		}
		if verified, ok := profileObj["email_verified"].(bool); ok {
			c.EmailVerified = verified
		}
	}
	if authObj, ok := m["https://api.openai.com/auth"].(map[string]any); ok {
		c.ChatGPTAcctID = strField(authObj, "chatgpt_account_id")
		c.ChatGPTUserID = strField(authObj, "chatgpt_user_id")
		c.ChatGPTAcctUserID = strField(authObj, "chatgpt_account_user_id")
		c.UserID = strField(authObj, "user_id")
		c.PlanType = strField(authObj, "chatgpt_plan_type")
	}
	return c, nil
}

// VerifyDummyJWT verifies the HS256 signature and expiration of token using hmacSecret.
func VerifyDummyJWT(token, hmacSecret string, now time.Time) (*Claims, error) {
	if hmacSecret == "" {
		return nil, errors.New("dummyauth: empty hmac secret")
	}
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil, errors.New("dummyauth: malformed jwt")
	}
	signingInput := parts[0] + "." + parts[1]
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("dummyauth: invalid signature encoding")
	}
	mac := hmac.New(sha256.New, []byte(hmacSecret))
	mac.Write([]byte(signingInput))
	expected := mac.Sum(nil)
	if !hmac.Equal(sigBytes, expected) {
		return nil, errors.New("dummyauth: invalid jwt signature")
	}
	claims, err := ParseUnverifiedClaims(token)
	if err != nil {
		return nil, err
	}
	if claims.Exp > 0 && now.Unix() > claims.Exp {
		return nil, errors.New("dummyauth: jwt expired")
	}
	return claims, nil
}

// BuildDesktopAuthJSON produces the exact Codex CLI / ChatGPT Desktop auth.json
// structure with distinct OpenAI-shaped id_token and access_token dummy JWTs
// (zero real credentials or real upstream PII).
func BuildDesktopAuthJSON(id Identity) ([]byte, string, error) {
	idToken, err := MintDummyIDToken(id)
	if err != nil {
		return nil, "", err
	}
	accessToken, err := MintDummyAccessToken(id)
	if err != nil {
		return nil, "", err
	}
	_, dummyAcct := ResolveIdentityIDs(id)
	now := time.Now().UTC()
	doc := map[string]any{
		"OPENAI_API_KEY": nil,
		"auth_mode":      "chatgpt",
		"tokens": map[string]any{
			"id_token":      idToken,
			"access_token":  accessToken,
			"refresh_token": "rly-dummy-refresh-" + dummyAcct,
			"account_id":    dummyAcct,
		},
		"last_refresh": now.Format(time.RFC3339Nano),
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, "", err
	}
	return out, accessToken, nil
}

// BuildDummySessionJSON builds a safe /api/auth/session payload containing zero real secrets.
func BuildDummySessionJSON(id Identity) ([]byte, error) {
	jwtStr, err := MintDummyJWT(id)
	if err != nil {
		return nil, err
	}
	dummyUser, dummyAcct := ResolveIdentityIDs(id)
	email := strings.TrimSpace(id.Email)
	if email == "" {
		email = "employee@relay.local"
	}
	doc := map[string]any{
		"user": map[string]any{
			"id":    dummyUser,
			"email": email,
			"name":  email,
		},
		"expires":      time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339),
		"accessToken":  jwtStr,
		"authProvider": "relay",
		"account": map[string]any{
			"id":        dummyAcct,
			"plan_type": NormalizePlanType(id.PlanType),
		},
	}
	return json.Marshal(doc)
}

func strField(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

func strSliceField(m map[string]any, key string) []string {
	switch v := m[key].(type) {
	case string:
		if s := strings.TrimSpace(v); s != "" {
			return []string{s}
		}
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}
