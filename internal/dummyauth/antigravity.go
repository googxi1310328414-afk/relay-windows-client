package dummyauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// First-party Google OAuth 2.0 client IDs used by Antigravity Desktop / IDE language_server.
	AntigravityOAuthClientID         = "1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com"
	AntigravityBusinessOAuthClientID = "884354919052-36trc1jjb3tguiac32ov6cod268c5blh.apps.googleusercontent.com"

	AntigravityDummyAuthCode       = "rly_agy_dummy_code"
	AntigravityDummyRefreshPrefix  = "rly-agy-dummy-refresh-"
	AntigravitySentinelKey         = "oauthTokenInfoSentinelKey"
	AntigravityUnifiedStateKey     = "antigravityUnifiedStateSync.oauthToken"
	AntigravityLegacyStateKey      = "jetskiStateSync.agentManagerInitState"
	AntigravityAuthStatusStateKey  = "antigravityAuthStatus"
	AntigravityDummyProjectPrefix  = "cloudaicompanion-rly-"
	maxAntigravityProtoDecodeBytes = 256 * 1024
)

// AntigravityDefaultScopes lists the canonical Google OAuth scopes requested by Antigravity.
var AntigravityDefaultScopes = []string{
	"https://www.googleapis.com/auth/cloud-platform",
	"https://www.googleapis.com/auth/userinfo.email",
	"https://www.googleapis.com/auth/userinfo.profile",
	"https://www.googleapis.com/auth/cclog",
	"https://www.googleapis.com/auth/experimentsandconfigs",
	"https://www.googleapis.com/auth/aicode",
}

// IsAntigravityOAuthClientID reports whether clientID is a recognized first-party Antigravity OAuth client.
func IsAntigravityOAuthClientID(clientID string) bool {
	id := strings.TrimSpace(clientID)
	return id == AntigravityOAuthClientID || id == AntigravityBusinessOAuthClientID
}

// AntigravityDummyRefreshToken returns the deterministic dummy refresh token for id.
func AntigravityDummyRefreshToken(id Identity) string {
	_, dummyAcct := ResolveIdentityIDs(id)
	if dummyAcct == "" {
		dummyAcct = "device"
	}
	return AntigravityDummyRefreshPrefix + dummyAcct
}

// AntigravityDummyProjectID returns a deterministic, non-secret dummy Google Cloud project ID
// for bidirectional project-ID scrubbing between the employee device and central gateway.
func AntigravityDummyProjectID(id Identity) string {
	_, dummyAcct := ResolveIdentityIDs(id)
	seed := strings.TrimSpace(dummyAcct)
	if seed == "" {
		seed = strings.TrimSpace(id.DeviceID)
	}
	if seed == "" {
		return AntigravityDummyProjectPrefix + "00000000"
	}
	sum := sha256.Sum256([]byte("antigravity-project:" + seed))
	return AntigravityDummyProjectPrefix + hex.EncodeToString(sum[:6])
}

// MintAntigravityDummyAccessToken mints an HS256-signed dummy JWT verifiable by the
// local daemon and central gateway (zero real Google tokens or real upstream PII).
func MintAntigravityDummyAccessToken(id Identity) (string, error) {
	return mintAntigravityDummyToken(id, false)
}

// MintAntigravityDummyIDToken mints a Google-OIDC-shaped HS256 dummy ID token.
func MintAntigravityDummyIDToken(id Identity) (string, error) {
	return mintAntigravityDummyToken(id, true)
}

func mintAntigravityDummyToken(id Identity, isIDToken bool) (string, error) {
	if strings.TrimSpace(id.DeviceID) == "" {
		return "", errors.New("dummyauth: device_id is required")
	}
	dummyUser, dummyAcct := ResolveIdentityIDs(id)
	email := strings.TrimSpace(id.Email)
	if email == "" {
		email = "employee@relay.local"
	}
	now := time.Now().UTC()
	exp := time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC)

	var jtiBuf [12]byte
	_, _ = rand.Read(jtiBuf[:])
	jtiPrefix := "rly-agy-at-"
	if isIDToken {
		jtiPrefix = "rly-agy-id-"
	}
	jti := jtiPrefix + hex.EncodeToString(jtiBuf[:])

	header := map[string]any{
		"alg": "HS256",
		"typ": "JWT",
		"kid": "relay-agy-dummy-v1",
	}
	payload := map[string]any{
		"iss":                    "https://accounts.google.com",
		"sub":                    dummyUser,
		"aud":                    AntigravityOAuthClientID,
		"azp":                    AntigravityOAuthClientID,
		"email":                  email,
		"email_verified":         true,
		"iat":                    now.Unix(),
		"exp":                    exp.Unix(),
		"jti":                    jti,
		"relay_provider":         "antigravity",
		"relay_device_id":        id.DeviceID,
		"relay_dummy_account_id": dummyAcct,
	}
	if isIDToken {
		payload["name"] = email
	} else {
		payload["client_id"] = AntigravityOAuthClientID
		payload["scp"] = AntigravityDefaultScopes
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

// BuildAntigravityTokenInfoJSON builds a safe Google /oauth2/v3/tokeninfo JSON response
// for a locally issued Antigravity dummy token (zero real upstream secrets).
func BuildAntigravityTokenInfoJSON(id Identity, scopes []string) ([]byte, error) {
	dummyUser, _ := ResolveIdentityIDs(id)
	email := strings.TrimSpace(id.Email)
	if email == "" {
		email = "employee@relay.local"
	}
	if len(scopes) == 0 {
		scopes = AntigravityDefaultScopes
	}
	exp := time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC)
	doc := map[string]any{
		"azp":            AntigravityOAuthClientID,
		"aud":            AntigravityOAuthClientID,
		"sub":            dummyUser,
		"scope":          strings.Join(scopes, " "),
		"exp":            fmt.Sprintf("%d", exp.Unix()),
		"expires_in":     "31536000",
		"email":          email,
		"email_verified": "true",
		"access_type":    "offline",
	}
	return json.Marshal(doc)
}

// BuildAntigravityUserInfoJSON builds a safe Google /oauth2/v2/userinfo JSON response
// containing only employee/dummy identity (zero real upstream PII).
func BuildAntigravityUserInfoJSON(id Identity) ([]byte, error) {
	dummyUser, _ := ResolveIdentityIDs(id)
	email := strings.TrimSpace(id.Email)
	if email == "" {
		email = "employee@relay.local"
	}
	doc := map[string]any{
		"id":             dummyUser,
		"sub":            dummyUser,
		"email":          email,
		"verified_email": true,
		"email_verified": true,
		"name":           email,
	}
	return json.Marshal(doc)
}

// BuildAntigravityAuthStatusJSON produces the Antigravity state.vscdb `antigravityAuthStatus`
// JSON payload using only dummy credentials (zero real Google tokens or PII).
func BuildAntigravityAuthStatusJSON(id Identity) ([]byte, string, error) {
	accessTok, err := MintAntigravityDummyAccessToken(id)
	if err != nil {
		return nil, "", err
	}
	email := strings.TrimSpace(id.Email)
	if email == "" {
		email = "employee@relay.local"
	}
	doc := map[string]any{
		"email":  email,
		"name":   email,
		"apiKey": accessTok,
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, "", err
	}
	return out, accessTok, nil
}

// BuildAntigravityAuthJSON produces a clean JSON dummy auth snapshot stored in isolated
// Relay-managed Antigravity profiles for local diagnostics and token tooling.
func BuildAntigravityAuthJSON(id Identity) ([]byte, string, error) {
	accessTok, err := MintAntigravityDummyAccessToken(id)
	if err != nil {
		return nil, "", err
	}
	idTok, err := MintAntigravityDummyIDToken(id)
	if err != nil {
		return nil, "", err
	}
	email := strings.TrimSpace(id.Email)
	if email == "" {
		email = "employee@relay.local"
	}
	dummyUser, dummyAcct := ResolveIdentityIDs(id)
	exp := time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC)
	doc := map[string]any{
		"provider":         "antigravity",
		"token_type":       "Bearer",
		"access_token":     accessTok,
		"refresh_token":    AntigravityDummyRefreshToken(id),
		"id_token":         idTok,
		"expiry":           exp.Format(time.RFC3339),
		"email":            email,
		"dummy_user_id":    dummyUser,
		"dummy_account_id": dummyAcct,
		"cloud_project_id": AntigravityDummyProjectID(id),
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, "", err
	}
	return out, accessTok, nil
}

// AntigravityProtoToken represents decoded fields from Antigravity's OAuthTokenInfo protobuf.
type AntigravityProtoToken struct {
	AccessToken  string
	TokenType    string
	RefreshToken string
	ExpiryUnix   int64
}

func appendProtoVarint(dst []byte, v uint64) []byte {
	var buf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(buf[:], v)
	return append(dst, buf[:n]...)
}

func appendProtoBytes(dst []byte, fieldNum uint64, val []byte) []byte {
	if len(val) == 0 {
		return dst
	}
	dst = appendProtoVarint(dst, (fieldNum<<3)|2)
	dst = appendProtoVarint(dst, uint64(len(val)))
	return append(dst, val...)
}

func appendProtoString(dst []byte, fieldNum uint64, val string) []byte {
	return appendProtoBytes(dst, fieldNum, []byte(val))
}

func encodeOAuthTokenInfoProto(tok AntigravityProtoToken) []byte {
	var out []byte
	out = appendProtoString(out, 1, tok.AccessToken)
	if tok.TokenType != "" {
		out = appendProtoString(out, 2, tok.TokenType)
	}
	out = appendProtoString(out, 3, tok.RefreshToken)
	if tok.ExpiryUnix > 0 {
		var ts []byte
		ts = appendProtoVarint(ts, (1<<3)|0) // Timestamp.seconds = field 1 varint
		ts = appendProtoVarint(ts, uint64(tok.ExpiryUnix))
		out = appendProtoBytes(out, 4, ts)
	}
	return out
}

// BuildAntigravityOAuthTokenProtoB64 encodes dummy credentials in the exact nested base64
// protobuf structure used by Antigravity `antigravityUnifiedStateSync.oauthToken`.
func BuildAntigravityOAuthTokenProtoB64(id Identity) (string, string, error) {
	accessTok, err := MintAntigravityDummyAccessToken(id)
	if err != nil {
		return "", "", err
	}
	exp := time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC).Unix()
	inner := encodeOAuthTokenInfoProto(AntigravityProtoToken{
		AccessToken:  accessTok,
		TokenType:    "Bearer",
		RefreshToken: AntigravityDummyRefreshToken(id),
		ExpiryUnix:   exp,
	})
	innerB64 := base64.StdEncoding.EncodeToString(inner)

	// UnifiedStateSync envelope:
	//   message Root { Entry entry = 1; }
	//   message Entry { string key = 1; Value value = 2; }
	//   message Value { string base64_payload = 1; }
	valMsg := appendProtoString(nil, 1, innerB64)
	var entryMsg []byte
	entryMsg = appendProtoString(entryMsg, 1, AntigravitySentinelKey)
	entryMsg = appendProtoBytes(entryMsg, 2, valMsg)
	rootMsg := appendProtoBytes(nil, 1, entryMsg)
	return base64.StdEncoding.EncodeToString(rootMsg), accessTok, nil
}

// DecodeAntigravityOAuthTokenProtoB64 extracts OAuthTokenInfo fields from either:
//   - UnifiedStateSync (`antigravityUnifiedStateSync.oauthToken`) nested base64 protobuf
//   - Legacy `jetskiStateSync.agentManagerInitState` protobuf (field 6 = OAuthTokenInfo)
//   - Direct base64-encoded OAuthTokenInfo protobuf
func DecodeAntigravityOAuthTokenProtoB64(rawB64 string) (AntigravityProtoToken, error) {
	s := strings.TrimSpace(rawB64)
	if s == "" || len(s) > maxAntigravityProtoDecodeBytes*2 {
		return AntigravityProtoToken{}, errors.New("dummyauth: empty or oversized antigravity protobuf payload")
	}
	raw, err := decodeFlexibleBase64(s)
	if err != nil || len(raw) == 0 || len(raw) > maxAntigravityProtoDecodeBytes {
		return AntigravityProtoToken{}, errors.New("dummyauth: invalid base64 antigravity protobuf")
	}
	if tok, ok := extractOAuthTokenInfoProto(raw, 0); ok {
		return tok, nil
	}
	return AntigravityProtoToken{}, errors.New("dummyauth: no OAuthTokenInfo fields found in protobuf payload")
}

func decodeFlexibleBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

type protoField struct {
	num      uint64
	wireType uint64
	varint   uint64
	bytesVal []byte
}

func parseProtoFields(data []byte) ([]protoField, bool) {
	var fields []protoField
	i := 0
	for i < len(data) {
		tag, n := binary.Uvarint(data[i:])
		if n <= 0 {
			return nil, false
		}
		i += n
		fieldNum := tag >> 3
		wireType := tag & 7
		if fieldNum == 0 {
			return nil, false
		}
		switch wireType {
		case 0: // varint
			v, m := binary.Uvarint(data[i:])
			if m <= 0 {
				return nil, false
			}
			i += m
			fields = append(fields, protoField{num: fieldNum, wireType: wireType, varint: v})
		case 1: // 64-bit
			if i+8 > len(data) {
				return nil, false
			}
			i += 8
		case 2: // length-delimited
			l, m := binary.Uvarint(data[i:])
			if m <= 0 || l > uint64(len(data)-i-m) {
				return nil, false
			}
			i += m
			val := data[i : i+int(l)]
			i += int(l)
			fields = append(fields, protoField{num: fieldNum, wireType: wireType, bytesVal: val})
		case 5: // 32-bit
			if i+4 > len(data) {
				return nil, false
			}
			i += 4
		default:
			return nil, false
		}
	}
	return fields, true
}

func isPlausibleOAuthTokenString(s string) bool {
	if len(s) < 12 || len(s) > 8192 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return strings.HasPrefix(s, "ya29.") ||
		strings.HasPrefix(s, "1//") ||
		strings.HasPrefix(s, "eyJ") ||
		strings.HasPrefix(s, AntigravityDummyRefreshPrefix) ||
		strings.HasPrefix(s, "rly-")
}

func parseTimestampSeconds(data []byte) int64 {
	fields, ok := parseProtoFields(data)
	if !ok {
		return 0
	}
	for _, f := range fields {
		if f.num == 1 && f.wireType == 0 && f.varint > 0 {
			return int64(f.varint)
		}
	}
	return 0
}

func extractOAuthTokenInfoProto(data []byte, depth int) (AntigravityProtoToken, bool) {
	if depth > 4 || len(data) == 0 {
		return AntigravityProtoToken{}, false
	}
	fields, ok := parseProtoFields(data)
	if !ok {
		return AntigravityProtoToken{}, false
	}

	// Direct OAuthTokenInfo check: field 1 = access_token, field 2 = token_type, field 3 = refresh_token, field 4 = Timestamp.
	var direct AntigravityProtoToken
	for _, f := range fields {
		if f.wireType != 2 {
			continue
		}
		switch f.num {
		case 1:
			if s := string(f.bytesVal); isPlausibleOAuthTokenString(s) {
				direct.AccessToken = s
			}
		case 2:
			if s := string(f.bytesVal); strings.EqualFold(s, "Bearer") {
				direct.TokenType = s
			}
		case 3:
			if s := string(f.bytesVal); isPlausibleOAuthTokenString(s) {
				direct.RefreshToken = s
			}
		case 4:
			if ts := parseTimestampSeconds(f.bytesVal); ts > 0 {
				direct.ExpiryUnix = ts
			}
		}
	}
	if direct.AccessToken != "" || direct.RefreshToken != "" {
		return direct, true
	}

	// Recursive descent for UnifiedStateSync envelope or legacy jetskiStateSync.agentManagerInitState (field 6).
	for _, f := range fields {
		if f.wireType != 2 || len(f.bytesVal) == 0 {
			continue
		}
		// Try raw nested protobuf message first.
		if tok, found := extractOAuthTokenInfoProto(f.bytesVal, depth+1); found {
			return tok, true
		}
		// Try base64-encoded inner protobuf payload (UnifiedStateSync Value.field_1).
		if len(f.bytesVal) >= 16 && len(f.bytesVal) <= maxAntigravityProtoDecodeBytes*2 {
			if decoded, err := decodeFlexibleBase64(string(f.bytesVal)); err == nil && len(decoded) > 0 {
				if tok, found := extractOAuthTokenInfoProto(decoded, depth+1); found {
					return tok, true
				}
			}
		}
	}
	return AntigravityProtoToken{}, false
}
