package wire

import (
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
)

// 32-character unambiguous uppercase alphabet (no 0/O/1/I) encoding 5 bits/char.
// 8 characters encode 40 bits (10 hex chars = first 5 bytes of the 24-byte flow state).
const cliAuthCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// CLIAuthUserCodeFromState derives a deterministic 8-character human-enterable
// device approval code ("XXXX-XXXX", 40 bits of entropy) from the first 10 hex
// characters of a CLI auth flow state. Returns "" if state does not start with
// 10 valid hexadecimal characters.
func CLIAuthUserCodeFromState(state string) string {
	s := strings.ToLower(strings.TrimSpace(state))
	if len(s) < 10 {
		return ""
	}
	raw, err := hex.DecodeString(s[:10])
	if err != nil || len(raw) != 5 {
		return ""
	}
	var v uint64
	for _, b := range raw {
		v = (v << 8) | uint64(b)
	}
	var out [9]byte
	for i := 7; i >= 0; i-- {
		pos := i
		if i >= 4 {
			pos = i + 1
		}
		out[pos] = cliAuthCodeAlphabet[v&31]
		v >>= 5
	}
	out[4] = '-'
	return string(out[:])
}

// CLIAuthStatePrefixFromUserCode decodes an 8-character human-entered device code
// (tolerating spaces, ASCII/full-width hyphens, and case differences) back to the
// exact 10-character lowercase hex prefix of the CLI auth flow state.
func CLIAuthStatePrefixFromUserCode(code string) (string, bool) {
	cleaned := strings.ToUpper(strings.TrimSpace(code))
	cleaned = strings.NewReplacer("-", "", " ", "", "\t", "", "\u3000", "", "－", "", "—", "", "_", "").Replace(cleaned)
	if len(cleaned) != 8 {
		return "", false
	}
	var v uint64
	for i := 0; i < 8; i++ {
		idx := strings.IndexByte(cliAuthCodeAlphabet, cleaned[i])
		if idx < 0 {
			return "", false
		}
		v = (v << 5) | uint64(idx)
	}
	return fmt.Sprintf("%010x", v), true
}

// HeaderCLIFlow carries a short-lived device login state outside request URLs.
const HeaderCLIFlow = "X-Relay-Device-Flow"

// ExtractCLIAuthLookupInput parses a user-supplied cross-device approval input,
// accepting:
//   - a full approval URL (https://.../portal/authorize#state=<state>)
//   - an 8-character device code (XXXX-XXXX)
//   - a raw state token (e.g. 48-char hex from older clients)
func ExtractCLIAuthLookupInput(raw string) (state string, statePrefix string, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 1024 {
		return "", "", false
	}
	// Full approval URL or query fragment containing state=...
	if strings.Contains(s, "://") || strings.HasPrefix(s, "/portal/") || strings.Contains(s, "state=") {
		parseTarget := s
		if strings.HasPrefix(parseTarget, "state=") {
			parseTarget = "https://example.invalid/portal/authorize?" + parseTarget
		} else if strings.HasPrefix(parseTarget, "/") {
			parseTarget = "https://example.invalid" + parseTarget
		}
		if u, err := url.Parse(parseTarget); err == nil {
			q := u.Query()
			if frag, err := url.ParseQuery(u.Fragment); err == nil && frag.Has("state") {
				q = frag
			}
			if st := strings.TrimSpace(q.Get("state")); isSafeCLIAuthStateToken(st) {
				return st, "", true
			}
		}
		return "", "", false
	}
	if prefix, valid := CLIAuthStatePrefixFromUserCode(s); valid {
		return "", prefix, true
	}
	if len(s) >= 16 && isSafeCLIAuthStateToken(s) {
		return s, "", true
	}
	return "", "", false
}

func isSafeCLIAuthStateToken(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
