package config

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	relayManagedCommentPrefix = "# relay-managed-orig: "
	relayManagedTempMarker    = "# relay-managed-temp"
)

// DesktopConfigOverride records one temporary key-level override applied to
// ~/.codex/config.toml during a managed ChatGPT/Codex Desktop session so Relay's
// ChatGPT subscription login (auth_mode="chatgpt") is never hijacked into API-key
// mode or third-party provider routing, and can be CAS-restored on exit.
type DesktopConfigOverride struct {
	Table         string `json:"table,omitempty"`          // "", "profiles.<name>", or "model_providers.openai"
	Key           string `json:"key"`                      // TOML key name within Table
	Kind          string `json:"kind"`                     // "replace_value" | "comment_line" | "comment_block" | "insert_line"
	OriginalValue string `json:"original_value,omitempty"` // original unquoted string/bool or raw trimmed line/block
	ManagedValue  string `json:"managed_value,omitempty"`  // managed replacement value ("file", "openai", "chatgpt", "true") or marker line/block
	CreatedFile   bool   `json:"created_file,omitempty"`   // true when config.toml did not exist prior to insert_line
}

type desktopConfigEntry struct {
	table      string
	key        string
	valueRaw   string
	valueStart int
	valueEnd   int
	lineStart  int
	lineEnd    int // excludes trailing \r\n or \n
	nextLine   int // includes trailing \r\n or \n
	rawLine    string
}

type desktopCommentEntry struct {
	table     string
	lineStart int
	lineEnd   int
	origLine  string
}

type desktopConfigScan struct {
	entries          []desktopConfigEntry
	comments         []desktopCommentEntry
	definedProviders map[string]bool
	profile          string
}

func formatTableKey(table []string) string {
	if len(table) == 0 {
		return ""
	}
	return strings.Join(table, ".")
}

func parseTableHeaderKeys(line string) ([]string, bool) {
	trimmed := strings.TrimSpace(line)
	if len(trimmed) < 3 || trimmed[0] != '[' {
		return nil, false
	}
	n := 1
	if strings.HasPrefix(trimmed, "[[") {
		n = 2
	}
	if len(trimmed) < 2*n+1 || !strings.HasSuffix(trimmed, strings.Repeat("]", n)) {
		return nil, false
	}
	inner := trimmed[n : len(trimmed)-n]
	keys, _, err := codexKeys(inner, true)
	if err != nil || len(keys) == 0 {
		return nil, false
	}
	return keys, true
}

// scanCodexDesktopAuthConfig scans ~/.codex/config.toml tolerantly to locate
// auth/provider overrides at top-level, in the active [profiles.<name>], and in
// [model_providers.openai], without tripping on unrelated tables or comments.
func scanCodexDesktopAuthConfig(src string) desktopConfigScan {
	scan := desktopConfigScan{
		definedProviders: make(map[string]bool),
	}
	var table []string
	pos := 0
	if strings.HasPrefix(src, "\ufeff") {
		pos = len("\ufeff")
	}
	for pos < len(src) {
		recStart := pos
		end, next, err := codexRecord(src, pos)
		if err != nil {
			// Tolerant fallback: skip to next newline so an unrelated quirky line
			// never prevents guarding valid auth/provider keys elsewhere in config.toml.
			nl := strings.IndexByte(src[pos:], '\n')
			if nl < 0 {
				break
			}
			pos = pos + nl + 1
			continue
		}
		lineEnd := next
		if lineEnd > recStart && src[lineEnd-1] == '\n' {
			lineEnd--
		}
		if lineEnd > recStart && src[lineEnd-1] == '\r' {
			lineEnd--
		}
		rawFullLine := src[recStart:lineEnd]
		trimmedLeft := strings.TrimLeft(rawFullLine, " \t")
		if strings.HasPrefix(trimmedLeft, relayManagedCommentPrefix) {
			scan.comments = append(scan.comments, desktopCommentEntry{
				table:     formatTableKey(table),
				lineStart: recStart,
				lineEnd:   lineEnd,
				origLine:  strings.TrimRight(strings.TrimPrefix(trimmedLeft, relayManagedCommentPrefix), " \t"),
			})
			pos = next
			continue
		}

		recordNoTrail := strings.TrimRight(src[recStart:end], " \t\r")
		valEnd := recStart + len(recordNoTrail)
		record := strings.TrimLeft(recordNoTrail, " \t")
		pos = next
		if record == "" {
			continue
		}
		if record[0] == '[' {
			if keys, ok := parseTableHeaderKeys(record); ok {
				table = keys
				if len(keys) >= 2 && keys[0] == "model_providers" && strings.TrimSpace(keys[1]) != "" {
					scan.definedProviders[strings.TrimSpace(keys[1])] = true
				}
			}
			continue
		}
		keys, value, kerr := codexKeys(record, false)
		if kerr != nil || len(keys) == 0 {
			continue
		}
		var fullTable []string
		var leafKey string
		if len(keys) == 1 {
			fullTable = table
			leafKey = keys[0]
		} else {
			fullTable = append(append([]string(nil), table...), keys[:len(keys)-1]...)
			leafKey = keys[len(keys)-1]
		}
		if !strings.HasSuffix(record, value) {
			continue
		}
		if len(fullTable) >= 2 && fullTable[0] == "model_providers" && strings.TrimSpace(fullTable[1]) != "" {
			scan.definedProviders[strings.TrimSpace(fullTable[1])] = true
		}
		tableName := formatTableKey(fullTable)
		ent := desktopConfigEntry{
			table:      tableName,
			key:        leafKey,
			valueRaw:   value,
			valueStart: valEnd - len(value),
			valueEnd:   valEnd,
			lineStart:  recStart,
			lineEnd:    lineEnd,
			nextLine:   next,
			rawLine:    rawFullLine,
		}
		scan.entries = append(scan.entries, ent)
		if tableName == "" && leafKey == "profile" && scan.profile == "" {
			if v, tail, ok := codexString(value); ok && tail == "" && strings.TrimSpace(v) != "" {
				scan.profile = strings.TrimSpace(v)
			}
		}
	}
	return scan
}

func isOfficialChatGPTURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.User != nil {
		return false
	}
	if port := strings.TrimSpace(u.Port()); port != "" && port != "443" {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host != "chatgpt.com" || !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	cleanPath := strings.TrimRight(strings.TrimSpace(u.Path), "/")
	return cleanPath == "" || cleanPath == "/backend-api" || strings.HasPrefix(cleanPath, "/backend-api/")
}

type textReplacement struct {
	start int
	end   int
	text  string
}

func isOfficialChatGPTCustomProvider(scan desktopConfigScan, providerID string) bool {
	providerID = strings.TrimSpace(providerID)
	if providerID == "" || providerID == "openai" || !scan.definedProviders[providerID] {
		return false
	}
	provTable := "model_providers." + providerID
	hdrTable1 := provTable + ".http_headers"
	hdrTable2 := provTable + ".env_http_headers"

	hasRequiresOpenAIAuthTrue := false
	for _, ent := range scan.entries {
		switch ent.table {
		case provTable:
			switch ent.key {
			case "requires_openai_auth":
				if strings.TrimSpace(ent.valueRaw) == "true" {
					hasRequiresOpenAIAuthTrue = true
				} else {
					return false
				}
			case "base_url":
				v, tail, ok := codexString(ent.valueRaw)
				if !ok || tail != "" {
					return false
				}
				if strings.TrimSpace(v) != "" && !isOfficialChatGPTURL(v) {
					return false
				}
			case "wire_api":
				v, tail, ok := codexString(ent.valueRaw)
				if !ok || tail != "" || !strings.EqualFold(strings.TrimSpace(v), "responses") {
					return false
				}
			case "env_key", "experimental_bearer_token":
				v, tail, ok := codexString(ent.valueRaw)
				if !ok || tail != "" || strings.TrimSpace(v) != "" {
					return false
				}
			case "http_headers", "env_http_headers":
				if strings.Contains(strings.ToLower(ent.valueRaw), "authorization") {
					return false
				}
			}
		case hdrTable1, hdrTable2:
			if strings.EqualFold(ent.key, "authorization") {
				return false
			}
		}
	}
	return hasRequiresOpenAIAuthTrue
}

// ResolveActiveCodexModelProvider inspects codexHome/config.toml tolerantly and
// returns the effective active model_provider (defaulting to "openai") along with
// the set of all configured provider IDs (including built-in "openai").
func ResolveActiveCodexModelProvider(codexHome string) (string, map[string]bool, error) {
	configured := map[string]bool{"openai": true}
	src, exists, err := readCodex(codexHome)
	if err != nil || !exists {
		return "openai", configured, err
	}
	scan := scanCodexDesktopAuthConfig(src)
	for id := range scan.definedProviders {
		configured[id] = true
	}
	topProvider := ""
	profileProvider := ""
	profileTable := ""
	if scan.profile != "" {
		profileTable = "profiles." + scan.profile
	}
	for _, ent := range scan.entries {
		if ent.key != "model_provider" {
			continue
		}
		v, tail, ok := codexString(ent.valueRaw)
		if !ok || tail != "" || strings.TrimSpace(v) == "" {
			continue
		}
		if ent.table == "" {
			topProvider = strings.TrimSpace(v)
		} else if profileTable != "" && ent.table == profileTable {
			profileProvider = strings.TrimSpace(v)
		}
	}
	active := topProvider
	if profileProvider != "" {
		active = profileProvider
	}
	if active == "" {
		active = "openai"
	}
	return active, configured, nil
}

func isRelevantDesktopAuthTable(tableName, activeProfile string) (isAuthScope, isOpenAIProvider, isOpenAIHeaders bool) {
	if tableName == "" {
		return true, false, false
	}
	if activeProfile != "" && tableName == "profiles."+activeProfile {
		return true, false, false
	}
	if tableName == "model_providers.openai" {
		return false, true, false
	}
	if tableName == "model_providers.openai.http_headers" ||
		tableName == "model_providers.openai.env_http_headers" {
		return false, false, true
	}
	return false, false, false
}

func commentMultiLineBlock(raw string) string {
	var b strings.Builder
	b.Grow(len(raw) + 64)
	i := 0
	for i < len(raw) {
		nl := strings.IndexByte(raw[i:], '\n')
		if nl < 0 {
			b.WriteString(relayManagedCommentPrefix)
			b.WriteString(raw[i:])
			break
		}
		segEnd := i + nl
		eol := "\n"
		if segEnd > i && raw[segEnd-1] == '\r' {
			segEnd--
			eol = "\r\n"
		}
		b.WriteString(relayManagedCommentPrefix)
		b.WriteString(raw[i:segEnd])
		b.WriteString(eol)
		i = i + nl + 1
	}
	return b.String()
}

// EnsureDesktopCodexSubscriptionConfig inspects codexHome/config.toml and temporarily
// enforces subscription-safe auth settings (cli_auth_credentials_store="file",
// forced_login_method="chatgpt", exact lowercase model_provider="openai",
// neutralizing conflicting provider/API-key/base_url/header overrides at top-level,
// in the active [profiles.<name>], and in [model_providers.openai]) so ChatGPT / Codex
// Desktop always signs in with Relay's ChatGPT subscription auth rather than an OS
// keyring or API key. Preserves all unrelated tables, MCP servers, projects, and comments
// byte-for-byte, and records exact CAS overrides so exit restores original state cleanly
// (including deleting a newly created temporary config.toml if nothing else was added).
func EnsureDesktopCodexSubscriptionConfig(codexHome string) ([]DesktopConfigOverride, error) {
	xaaMu.Lock()
	defer xaaMu.Unlock()

	src, exists, err := readCodex(codexHome)
	if err != nil {
		return nil, err
	}
	if !exists {
		if err := os.MkdirAll(codexHome, 0o700); err != nil {
			return nil, err
		}
	}
	scan := scanCodexDesktopAuthConfig(src)
	var overrides []DesktopConfigOverride
	var edits []textReplacement

	addReplaceString := func(ent desktopConfigEntry, want string, exactCase bool) {
		v, tail, ok := codexString(ent.valueRaw)
		if !ok || tail != "" {
			return
		}
		trimmed := strings.TrimSpace(v)
		if exactCase {
			if trimmed == want {
				return
			}
		} else if strings.EqualFold(trimmed, want) {
			return
		}
		edits = append(edits, textReplacement{
			start: ent.valueStart,
			end:   ent.valueEnd,
			text:  strconv.Quote(want),
		})
		overrides = append(overrides, DesktopConfigOverride{
			Table:         ent.table,
			Key:           ent.key,
			Kind:          "replace_value",
			OriginalValue: v,
			ManagedValue:  want,
		})
	}

	addCommentLine := func(ent desktopConfigEntry) {
		if strings.TrimSpace(ent.rawLine) == "" {
			return
		}
		if strings.ContainsAny(ent.rawLine, "\r\n") {
			orig := ent.rawLine
			commented := commentMultiLineBlock(orig)
			edits = append(edits, textReplacement{
				start: ent.lineStart,
				end:   ent.lineEnd,
				text:  commented,
			})
			overrides = append(overrides, DesktopConfigOverride{
				Table:         ent.table,
				Key:           ent.key,
				Kind:          "comment_block",
				OriginalValue: orig,
				ManagedValue:  commented,
			})
			return
		}
		orig := strings.TrimRight(ent.rawLine, " \t")
		if strings.TrimSpace(orig) == "" {
			return
		}
		marker := relayManagedCommentPrefix + orig
		edits = append(edits, textReplacement{
			start: ent.lineStart,
			end:   ent.lineEnd,
			text:  marker,
		})
		overrides = append(overrides, DesktopConfigOverride{
			Table:         ent.table,
			Key:           ent.key,
			Kind:          "comment_line",
			OriginalValue: orig,
			ManagedValue:  marker,
		})
	}

	hasTopStore := false
	hasTopForcedLogin := false
	for _, ent := range scan.entries {
		isAuthScope, isOpenAIProvider, isOpenAIHeaders := isRelevantDesktopAuthTable(ent.table, scan.profile)
		if isAuthScope {
			switch ent.key {
			case "cli_auth_credentials_store":
				if ent.table == "" {
					hasTopStore = true
				}
				addReplaceString(ent, "file", false)
			case "model_provider":
				if v, tail, ok := codexString(ent.valueRaw); ok && tail == "" && isOfficialChatGPTCustomProvider(scan, v) {
					continue
				}
				addReplaceString(ent, "openai", true)
			case "preferred_auth_method":
				addReplaceString(ent, "chatgpt", false)
			case "forced_login_method":
				if ent.table == "" {
					hasTopForcedLogin = true
				}
				addReplaceString(ent, "chatgpt", false)
			case "forced_chatgpt_workspace_id":
				if v, tail, ok := codexString(ent.valueRaw); ok && tail == "" && strings.TrimSpace(v) != "" {
					addCommentLine(ent)
				}
			case "openai_base_url", "chatgpt_base_url":
				if v, tail, ok := codexString(ent.valueRaw); ok && tail == "" && strings.TrimSpace(v) != "" && !isOfficialChatGPTURL(v) {
					addCommentLine(ent)
				}
			}
			continue
		}
		if isOpenAIProvider {
			switch ent.key {
			case "requires_openai_auth":
				if strings.TrimSpace(ent.valueRaw) == "false" {
					edits = append(edits, textReplacement{
						start: ent.valueStart,
						end:   ent.valueEnd,
						text:  "true",
					})
					overrides = append(overrides, DesktopConfigOverride{
						Table:         ent.table,
						Key:           ent.key,
						Kind:          "replace_value",
						OriginalValue: "false",
						ManagedValue:  "true",
					})
				}
			case "env_key", "experimental_bearer_token":
				if v, tail, ok := codexString(ent.valueRaw); ok && tail == "" && strings.TrimSpace(v) != "" {
					addCommentLine(ent)
				}
			case "base_url":
				if v, tail, ok := codexString(ent.valueRaw); ok && tail == "" && strings.TrimSpace(v) != "" && !isOfficialChatGPTURL(v) {
					addCommentLine(ent)
				}
			case "http_headers", "env_http_headers":
				if strings.Contains(strings.ToLower(ent.valueRaw), "authorization") {
					addCommentLine(ent)
				}
			}
			continue
		}
		if isOpenAIHeaders {
			if strings.EqualFold(ent.key, "authorization") {
				addCommentLine(ent)
			}
		}
	}

	// Explicitly enforce top-level file credential store and ChatGPT login method
	// even when omitted from config.toml (or when config.toml does not exist yet),
	// preventing OS keyring API keys or inherited OPENAI_API_KEY from overriding Relay auth.
	nl := "\n"
	if strings.Contains(src, "\r\n") {
		nl = "\r\n"
	}
	var insertBuf strings.Builder
	if !hasTopStore {
		insertBuf.WriteString(`cli_auth_credentials_store = "file" ` + relayManagedTempMarker + nl)
		overrides = append(overrides, DesktopConfigOverride{
			Table:        "",
			Key:          "cli_auth_credentials_store",
			Kind:         "insert_line",
			ManagedValue: "file",
			CreatedFile:  !exists,
		})
	}
	if !hasTopForcedLogin {
		insertBuf.WriteString(`forced_login_method = "chatgpt" ` + relayManagedTempMarker + nl)
		overrides = append(overrides, DesktopConfigOverride{
			Table:        "",
			Key:          "forced_login_method",
			Kind:         "insert_line",
			ManagedValue: "chatgpt",
			CreatedFile:  !exists,
		})
	}
	if insertBuf.Len() > 0 {
		insertAt := 0
		if strings.HasPrefix(src, "\ufeff") {
			insertAt = len("\ufeff")
		}
		edits = append(edits, textReplacement{
			start: insertAt,
			end:   insertAt,
			text:  insertBuf.String(),
		})
	}

	if len(edits) == 0 {
		return nil, nil
	}
	updated := applyTextReplacements(src, edits)
	if updated == src {
		return nil, nil
	}
	if err := atomicReplaceCodexConfig(codexHome, src, updated, exists); err != nil {
		return nil, err
	}
	return overrides, nil
}

// RestoreDesktopCodexSubscriptionConfig performs key-level CAS restoration of all
// DesktopConfigOverrides previously applied to codexHome/config.toml, leaving any
// manual user edits made during the session untouched (and deleting config.toml
// if it was newly created solely for temporary managed overrides and remains empty).
func RestoreDesktopCodexSubscriptionConfig(codexHome string, overrides []DesktopConfigOverride) (bool, error) {
	if len(overrides) == 0 {
		return false, nil
	}
	xaaMu.Lock()
	defer xaaMu.Unlock()

	src, exists, err := readCodex(codexHome)
	if err != nil || !exists {
		return false, err
	}
	scan := scanCodexDesktopAuthConfig(src)
	var edits []textReplacement
	usedStarts := make(map[int]bool)
	anyCreatedFile := false

	for _, ov := range overrides {
		if ov.CreatedFile {
			anyCreatedFile = true
		}
		switch ov.Kind {
		case "replace_value":
			for _, ent := range scan.entries {
				if ent.table != ov.Table || ent.key != ov.Key || usedStarts[ent.valueStart] {
					continue
				}
				if ov.Key == "requires_openai_auth" {
					if strings.TrimSpace(ent.valueRaw) == ov.ManagedValue {
						edits = append(edits, textReplacement{
							start: ent.valueStart,
							end:   ent.valueEnd,
							text:  ov.OriginalValue,
						})
						usedStarts[ent.valueStart] = true
						break
					}
					continue
				}
				if v, tail, ok := codexString(ent.valueRaw); ok && tail == "" {
					trimmed := strings.TrimSpace(v)
					matched := strings.EqualFold(trimmed, ov.ManagedValue)
					if ov.Key == "model_provider" {
						matched = trimmed == ov.ManagedValue
					}
					if matched {
						edits = append(edits, textReplacement{
							start: ent.valueStart,
							end:   ent.valueEnd,
							text:  strconv.Quote(ov.OriginalValue),
						})
						usedStarts[ent.valueStart] = true
						break
					}
				}
			}
		case "insert_line":
			for _, ent := range scan.entries {
				if ent.table != ov.Table || ent.key != ov.Key || usedStarts[ent.lineStart] {
					continue
				}
				if !strings.Contains(ent.rawLine, relayManagedTempMarker) {
					continue
				}
				if v, tail, ok := codexString(ent.valueRaw); ok && tail == "" && strings.EqualFold(strings.TrimSpace(v), ov.ManagedValue) {
					edits = append(edits, textReplacement{
						start: ent.lineStart,
						end:   ent.nextLine,
						text:  "",
					})
					usedStarts[ent.lineStart] = true
					break
				}
			}
		case "comment_line":
			// Never uncomment if the user manually re-added an active key with the same name in this table.
			hasActiveSameKey := false
			for _, ent := range scan.entries {
				if ent.table == ov.Table && ent.key == ov.Key {
					hasActiveSameKey = true
					break
				}
			}
			if hasActiveSameKey {
				continue
			}
			for _, cm := range scan.comments {
				if cm.table != ov.Table || usedStarts[cm.lineStart] {
					continue
				}
				if cm.origLine == ov.OriginalValue {
					edits = append(edits, textReplacement{
						start: cm.lineStart,
						end:   cm.lineEnd,
						text:  ov.OriginalValue,
					})
					usedStarts[cm.lineStart] = true
					break
				}
			}
		case "comment_block":
			if ov.ManagedValue == "" {
				continue
			}
			hasActiveSameKey := false
			for _, ent := range scan.entries {
				if ent.table == ov.Table && ent.key == ov.Key {
					hasActiveSameKey = true
					break
				}
			}
			if hasActiveSameKey {
				continue
			}
			for _, cm := range scan.comments {
				if cm.table != ov.Table || usedStarts[cm.lineStart] {
					continue
				}
				if strings.HasPrefix(src[cm.lineStart:], ov.ManagedValue) {
					edits = append(edits, textReplacement{
						start: cm.lineStart,
						end:   cm.lineStart + len(ov.ManagedValue),
						text:  ov.OriginalValue,
					})
					usedStarts[cm.lineStart] = true
					break
				}
			}
		}
	}

	if len(edits) == 0 {
		return false, nil
	}
	updated := applyTextReplacements(src, edits)
	if updated == src {
		return false, nil
	}
	if anyCreatedFile && strings.TrimSpace(strings.TrimPrefix(updated, "\ufeff")) == "" {
		if current, present, rerr := readCodex(codexHome); rerr != nil || !present || current != src {
			return false, errCodexChanged
		}
		if rmErr := os.Remove(filepath.Join(codexHome, "config.toml")); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return false, rmErr
		}
		return true, nil
	}
	if err := atomicReplaceCodexConfig(codexHome, src, updated, exists); err != nil {
		return false, err
	}
	return true, nil
}

func applyTextReplacements(src string, edits []textReplacement) string {
	sorted := append([]textReplacement(nil), edits...)
	slices.SortFunc(sorted, func(a, b textReplacement) int {
		if a.start != b.start {
			return b.start - a.start // descending order
		}
		return b.end - a.end
	})
	out := src
	lastStart := len(src) + 1
	for _, e := range sorted {
		if e.start < 0 || e.end > len(out) || e.start > e.end || e.end > lastStart {
			continue
		}
		out = out[:e.start] + e.text + out[e.end:]
		lastStart = e.start
	}
	return out
}
