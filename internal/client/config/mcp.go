package config

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// MCPServerInfo deliberately excludes args, environment variables, headers,
// credentials and all URL components other than the scheme and host.
type MCPServerInfo struct {
	Name      string `json:"name"`
	Transport string `json:"transport"`
	Command   string `json:"command"`
	URL       string `json:"url"`
}

type CodexInfo struct {
	Servers []MCPServerInfo `json:"servers"`
	UseXAA  bool            `json:"use_xaa"`
	Skills  int             `json:"skills"`
}

type XAAPreview struct {
	Before   string `json:"before"`
	After    string `json:"after"`
	Revision string `json:"revision"`
	Changed  bool   `json:"changed"`
}

// MCPServerSpec describes a safe user-supplied MCP server entry for config.toml.
type MCPServerSpec struct {
	Name      string   `json:"name"`
	Transport string   `json:"transport"`
	URL       string   `json:"url,omitempty"`
	Command   string   `json:"command,omitempty"`
	Args      []string `json:"args,omitempty"`
}

// MCPMutationPreview summarizes an add/remove edit on ~/.codex/config.toml
// without disclosing existing credentials, environment variables, or arguments.
type MCPMutationPreview struct {
	Action   string `json:"action"`
	Name     string `json:"name"`
	Before   string `json:"before"`
	After    string `json:"after"`
	Revision string `json:"revision"`
	Changed  bool   `json:"changed"`
}

var (
	xaaMu           sync.Mutex
	errCodexSyntax  = errors.New("config.toml: unsupported or ambiguous configuration")
	errCodexChanged = errors.New("config.toml changed; preview the change again")
	// Exported sentinels for API error classification.
	ErrCodexChanged         = errCodexChanged
	ErrCodexConfigCorrupted = errors.New("config.toml contains NUL bytes (likely corrupted after unexpected system restart)")
	ErrInvalidMCPServer     = errors.New("invalid MCP server configuration")
	ErrMCPServerExists   = errors.New("MCP server already exists")
	ErrMCPServerNotFound = errors.New("MCP server not found")
	codexBareKey         = regexp.MustCompile("^[A-Za-z0-9_-]+")
	commandName          = regexp.MustCompile("^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}$")
	mcpServerNameRe      = regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$")
	mcpSensitiveRe       = regexp.MustCompile(`(?i)(?:sk[-_]|sess[-_]|enr_|eyJ[a-z0-9_-]+\.|bearer\s|(?:^|[^a-z])(?:password|passwd|secret|api[_-]?key|apikey|private[_-]?key|authorization|cookie|(?:access[_-]?|refresh[_-]?|auth[_-]?|admin[_-]?)?token)(?:[^a-z]|$))`)
)

func readCodex(home string) (string, bool, error) {
	if !filepath.IsAbs(home) {
		return "", false, errors.New("invalid Codex home")
	}
	filename := filepath.Join(home, "config.toml")
	info, err := os.Lstat(filename)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return "", false, errors.New("cannot read a regular config.toml")
	}
	file, err := os.Open(filename)
	if err != nil {
		return "", false, errors.New("cannot open config.toml")
	}
	defer file.Close()
	if opened, err := file.Stat(); err != nil || !os.SameFile(info, opened) {
		return "", false, errCodexChanged
	}
	const maxBytes = 4 << 20
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || len(data) > maxBytes || !utf8.Valid(data) {
		return "", false, errors.New("config.toml must be readable UTF-8 no larger than 4 MiB")
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return "", false, ErrCodexConfigCorrupted
	}
	return string(data), true, nil
}

// codexRecord locates the next logical TOML record, excluding a trailing
// comment. Quoted text, inline tables and arrays may include fake headers.
func codexRecord(src string, start int) (end, next int, err error) {
	var stack []byte
	var quote byte
	var multi bool
	for i := start; i < len(src); i++ {
		c := src[i]
		if quote != 0 {
			if c == '\\' && quote == '"' {
				i++
			} else if c == '\n' && !multi {
				return 0, 0, errCodexSyntax
			} else if c == quote {
				if !multi {
					quote = 0
					continue
				}
				n := 1
				for i+n < len(src) && src[i+n] == quote {
					n++
				}
				if n > 5 {
					return 0, 0, errCodexSyntax
				}
				if n >= 3 {
					quote = 0
				}
				i += n - 1
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
			multi = i+2 < len(src) && src[i+1] == c && src[i+2] == c
			if multi {
				i += 2
			}
		case '[':
			stack = append(stack, ']')
		case '{':
			stack = append(stack, '}')
		case ']', '}':
			if len(stack) == 0 || stack[len(stack)-1] != c {
				return 0, 0, errCodexSyntax
			}
			stack = stack[:len(stack)-1]
		case '#':
			j := strings.IndexByte(src[i:], '\n')
			if j < 0 {
				if len(stack) != 0 {
					return 0, 0, errCodexSyntax
				}
				return i, len(src), nil
			}
			if len(stack) == 0 {
				return i, i + j + 1, nil
			}
			i += j
		case '\n':
			if len(stack) == 0 {
				return i, i + 1, nil
			}
		}
	}
	if len(stack) > 0 || quote != 0 {
		return 0, 0, errCodexSyntax
	}
	return len(src), len(src), nil
}

// Parse one single-line basic or literal TOML string, including quoted keys.
func codexString(s string) (value, rest string, ok bool) {
	if len(s) < 2 || (s[0] != '\'' && s[0] != '"') {
		return "", "", false
	}
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' && s[0] == '"' {
			i++
			continue
		}
		if s[i] != s[0] {
			continue
		}
		if s[0] == '\'' {
			return s[1:i], s[i+1:], true
		}
		value, err := strconv.Unquote(s[:i+1])
		return value, s[i+1:], err == nil
	}
	return "", "", false
}

func codexKeys(s string, header bool) ([]string, string, error) {
	var keys []string
	for {
		s = strings.TrimSpace(s)
		if len(s) == 0 {
			return nil, "", errCodexSyntax
		}
		var key string
		if s[0] == '"' || s[0] == '\'' {
			var ok bool
			key, s, ok = codexString(s)
			if !ok {
				return nil, "", errCodexSyntax
			}
		} else {
			key = codexBareKey.FindString(s)
			if key == "" {
				return nil, "", errCodexSyntax
			}
			s = s[len(key):]
		}
		keys = append(keys, key)
		s = strings.TrimSpace(s)
		if header && s == "" {
			return keys, "", nil
		}
		if !header && strings.HasPrefix(s, "=") && strings.TrimSpace(s[1:]) != "" {
			return keys, strings.TrimSpace(s[1:]), nil
		}
		if !strings.HasPrefix(s, ".") {
			return nil, "", errCodexSyntax
		}
		s = s[1:]
	}
}

func (m *MCPServerInfo) record(field, raw string) {
	if field != "command" && field != "url" {
		return
	}
	v, tail, ok := codexString(raw)
	if !ok || tail != "" {
		return
	}
	switch field {
	case "command":
		m.Transport = "stdio"
		base := path.Base(strings.ReplaceAll(v, "\\", "/"))
		if commandName.MatchString(base) && !strings.HasPrefix(base, "sk-") && !strings.ContainsAny(v, "\r\n\t?#=") && !strings.Contains(v, " -") {
			m.Command = base
		}
	case "url":
		m.Transport = "http"
		u, err := url.Parse(v)
		if err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" {
			m.URL = u.Scheme + "://" + u.Host
		}
	}
}

type codexSpan struct {
	start int
	end   int
}

type mcpServerSpanInfo struct {
	spans      []codexSpan
	hasSubData bool
}

// Hold byte offsets only. Editing one boolean or MCP table must never reserialize
// the rest of the user's TOML or expose unrelated values in the preview.
type codexLayout struct {
	CodexInfo
	featurePos, valueStart, valueEnd   int
	dotted                             bool
	mcpInlineTable                     bool
	mcpSpans                           map[string]*mcpServerSpanInfo
	cliAuthStoreFound                  bool
	cliAuthStoreValue                  string
	cliAuthStoreStart, cliAuthStoreEnd int
}

func parseCodex(src string) (codexLayout, error) {
	if strings.IndexByte(src, 0) >= 0 || strings.Count(src, "\r") != strings.Count(src, "\r\n") {
		return codexLayout{}, errCodexSyntax
	}
	cfg := codexLayout{
		CodexInfo:  CodexInfo{Servers: []MCPServerInfo{}},
		featurePos: -1,
		mcpSpans:   make(map[string]*mcpServerSpanInfo),
	}
	servers := make(map[string]int)
	var table []string
	pos := 0
	if strings.HasPrefix(src, "\ufeff") {
		pos = len("\ufeff")
	}
	for pos < len(src) {
		recStart := pos
		end, next, err := codexRecord(src, pos)
		if err != nil {
			return codexLayout{}, err
		}
		record := strings.TrimRight(src[pos:end], " \t\r")
		end = pos + len(record)
		record = strings.TrimLeft(record, " \t")
		pos = next
		if record == "" {
			continue
		}
		header := record[0] == '['
		array := strings.HasPrefix(record, "[[")
		if header {
			n := 1
			if array {
				n = 2
			}
			if len(record) < 2*n+1 || !strings.HasSuffix(record, strings.Repeat("]", n)) {
				return codexLayout{}, errCodexSyntax
			}
			record = record[n : len(record)-n]
		}
		keys, value, err := codexKeys(record, header)
		if err != nil {
			return codexLayout{}, err
		}
		if header {
			table = keys
		} else {
			keys = append(table[:len(table):len(table)], keys...)
		}
		switch keys[0] {
		case "cli_auth_credentials_store":
			if !header && len(keys) == 1 && len(table) == 0 {
				if cfg.cliAuthStoreEnd > 0 {
					return codexLayout{}, errCodexSyntax
				}
				if strings.HasSuffix(record, value) {
					if v, tail, ok := codexString(value); ok && tail == "" {
						cfg.cliAuthStoreFound = true
						cfg.cliAuthStoreValue = v
						cfg.cliAuthStoreStart = end - len(value)
						cfg.cliAuthStoreEnd = end
					}
				}
			}
		case "features":
			if len(keys) == 1 {
				if !header || array || cfg.featurePos >= 0 {
					return codexLayout{}, errCodexSyntax
				}
				cfg.featurePos = next
			} else {
				if len(table) == 0 {
					cfg.dotted = true
					cfg.featurePos = next
				}
				if keys[1] == "use_xaa" {
					if header || len(keys) != 2 || cfg.valueEnd > 0 || (value != "true" && value != "false") || !strings.HasSuffix(record, value) {
						return codexLayout{}, errCodexSyntax
					}
					cfg.UseXAA = value == "true"
					cfg.valueStart, cfg.valueEnd = end-len(value), end
				}
			}
		case "mcp_servers":
			if len(keys) < 2 {
				if !header {
					cfg.mcpInlineTable = true
				}
				continue
			}
			name := keys[1]
			idx, ok := servers[name]
			if !ok {
				idx = len(cfg.Servers)
				servers[name] = idx
				cfg.Servers = append(cfg.Servers, MCPServerInfo{Name: name, Transport: "unknown"})
			}
			sp, ok := cfg.mcpSpans[name]
			if !ok {
				sp = &mcpServerSpanInfo{}
				cfg.mcpSpans[name] = sp
			}
			sp.spans = append(sp.spans, codexSpan{start: recStart, end: next})
			if !header && len(keys) == 3 {
				cfg.Servers[idx].record(keys[2], value)
				if keys[2] != "command" && keys[2] != "url" {
					sp.hasSubData = true
				}
			} else if len(keys) > 2 {
				sp.hasSubData = true
			}
		}
	}
	return cfg, nil
}

func InspectCodex(home string) (CodexInfo, error) {
	raw, _, err := readCodex(home)
	if err != nil {
		return CodexInfo{}, err
	}
	cfg, err := parseCodex(raw)
	if err != nil {
		return CodexInfo{}, err
	}
	root := filepath.Join(home, "skills")
	err = filepath.WalkDir(root, func(name string, d os.DirEntry, err error) error {
		if err != nil {
			if name == root && errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.Type().IsRegular() && d.Name() == "SKILL.md" {
			cfg.Skills++
		}
		return nil
	})
	if err != nil {
		return CodexInfo{}, errors.New("cannot read Codex skills")
	}
	return cfg.CodexInfo, nil
}

func (c codexLayout) preview(src string, enabled bool) XAAPreview {
	p := XAAPreview{Revision: fmt.Sprintf("%x", sha256.Sum256([]byte(src))), Changed: c.UseXAA != enabled}
	if c.valueEnd > 0 {
		p.Before = "use_xaa = " + strconv.FormatBool(c.UseXAA)
	}
	if p.Changed {
		p.After = "use_xaa = " + strconv.FormatBool(enabled)
	} else {
		p.After = p.Before
	}
	return p
}

func PreviewXAA(home string, enabled bool) (XAAPreview, error) {
	src, _, err := readCodex(home)
	if err != nil {
		return XAAPreview{}, err
	}
	cfg, err := parseCodex(src)
	if err != nil {
		return XAAPreview{}, err
	}
	return cfg.preview(src, enabled), nil
}

func (c codexLayout) render(src string, enabled bool) string {
	value := strconv.FormatBool(enabled)
	if c.valueEnd != 0 {
		return src[:c.valueStart] + value + src[c.valueEnd:]
	}
	nl := "\n"
	if strings.Contains(src, "\r\n") {
		nl = "\r\n"
	}
	at := c.featurePos
	line := "use_xaa = " + value
	if c.dotted {
		line = "features." + line
	}
	if at < 0 {
		at = len(src)
		line = "[features]" + nl + line
	}
	if at > 0 && src[at-1] != '\n' && src[:at] != "\ufeff" {
		line = nl + line
	}
	if at < len(src) || strings.HasSuffix(src, "\n") || src == "" {
		line += nl
	}
	return src[:at] + line + src[at:]
}

func validateCodexConfigBeforeWrite(expectedSrc, updated string) error {
	if !utf8.ValidString(updated) || strings.ContainsRune(updated, '\x00') {
		return errors.New("config.toml validation failed: invalid UTF-8 or NUL byte")
	}
	if strings.ContainsAny(expectedSrc, "\r\n") && len(updated) > 256 && !strings.ContainsAny(updated, "\r\n") {
		return errors.New("config.toml validation failed: multi-line file collapsed without line breaks")
	}
	if strings.TrimSpace(strings.TrimPrefix(updated, "\ufeff")) == "" {
		return nil
	}
	if expectedSrc == "" {
		if _, err := parseCodex(updated); err != nil {
			return fmt.Errorf("config.toml validation failed: %w", err)
		}
	} else if _, origErr := parseCodex(expectedSrc); origErr == nil {
		if _, err := parseCodex(updated); err != nil {
			return fmt.Errorf("config.toml validation failed: %w", err)
		}
	}
	return nil
}

func stageCodex(dir string, content string) (string, error) {
	if strings.IndexByte(content, 0) >= 0 {
		return "", ErrCodexConfigCorrupted
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return "", errors.New("invalid Codex destination directory")
	}
	file, err := os.CreateTemp(dir, ".codex-*")
	if err != nil {
		return "", err
	}
	tmpName := file.Name()
	n, err := file.WriteString(content)
	if err == nil && n != len(content) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		_ = os.Remove(tmpName)
		return "", errors.Join(err, closeErr)
	}
	if info, statErr := os.Stat(tmpName); statErr != nil || info.Size() != int64(len(content)) {
		_ = os.Remove(tmpName)
		return "", errors.New("staged config.toml size mismatch")
	}
	return tmpName, nil
}

// ApplyXAA requires a matching preview, serializes local edits and checks again
// after staging. A failed backup or stale revision leaves config.toml untouched.
func ApplyXAA(home, backupDir string, enabled bool, revision string) (string, error) {
	xaaMu.Lock()
	defer xaaMu.Unlock()
	src, exists, err := readCodex(home)
	if err != nil {
		return "", err
	}
	cfg, err := parseCodex(src)
	if err != nil {
		return "", err
	}
	p := cfg.preview(src, enabled)
	if revision != p.Revision {
		return "", errCodexChanged
	}
	if !p.Changed {
		return "", nil
	}
	return commitCodexEdit(home, backupDir, src, cfg.render(src, enabled), exists)
}

func commitCodexEdit(home, backupDir, src, updated string, exists bool) (string, error) {
	if err := validateCodexConfigBeforeWrite(src, updated); err != nil {
		return "", err
	}
	staged, err := stageCodex(home, updated)
	if err != nil {
		return "", errors.New("cannot stage config.toml")
	}
	defer os.Remove(staged)
	var backup string
	if exists {
		if !filepath.IsAbs(backupDir) {
			return "", errors.New("invalid backup directory")
		}
		tmp, err := stageCodex(backupDir, src)
		if err != nil {
			return "", errors.New("cannot create config.toml backup")
		}
		defer os.Remove(tmp)
		backup = "config-" + rand.Text() + ".toml"
		if err := os.Rename(tmp, filepath.Join(backupDir, backup)); err != nil {
			return "", errors.New("cannot publish config.toml backup")
		}
	}
	if current, present, err := readCodex(home); err != nil || present != exists || current != src {
		return "", errCodexChanged
	}
	if err := os.Rename(staged, filepath.Join(home, "config.toml")); err != nil {
		return "", errors.New("cannot replace config.toml")
	}
	return backup, nil
}

func containsMCPSensitive(s string) bool {
	return sensitiveValue.MatchString(s) || mcpSensitiveRe.MatchString(s)
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func isSensitiveQueryKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	switch k {
	case "key", "auth", "pat", "sig", "signature", "session", "credential", "credentials", "bearer", "cookie":
		return true
	}
	for _, sub := range []string{"token", "secret", "password", "passwd", "apikey", "api_key", "private_key", "authorization"} {
		if strings.Contains(k, sub) {
			return true
		}
	}
	return false
}

func tomlQuote(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		default:
			b.WriteByte(s[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}

func validateMCPServerMutation(action string, spec MCPServerSpec) (MCPServerSpec, error) {
	if action != "add" && action != "remove" {
		return MCPServerSpec{}, fmt.Errorf("%w: unsupported action", ErrInvalidMCPServer)
	}
	if !mcpServerNameRe.MatchString(spec.Name) {
		return MCPServerSpec{}, fmt.Errorf("%w: name must match ^[a-zA-Z0-9_-]{1,64}$", ErrInvalidMCPServer)
	}
	if action == "remove" {
		return MCPServerSpec{Name: spec.Name}, nil
	}
	switch spec.Transport {
	case "http":
		if strings.TrimSpace(spec.Command) != "" || len(spec.Args) != 0 {
			return MCPServerSpec{}, fmt.Errorf("%w: http transport must not include command or args", ErrInvalidMCPServer)
		}
		rawURL := spec.URL
		if rawURL == "" || len(rawURL) > 2048 || strings.TrimSpace(rawURL) != rawURL ||
			strings.ContainsFunc(rawURL, unicode.IsControl) || strings.ContainsAny(rawURL, " \t\r\n") {
			return MCPServerSpec{}, fmt.Errorf("%w: invalid http URL", ErrInvalidMCPServer)
		}
		u, err := url.Parse(rawURL)
		if err != nil || u.User != nil || u.Hostname() == "" || u.Port() == "0" {
			return MCPServerSpec{}, fmt.Errorf("%w: invalid URL or userinfo present", ErrInvalidMCPServer)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "https" && !(scheme == "http" && isLoopbackHost(u.Hostname())) {
			return MCPServerSpec{}, fmt.Errorf("%w: only https:// or loopback http:// URLs are allowed", ErrInvalidMCPServer)
		}
		if containsMCPSensitive(rawURL) {
			return MCPServerSpec{}, fmt.Errorf("%w: URL contains sensitive values", ErrInvalidMCPServer)
		}
		for k, vals := range u.Query() {
			if isSensitiveQueryKey(k) {
				return MCPServerSpec{}, fmt.Errorf("%w: URL query contains sensitive parameter", ErrInvalidMCPServer)
			}
			for _, v := range vals {
				if containsMCPSensitive(v) {
					return MCPServerSpec{}, fmt.Errorf("%w: URL query contains sensitive value", ErrInvalidMCPServer)
				}
			}
		}
		return MCPServerSpec{
			Name:      spec.Name,
			Transport: "http",
			URL:       rawURL,
		}, nil

	case "stdio":
		if strings.TrimSpace(spec.URL) != "" {
			return MCPServerSpec{}, fmt.Errorf("%w: stdio transport must not include url", ErrInvalidMCPServer)
		}
		cmd := spec.Command
		if cmd == "" || len(cmd) > 256 || strings.TrimSpace(cmd) != cmd ||
			strings.ContainsFunc(cmd, unicode.IsControl) || containsMCPSensitive(cmd) {
			return MCPServerSpec{}, fmt.Errorf("%w: invalid stdio command", ErrInvalidMCPServer)
		}
		if len(spec.Args) > 16 {
			return MCPServerSpec{}, fmt.Errorf("%w: too many stdio args (max 16)", ErrInvalidMCPServer)
		}
		cleanArgs := make([]string, 0, len(spec.Args))
		for _, arg := range spec.Args {
			if len(arg) > 512 || strings.ContainsFunc(arg, unicode.IsControl) || containsMCPSensitive(arg) {
				return MCPServerSpec{}, fmt.Errorf("%w: invalid or sensitive stdio arg", ErrInvalidMCPServer)
			}
			cleanArgs = append(cleanArgs, arg)
		}
		return MCPServerSpec{
			Name:      spec.Name,
			Transport: "stdio",
			Command:   cmd,
			Args:      cleanArgs,
		}, nil

	default:
		return MCPServerSpec{}, fmt.Errorf("%w: transport must be http or stdio", ErrInvalidMCPServer)
	}
}

func formatMCPServerBlock(spec MCPServerSpec, nl string) string {
	var b strings.Builder
	b.WriteString("[mcp_servers.")
	b.WriteString(spec.Name)
	b.WriteByte(']')
	b.WriteString(nl)
	if spec.Transport == "http" {
		b.WriteString("url = ")
		b.WriteString(tomlQuote(spec.URL))
		return b.String()
	}
	b.WriteString("command = ")
	b.WriteString(tomlQuote(spec.Command))
	if len(spec.Args) > 0 {
		b.WriteString(nl)
		b.WriteString("args = [")
		for i, arg := range spec.Args {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(tomlQuote(arg))
		}
		b.WriteByte(']')
	}
	return b.String()
}

func formatRedactedMCPBefore(info MCPServerInfo, hasSubData bool) string {
	var lines []string
	lines = append(lines, "[mcp_servers."+info.Name+"]")
	switch {
	case info.Transport == "http" && info.URL != "":
		lines = append(lines, "url = "+tomlQuote(info.URL))
	case info.Transport == "stdio" && info.Command != "":
		lines = append(lines, "command = "+tomlQuote(info.Command))
	default:
		lines = append(lines, "# transport = "+info.Transport)
	}
	if hasSubData {
		lines = append(lines, "# (关联参数/子表将一并移除，敏感字段已隐藏)")
	}
	return strings.Join(lines, "\n")
}

func removeMCPServerSpans(src string, spans []codexSpan) string {
	if len(spans) == 0 {
		return src
	}
	merged := make([]codexSpan, 0, len(spans))
	for _, sp := range spans {
		if len(merged) > 0 && merged[len(merged)-1].end == sp.start {
			merged[len(merged)-1].end = sp.end
		} else {
			merged = append(merged, sp)
		}
	}
	out := src
	for i := len(merged) - 1; i >= 0; i-- {
		start, end := merged[i].start, merged[i].end
		before, after := out[:start], out[end:]
		if after == "" || strings.HasPrefix(after, "\r\n") || strings.HasPrefix(after, "\n") {
			if strings.HasSuffix(before, "\r\n\r\n") {
				start -= 2
			} else if strings.HasSuffix(before, "\n\n") {
				start -= 1
			}
		}
		out = out[:start] + out[end:]
	}
	return out
}

func (c codexLayout) planMCPMutation(src, action string, spec MCPServerSpec) (MCPMutationPreview, string, error) {
	if c.mcpInlineTable {
		return MCPMutationPreview{}, "", errCodexSyntax
	}
	clean, err := validateMCPServerMutation(action, spec)
	if err != nil {
		return MCPMutationPreview{}, "", err
	}
	rev := fmt.Sprintf("%x", sha256.Sum256([]byte(src)))
	nl := "\n"
	if strings.Contains(src, "\r\n") {
		nl = "\r\n"
	}

	var existing *MCPServerInfo
	for i := range c.Servers {
		if c.Servers[i].Name == clean.Name {
			existing = &c.Servers[i]
			break
		}
	}

	switch action {
	case "add":
		if existing != nil {
			return MCPMutationPreview{}, "", ErrMCPServerExists
		}
		block := formatMCPServerBlock(clean, nl)
		var updated string
		if src == "" || src == "\ufeff" {
			updated = src + block + nl
		} else {
			prefix := src
			if !strings.HasSuffix(prefix, "\n") {
				prefix += nl
			}
			if !strings.HasSuffix(prefix, "\r\n\r\n") && !strings.HasSuffix(prefix, "\n\n") {
				prefix += nl
			}
			updated = prefix + block + nl
		}
		if _, err := parseCodex(updated); err != nil {
			return MCPMutationPreview{}, "", errCodexSyntax
		}
		return MCPMutationPreview{
			Action:   "add",
			Name:     clean.Name,
			Before:   "",
			After:    formatMCPServerBlock(clean, "\n"),
			Revision: rev,
			Changed:  true,
		}, updated, nil

	case "remove":
		sp := c.mcpSpans[clean.Name]
		if existing == nil || sp == nil || len(sp.spans) == 0 {
			return MCPMutationPreview{}, "", ErrMCPServerNotFound
		}
		updated := removeMCPServerSpans(src, sp.spans)
		if _, err := parseCodex(updated); err != nil {
			return MCPMutationPreview{}, "", errCodexSyntax
		}
		return MCPMutationPreview{
			Action:   "remove",
			Name:     clean.Name,
			Before:   formatRedactedMCPBefore(*existing, sp.hasSubData),
			After:    "",
			Revision: rev,
			Changed:  updated != src,
		}, updated, nil
	}
	return MCPMutationPreview{}, "", ErrInvalidMCPServer
}

// PreviewMCPServerMutation validates and previews adding or removing a single
// [mcp_servers.<name>] section in ~/.codex/config.toml without modifying disk
// or disclosing secrets from existing configuration.
func PreviewMCPServerMutation(codexHome, action string, spec MCPServerSpec) (MCPMutationPreview, error) {
	src, _, err := readCodex(codexHome)
	if err != nil {
		return MCPMutationPreview{}, err
	}
	cfg, err := parseCodex(src)
	if err != nil {
		return MCPMutationPreview{}, err
	}
	preview, _, err := cfg.planMCPMutation(src, action, spec)
	return preview, err
}

// ApplyMCPServerMutation atomically backs up and updates ~/.codex/config.toml
// only when expectedRevision matches the current SHA-256 of config.toml.
func ApplyMCPServerMutation(codexHome, backupDir, action string, spec MCPServerSpec, expectedRevision string) (string, error) {
	xaaMu.Lock()
	defer xaaMu.Unlock()
	src, exists, err := readCodex(codexHome)
	if err != nil {
		return "", err
	}
	cfg, err := parseCodex(src)
	if err != nil {
		return "", err
	}
	preview, updated, err := cfg.planMCPMutation(src, action, spec)
	if err != nil {
		return "", err
	}
	if expectedRevision != preview.Revision {
		return "", errCodexChanged
	}
	if !preview.Changed {
		return "", nil
	}
	return commitCodexEdit(codexHome, backupDir, src, updated, exists)
}

// InspectCLIAuthCredentialsStore returns the top-level cli_auth_credentials_store
// value from codexHome/config.toml, if explicitly set.
func InspectCLIAuthCredentialsStore(codexHome string) (value string, found bool, err error) {
	src, exists, err := readCodex(codexHome)
	if err != nil || !exists {
		return "", false, err
	}
	cfg, err := parseCodex(src)
	if err != nil {
		return "", false, err
	}
	return cfg.cliAuthStoreValue, cfg.cliAuthStoreFound, nil
}

// EnsureFileCLIAuthCredentialsStore checks whether codexHome/config.toml explicitly
// sets top-level cli_auth_credentials_store to a non-"file" backend (such as "keyring"
// or "auto"). When unset or already "file", config.toml is NOT modified at all.
// Otherwise, only that single string value span is updated to "file" in-place and the
// previous value is returned so it can be CAS-restored when the managed Desktop exits.
func EnsureFileCLIAuthCredentialsStore(codexHome string) (previousValue string, changed bool, err error) {
	xaaMu.Lock()
	defer xaaMu.Unlock()

	src, exists, err := readCodex(codexHome)
	if err != nil || !exists {
		return "", false, err
	}
	cfg, err := parseCodex(src)
	if err != nil {
		return "", false, err
	}
	if !cfg.cliAuthStoreFound || cfg.cliAuthStoreEnd <= cfg.cliAuthStoreStart {
		return "", false, nil
	}
	if strings.EqualFold(strings.TrimSpace(cfg.cliAuthStoreValue), "file") {
		return "", false, nil
	}
	updated := src[:cfg.cliAuthStoreStart] + strconv.Quote("file") + src[cfg.cliAuthStoreEnd:]
	if err := atomicReplaceCodexConfig(codexHome, src, updated, exists); err != nil {
		return "", false, err
	}
	return cfg.cliAuthStoreValue, true, nil
}

// RestoreCLIAuthCredentialsStore performs a key-level CAS restore of top-level
// cli_auth_credentials_store in codexHome/config.toml back to originalValue ONLY if
// it is still set to "file", preserving all other edits made to config.toml during
// the session (trusted projects, model selection, MCP servers, etc.).
func RestoreCLIAuthCredentialsStore(codexHome, originalValue string) (bool, error) {
	originalValue = strings.TrimSpace(originalValue)
	if originalValue == "" {
		return false, nil
	}
	xaaMu.Lock()
	defer xaaMu.Unlock()

	src, exists, err := readCodex(codexHome)
	if err != nil || !exists {
		return false, err
	}
	cfg, err := parseCodex(src)
	if err != nil {
		return false, err
	}
	if !cfg.cliAuthStoreFound || cfg.cliAuthStoreEnd <= cfg.cliAuthStoreStart {
		return false, nil
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.cliAuthStoreValue), "file") {
		// Key-level CAS: user already changed cli_auth_credentials_store manually; do not clobber.
		return false, nil
	}
	updated := src[:cfg.cliAuthStoreStart] + strconv.Quote(originalValue) + src[cfg.cliAuthStoreEnd:]
	if updated == src {
		return false, nil
	}
	if err := atomicReplaceCodexConfig(codexHome, src, updated, exists); err != nil {
		return false, err
	}
	return true, nil
}

// BackupValidCodexConfig saves an atomic, fsynced rolling snapshot of a clean
// user ~/.codex/config.toml inside backupDir (last-valid-config.toml) before
// Relay applies temporary desktop overrides. Corrupted (NUL-filled), empty, or
// already Relay-overridden configs are never snapshotted over a clean backup.
func BackupValidCodexConfig(codexHome, backupDir string) error {
	if strings.TrimSpace(codexHome) == "" || strings.TrimSpace(backupDir) == "" || !filepath.IsAbs(backupDir) {
		return nil
	}
	src, exists, err := readCodex(codexHome)
	if err != nil || !exists || strings.TrimSpace(src) == "" {
		return err
	}
	if strings.Contains(src, relayManagedCommentPrefix) || strings.Contains(src, relayManagedTempMarker) {
		return nil
	}
	staged, err := stageCodex(backupDir, src)
	if err != nil {
		return err
	}
	defer os.Remove(staged)
	dst := filepath.Join(backupDir, "last-valid-config.toml")
	var renameErr error
	for attempt := 0; attempt < 6; attempt++ {
		renameErr = os.Rename(staged, dst)
		if renameErr == nil || !IsTransientFileLockError(renameErr) {
			break
		}
		time.Sleep(time.Duration(40*(attempt+1)) * time.Millisecond)
	}
	return renameErr
}

// RecoverCorruptedCodexConfig checks whether codexHome/config.toml is NUL-corrupted
// (ErrCodexConfigCorrupted, e.g. after an unexpected Windows Kernel-Power reboot).
// Strictly ONLY when config.toml contains NUL bytes AND a clean, valid snapshot exists
// at backupDir/last-valid-config.toml, it preserves a forensic copy under
// codexHome/recovery-backups/corrupted-config-<timestamp>.toml.nul and atomically
// restores last-valid-config.toml to codexHome/config.toml.
// A valid or non-NUL user config.toml is NEVER overwritten.
func RecoverCorruptedCodexConfig(codexHome, backupDir string) (recovered bool, forensicPath string, err error) {
	codexHome = strings.TrimSpace(codexHome)
	backupDir = strings.TrimSpace(backupDir)
	if codexHome == "" || backupDir == "" || !filepath.IsAbs(codexHome) || !filepath.IsAbs(backupDir) {
		return false, "", nil
	}
	xaaMu.Lock()
	defer xaaMu.Unlock()

	_, _, rerr := readCodex(codexHome)
	if !errors.Is(rerr, ErrCodexConfigCorrupted) {
		return false, "", nil
	}

	backupPath := filepath.Join(backupDir, "last-valid-config.toml")
	bakBytes, berr := os.ReadFile(backupPath)
	if berr != nil {
		if errors.Is(berr, os.ErrNotExist) {
			return false, "", ErrCodexConfigCorrupted
		}
		return false, "", berr
	}
	if len(bakBytes) == 0 || !utf8.Valid(bakBytes) || bytes.IndexByte(bakBytes, 0) >= 0 {
		return false, "", ErrCodexConfigCorrupted
	}
	bakContent := string(bakBytes)
	if strings.TrimSpace(strings.TrimPrefix(bakContent, "\ufeff")) == "" {
		return false, "", ErrCodexConfigCorrupted
	}

	cfgPath := filepath.Join(codexHome, "config.toml")
	if rawCorrupt, cerr := os.ReadFile(cfgPath); cerr == nil && len(rawCorrupt) > 0 {
		recDir := filepath.Join(codexHome, "recovery-backups")
		if mkErr := os.MkdirAll(recDir, 0o700); mkErr == nil {
			fp := filepath.Join(recDir, fmt.Sprintf("corrupted-config-%s.toml.nul", time.Now().UTC().Format("20060102-150405")))
			if _, statErr := os.Stat(fp); errors.Is(statErr, os.ErrNotExist) {
				if wfErr := os.WriteFile(fp, rawCorrupt, 0o600); wfErr == nil {
					forensicPath = fp
				}
			}
		}
	}

	staged, serr := stageCodex(codexHome, bakContent)
	if serr != nil {
		return false, forensicPath, serr
	}
	defer os.Remove(staged)

	var renameErr error
	for attempt := 0; attempt < 6; attempt++ {
		renameErr = os.Rename(staged, cfgPath)
		if renameErr == nil || !IsTransientFileLockError(renameErr) {
			break
		}
		time.Sleep(time.Duration(40*(attempt+1)) * time.Millisecond)
	}
	if renameErr != nil {
		return false, forensicPath, renameErr
	}
	return true, forensicPath, nil
}

// IsCodexConfigCorrupted reports whether codexHome/config.toml currently exists and
// contains NUL bytes (ErrCodexConfigCorrupted).
func IsCodexConfigCorrupted(codexHome string) bool {
	if strings.TrimSpace(codexHome) == "" || !filepath.IsAbs(codexHome) {
		return false
	}
	_, _, err := readCodex(codexHome)
	return errors.Is(err, ErrCodexConfigCorrupted)
}

func atomicReplaceCodexConfig(home, expectedSrc, updated string, exists bool) error {
	if err := validateCodexConfigBeforeWrite(expectedSrc, updated); err != nil {
		return err
	}
	staged, err := stageCodex(home, updated)
	if err != nil {
		return errors.New("cannot stage config.toml")
	}
	defer os.Remove(staged)
	if current, present, err := readCodex(home); err != nil || present != exists || current != expectedSrc {
		return errCodexChanged
	}
	target := filepath.Join(home, "config.toml")
	var renameErr error
	for attempt := 0; attempt < 6; attempt++ {
		renameErr = os.Rename(staged, target)
		if renameErr == nil || !IsTransientFileLockError(renameErr) {
			break
		}
		time.Sleep(time.Duration(40*(attempt+1)) * time.Millisecond)
	}
	if renameErr != nil {
		return errors.New("cannot replace config.toml")
	}
	return nil
}
