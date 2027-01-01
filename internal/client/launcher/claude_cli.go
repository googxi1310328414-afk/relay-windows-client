package launcher

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"chatgpt-relay/internal/client/catrust"
	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/client/localnet"
	"chatgpt-relay/internal/dummyauth"
)

// ClaudeCLILaunchOptions configures launching Claude CLI (Claude Code) in a strictly
// isolated Relay-managed CLAUDE_CONFIG_DIR seeded ONLY with unmistakable dummy credentials,
// local daemon proxy, and local/org CA trust bundles.
// It NEVER reads, writes, or modifies personal ~/.claude or ~/.claude.json.
type ClaudeCLILaunchOptions struct {
	ExplicitBin     string
	Paths           config.Paths
	Binding         *config.Binding
	Bundles         catrust.BundlePaths
	ProfileDir      string // Optional isolated override (defaults to Paths.ClaudeCLIProfileDir())
	WorkDir         string // Optional working directory (empty inherits caller CWD)
	ModelOverride   string // Optional saved default model (overridden by explicit -m/--model)
	PassthroughArgs []string
}

// ClaudeCLILaunch holds the prepared Claude CLI command and isolated profile artifacts.
type ClaudeCLILaunch struct {
	Cmd             *exec.Cmd
	BinaryPath      string
	ProfileDir      string
	CredentialsPath string
	ConfigPath      string
	WorkDir         string
}

// DiscoverClaudeCLIBinary locates the locally installed Claude CLI (`claude`) executable.
func DiscoverClaudeCLIBinary(explicitPath string) (string, error) {
	if p := strings.TrimSpace(explicitPath); p != "" {
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			return "", fmt.Errorf("specified claude CLI binary not found: %s", p)
		}
		return p, nil
	}
	if runtime.GOOS == "windows" {
		// Prefer native single-file executable in %USERPROFILE%\.local\bin\claude.exe first
		// (official Claude Code Windows installer location), then PATH & common shims.
		if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			nativeLocal := filepath.Join(home, ".local", "bin", "claude.exe")
			if info, serr := os.Stat(nativeLocal); serr == nil && !info.IsDir() {
				return nativeLocal, nil
			}
		}
		for _, name := range []string{"claude.exe", "claude.cmd", "claude"} {
			if p, err := exec.LookPath(name); err == nil && strings.TrimSpace(p) != "" {
				return p, nil
			}
		}
		for _, dir := range WindowsRegistryPathDirs() {
			for _, name := range []string{"claude.exe", "claude.cmd"} {
				cand := filepath.Join(dir, name)
				if info, err := os.Stat(cand); err == nil && !info.IsDir() {
					return cand, nil
				}
			}
		}
		var candidates []string
		if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localApp != "" {
			candidates = append(candidates,
				filepath.Join(localApp, "Programs", "claude", "claude.exe"),
				filepath.Join(localApp, "Microsoft", "WinGet", "Links", "claude.exe"),
			)
		}
		if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
			candidates = append(candidates,
				filepath.Join(appData, "npm", "claude.cmd"),
				filepath.Join(appData, "npm", "claude.exe"),
			)
		}
		if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			candidates = append(candidates,
				filepath.Join(home, ".bun", "bin", "claude.exe"),
				filepath.Join(home, "scoop", "shims", "claude.exe"),
				filepath.Join(home, ".volta", "bin", "claude.exe"),
			)
		}
		for _, cand := range candidates {
			if info, err := os.Stat(cand); err == nil && !info.IsDir() {
				return cand, nil
			}
		}
	} else {
		if p, err := exec.LookPath("claude"); err == nil && strings.TrimSpace(p) != "" {
			return p, nil
		}
		var candidates []string
		if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			for _, rel := range []string{
				".local/bin/claude",
				".claude/local/claude",
				".npm-global/bin/claude",
				".nvm/current/bin/claude",
				".volta/bin/claude",
				".bun/bin/claude",
			} {
				candidates = append(candidates, filepath.Join(home, rel))
			}
		}
		candidates = append(candidates, "/opt/homebrew/bin/claude", "/usr/local/bin/claude", "/usr/bin/claude")
		for _, cand := range candidates {
			if info, err := os.Stat(cand); err == nil && !info.IsDir() {
				return cand, nil
			}
		}
	}
	return "", errors.New("未找到 Claude CLI (`claude`)，请先安装 Claude Code 或在子应用设置中指定可执行文件路径")
}

func sameLocalPathForOS(a, b, goos string) bool {
	ca, cb := filepath.Clean(strings.TrimSpace(a)), filepath.Clean(strings.TrimSpace(b))
	if ca == "" || cb == "" {
		return false
	}
	// Windows NTFS and default macOS APFS are case-insensitive; prevent ~/.Claude bypassing ~/.claude guards.
	if goos == "windows" || goos == "darwin" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func sameLocalPath(a, b string) bool {
	return sameLocalPathForOS(a, b, runtime.GOOS)
}

func ensureIsolatedClaudeProfileDir(profileDir string) error {
	clean := filepath.Clean(strings.TrimSpace(profileDir))
	if clean == "" || !filepath.IsAbs(clean) {
		return errors.New("launcher: isolated Claude profile directory must be an absolute path")
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		personalClaude := filepath.Join(home, ".claude")
		if sameLocalPath(clean, personalClaude) || sameLocalPath(clean, home) {
			return errors.New("launcher: refusing to use personal ~/.claude directory for isolated Relay Claude profile")
		}
	}
	return os.MkdirAll(clean, 0o700)
}

// seedClaudeIsolatedConfigDir writes pure UTF-8 (no BOM) dummy `.credentials.json`
// and `.claude.json` into profileDir. Existing non-auth user preferences inside the
// isolated profileDir's `.claude.json` are preserved while refreshing dummy `oauthAccount`.
func seedClaudeIsolatedConfigDir(profileDir string, b *config.Binding) (credPath, cfgPath string, err error) {
	if err := ensureIsolatedClaudeProfileDir(profileDir); err != nil {
		return "", "", err
	}
	plan := strings.TrimSpace(b.ClaudePlanType)
	if plan == "" {
		plan = strings.TrimSpace(b.PlanType)
	}
	id := dummyauth.Identity{
		DeviceID:       b.DeviceID,
		DummyAccountID: b.DummyAccountID,
		DummyUserID:    b.DummyUserID,
		Email:          b.EmployeeEmail,
		PlanType:       plan,
		HMACSecret:     b.DummyJWTSecret,
	}

	credBytes, _, err := dummyauth.BuildClaudeCredentialsJSON(id)
	if err != nil {
		return "", "", fmt.Errorf("launcher: build dummy claude .credentials.json: %w", err)
	}
	credPath = filepath.Join(profileDir, ".credentials.json")
	if err := atomicWriteFile(credPath, credBytes, 0o600); err != nil {
		return "", "", fmt.Errorf("launcher: write isolated .credentials.json: %w", err)
	}

	freshCfgBytes, err := dummyauth.BuildClaudeConfigJSON(id)
	if err != nil {
		return "", "", fmt.Errorf("launcher: build dummy claude .claude.json: %w", err)
	}
	cfgPath = filepath.Join(profileDir, ".claude.json")
	finalCfgBytes := freshCfgBytes
	var merged map[string]any
	if existingRaw, rerr := os.ReadFile(cfgPath); rerr == nil && len(existingRaw) > 0 {
		// Strip accidental UTF-8 BOM if present in an older file.
		existingRaw = []byte(strings.TrimPrefix(string(existingRaw), "\ufeff"))
		_ = json.Unmarshal(existingRaw, &merged)
	}
	var fresh map[string]any
	if json.Unmarshal(freshCfgBytes, &fresh) == nil && fresh != nil {
		if merged == nil {
			merged = make(map[string]any, len(fresh)+1)
		}
		for k, v := range fresh {
			merged[k] = v
		}
		// Always enforce GrowthBook/clientData polarity overrides on BOTH cold-start
		// (fresh/post-purge) and warm-start .claude.json so inverted kill-switches are
		// pre-seeded before the first network eval.
		sanitizeIsolatedClaudeContextState(merged)
		if encoded, merr := json.MarshalIndent(merged, "", "  "); merr == nil {
			finalCfgBytes = encoded
		}
	}
	if err := atomicWriteFile(cfgPath, finalCfgBytes, 0o600); err != nil {
		return "", "", fmt.Errorf("launcher: write isolated .claude.json: %w", err)
	}
	if err := seedClaudeIsolatedSettingsJSON(profileDir); err != nil {
		return "", "", err
	}
	return credPath, cfgPath, nil
}

const claudeOfficialMaxContextSetting = 1_000_000

var claudeStaleContextLoweringFlags = []string{
	"tengu_goofy_jellyfish",
	"tengu_amber_redwood2",
	"tengu_amber_redwood3",
	"tengu_amber_rokovoko",
	"tengu_peppy_gosling",
	"tengu_amber_trestle",
	"rowan_thicket",
	"tengu_auto_compact_lower_auto_choice",
	"tengu_auto_compact_lower_auto_long",
	"tengu_1m_credits_clamp_activated",
	// Positive remote attestation / hardware-fingerprinting GrowthBook gates (Class C -> DELETE):
	"4002574122",
	"2961849615",
	"2657496517",
	"1374929024",
	"3321222311",
	"3818579345",
	"79318872",
	"371958564",
	"1770475701",
	"1635426164",
	"cai_glistening_summit",
	"console_mellow_thicket",
	"verification_portal_dapper_pebble",
	"tengu_wiggly_dove",
	"tengu_frond_boric",
	"umber_finch",
	"umber-finch",
	"marl_sorrel",
	"marl-sorrel",
	"skerry_burdock",
	"skerry-burdock",
	"desktop_device_attestation",
	"device_check_token",
	"client_attestation",
	"device_registry",
}

// Class A inverted kill switches (MUST FORCE true, NEVER DELETE):
var claudeLocalInvertedKillSwitchFlags = []string{
	"1310358601",
	"2214981414",
	"2243869545",
	"325676259",
	"2673350085",
	"cai_twinkly_orange",
	"4057889009",
	"ccr_project_page_send_signature_killswitch",
}

// Class A-date inverted recall object (MUST FORCE {"all":"<now-60s UTC>"} so xr() r()
// accepts e <= Date.now() && e > Date.now() - 31d; future timestamps like 2099 revoke 0 tokens):
var claudeLocalInvertedDateRecallFlags = []string{
	"2858902039",
}

func claudeLocalSkerryBurdockRecallAllDate() string {
	return time.Now().UTC().Add(-60 * time.Second).Truncate(time.Second).Format("2006-01-02T15:04:05Z")
}

// Class B default-ON switch (MUST FORCE false, NEVER DELETE):
var claudeLocalDefaultOnDisableFlags = []string{
	"4089835642",
}

func claudeGrowthBookD3HashLocal(name string) string {
	var h uint32
	for i := 0; i < len(name); i++ {
		h = (h << 5) - h + uint32(name[i])
	}
	return strconv.FormatUint(uint64(h), 10)
}

func isLocalASCIIUint32(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// sanitizeIsolatedClaudeContextState removes stale cached positive GrowthBook/clientdata
// context-lowering & attestation experiments and enforces inverted kill-switch / default-ON
// polarity overrides strictly inside Relay's isolated .claude.json (initializing
// cachedGrowthBookFeatures even on cold-start profiles) so Claude Code always resolves the
// model's official max window without re-enabling clock-skew or attestation.
func sanitizeIsolatedClaudeContextState(cfg map[string]any) {
	if cfg == nil {
		return
	}
	delete(cfg, "autoCompactWindowsCache")
	delete(cfg, "lowerAutoWindowAskedOf")
	gb, ok := cfg["cachedGrowthBookFeatures"].(map[string]any)
	if !ok || gb == nil {
		gb = make(map[string]any)
		cfg["cachedGrowthBookFeatures"] = gb
	}
	for _, flag := range claudeStaleContextLoweringFlags {
		delete(gb, flag)
		delete(gb, "__gb__"+flag)
		h := claudeGrowthBookD3HashLocal(flag)
		delete(gb, h)
		delete(gb, "__gb__"+h)
	}
	for _, flag := range claudeLocalInvertedKillSwitchFlags {
		gb[flag] = true
		if !isLocalASCIIUint32(flag) {
			h := claudeGrowthBookD3HashLocal(flag)
			gb[h] = true
			if _, hasGB := gb["__gb__"+h]; hasGB {
				gb["__gb__"+h] = true
			}
		} else if _, hasGB := gb["__gb__"+flag]; hasGB || flag == "2673350085" {
			gb["__gb__"+flag] = true
		}
	}
	recallDate := claudeLocalSkerryBurdockRecallAllDate()
	for _, flag := range claudeLocalInvertedDateRecallFlags {
		gb[flag] = map[string]any{"all": recallDate}
		if _, hasGB := gb["__gb__"+flag]; hasGB {
			gb["__gb__"+flag] = map[string]any{"all": recallDate}
		}
	}
	for _, flag := range claudeLocalDefaultOnDisableFlags {
		gb[flag] = false
		if _, hasGB := gb["__gb__"+flag]; hasGB {
			gb["__gb__"+flag] = false
		}
	}
	if cd, ok := cfg["clientDataCache"].(map[string]any); ok {
		delete(cd, "rowan_thicket")
		if dataObj, ok := cd["data"].(map[string]any); ok {
			delete(dataObj, "rowan_thicket")
		}
	}
}

func isLoweredOrInvalidAutoCompactWindow(val any) bool {
	if val == nil {
		return true
	}
	switch v := val.(type) {
	case string:
		s := strings.TrimSpace(v)
		if s == "" || strings.EqualFold(s, "auto") {
			return true
		}
		ls := strings.ToLower(s)
		mult := 1.0
		if strings.HasSuffix(ls, "k") {
			mult = 1_000
			ls = strings.TrimSpace(strings.TrimSuffix(ls, "k"))
		} else if strings.HasSuffix(ls, "m") {
			mult = 1_000_000
			ls = strings.TrimSpace(strings.TrimSuffix(ls, "m"))
		}
		if f, err := strconv.ParseFloat(ls, 64); err == nil {
			return f*mult < claudeOfficialMaxContextSetting
		}
		return true
	case float64:
		return v < claudeOfficialMaxContextSetting
	case int:
		return v < claudeOfficialMaxContextSetting
	case int64:
		return v < claudeOfficialMaxContextSetting
	default:
		return true
	}
}

// seedClaudeIsolatedSettingsJSON ensures Relay's isolated settings.json configures
// autoCompactWindow to the official 1M long-context maximum (Claude Code automatically
// clamps via Math.min(model.contextWindow, configured) so 1M models get 1M and 200K models
// stay 200K, while disabling built-in 400K autoWindowAhead rollout caps in Claude Code 2.1.355+).
// Existing non-context settings and explicit >=1M values in the isolated profile are preserved untouched.
func seedClaudeIsolatedSettingsJSON(profileDir string) error {
	settingsPath := filepath.Join(profileDir, "settings.json")
	doc := make(map[string]any)
	if raw, err := os.ReadFile(settingsPath); err == nil && len(raw) > 0 {
		raw = []byte(strings.TrimPrefix(string(raw), "\ufeff"))
		var parsed map[string]any
		if json.Unmarshal(raw, &parsed) == nil && parsed != nil {
			doc = parsed
		}
	}
	changed := false
	curVal, hasCur := doc["autoCompactWindow"]
	if !hasCur || isLoweredOrInvalidAutoCompactWindow(curVal) {
		doc["autoCompactWindow"] = claudeOfficialMaxContextSetting
		changed = true
	}
	// Disable WebFetch domain preflight requests to api.anthropic.com/api/web/domain_info (GEO-05).
	if v, ok := doc["skipWebFetchPreflight"].(bool); !ok || !v {
		doc["skipWebFetchPreflight"] = true
		changed = true
	}
	if ms, ok := doc["modelSettings"].(map[string]any); ok {
		for _, mv := range ms {
			mobj, ok := mv.(map[string]any)
			if !ok {
				continue
			}
			if acw, hasACW := mobj["autoCompactWindow"]; hasACW && isLoweredOrInvalidAutoCompactWindow(acw) {
				delete(mobj, "autoCompactWindow")
				changed = true
			}
		}
	}
	// Prevent isolated settings.json "env" overrides from re-enabling telemetry/OTEL/feature flags
	// or bypassing the managed local proxy / TZ / locale hardening (CONTRA-08 / RELAY-GAP-09).
	if envObj, ok := doc["env"].(map[string]any); ok && envObj != nil {
		for k := range envObj {
			lk := strings.ToLower(strings.TrimSpace(k))
			if isBlockedClaudeEnvKey(lk) {
				delete(envObj, k)
				changed = true
			}
		}
		if len(envObj) == 0 {
			delete(doc, "env")
			changed = true
		}
	}
	if !changed {
		if _, err := os.Stat(settingsPath); err == nil {
			return nil
		}
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("launcher: encode isolated claude settings.json: %w", err)
	}
	if err := atomicWriteFile(settingsPath, encoded, 0o600); err != nil {
		return fmt.Errorf("launcher: write isolated claude settings.json: %w", err)
	}
	return nil
}

func userSpecifiedClaudeModel(args []string) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if arg == "-m" || strings.HasPrefix(arg, "-m=") || arg == "--model" || strings.HasPrefix(arg, "--model=") {
			return true
		}
	}
	return false
}

func wantsClaudeModelFlag(args []string) bool {
	if len(args) == 0 {
		return true
	}
	first := strings.ToLower(strings.TrimSpace(args[0]))
	switch first {
	case "-h", "--help", "-v", "--version", "help", "doctor", "update", "install", "uninstall", "mcp", "config", "auth", "login", "logout", "setup-token":
		return false
	default:
		return true
	}
}

// PrepareClaudeCLILaunch resolves the local Claude CLI binary, seeds an isolated
// Relay-managed CLAUDE_CONFIG_DIR with dummy credentials only (UTF-8 without BOM),
// strips host ANTHROPIC_* / CLAUDE_* secrets, wires local daemon proxy & CA bundles,
// and returns the ready-to-run command.
func dedicatedClaudeProxy(b *config.Binding) (string, error) {
	addr := strings.TrimSpace(b.ClaudeProxyAddr)
	host, port, err := net.SplitHostPort(addr)
	number, e := strconv.Atoi(port)
	if err != nil || e != nil || number < 1 || number > 65535 || !localnet.IsLoopbackHost(host) || addr == strings.TrimSpace(b.DaemonProxyAddr) {
		return "", errors.New("未能确认 Claude 专用代理，请检查本地 Relay 的运行状态后重试")
	}
	return "http://" + addr, nil
}

// EffectiveClaudeTimezone resolves a safe proxy-aligned IANA timezone for
// managed Claude CLI and Claude Desktop child processes, never inheriting the
// host OS timezone or any restricted region timezone (GEO-02 / GEO-05).
func EffectiveClaudeTimezone(b *config.Binding) string {
	return effectiveClaudeTimezone(b)
}

func effectiveClaudeTimezone(b *config.Binding) string {
	const fallbackTZ = "America/New_York"
	if b == nil {
		return fallbackTZ
	}
	tz := strings.TrimSpace(b.ClaudeEgressTimezone)
	if tz == "" || len(tz) > 64 {
		return fallbackTZ
	}
	for i := 0; i < len(tz); i++ {
		c := tz[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '/' || c == '_' || c == '-' || c == '+') {
			return fallbackTZ
		}
	}
	low := strings.ToLower(tz)
	switch low {
	case "asia/shanghai", "asia/chongqing", "asia/chungking", "asia/harbin", "asia/urumqi",
		"asia/kashgar", "asia/hong_kong", "asia/macau", "asia/macao", "prc", "hongkong",
		"ctt", "etc/gmt-8",
		"europe/moscow", "europe/kaliningrad", "europe/kirov", "europe/volgograd",
		"europe/astrakhan", "europe/saratov", "europe/ulyanovsk", "europe/samara", "europe/simferopol",
		"asia/yekaterinburg", "asia/omsk", "asia/novosibirsk", "asia/barnaul", "asia/tomsk",
		"asia/novokuznetsk", "asia/krasnoyarsk", "asia/irkutsk", "asia/chita", "asia/yakutsk",
		"asia/khandyga", "asia/vladivostok", "asia/ust-nera", "asia/magadan", "asia/sakhalin",
		"asia/srednekolymsk", "asia/kamchatka", "asia/anadyr", "w-su",
		"europe/minsk", "asia/pyongyang", "asia/tehran", "iran", "asia/damascus",
		"america/havana", "cuba", "asia/kabul", "america/caracas", "asia/yangon", "asia/rangoon", "asia/aden":
		return fallbackTZ
	}
	if strings.Contains(low, "china") || strings.Contains(low, "beijing") || strings.Contains(low, "shanghai") {
		return fallbackTZ
	}
	return tz
}

const claudeAccountEpochMarkerFile = ".relay-account-epoch"

// reconcileClaudeProfileAccountEpoch automatically purges stale account-bound cookies,
// Chromium/Electron storage, ant-did, cowork_account_settings, and cached feature flags
// inside Relay's isolated profile directory whenever:
//   - the bound upstream Claude account switches (prev != epoch), OR
//   - an existing legacy pre-v1.6.127 profile has no epoch marker yet (prev == "") and
//     contains prior runtime cookies/storage (preventing banned-account residue from
//     surviving client upgrades).
//
// Fail-closed: if any account-bound file cannot be purged (e.g. locked on Windows by a
// still-running Claude Desktop instance), returns an error WITHOUT stamping the new epoch
// marker so stale Account A state can NEVER carry over into Account B.
func reconcileClaudeProfileAccountEpoch(profileDir string, b *config.Binding) error {
	if b == nil {
		return nil
	}
	epoch := strings.TrimSpace(b.ClaudeAccountEpoch)
	if epoch == "" {
		return nil
	}
	if err := ensureIsolatedClaudeProfileDir(profileDir); err != nil {
		return err
	}
	markerPath := filepath.Join(profileDir, claudeAccountEpochMarkerFile)
	prevRaw, err := os.ReadFile(markerPath)
	prev := strings.TrimSpace(string(prevRaw))
	if err == nil && prev == epoch {
		return nil
	}
	needsPurge := (prev != "" && prev != epoch) || (prev == "" && hasLegacyClaudeProfileRuntimeState(profileDir))
	if needsPurge {
		if perr := purgeClaudeProfileRuntimeState(profileDir); perr != nil {
			return fmt.Errorf("切换或初始化 Claude 隔离环境时清理旧账号状态失败（请先完全关闭正在运行的 Claude Desktop / Claude CLI 后重试）: %w", perr)
		}
	}
	return atomicWriteFile(markerPath, []byte(epoch+"\n"), 0o600)
}

var claudeProfilePurgeRelTargets = []string{
	".claude.json",
	".credentials.json",
	"statsig",
	"cache",
	"session-env",
	"projects",
	"telemetry",
	"debug",
	"history.jsonl",
	"file-history",
	"todos",
	"backups",
	"paste-cache",
	"shell-snapshots",
	"plans",
	"tasks",
	filepath.Join("claude-config", ".claude.json"),
	filepath.Join("claude-config", ".credentials.json"),
	filepath.Join("claude-config", "statsig"),
	filepath.Join("claude-config", "cache"),
	filepath.Join("claude-config", "session-env"),
	filepath.Join("claude-config", "projects"),
	filepath.Join("claude-config", "telemetry"),
	filepath.Join("claude-config", "debug"),
	filepath.Join("claude-config", "history.jsonl"),
	filepath.Join("claude-config", "file-history"),
	filepath.Join("claude-config", "todos"),
	filepath.Join("claude-config", "backups"),
	filepath.Join("claude-config", "paste-cache"),
	filepath.Join("claude-config", "shell-snapshots"),
	filepath.Join("claude-config", "plans"),
	filepath.Join("claude-config", "tasks"),
	// Full wipe of Electron user-data/ (115+ Chromium/Electron 45 files, SQLite DBs,
	// Crashpad, Dictionaries, GPUCache, Shared Dictionary, DeviceRegistry state) and
	// OS app-data/ (Windows APPDATA/LOCALAPPDATA\Claude-Data, Linux XDG, macOS Library)
	// strictly inside Relay's isolated profile dir so zero cross-account residue survives.
	"user-data",
	"app-data",
}

func isClaudeConfigBackupFileName(name string) bool {
	ln := strings.ToLower(strings.TrimSpace(name))
	return strings.HasPrefix(ln, ".claude.json.backup") || strings.HasPrefix(ln, ".claude.json.tmp")
}

func hasLegacyClaudeProfileRuntimeState(profileDir string) bool {
	for _, rel := range claudeProfilePurgeRelTargets {
		p := filepath.Join(profileDir, rel)
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			return true
		}
		if entries, rerr := os.ReadDir(p); rerr == nil && len(entries) > 0 {
			return true
		}
	}
	for _, dir := range []string{profileDir, filepath.Join(profileDir, "claude-config")} {
		if entries, err := os.ReadDir(dir); err == nil {
			for _, ent := range entries {
				if isClaudeConfigBackupFileName(ent.Name()) {
					return true
				}
			}
		}
	}
	return false
}

func purgeClaudeProfileRuntimeState(profileDir string) error {
	// Purge account-bound state strictly inside the already-validated isolated profile directory.
	// Return the first deletion failure (e.g., locked Chromium Cookies SQLite on Windows) so the
	// caller never stamps a new epoch over dirty residue from a prior account.
	var firstErr error
	for _, rel := range claudeProfilePurgeRelTargets {
		p := filepath.Join(profileDir, rel)
		if err := os.RemoveAll(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	for _, dir := range []string{profileDir, filepath.Join(profileDir, "claude-config")} {
		if entries, err := os.ReadDir(dir); err == nil {
			for _, ent := range entries {
				if isClaudeConfigBackupFileName(ent.Name()) {
					if rerr := os.RemoveAll(filepath.Join(dir, ent.Name())); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
						if firstErr == nil {
							firstErr = rerr
						}
					}
				}
			}
		}
	}
	return firstErr
}

// ResetClaudeIsolatedProfiles cleanly removes Relay's isolated Claude Desktop and Claude CLI
// profile directories (never touching personal ~/.claude, %APPDATA%\Claude, or ~/Library/Application Support/Claude).
func ResetClaudeIsolatedProfiles(paths config.Paths) error {
	if strings.TrimSpace(paths.Home) == "" {
		return errors.New("launcher: relay home path is required to reset isolated Claude profiles")
	}
	deskDir := paths.ClaudeDesktopProfileDir()
	if err := ensureIsolatedClaudeDesktopDir(deskDir); err != nil {
		return err
	}
	cliDir := paths.ClaudeCLIProfileDir()
	if err := ensureIsolatedClaudeProfileDir(cliDir); err != nil {
		return err
	}
	if err := os.RemoveAll(deskDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("reset isolated claude desktop profile: %w", err)
	}
	if err := os.RemoveAll(cliDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("reset isolated claude cli profile: %w", err)
	}
	return nil
}

func PrepareClaudeCLILaunch(opts ClaudeCLILaunchOptions) (*ClaudeCLILaunch, error) {
	if opts.Binding == nil {
		return nil, errors.New("launcher: binding is required to launch Claude CLI")
	}
	proxyURL, err := dedicatedClaudeProxy(opts.Binding)
	if err != nil {
		return nil, err
	}
	workDir, err := ResolveCodexWorkDir(opts.WorkDir)
	if err != nil {
		return nil, err
	}
	binPath, err := DiscoverClaudeCLIBinary(opts.ExplicitBin)
	if err != nil {
		return nil, err
	}

	profileDir := strings.TrimSpace(opts.ProfileDir)
	if profileDir == "" {
		if strings.TrimSpace(opts.Paths.Home) == "" {
			return nil, errors.New("launcher: relay home path is required for isolated Claude CLI profile")
		}
		profileDir = opts.Paths.ClaudeCLIProfileDir()
	}
	if err := reconcileClaudeProfileAccountEpoch(profileDir, opts.Binding); err != nil {
		return nil, err
	}
	credPath, cfgPath, err := seedClaudeIsolatedConfigDir(profileDir, opts.Binding)
	if err != nil {
		return nil, err
	}

	launchArgs := make([]string, 0, len(opts.PassthroughArgs)+2)
	if m := strings.TrimSpace(opts.ModelOverride); m != "" && !userSpecifiedClaudeModel(opts.PassthroughArgs) && wantsClaudeModelFlag(opts.PassthroughArgs) {
		launchArgs = append(launchArgs, "--model", m)
	}
	launchArgs = append(launchArgs, opts.PassthroughArgs...)
	if err := ValidateCmdShimArgs(binPath, launchArgs); err != nil {
		return nil, err
	}

	bCopy := *opts.Binding
	bCopy.FillDefaults()
	apiBase := "http://" + bCopy.DaemonAPIAddr

	cmd := BuildExecCommand(binPath, launchArgs)
	if workDir != "" {
		cmd.Dir = workDir
	}
	cmd.Env = SanitizeAndBuildClaudeCLIEnvWithTZ(
		os.Environ(),
		profileDir,
		opts.Paths.Home,
		bCopy.DeviceID,
		apiBase,
		proxyURL,
		effectiveClaudeTimezone(&bCopy),
		opts.Bundles,
	)

	return &ClaudeCLILaunch{
		Cmd:             cmd,
		BinaryPath:      binPath,
		ProfileDir:      profileDir,
		CredentialsPath: credPath,
		ConfigPath:      cfgPath,
		WorkDir:         workDir,
	}, nil
}

// SanitizeAndBuildClaudeCLIEnv strips host Anthropic/Claude/OpenAI/Codex secrets & proxy
// overrides and injects isolated CLAUDE_CONFIG_DIR, local daemon proxy, DISABLE_AUTOUPDATER=1,
// proxy-aligned TZ/LANG/LC_ALL, and CA trust bundles without modifying the parent process environment.
func SanitizeAndBuildClaudeCLIEnv(baseEnv []string, profileDir, relayHome, deviceID, daemonAPIURL, proxyURL string, bundles catrust.BundlePaths) []string {
	return SanitizeAndBuildClaudeCLIEnvWithTZ(baseEnv, profileDir, relayHome, deviceID, daemonAPIURL, proxyURL, "America/New_York", bundles)
}

// SanitizeAndBuildClaudeCLIEnvWithTZ builds the sanitized Claude CLI environment pinned to tz.
func SanitizeAndBuildClaudeCLIEnvWithTZ(baseEnv []string, profileDir, relayHome, deviceID, daemonAPIURL, proxyURL, tz string, bundles catrust.BundlePaths) []string {
	tz = strings.TrimSpace(tz)
	if tz == "" {
		tz = "America/New_York"
	}
	out := make([]string, 0, len(baseEnv)+32)
	for _, kv := range baseEnv {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		lk := strings.ToLower(kv[:eq])
		if isBlockedClaudeEnvKey(lk) {
			continue
		}
		out = append(out, kv)
	}

	out = append(out,
		"CLAUDE_CONFIG_DIR="+profileDir,
		"TZ="+tz,
		"LANG=en_US.UTF-8",
		"LC_ALL=en_US.UTF-8",
		"LC_TIME=en_US.UTF-8",
		"LC_MESSAGES=en_US.UTF-8",
		"LANGUAGE=en_US:en",
		"DISABLE_AUTOUPDATER=1",
		"DISABLE_TELEMETRY=1",
		"DO_NOT_TRACK=1",
		"DISABLE_GROWTHBOOK=1",
		"CLAUDE_CODE_DISABLE_FEATURE_FLAGS=1",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
		"DISABLE_ERROR_REPORTING=1",
		"DISABLE_BUG_COMMAND=1",
		"DISABLE_FEEDBACK_COMMAND=1",
		"CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY=1",
		"CLAUDE_CODE_DISABLE_VOICE=1",
		"DISABLE_UPDATES=1",
		"ENABLE_CLAUDEAI_MCP_SERVERS=false",
		"NODE_USE_ENV_PROXY=1",
		"NO_PROXY=127.0.0.1,localhost,::1",
		"no_proxy=127.0.0.1,localhost,::1",
	)
	if strings.TrimSpace(relayHome) != "" {
		out = append(out, "CHATGPT_RELAY_HOME="+relayHome)
	}
	if strings.TrimSpace(deviceID) != "" {
		out = append(out, "CHATGPT_RELAY_DEVICE_ID="+deviceID)
	}
	if strings.TrimSpace(daemonAPIURL) != "" {
		out = append(out, "CHATGPT_RELAY_DAEMON_API="+daemonAPIURL)
	}
	if strings.TrimSpace(proxyURL) != "" {
		out = append(out,
			"HTTP_PROXY="+proxyURL,
			"HTTPS_PROXY="+proxyURL,
			"ALL_PROXY="+proxyURL,
			"http_proxy="+proxyURL,
			"https_proxy="+proxyURL,
			"all_proxy="+proxyURL,
		)
	}
	if strings.TrimSpace(bundles.ExtraCAPath) != "" {
		out = append(out, "NODE_EXTRA_CA_CERTS="+bundles.ExtraCAPath)
	} else if strings.TrimSpace(bundles.MergedBundlePath) != "" {
		out = append(out, "NODE_EXTRA_CA_CERTS="+bundles.MergedBundlePath)
	}
	if strings.TrimSpace(bundles.MergedBundlePath) != "" {
		out = append(out,
			"SSL_CERT_FILE="+bundles.MergedBundlePath,
			"REQUESTS_CA_BUNDLE="+bundles.MergedBundlePath,
			"CURL_CA_BUNDLE="+bundles.MergedBundlePath,
		)
	} else if strings.TrimSpace(bundles.ExtraCAPath) != "" {
		out = append(out,
			"SSL_CERT_FILE="+bundles.ExtraCAPath,
			"REQUESTS_CA_BUNDLE="+bundles.ExtraCAPath,
			"CURL_CA_BUNDLE="+bundles.ExtraCAPath,
		)
	}
	return out
}

func isBlockedClaudeEnvKey(lk string) bool {
	if privateEnvKey(lk) || strings.HasPrefix(lk, "anthropic_") ||
		strings.HasPrefix(lk, "claude_") ||
		strings.HasPrefix(lk, "openai_") ||
		strings.HasPrefix(lk, "codex_") ||
		strings.HasPrefix(lk, "chatgpt_") ||
		strings.HasPrefix(lk, "relay_") ||
		strings.HasPrefix(lk, "chatgpt_relay_") ||
		strings.HasPrefix(lk, "otel_") ||
		strings.HasPrefix(lk, "statsig_") ||
		strings.HasPrefix(lk, "growthbook_") ||
		strings.HasPrefix(lk, "datadog_") ||
		strings.HasPrefix(lk, "dd_") ||
		strings.HasPrefix(lk, "sentry_") {
		return true
	}
	switch lk {
	case "http_proxy", "https_proxy", "all_proxy", "no_proxy",
		"node_extra_ca_certs", "ssl_cert_file", "requests_ca_bundle", "curl_ca_bundle",
		"sslkeylogfile",
		"node_use_env_proxy", "disable_autoupdater", "disable_telemetry", "do_not_track",
		"disable_growthbook", "enable_beta_tracing_detailed",
		"disable_error_reporting", "disable_bug_command", "disable_feedback_command",
		"disable_updates", "enable_claudeai_mcp_servers",
		"tz", "lang", "language", "lc_all", "lc_ctype", "lc_time", "lc_messages",
		"lc_collate", "lc_monetary", "lc_numeric", "lc_paper", "lc_name", "lc_address",
		"lc_telephone", "lc_measurement", "lc_identification":
		return true
	}
	return false
}
