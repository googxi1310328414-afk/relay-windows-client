package egress

import (
	"net"
	"net/url"
	"regexp"
	"strings"
)

// Mode represents how traffic to a given hostname should be handled.
type Mode string

const (
	ModeMITM   Mode = "mitm"
	ModePortal Mode = "portal"
	ModeRelay  Mode = "relay"
	ModeDeny   Mode = "deny"
	ModeDirect Mode = "direct"
)

const (
	codexPortalsHost = "codex-portals.api.openai.com"
	realtimeAPIHost  = "api.openai.com"

	ProviderChatGPT     = "chatgpt"
	ProviderAntigravity = "antigravity"
	ProviderClaude      = "claude"
)

var portalPreviewHostRE = regexp.MustCompile(`^([a-f0-9]{32})--([1-9][0-9]{0,4})--preview\.chatgpt\.site$`)

var (
	// MITM hosts mirror ReSub's OpenAI/ChatGPT capture matrix.
	defaultMITMHosts = []string{
		"chatgpt.com",
		"chat.openai.com",
		"ws.chatgpt.com",
		"chatgpt-staging.com",
		"codex-cloud-backend.chatgpt.com",
		"codex-cloud-environments.chatgpt.com",
		"auth.openai.com",
		"ab.chatgpt.com",
	}

	// Dedicated Antigravity / Google Cloud Code Assist backend hosts terminated and
	// credential-swapped using the same managed-credential methodology (never wildcarding google.com/googleapis.com).
	defaultAntigravityMITMHosts = []string{
		"cloudcode-pa.googleapis.com",
		"daily-cloudcode-pa.googleapis.com",
		"cloudcode-pa.sandbox.googleapis.com",
		"daily-cloudcode-pa.sandbox.googleapis.com",
		"autopush-cloudcode-pa.sandbox.googleapis.com",
		"aicode.googleapis.com",
		"businessaicode.googleapis.com",
		"autopush-aicode.sandbox.googleapis.com",
		"generativelanguage.googleapis.com",
	}

	// Scoped Google OAuth / profile hosts admitted strictly for canonical Antigravity
	// OAuth/tokeninfo/userinfo paths (never added to OS-wide ManagedDNSZones and denied for raw TCP relay).
	defaultAntigravityScopedMITMHosts = []string{
		"oauth2.googleapis.com",
		"www.googleapis.com",
		"openidconnect.googleapis.com",
		"accounts.google.com",
	}

	// Dedicated Anthropic / Claude CLI & Claude Desktop hosts terminated and
	// credential-swapped in full ModeMITM (empirically verified via 5-method capture).
	// Includes auth.claude.com, config.claude.com, console.claude.com, www.claude.ai, and
	// www.claude.com so OAuth/SSO/config/console/redirect probes are decrypted, header-scrubbed,
	// and policy-enforced instead of tunneling raw TCP via ModeRelay.
	defaultClaudeMITMHosts = []string{
		"api.anthropic.com",
		"api.claude.ai",
		"claude.ai",
		"claude.com",
		"www.claude.ai",
		"www.claude.com",
		"auth.claude.com",
		"config.claude.com",
		"platform.claude.com",
		"console.anthropic.com",
		"console.claude.com",
		"mcp-proxy.anthropic.com",
	}

	// Additional high-risk Anthropic/Claude CDN & preview hosts promoted from raw
	// ModeRelay to ModeMITM on ClaudeIsolatedPolicy / ClaudeStrictIsolatedPolicy
	// so raw Accept-Language: zh-CN & client JA4 never leak on assets-proxy/s-cdn/preview.
	// Neither isClaudeWebCookieHost nor IsClaudeAPIHost matches these hosts, so ZERO
	// real credentials or session cookies are ever attached to them.
	defaultClaudeIsolatedExtraMITMHosts = []string{
		"assets-proxy.anthropic.com",
		"s-cdn.anthropic.com",
		"a-cdn.anthropic.com",
		"a.claude.ai",
		"assets.claude.ai",
		"assets.claude.com",
		"sealed-entry.claude.ai",
		"pivot.claude.ai",
		"preview.claude.ai",
		"preview.claude.com",
		"maps.claudeusercontent.com",
		"pages.claudeusercontent.com",
		"repl.claudeusercontent.com",
		"www.claudeusercontent.com",
	}

	// Additional high-risk Claude Desktop hosts promoted to ModeMITM strictly under
	// ClaudeStrictIsolatedPolicy (Claude Desktop 19824 & isolated containers) so
	// downloads.claude.ai receives header scrubbing & Electron 45 JA4 alignment without
	// altering legacy ClaudeIsolatedPolicy behavior.
	defaultClaudeStrictExtraMITMHosts = []string{
		"downloads.claude.ai",
	}

	// Deny hosts are fail-closed unless explicitly opted in.
	// Includes Anthropic/Claude telemetry, RUM, auto-updater, third-party connector MCP,
	// admin/portal, staging, Intercom widget, and remote-tools bridge hosts so neither
	// ModeRelay nor ModeDirect can ever leak real IP, dummy cookies, locale/timezone, or
	// host telemetry upstream.
	defaultDenyHosts = []string{
		"api.openai.com",
		"api.openai.org",
		"statsig.anthropic.com",
		"sentry.anthropic.com",
		"telemetry.anthropic.com",
		"bridge.claudeusercontent.com",
		"bridge-staging.claudeusercontent.com",
		"gdrive.claudeusercontent.com",
		"maps.staging.claudeusercontent.com",
		"pages.staging.claudeusercontent.com",
		"staging.claudeusercontent.com",
		"admin.claude.com",
		"sso.claude.com",
		"connectors.claude.ai",
		"identity.anthropic.com",
		"portal.anthropic.com",
		"releases.claude.com",
		"mcp-proxy-staging.anthropic.com",
		"api-staging.anthropic.com",
		"console-staging.anthropic.com",
		"api-pr-preview.anthropic.com",
		"staging.claude.ai",
		"staging.claude.com",
		"auth.staging.ant.dev",
		"claude-ai.staging.ant.dev",
		"console.staging.ant.dev",
		"gmailmcp.googleapis.com",
		"drivemcp.googleapis.com",
		"calendarmcp.googleapis.com",
		"docsmcp.googleapis.com",
		"sheetsmcp.googleapis.com",
		"slidesmcp.googleapis.com",
		"mcp-server-gcal-586545259222.us-central1.run.app",
		"mcp-server-gdrive-532483229523.us-central1.run.app",
		"mcp-server-gmail-110131437935.us-central1.run.app",
		"widget.intercom.io",
		"api-iam.intercom.io",
		"browser-intake-us5-datadoghq.com",
		"browser-intake-us3-datadoghq.com",
		"browser-intake-ap1-datadoghq.com",
		"browser-intake-ap2-datadoghq.com",
		"browser-intake-datadoghq.com",
		"browser-intake-datadoghq.eu",
		"browser-intake-ddog-gov.com",
		"rum.browser-intake-datadoghq.com",
		"http-intake.logs.datadoghq.com",
		"http-intake.logs.us3.datadoghq.com",
		"http-intake.logs.us5.datadoghq.com",
		"http-intake.logs.ap1.datadoghq.com",
		"http-intake.logs.ap2.datadoghq.com",
		"http-intake.logs.datadoghq.eu",
		"http-intake.logs.ddog-gov.com",
		"beacon.claude-ai.staging.ant.dev",
		"preview.claude.aicopilot.microsoft.com",
		"api3.siftscience.com",
		"siftscience.com",
		"o1158394.ingest.us.sentry.io",
		"sentry.invalid",
		"fcmregistrations.googleapis.com",
		"firebaseinstallations.googleapis.com",
		"statsigapi.net",
		"events.statsigapi.net",
		"cdn.growthbook.io",
	}

	// Claude-surface-only deny hosts enforced strictly on isolated Claude CLI /
	// Claude Desktop proxy surfaces (NEVER globally in DefaultPolicy so ChatGPT,
	// Codex CLI, and Antigravity can still access GitHub, Microsoft SSO, GCS, and
	// Chromium components with zero regression).
	defaultClaudeIsolatedDenyHosts = []string{
		"clients2.google.com",
		"clients2.googleusercontent.com",
		"chromewebstore.google.com",
		"redirector.gvt1.com",
		"update.googleapis.com",
		"storage.googleapis.com",
		"fonts.googleapis.com",
		"www.google.com",
		"dns.google",
		"dns.quad9.net",
		"doh.opendns.com",
		"doh.pub",
		"dns.alidns.com",
		"doh.360.cn",
		"dns.nextdns.io",
		"dns.adguard.com",
		"dns.adguard-dns.com",
		"one.one.one.one",
		"1.1.1.1",
		"1.0.0.1",
		"8.8.8.8",
		"8.8.4.4",
		"9.9.9.9",
		"9.9.9.10",
		"208.67.222.222",
		"208.67.220.220",
		"223.5.5.5",
		"223.6.6.6",
		"119.29.29.29",
		"114.114.114.114",
		"2606:4700:4700::1111",
		"2606:4700:4700::1001",
		"2001:4860:4860::8888",
		"2001:4860:4860::8844",
		"2620:fe::fe",
		"stun.l.google.com",
		"stun1.l.google.com",
		"stun2.l.google.com",
		"stun3.l.google.com",
		"stun4.l.google.com",
		"stun.cloudflare.com",
		"stun.services.mozilla.com",
		"turn.cloudflare.com",
		"archive.ubuntu.com",
		"security.ubuntu.com",
		"ports.ubuntu.com",
		"api.exa.ai",
		"api.search.brave.com",
		"api.tavily.com",
		"login.microsoftonline.com",
		"login.microsoftonline.de",
		"login.microsoftonline.us",
		"login.partner.microsoftonline.cn",
		"graph.microsoft.com",
		"api.github.com",
		"api.githubcopilot.com",
		"mcp.sentry.dev",
		"mcp.linear.app",
		"mcp.notion.com",
		"mcp.figma.com",
		"mcp.slack.com",
		"mcp.asana.com",
		"mcp.atlassian.com",
		"mcp.amplitude.com",
		"mcp.box.com",
		"mcp.dropbox.com",
		"mcp.intercom.com",
		"mcp.strava.com",
		"mcp.alma.food",
		"api.datadoghq.com",
		"api.us5.datadoghq.com",
		"us5.datadoghq.com",
		"mcp.datadoghq.com",
		"mcp.us3.datadoghq.com",
		"mcp.us5.datadoghq.com",
		"mcp.ap1.datadoghq.com",
		"mcp.ap2.datadoghq.com",
		"mcp.uk1.datadoghq.com",
		"bigquery.googleapis.com",
		"telemetry.googleapis.com",
	}

	// Claude-surface-only deny root suffixes enforced on isolated Claude proxy
	// surfaces to eliminate ModeDirect real-IP leaks across 3P telemetry, payment,
	// WebRTC/STUN, DoH, WorkOS, Statsig/GrowthBook CDN, and Chromium updater hosts.
	defaultClaudeIsolatedDenySuffixes = []string{
		"datadoghq.com",
		"datadoghq.eu",
		"ddog-gov.com",
		"stripe.com",
		"stripe.network",
		"livekit.cloud",
		"segment.io",
		"segment.com",
		"cloudflareinsights.com",
		"cloudflare-dns.com",
		"sentry.io",
		"intercomcdn.com",
		"intercom.io",
		"workos.com",
		"featureassets.org",
		"prodregistryv2.org",
		"gvt1.com",
		"gstatic.com",
		"siftscience.com",
		"stun.twilio.com",
		"ant.dev",
		"svc.ms",
		"googlesource.com",
		"nextdns.io",
		"adguard-dns.com",
		"alidns.com",
	}

	// Suffix-matched fail-closed deny roots for third-party connector MCP subdomains,
	// Anthropic reverse tunnels, and Datadog/Sift telemetry endpoints.
	defaultDenySuffixes = []string{
		"mcp.claude.com",
		"tunnel.anthropic.com",
		"browser-intake-datadoghq.com",
		"browser-intake-datadoghq.eu",
		"browser-intake-ddog-gov.com",
		"siftscience.com",
		"staging.ant.dev",
		"staging.claudeusercontent.com",
	}

	// Managed root domains route through relay unless explicitly MITM'd or denied.
	defaultManagedRoots = []string{
		"openai.com",
		"openai.org",
		"chatgpt.com",
		"chatgpt.ai",
		"chatgpt.site",
		"chatgpt-team.site",
		"chatgpt-staging.com",
		"oaistatic.com",
		"oaiusercontent.com",
		"antigravity.google",
		"anthropic.com",
		"claude.ai",
		"claude.com",
		"claudeusercontent.com",
		"claudemcpcontent.com",
		"claude.app",
		"claude.site",
		"claudestudio.com",
		"claude.dev",
		"claude.fedstart.com",
	}

	defaultChallengeRoots = []string{
		"challenges.cloudflare.com",
		"hcaptcha.com",
	}
)

// Policy configures egress matching rules.
type Policy struct {
	AllowOpenAIAPIMITM bool
	ExtraMITMHosts     []string
	ExtraRelayRoots    []string
	ExtraDenyHosts     []string
	ExtraDenySuffixes  []string
	DenyUnmanaged      bool
}

// DefaultPolicy returns ReSub-compatible default ChatGPT/Codex egress rules.
func DefaultPolicy() Policy {
	return Policy{}
}

// ClaudeIsolatedDenyHosts returns a copy of the Claude-surface-only deny hosts
// (bundled third-party MCP/MSAL/GitHub/GCS/Chromium updater endpoints that must
// fail closed for Claude CLI & Desktop without impacting ChatGPT/Codex/Antigravity).
func ClaudeIsolatedDenyHosts() []string {
	out := make([]string, len(defaultClaudeIsolatedDenyHosts))
	copy(out, defaultClaudeIsolatedDenyHosts)
	return out
}

// ClaudeIsolatedPolicy derives a per-surface Policy for isolated Claude CLI &
// Claude Desktop proxy listeners by adding Claude-only deny hosts/suffixes and
// promoting high-risk Anthropic/Claude CDN/preview hosts to ModeMITM onto base
// without mutating base or polluting ManagedDNSZones.
func ClaudeIsolatedPolicy(base Policy) Policy {
	out := base
	extraMITM := make([]string, 0, len(base.ExtraMITMHosts)+len(defaultClaudeIsolatedExtraMITMHosts))
	extraMITM = append(extraMITM, base.ExtraMITMHosts...)
	extraMITM = append(extraMITM, defaultClaudeIsolatedExtraMITMHosts...)
	out.ExtraMITMHosts = extraMITM
	extra := make([]string, 0, len(base.ExtraDenyHosts)+len(defaultClaudeIsolatedDenyHosts))
	extra = append(extra, base.ExtraDenyHosts...)
	extra = append(extra, defaultClaudeIsolatedDenyHosts...)
	out.ExtraDenyHosts = extra
	extraSuf := make([]string, 0, len(base.ExtraDenySuffixes)+len(defaultClaudeIsolatedDenySuffixes))
	extraSuf = append(extraSuf, base.ExtraDenySuffixes...)
	extraSuf = append(extraSuf, defaultClaudeIsolatedDenySuffixes...)
	out.ExtraDenySuffixes = extraSuf
	return out
}

// IsClaudeIsolatedExtraMITMHost reports whether host is a high-risk Anthropic/Claude
// CDN/preview host promoted to ModeMITM under ClaudeIsolatedPolicy.
func IsClaudeIsolatedExtraMITMHost(host string) bool {
	h := NormalizeHost(host)
	return h != "" && containsHost(defaultClaudeIsolatedExtraMITMHosts, h)
}

// ClaudeStrictIsolatedPolicy derives a 100% fail-closed Policy for Claude Desktop and
// isolated admin-test containers: every managed Claude/challenge host routes through
// the central gateway/egress proxy and every unmanaged host is denied (zero ModeDirect).
func ClaudeStrictIsolatedPolicy(base Policy) Policy {
	out := ClaudeIsolatedPolicy(base)
	extraMITM := make([]string, 0, len(out.ExtraMITMHosts)+len(defaultClaudeStrictExtraMITMHosts))
	extraMITM = append(extraMITM, out.ExtraMITMHosts...)
	extraMITM = append(extraMITM, defaultClaudeStrictExtraMITMHosts...)
	out.ExtraMITMHosts = extraMITM
	out.DenyUnmanaged = true
	return out
}

// IsChallengeHost reports whether host belongs to a supported challenge provider
// (Cloudflare Turnstile / hCaptcha) that must route via ModeRelay through the active
// account's dedicated egress proxy rather than dialing direct from the employee host.
func IsChallengeHost(host string) bool {
	h := NormalizeHost(host)
	if h == "" {
		return false
	}
	for _, root := range defaultChallengeRoots {
		if hostMatchesRoot(h, root) {
			return true
		}
	}
	return false
}

// NormalizeHost lowercases, trims whitespace, strips brackets/port and trailing dot.
func NormalizeHost(host string) string {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "" {
		return ""
	}
	if strings.Contains(h, ":") {
		if parsedHost, _, err := net.SplitHostPort(h); err == nil {
			h = parsedHost
		}
	}
	h = strings.Trim(h, "[]")
	h = strings.TrimSuffix(h, ".")
	return h
}

func hostMatchesRoot(host, root string) bool {
	return host == root || strings.HasSuffix(host, "."+root)
}

func containsHost(list []string, host string) bool {
	for _, h := range list {
		if NormalizeHost(h) == host {
			return true
		}
	}
	return false
}

func isDefaultDeniedHost(host string) bool {
	if host == "" {
		return false
	}
	if containsHost(defaultDenyHosts, host) {
		return true
	}
	// Regional hyphenated Datadog browser/log intake hosts (e.g. browser-intake-us3-datadoghq.com,
	// browser-intake-ap1-datadoghq.com, rum.browser-intake-eu1-datadoghq.com,
	// http-intake.logs.uk1.datadoghq.com) do not match a dot-prefixed suffix check against
	// browser-intake-datadoghq.com.
	if (strings.Contains(host, "browser-intake-") || strings.Contains(host, "http-intake.logs.")) &&
		(strings.HasSuffix(host, "datadoghq.com") || strings.HasSuffix(host, "datadoghq.eu") || strings.HasSuffix(host, "ddog-gov.com")) {
		return true
	}
	for _, root := range defaultDenySuffixes {
		if hostMatchesRoot(host, root) {
			return true
		}
	}
	return false
}

func (p Policy) isDeniedHost(host string) bool {
	if host == "" {
		return false
	}
	if isDefaultDeniedHost(host) || containsHost(p.ExtraDenyHosts, host) {
		return true
	}
	for _, root := range p.ExtraDenySuffixes {
		if r := NormalizeHost(root); r != "" && hostMatchesRoot(host, r) {
			return true
		}
	}
	// On isolated Claude policies (which include livekit.cloud in ExtraDenySuffixes),
	// deny arbitrary STUN/TURN signaling endpoints (stun.*, turn.*, *.stun.*, *.turn.*).
	if containsHost(p.ExtraDenySuffixes, "livekit.cloud") {
		if strings.HasPrefix(host, "stun.") || strings.HasPrefix(host, "turn.") ||
			strings.HasPrefix(host, "stun1.") || strings.HasPrefix(host, "stun2.") ||
			strings.HasPrefix(host, "stun3.") || strings.HasPrefix(host, "stun4.") ||
			strings.Contains(host, ".stun.") || strings.Contains(host, ".turn.") {
			return true
		}
	}
	return false
}

// IsAntigravityMITMHost reports whether host is a dedicated Antigravity / Cloud Code Assist
// backend host terminated and credential-swapped in full ModeMITM.
func IsAntigravityMITMHost(host string) bool {
	h := NormalizeHost(host)
	return h != "" && containsHost(defaultAntigravityMITMHosts, h)
}

// IsAntigravityScopedHost reports whether host is a shared Google OAuth/profile host
// admitted strictly for canonical Antigravity OAuth/userinfo/tokeninfo paths.
func IsAntigravityScopedHost(host string) bool {
	h := NormalizeHost(host)
	return h != "" && containsHost(defaultAntigravityScopedMITMHosts, h)
}

// IsAntigravityHost reports whether host belongs to Antigravity (dedicated backend,
// scoped Google OAuth/profile host, or antigravity.google).
func IsAntigravityHost(host string) bool {
	h := NormalizeHost(host)
	if h == "" {
		return false
	}
	return IsAntigravityMITMHost(h) || IsAntigravityScopedHost(h) || hostMatchesRoot(h, "antigravity.google")
}

// IsClaudeMITMHost reports whether host is a dedicated Claude / Anthropic
// host terminated and credential-swapped in full ModeMITM.
func IsClaudeMITMHost(host string) bool {
	h := NormalizeHost(host)
	return h != "" && containsHost(defaultClaudeMITMHosts, h)
}

// IsClaudeScopedHost reports whether host is a shared host admitted strictly
// for path-scoped Claude MITM (currently all Claude hosts are dedicated MITM or managed roots).
func IsClaudeScopedHost(host string) bool {
	return false
}

// IsClaudeScopedPath reports whether (host, rawPath) targets a path-scoped Claude route.
func IsClaudeScopedPath(host, rawPath string) bool {
	return false
}

// IsClaudeHost reports whether host belongs to Anthropic / Claude (CLI or Desktop).
func IsClaudeHost(host string) bool {
	h := NormalizeHost(host)
	if h == "" {
		return false
	}
	return IsClaudeMITMHost(h) || IsClaudeScopedHost(h) ||
		hostMatchesRoot(h, "anthropic.com") ||
		hostMatchesRoot(h, "claude.ai") ||
		hostMatchesRoot(h, "claude.com") ||
		hostMatchesRoot(h, "claudeusercontent.com") ||
		hostMatchesRoot(h, "claudemcpcontent.com") ||
		hostMatchesRoot(h, "claude.app") ||
		hostMatchesRoot(h, "claude.site") ||
		hostMatchesRoot(h, "claudestudio.com") ||
		hostMatchesRoot(h, "claude.dev") ||
		hostMatchesRoot(h, "claude.fedstart.com")
}

// ProviderForHost returns ProviderAntigravity for Antigravity hosts, ProviderClaude for Claude hosts,
// and ProviderChatGPT otherwise.
func ProviderForHost(host string) string {
	if IsAntigravityHost(host) {
		return ProviderAntigravity
	}
	if IsClaudeHost(host) {
		return ProviderClaude
	}
	return ProviderChatGPT
}

// IsAntigravityScopedPath reports whether (host, rawPath) targets an exact canonical
// Google OAuth/tokeninfo/userinfo path used by Antigravity. Paths are matched case-sensitively
// (matching RFC 3986 and downstream OAuth/userinfo handlers) to prevent case-folding bypasses.
func IsAntigravityScopedPath(host, rawPath string) bool {
	if !isCanonicalSafePath(rawPath) {
		return false
	}
	h := NormalizeHost(host)
	switch h {
	case "oauth2.googleapis.com":
		return rawPath == "/token" || rawPath == "/revoke" || rawPath == "/tokeninfo"
	case "www.googleapis.com":
		return rawPath == "/oauth2/v1/userinfo" ||
			rawPath == "/oauth2/v2/userinfo" ||
			rawPath == "/oauth2/v3/userinfo" ||
			rawPath == "/oauth2/v3/tokeninfo"
	case "openidconnect.googleapis.com":
		return rawPath == "/v1/userinfo"
	case "accounts.google.com":
		return rawPath == "/o/oauth2/auth" || rawPath == "/o/oauth2/v2/auth"
	default:
		return false
	}
}

// IsManaged returns true if host belongs to ChatGPT/OpenAI, Antigravity, or challenge domains.
func (p Policy) IsManaged(host string) bool {
	h := NormalizeHost(host)
	if h == "" {
		return false
	}
	if containsHost(defaultMITMHosts, h) || containsHost(defaultAntigravityMITMHosts, h) || containsHost(defaultClaudeMITMHosts, h) || containsHost(p.ExtraMITMHosts, h) {
		return true
	}
	if p.isDeniedHost(h) || containsHost(defaultAntigravityScopedMITMHosts, h) {
		return true
	}
	for _, root := range defaultManagedRoots {
		if hostMatchesRoot(h, root) {
			return true
		}
	}
	for _, root := range defaultChallengeRoots {
		if hostMatchesRoot(h, root) {
			return true
		}
	}
	for _, root := range p.ExtraRelayRoots {
		r := NormalizeHost(root)
		if r != "" && hostMatchesRoot(h, r) {
			return true
		}
	}
	return false
}

// IsPortalPreviewHost reports whether host matches a Dot Cloud Preview Portal
// sandbox host (`^([a-f0-9]{32})--([1-9][0-9]{0,4})--preview\.chatgpt\.site$`).
// Preview hosts are isolated from generic ModeMITM to prevent sandbox secret exfiltration.
func IsPortalPreviewHost(host string) bool {
	h := NormalizeHost(host)
	return h != "" && portalPreviewHostRE.MatchString(h)
}

// IsCodexPortalsHost reports whether host is the Codex Cloud Portals tunnel endpoint.
func IsCodexPortalsHost(host string) bool {
	return NormalizeHost(host) == codexPortalsHost
}

// IsPortalHost reports whether host is handled by the isolated portal surface.
func IsPortalHost(host string) bool {
	return IsPortalPreviewHost(host) || IsCodexPortalsHost(host)
}

// ModeFor decides the egress mode for a given hostname.
func (p Policy) ModeFor(host string) Mode {
	h := NormalizeHost(host)
	if h == "" {
		return ModeDeny
	}
	if h == "api.openai.com" && p.AllowOpenAIAPIMITM {
		return ModeMITM
	}
	if p.isDeniedHost(h) {
		return ModeDeny
	}
	// Shared Google OAuth/profile hosts MUST NOT enter generic MITM or raw TCP relay;
	// they are admitted strictly through AllowsScopedMITM + canonical path allowlist.
	if containsHost(defaultAntigravityScopedMITMHosts, h) {
		return ModeDeny
	}
	// Preview portals and codex-portals MUST NEVER enter generic ModeMITM.
	if IsPortalPreviewHost(h) || IsCodexPortalsHost(h) {
		return ModePortal
	}
	if containsHost(defaultMITMHosts, h) || containsHost(defaultAntigravityMITMHosts, h) || containsHost(defaultClaudeMITMHosts, h) || containsHost(p.ExtraMITMHosts, h) {
		return ModeMITM
	}
	if p.IsManaged(h) {
		return ModeRelay
	}
	if p.DenyUnmanaged {
		return ModeDeny
	}
	return ModeDirect
}

// IsMITMHost returns true if host is terminated and credential-swapped.
func (p Policy) IsMITMHost(host string) bool {
	return p.ModeFor(host) == ModeMITM
}

// isCanonicalSafePath rejects empty paths, missing leading slash, non-canonical dot or
// double-slash segments, query/fragment/backslash delimiters, ASCII control chars, and
// percent-encoded traversal/control sequences to prevent parser differentials.
func isCanonicalSafePath(rawPath string) bool {
	if rawPath == "" || !strings.HasPrefix(rawPath, "/") {
		return false
	}
	if strings.Contains(rawPath, "//") || strings.Contains(rawPath, "..") ||
		strings.Contains(rawPath, "/./") || strings.HasSuffix(rawPath, "/.") {
		return false
	}
	if strings.ContainsAny(rawPath, "?#\\") {
		return false
	}
	for i := 0; i < len(rawPath); i++ {
		if rawPath[i] < 0x20 || rawPath[i] == 0x7f {
			return false
		}
	}
	lowerRaw := strings.ToLower(rawPath)
	for _, bad := range []string{"%2e", "%2f", "%5c", "%00", "%0d", "%0a", "%3f", "%23"} {
		if strings.Contains(lowerRaw, bad) {
			return false
		}
	}
	return true
}

// IsRealtimeVoicePath reports whether rawPath targets a canonical OpenAI Realtime Voice
// HTTP/WebSocket endpoint (/v1/realtime, /v1/live, /realtime, /live and their subpaths).
// Path-traversal sequences, non-canonical dot/double-slash segments, ASCII control chars,
// and non-realtime API paths are strictly rejected to prevent parser differentials.
func IsRealtimeVoicePath(rawPath string) bool {
	if !isCanonicalSafePath(rawPath) {
		return false
	}
	norm := strings.TrimSuffix(strings.ToLower(rawPath), "/")
	for _, prefix := range []string{"/v1/realtime", "/realtime", "/v1/live", "/live"} {
		if norm == prefix || strings.HasPrefix(norm, prefix+"/") {
			return true
		}
	}
	return false
}

// IsRealtimeVoiceRoute reports whether (host, rawPath) targets an OpenAI or ChatGPT
// Realtime Voice endpoint (either api.openai.com /v1/realtime|/v1/live|/realtime|/live
// or ChatGPT /realtime|/v1/realtime|/live|/v1/live|/backend-api/wham/realtime|/backend-api/realtime).
func IsRealtimeVoiceRoute(host, rawPath string) bool {
	h := NormalizeHost(host)
	if h == realtimeAPIHost {
		return IsRealtimeVoicePath(rawPath)
	}
	if h == "chatgpt.com" || h == "chat.openai.com" || h == "chatgpt-staging.com" {
		if !isCanonicalSafePath(rawPath) {
			return false
		}
		norm := strings.TrimSuffix(strings.ToLower(rawPath), "/")
		for _, prefix := range []string{
			"/realtime",
			"/v1/realtime",
			"/live",
			"/v1/live",
			"/backend-api/wham/realtime",
			"/backend-api/realtime",
		} {
			if norm == prefix || strings.HasPrefix(norm, prefix+"/") {
				return true
			}
		}
	}
	return false
}

// IsRealtimeVoiceURL validates both decoded Path and escaped RawPath (when present)
// against IsRealtimeVoiceRoute to prevent encoded path-traversal parser differentials.
func IsRealtimeVoiceURL(host string, u *url.URL) bool {
	if u == nil {
		return false
	}
	if !IsRealtimeVoiceRoute(host, u.Path) {
		return false
	}
	if u.RawPath != "" && !IsRealtimeVoiceRoute(host, u.RawPath) {
		return false
	}
	return true
}

// AllowsScopedMITM reports whether host is admitted for TLS/CONNECT termination
// strictly for path-scoped endpoints (api.openai.com Realtime Voice when
// AllowOpenAIAPIMITM is false, and shared Google OAuth/userinfo hosts for Antigravity).
// Raw TCP relay stays denied.
func (p Policy) AllowsScopedMITM(host string) bool {
	h := NormalizeHost(host)
	if !p.AllowOpenAIAPIMITM && h == realtimeAPIHost {
		return true
	}
	return IsAntigravityScopedHost(h)
}

func (p Policy) allowsScopedPath(host, rawPath string) bool {
	h := NormalizeHost(host)
	if !p.AllowOpenAIAPIMITM && h == realtimeAPIHost {
		return IsRealtimeVoicePath(rawPath)
	}
	if IsAntigravityScopedHost(h) {
		return IsAntigravityScopedPath(h, rawPath)
	}
	return false
}

// AllowsMITMRequest reports whether (host, reqPath) is permitted for credential-swapped
// MITM forwarding — either because host is a full ModeMITM host or because host is
// admitted via AllowsScopedMITM and reqPath matches its canonical scoped path allowlist.
func (p Policy) AllowsMITMRequest(host, reqPath string) bool {
	if p.IsMITMHost(host) {
		return true
	}
	return p.allowsScopedPath(host, reqPath)
}

// AllowsMITMURL validates both decoded Path and escaped RawPath (when present)
// against AllowsMITMRequest to prevent encoded path-traversal bypasses.
func (p Policy) AllowsMITMURL(host string, u *url.URL) bool {
	if p.IsMITMHost(host) {
		return true
	}
	if u == nil || !p.AllowsScopedMITM(host) {
		return false
	}
	if !p.allowsScopedPath(host, u.Path) {
		return false
	}
	if u.RawPath != "" && !p.allowsScopedPath(host, u.RawPath) {
		return false
	}
	return true
}

// MITMHosts returns the full list of hosts requiring DNS/TLS interception.
func (p Policy) MITMHosts() []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(h string) {
		n := NormalizeHost(h)
		if n == "" {
			return
		}
		if _, ok := seen[n]; !ok {
			seen[n] = struct{}{}
			out = append(out, n)
		}
	}
	for _, h := range defaultMITMHosts {
		add(h)
	}
	for _, h := range defaultAntigravityMITMHosts {
		add(h)
	}
	for _, h := range defaultClaudeMITMHosts {
		add(h)
	}
	if p.AllowOpenAIAPIMITM {
		add("api.openai.com")
	}
	for _, h := range p.ExtraMITMHosts {
		add(h)
	}
	return out
}

// IsValidHostname reports whether host is a syntactically safe DNS hostname (RFC 1123 subset).
func IsValidHostname(host string) bool {
	h := NormalizeHost(host)
	if h == "" || len(h) > 253 || strings.HasPrefix(h, ".") || strings.HasPrefix(h, "-") {
		return false
	}
	labels := strings.Split(h, ".")
	for _, lbl := range labels {
		if lbl == "" || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

// ManagedDNSZones returns deduplicated minimal root domains that net-helper DNS/NRPT should capture
// (omitting subdomains already covered by a managed parent zone).
func (p Policy) ManagedDNSZones() []string {
	seen := make(map[string]struct{})
	var all []string
	add := func(z string) {
		n := NormalizeHost(z)
		if !IsValidHostname(n) {
			return
		}
		if _, ok := seen[n]; !ok {
			seen[n] = struct{}{}
			all = append(all, n)
		}
	}
	for _, r := range defaultManagedRoots {
		add(r)
	}
	for _, r := range defaultChallengeRoots {
		add(r)
	}
	for _, r := range p.ExtraRelayRoots {
		add(r)
	}
	for _, h := range p.MITMHosts() {
		add(h)
	}

	// Filter out subdomains already covered by a shorter parent zone in `all`.
	out := make([]string, 0, len(all))
	for _, cand := range all {
		covered := false
		for _, other := range all {
			if other != cand && strings.HasSuffix(cand, "."+other) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, cand)
		}
	}
	return out
}

// IsSafeRelayTarget validates a target host/port for the server-side TCP relay
// surface to prevent SSRF against private networks, loopback, or non-443 ports.
func (p Policy) IsSafeRelayTarget(host, port string, allowLoopbackForTest bool) bool {
	if port != "443" {
		return false
	}
	h := NormalizeHost(host)
	if h == "" {
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		return allowLoopbackForTest && ip.IsLoopback()
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") {
		return false
	}
	mode := p.ModeFor(h)
	return mode == ModeRelay || mode == ModeMITM || mode == ModePortal
}
