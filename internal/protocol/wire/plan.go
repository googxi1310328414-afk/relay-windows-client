package wire

import "strings"

// CanonicalKnownPlanType maps recognized ChatGPT subscription plan identifiers
// (including fine-grained Pro sub-tiers such as pro100/pro200/pro500 and OpenAI
// billing aliases like chatgptpro200plan / prolite / pro_max) to a canonical
// lowercase slug. Unrecognized or arbitrary strings return "".
func CanonicalKnownPlanType(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	// Strip separators to match both snake/kebab/space and compact billing slugs
	// (e.g. "pro_200", "Pro 200", "chatgpt_pro_200_monthly", "chatgptpro200plan").
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		} else if c != '_' && c != '-' && c != ' ' && c != '/' && c != '.' {
			return ""
		}
	}
	compact := b.String()
	if compact == "" {
		return ""
	}
	compact = strings.TrimPrefix(compact, "chatgpt")
	for {
		trimmed := compact
		for _, suffix := range []string{"monthly", "annual", "yearly", "usd", "plan", "tier", "subscription"} {
			if len(trimmed) > len(suffix) && strings.HasSuffix(trimmed, suffix) {
				trimmed = strings.TrimSuffix(trimmed, suffix)
			}
		}
		if trimmed == compact {
			break
		}
		compact = trimmed
	}
	switch compact {
	case "free", "go", "plus", "pro", "team", "business", "enterprise", "edu":
		return compact
	case "pro100", "prolite", "prolite100", "pro5x":
		return "pro100"
	case "pro200", "pro20x":
		return "pro200"
	case "pro500", "promax", "promax500", "proultra":
		return "pro500"
	}
	if rest, ok := strings.CutPrefix(compact, "pro"); ok {
		for _, mid := range []string{"plan", "tier"} {
			if after, matched := strings.CutPrefix(rest, mid); matched {
				rest = after
				break
			}
		}
		switch rest {
		case "lite", "lite100", "5x":
			return "pro100"
		case "20x":
			return "pro200"
		case "max", "max500", "ultra":
			return "pro500"
		}
		if isPlanTierDigits(rest) {
			return "pro" + rest
		}
	}
	return ""
}

func isPlanTierDigits(s string) bool {
	if len(s) < 2 || len(s) > 4 || s[0] == '0' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// NormalizePlanType canonicalizes known ChatGPT/Pro plan tiers while preserving
// non-ChatGPT (e.g. Antigravity) or custom plan labels in trimmed lowercase.
func NormalizePlanType(raw string) string {
	if known := CanonicalKnownPlanType(raw); known != "" {
		return known
	}
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "chatgpt_")
	return s
}

// IsFineProPlanType reports whether planType is a fine-grained Pro sub-tier
// such as pro100, pro200, or pro500 (more specific than generic "pro").
func IsFineProPlanType(planType string) bool {
	c := CanonicalKnownPlanType(planType)
	if !strings.HasPrefix(c, "pro") || c == "pro" {
		return false
	}
	return isPlanTierDigits(strings.TrimPrefix(c, "pro"))
}

// PreferSpecificPlanType merges an existing stored plan type with a newly
// observed upstream plan type. A generic upstream "pro" never overwrites a
// finer stored Pro sub-tier (pro100/pro200/pro500), whereas genuine tier
// upgrades/downgrades (e.g. pro -> pro200, pro100 -> pro500, pro200 -> plus)
// are always applied.
func PreferSpecificPlanType(current, observed string) string {
	cur := NormalizePlanType(current)
	obs := NormalizePlanType(observed)
	if obs == "" {
		return cur
	}
	if cur == "" {
		return obs
	}
	if obs == "pro" && IsFineProPlanType(cur) {
		return cur
	}
	if obs == "max" && (cur == "max_5x" || cur == "max_20x") {
		return cur
	}
	if obs == "default_claude_ai" && (IsCanonicalClaudePlanType(cur) || CanonicalKnownPlanType(cur) != "") {
		return cur
	}
	return obs
}

// IsCanonicalClaudePlanType reports whether raw is a canonical Claude subscription tier
// (free, pro, max, max_5x, max_20x, team, enterprise) rather than a generic/unrecognized
// rate_limit_tier placeholder such as "default_claude_ai".
func IsCanonicalClaudePlanType(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "free", "pro", "max", "max_5x", "max_20x", "team", "enterprise":
		return true
	default:
		return false
	}
}

func claudeSnapshotPlanRank(plan string) int {
	switch plan {
	case "":
		return 0
	case "free":
		return 2
	case "pro":
		return 3
	case "max":
		return 4
	case "max_5x":
		return 5
	case "max_20x":
		return 6
	case "team":
		return 7
	case "enterprise":
		return 8
	default:
		// Non-canonical raw placeholder (e.g. "default_claude_ai")
		return 1
	}
}

// ClaudeCapabilityPlan maps known Anthropic organization `capabilities[]` entries to their
// canonical Claude plan tier without matching unrelated feature flags such as "chat",
// "projects", or "prompt_caching".
func ClaudeCapabilityPlan(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "claude_enterprise", "enterprise":
		return "enterprise"
	case "claude_team", "team", "raven":
		return "team"
	case "claude_max_20x", "max_20x":
		return "max_20x"
	case "claude_max_5x", "max_5x":
		return "max_5x"
	case "claude_max", "max":
		return "max"
	case "claude_pro", "pro":
		return "pro"
	default:
		return ""
	}
}

// MergeClaudePlanSnapshot deterministically merges co-occurring Claude plan signals within a
// single upstream response or exchange snapshot (such as rate_limit_tier, organization_type,
// analytics_subscription_plan, account flags, and capabilities). Order-independent: a lower
// or non-canonical signal never downgrades a higher/more-specific canonical tier.
func MergeClaudePlanSnapshot(current, candidate string) string {
	cur := NormalizeClaudePlanType(current)
	cand := NormalizeClaudePlanType(candidate)
	if cand == "" {
		return cur
	}
	if cur == "" {
		return cand
	}
	if claudeSnapshotPlanRank(cand) > claudeSnapshotPlanRank(cur) {
		return cand
	}
	return cur
}

// PreferSpecificClaudePlanType merges a persisted Claude plan tier with a newly observed
// Claude plan tier across time. Genuine canonical tier changes (e.g. max_20x -> pro or
// pro -> free) are accepted, while non-canonical placeholders (such as "default_claude_ai")
// and coarse "max" never clobber a canonical or finer stored tier.
func PreferSpecificClaudePlanType(current, observed string) string {
	cur := NormalizeClaudePlanType(current)
	obs := NormalizeClaudePlanType(observed)
	if obs == "" {
		return cur
	}
	if cur == "" {
		return obs
	}
	if IsCanonicalClaudePlanType(cur) && !IsCanonicalClaudePlanType(obs) {
		return cur
	}
	if obs == "max" && (cur == "max_5x" || cur == "max_20x") {
		return cur
	}
	return obs
}

// NormalizeClaudePlanType canonicalizes Anthropic / Claude subscription and rate-limit
// tier slugs (e.g. default_claude_max_20x, claude_max_5x, claude_pro, team, enterprise)
// without altering ChatGPT CanonicalKnownPlanType behavior.
func NormalizeClaudePlanType(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		} else if c != '_' && c != '-' && c != ' ' && c != '/' && c != '.' {
			return ""
		}
	}
	compact := b.String()
	if compact == "" {
		return ""
	}
	compact = strings.TrimPrefix(compact, "default")
	compact = strings.TrimPrefix(compact, "anthropic")
	compact = strings.TrimPrefix(compact, "claude")
	for {
		trimmed := compact
		for _, suffix := range []string{"monthly", "annual", "yearly", "plan", "tier", "subscription"} {
			if len(trimmed) > len(suffix) && strings.HasSuffix(trimmed, suffix) {
				trimmed = strings.TrimSuffix(trimmed, suffix)
			}
		}
		if trimmed == compact {
			break
		}
		compact = trimmed
	}
	switch compact {
	case "free", "pro", "max", "team", "enterprise":
		return compact
	case "max5x", "max5":
		return "max_5x"
	case "max20x", "max20":
		return "max_20x"
	}
	if strings.Contains(compact, "max20x") {
		return "max_20x"
	}
	if strings.Contains(compact, "max5x") {
		return "max_5x"
	}
	if strings.Contains(compact, "enterprise") {
		return "enterprise"
	}
	if strings.Contains(compact, "team") {
		return "team"
	}
	if strings.Contains(compact, "max") {
		return "max"
	}
	if strings.Contains(compact, "pro") {
		return "pro"
	}
	if strings.Contains(compact, "free") {
		return "free"
	}
	return s
}
