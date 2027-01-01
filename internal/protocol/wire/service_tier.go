package wire

import "strings"

// NormalizeServiceTier accepts protocol enums only. Never log the raw value.
func NormalizeServiceTier(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "priority", "fast":
		return "fast"
	case "ultrafast":
		return "ultrafast"
	case "default", "standard":
		return "default"
	case "flex":
		return "flex"
	case "auto":
		return "auto"
	}
	return ""
}

// SetServiceTier records what the client selected separately from the tier
// reported by the provider. A removed option must not retain the faster rate.
func SetServiceTier(s *AuditSnapshot, requested, sent, reported string) {
	if s == nil {
		return
	}
	s.RequestedServiceTier = NormalizeServiceTier(requested)
	s.ServiceTier, s.ServiceTierSource = "", ""
	actual := NormalizeServiceTier(reported)
	forwarded := NormalizeServiceTier(sent)
	switch {
	case actual == "default" && strings.TrimSpace(sent) == "" && (s.RequestedServiceTier == "fast" || s.RequestedServiceTier == "ultrafast"):
		// The gateway removed the speed option on retry. A standard response
		// here is not even a candidate for a selected-speed plan estimate.
		s.ServiceTier, s.ServiceTierSource = actual, "fallback"
	case actual != "" && actual != "auto":
		s.ServiceTier, s.ServiceTierSource = actual, "upstream"
	case forwarded != "" && forwarded != "auto":
		s.ServiceTier, s.ServiceTierSource = forwarded, "request"
		if s.RequestedServiceTier != "" && s.RequestedServiceTier != "auto" && s.RequestedServiceTier != forwarded {
			s.ServiceTierSource = "fallback"
		}
	case strings.TrimSpace(sent) == "" && (s.RequestedServiceTier == "fast" || s.RequestedServiceTier == "ultrafast" || s.RequestedServiceTier == "flex"):
		s.ServiceTier, s.ServiceTierSource = "default", "fallback"
	}
}
