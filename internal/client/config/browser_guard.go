package config

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

// IsLoopbackOrUnspecifiedHost reports whether host refers to a local loopback
// or RFC 1122/IPv6 unspecified ("this network") target that must not be
// auto-opened over HTTPS in the user's real OS browser during automated tests
// or against ephemeral local listeners.
func IsLoopbackOrUnspecifiedHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") ||
		h == "localhost.localdomain" || strings.HasSuffix(h, ".localhost.localdomain") {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		unmapped := ip.Unmap()
		if unmapped.IsLoopback() || unmapped.IsUnspecified() {
			return true
		}
		// RFC 1122 0.0.0.0/8 ("this host on this network") is non-public and
		// routes locally on several stacks; block it alongside 0.0.0.0.
		if unmapped.Is4() && unmapped.As4()[0] == 0 {
			return true
		}
	}
	return false
}

// IsBrowserLaunchSuppressed reports whether interactive desktop browser/UI
// launches must be suppressed (under `go test` or automated harness env vars).
func IsBrowserLaunchSuppressed() bool {
	return testing.Testing() ||
		os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" ||
		os.Getenv("CHATGPT_RELAY_NO_BROWSER") == "1" ||
		os.Getenv("CHATGPT_RELAY_NO_UI") == "1"
}

// AllowLoopbackBrowserLaunch reports whether the operator explicitly opted into
// auto-opening loopback HTTPS URLs in the OS browser for manual local dev.
func AllowLoopbackBrowserLaunch() bool {
	return os.Getenv("CHATGPT_RELAY_ALLOW_LOOPBACK_BROWSER") == "1"
}
