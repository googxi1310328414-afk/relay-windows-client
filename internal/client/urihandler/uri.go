// Package urihandler handles ChatGPT Relay's local, user-scoped URL scheme.
// Parsing is side-effect free. A setup link is only an invitation to review
// the gateway and fingerprint in the UI, never an enrollment instruction.
package urihandler

import (
	"errors"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"chatgpt-relay/internal/client/config"
)

var (
	ErrUnsupported = errors.New("uri-handler: registration is only supported on Windows")
	ErrConflict    = errors.New("uri-handler: existing registration does not belong to this client")
	ErrInvalidURI  = errors.New("uri-handler: invalid or unsupported link")
)

// Action contains only validated values. There is deliberately no field for
// free-form arguments, executable names, credentials or arbitrary redirects.
type Action struct {
	Kind        string
	Tab         string
	Target      string
	Server      string
	Fingerprint string
}

// Parse accepts a single URI from the protocol handler. Never include a
// rejected URI in the error returned to the caller or written to a log.
func Parse(raw string) (Action, error) {
	if len(raw) > 4096 || !utf8.ValidString(raw) || strings.ContainsAny(raw, "\\\"") ||
		strings.IndexFunc(raw, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) != -1 {
		return Action{}, ErrInvalidURI
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "chatgpt-relay" || u.User != nil || u.Opaque != "" || u.RawPath != "" ||
		(u.Path != "" && u.Path != "/") || u.ForceQuery {
		return Action{}, ErrInvalidURI
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || (u.RawQuery != "" && len(q) != strings.Count(u.RawQuery, "&")+1) {
		// Reject duplicated parameters and empty query components.
		return Action{}, ErrInvalidURI
	}
	fragment := strings.Contains(raw, "#")
	if fragment && (u.Host != "open-ui" || u.Fragment == "" || len(q) != 0) {
		return Action{}, ErrInvalidURI
	}
	switch u.Host {
	case "open-ui":
		if len(q) == 0 && !fragment {
			return Action{Kind: u.Host}, nil
		}
		tab := u.Fragment
		if !fragment {
			if len(q) != 1 {
				return Action{}, ErrInvalidURI
			}
			tab = q.Get("tab")
		}
		switch tab {
		case "overview", "setup", "subapps", "mcp", "network", "doctor", "maintenance":
			return Action{Kind: u.Host, Tab: tab}, nil
		}
	case "launch":
		if len(q) == 1 {
			switch target := q.Get("target"); target {
			case "desktop", "chatgpt", "codex", "skydive", "antigravity", "claude-cli", "claude-desktop", "web", "cli":
				return Action{Kind: u.Host, Target: target}, nil
			}
		}
	case "setup":
		if len(q) == 2 {
			profile, err := config.NewBootstrapProfile(q.Get("server"), q.Get("fp"))
			if err == nil {
				return Action{Kind: u.Host, Server: profile.ServerURL, Fingerprint: profile.OrgCAFingerprint}, nil
			}
		}
	}
	return Action{}, ErrInvalidURI
}
