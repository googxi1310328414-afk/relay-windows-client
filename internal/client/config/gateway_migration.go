package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"chatgpt-relay/internal/protocol/wire"
)

// Only this hosted installation is moving. The pin is the public organization
// CA (not either site's rotating HTTPS certificate). A private deployment with
// a different CA, port or host must never have its device sent elsewhere.
const (
	previousRelayHost    = "ahtigravity.test.hanhegufei.online"
	preferredRelayHost   = "relay.hanhegufei.online"
	hostedOrgFingerprint = "ed2a8dfa858332234f2e849b6a992c5f87e11c7fac4d9fb406f9f745a29eaf1d"
)

func previousRelayOrigin(origin, fingerprint string) bool {
	origin = strings.TrimSuffix(strings.TrimSpace(origin), "/")
	return strings.EqualFold(fingerprint, hostedOrgFingerprint) &&
		(strings.EqualFold(origin, "https://"+previousRelayHost) || strings.EqualFold(origin, "https://"+previousRelayHost+":443"))
}

// MatchesGateway accepts the two approved names as the same installation
// only with the same pinned organization identity. Other deployments retain
// the exact origin and fingerprint check.
func (b *Binding) MatchesGateway(origin, fingerprint string) bool {
	if !strings.EqualFold(fingerprint, b.OrgCAFingerprint) {
		return false
	}
	return origin == b.ServerURL ||
		(origin == "https://"+preferredRelayHost && previousRelayOrigin(b.ServerURL, fingerprint)) ||
		(b.ServerURL == "https://"+preferredRelayHost && previousRelayOrigin(origin, fingerprint))
}

// PreferRelayOrigin keeps a fresh enrollment through a legacy portal link
// from reintroducing the retired local address after an upgrade.
func (b *Binding) PreferRelayOrigin() bool {
	if !previousRelayOrigin(b.ServerURL, b.OrgCAFingerprint) ||
		(b.ServerDomain != "" && !strings.EqualFold(b.ServerDomain, previousRelayHost) && !strings.EqualFold(b.ServerDomain, preferredRelayHost)) {
		return false
	}
	b.ServerURL = "https://" + preferredRelayHost
	b.ServerDomain = preferredRelayHost
	return true
}

// PreferRelayOrigin upgrades a validated profile only for the pinned hosted migration.
func (profile *BootstrapProfile) PreferRelayOrigin() bool {
	if !previousRelayOrigin(profile.ServerURL, profile.OrgCAFingerprint) {
		return false
	}
	profile.ServerURL = "https://" + preferredRelayHost
	profile.ServerDomain = preferredRelayHost
	profile.PortalURL = profile.ServerURL + "/portal"
	profile.CADownloadURL = profile.ServerURL + "/api/ca/root.crt"
	return true
}

// MigrateRelayOrigin is invoked by the newly started daemon after it owns
// the listeners. The old updater cannot run migration code added in this release.
// Keep the policy under its new device scope before committing binding.json.
// Every step is safe to repeat after interruption. No external bootstrap file,
// signing key, token, proxy choice or certificate is replaced.
func (p Paths) MigrateRelayOrigin(active *Binding) (bool, error) {
	if p.Home == "" {
		return false, nil
	}
	changed := false
	if active != nil {
		next := *active
		switch {
		case next.PreferRelayOrigin():
			if err := p.moveRelayBinding(active, &next); err != nil {
				return false, err
			}
			changed = true
		case active.ServerURL != "https://"+preferredRelayHost || !strings.EqualFold(active.OrgCAFingerprint, hostedOrgFingerprint):
			return false, nil
		}
	}
	// Retry the local profile independently after an interrupted update. A
	// missing or malformed optional profile cannot revoke a working binding.
	profile, _, err := readBootstrapProfile(filepath.Join(p.ConfigDir(), BootstrapProfileName))
	if errors.Is(err, os.ErrNotExist) {
		return changed, nil
	}
	if err == nil && profile.PreferRelayOrigin() {
		err = SaveBootstrapProfile(p, profile)
	}
	return changed, err
}

func (p Paths) moveRelayBinding(active, next *Binding) error {
	info, err := os.Lstat(p.BindingPath())
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("config: expected regular binding file")
	}
	raw, err := os.ReadFile(p.BindingPath())
	if err != nil {
		return err
	}
	var current Binding
	if json.Unmarshal(raw, &current) != nil || current.DeviceID != active.DeviceID || current.ServerURL != active.ServerURL ||
		current.OrgCAFingerprint != active.OrgCAFingerprint || current.ServerDomain != active.ServerDomain {
		return errors.New("config: device binding changed during gateway migration")
	}
	// Retain unknown fields as well as authorization and preferences written by
	// older or newer clients. Touch only the two gateway properties.
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	fields["server_url"], _ = json.Marshal(next.ServerURL)
	fields["server_domain"], _ = json.Marshal(next.ServerDomain)
	data, err := json.MarshalIndent(fields, "", "  ")
	if err != nil {
		return err
	}
	if err = p.copyUpdatePreference(current.ServerURL, next.ServerURL, current.DeviceID); err != nil {
		return err
	}
	latest, err := os.ReadFile(p.BindingPath())
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, latest) {
		return errors.New("config: device binding changed during gateway migration")
	}
	return saveConfigJSON(p.ConfigDir(), filepath.Base(p.BindingPath()), data)
}

// The old file can be used by a rollback. It contains only feature switches,
// and the new file is not replaced if this device already has new preferences.
func (p Paths) copyUpdatePreference(from, to, deviceID string) error {
	if deviceID == "" {
		return nil
	}
	name := func(url string) string { return "updates-" + wire.Hash256(url+"\x00"+deviceID) + ".json" }
	dst := name(to)
	if _, err := os.Lstat(filepath.Join(p.ConfigDir(), dst)); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	src := filepath.Join(p.ConfigDir(), name(from))
	info, err := os.Lstat(src)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 64<<10 {
		return errors.New("config: invalid update preference file")
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return saveConfigJSON(p.ConfigDir(), dst, raw)
}
