package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	BootstrapProfileName = "relay-bootstrap.json"
	maxBootstrapBytes    = 16 << 10
)

// BootstrapProfile contains public gateway metadata only. Never embed a Binding
// here: the profile is meant to be distributed before device enrollment.
type BootstrapProfile struct {
	SchemaVersion    int       `json:"schema_version"`
	ServerURL        string    `json:"server_url"`
	ServerDomain     string    `json:"server_domain"`
	OrgCAFingerprint string    `json:"org_ca_fingerprint"`
	CADownloadURL    string    `json:"ca_download_url"`
	PortalURL        string    `json:"portal_url"`
	RecommendedMode  string    `json:"recommended_mode"`
	GeneratedAt      time.Time `json:"generated_at"`
}

var bootstrapDNSLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// BootstrapHost validates a path-free HTTPS origin and returns its bare host.
func BootstrapHost(origin string) (string, error) {
	bad := errors.New("bootstrap: expected an HTTPS origin with a valid hostname and optional port")
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || origin != "https://"+u.Host || strings.ContainsAny(u.Host, "%\\") || strings.HasSuffix(u.Host, ":") {
		return "", bad
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", bad
		}
	}
	host := u.Hostname()
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Is6() != strings.HasPrefix(u.Host, "[") {
			return "", bad
		}
		return host, nil
	}
	if len(host) > 253 || strings.HasPrefix(u.Host, "[") {
		return "", bad
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !bootstrapDNSLabel.MatchString(label) {
			return "", bad
		}
	}
	// Browsers may reinterpret dotted numeric hostnames as compact IPv4.
	last := labels[len(labels)-1]
	if strings.Trim(last, "0123456789") == "" || strings.HasPrefix(strings.ToLower(last), "0x") && strings.Trim(last[2:], "0123456789abcdefABCDEF") == "" {
		return "", bad
	}
	return host, nil
}

func NewBootstrapProfile(serverURL, fingerprint string) (BootstrapProfile, error) {
	origin := strings.TrimSuffix(serverURL, "/")
	host, err := BootstrapHost(origin)
	if err != nil {
		return BootstrapProfile{}, err
	}
	p := BootstrapProfile{
		SchemaVersion:    1,
		ServerURL:        origin,
		ServerDomain:     host,
		OrgCAFingerprint: strings.ToLower(fingerprint),
		CADownloadURL:    origin + "/api/ca/root.crt",
		PortalURL:        origin + "/portal",
		RecommendedMode:  "auto",
		GeneratedAt:      time.Now().UTC(),
	}
	if err := p.Validate(); err != nil {
		return BootstrapProfile{}, err
	}
	return p, nil
}

func (p BootstrapProfile) Validate() error {
	if p.SchemaVersion != 1 || p.GeneratedAt.IsZero() || p.RecommendedMode != "auto" {
		return errors.New("bootstrap: invalid profile version, date or recommended mode")
	}
	host, err := BootstrapHost(p.ServerURL)
	if err != nil {
		return err
	}
	if p.ServerDomain != host || p.PortalURL != p.ServerURL+"/portal" || p.CADownloadURL != p.ServerURL+"/api/ca/root.crt" {
		return errors.New("bootstrap: inconsistent gateway domain or endpoint")
	}
	if len(p.OrgCAFingerprint) != 64 || strings.Trim(p.OrgCAFingerprint, "0123456789ABCDEFabcdef") != "" {
		return errors.New("bootstrap: fingerprint must be 64 hexadecimal characters")
	}
	return nil
}

// ParseBootstrapProfile accepts exactly the exported fields, once each.
// Errors do not echo user-supplied values, even for an unrelated JSON file.
func ParseBootstrapProfile(raw []byte) (BootstrapProfile, error) {
	bad := errors.New("bootstrap: invalid relay-bootstrap.json")
	if len(raw) > maxBootstrapBytes || !json.Valid(raw) {
		return BootstrapProfile{}, bad
	}
	var p BootstrapProfile
	fields := map[string]any{
		"schema_version": &p.SchemaVersion, "server_url": &p.ServerURL, "server_domain": &p.ServerDomain,
		"org_ca_fingerprint": &p.OrgCAFingerprint, "ca_download_url": &p.CADownloadURL, "portal_url": &p.PortalURL,
		"recommended_mode": &p.RecommendedMode, "generated_at": &p.GeneratedAt,
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return BootstrapProfile{}, bad
	}
	for dec.More() {
		t, err := dec.Token()
		key, ok := t.(string)
		if err != nil || !ok || fields[key] == nil || dec.Decode(fields[key]) != nil {
			return BootstrapProfile{}, bad
		}
		delete(fields, key)
	}
	if len(fields) > 0 {
		return BootstrapProfile{}, bad
	}
	if err := p.Validate(); err != nil {
		return BootstrapProfile{}, err
	}
	p.OrgCAFingerprint = strings.ToLower(p.OrgCAFingerprint)
	return p, nil
}

// DiscoverBootstrapProfile returns a validated profile and the path it came
// from. An invalid higher priority file must never silently select another host.
func DiscoverBootstrapProfile(paths Paths, explicitPath string) (BootstrapProfile, string, error) {
	if explicitPath != "" {
		p, file, err := readBootstrapProfile(explicitPath)
		if err == nil {
			p.PreferRelayOrigin()
		}
		return p, file, err
	}
	exe, err := os.Executable()
	if err != nil {
		return BootstrapProfile{}, "", err
	}
	return discoverBootstrapProfile(paths, filepath.Dir(exe))
}

func discoverBootstrapProfile(paths Paths, exeDir string) (BootstrapProfile, string, error) {
	for _, dir := range []string{exeDir, paths.ConfigDir(), "."} {
		p, file, err := readBootstrapProfile(filepath.Join(dir, BootstrapProfileName))
		if !errors.Is(err, os.ErrNotExist) {
			if err == nil {
				// An old bundled profile may have priority over the local copy.
				// Normalize it in memory without editing the user's source file.
				p.PreferRelayOrigin()
			}
			return p, file, err
		}
	}
	return BootstrapProfile{}, "", os.ErrNotExist
}

func readBootstrapProfile(name string) (BootstrapProfile, string, error) {
	file, err := filepath.Abs(name)
	if err != nil {
		return BootstrapProfile{}, "", err
	}
	info, err := os.Lstat(file)
	if err != nil {
		return BootstrapProfile{}, file, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBootstrapBytes {
		return BootstrapProfile{}, file, errors.New("bootstrap: expected a small regular file")
	}
	f, err := os.Open(file)
	if err != nil {
		return BootstrapProfile{}, file, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxBootstrapBytes+1))
	if err != nil {
		return BootstrapProfile{}, file, err
	}
	p, err := ParseBootstrapProfile(raw)
	return p, file, err
}

func SaveBootstrapProfile(paths Paths, p BootstrapProfile) error {
	if err := p.Validate(); err != nil {
		return err
	}
	p.PreferRelayOrigin()
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return saveConfigJSON(paths.ConfigDir(), BootstrapProfileName, raw)
}

func saveConfigJSON(dir, name string, raw []byte) error {
	if !filepath.IsLocal(name) || name != filepath.Base(name) || name == "." {
		return errors.New("config: invalid file name")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".config-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(raw); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	dst := filepath.Join(dir, name)
	for attempt := 0; attempt < 5; attempt++ {
		err = os.Rename(tmp.Name(), dst)
		if err == nil || !IsTransientFileLockError(err) {
			return err
		}
		time.Sleep(time.Duration(15*(attempt+1)) * time.Millisecond)
	}
	return err
}
