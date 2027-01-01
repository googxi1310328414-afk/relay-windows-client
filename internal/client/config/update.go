package config

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"chatgpt-relay/internal/client/localnet"
	"chatgpt-relay/internal/protocol/wire"
)

const (
	defaultReleaseBasePath = "/download/releases"
	maxUpdateDownloadBytes = 256 * 1024 * 1024 // 256 MiB safety cap
)

var releaseVersion = regexp.MustCompile(`^[vV]?([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)

// ReleaseVersion accepts the numeric versions used by the release bundles.
// A malformed marker must never be treated as an older or equal release.
func ReleaseVersion(raw string) string {
	v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "\uFEFF"))
	match := releaseVersion.FindStringSubmatch(v)
	if match == nil {
		return ""
	}
	for _, part := range match[1:4] {
		if _, err := strconv.Atoi(part); err != nil {
			return ""
		}
	}
	return v
}

// UpdateOptions configures CheckAndUpdate for relay-client / relay-tray / relay-net-helper.
type UpdateOptions struct {
	RepairNetHelper bool         // Repair only the Windows network helper from the matching release bundle.
	BeforeInstall   func() error // Optional final idle check after download and verification.
	ServerURL       string       // Base central server URL (e.g., https://relay.hanhegufei.online)
	ReleaseBasePath string       // Defaults to "/download/releases"
	CurrentVersion  string       // Defaults to wire.Version
	AssetName       string       // Optional explicit asset filename in checksums.txt
	TargetBinary    string       // Defaults to os.Executable()
	BinaryName      string       // Binary name to locate inside zip/tar.gz archives (defaults to filepath.Base(TargetBinary))
	OrgCAPEM        []byte       // Optional Org Root CA PEM appended to system cert pool
	UpstreamProxy   string       // Optional corporate upstream proxy URL
	HTTPClient      *http.Client // Optional custom HTTP client override
	CheckOnly       bool         // If true, checks availability without downloading or replacing binary
	GOOS            string       // Defaults to runtime.GOOS
	GOARCH          string       // Defaults to runtime.GOARCH
}

// UpdateResult reports the outcome of CheckAndUpdate.
type UpdateResult struct {
	CurrentVersion  string   `json:"current_version"`
	LatestVersion   string   `json:"latest_version"`
	UpdateAvailable bool     `json:"update_available"`
	Updated         bool     `json:"updated"`
	AssetName       string   `json:"asset_name,omitempty"`
	SHA256          string   `json:"sha256,omitempty"`
	TargetBinary    string   `json:"target_binary,omitempty"`
	BackupPath      string   `json:"backup_path,omitempty"`
	UpdatedBinaries []string `json:"updated_binaries,omitempty"`
	SkippedBinaries []string `json:"skipped_binaries,omitempty"`
	RestartRequired bool     `json:"restart_required,omitempty"`
}

// CheckAndUpdate queries <ServerURL>/download/releases/latest.txt and checksums.txt,
// verifies SHA-256 of the downloaded release asset (raw binary, .zip, or .tar.gz),
// and atomically replaces the target binary with automatic rollback on failure.
func CheckAndUpdate(ctx context.Context, opts UpdateOptions) (*UpdateResult, error) {
	srv := strings.TrimRight(strings.TrimSpace(opts.ServerURL), "/")
	if srv == "" {
		return nil, errors.New("update: ServerURL is required")
	}
	origin, err := url.Parse(srv)
	if err != nil || origin.User != nil || origin.Hostname() == "" || origin.Path != "" ||
		origin.RawQuery != "" || origin.Fragment != "" || origin.ForceQuery ||
		(origin.Scheme != "https" && !(origin.Scheme == "http" && localnet.IsLoopbackHost(origin.Hostname()))) {
		return nil, errors.New("update: expected an HTTPS server origin")
	}
	basePath := strings.TrimSpace(opts.ReleaseBasePath)
	if basePath == "" {
		basePath = defaultReleaseBasePath
	}
	basePath = "/" + strings.Trim(basePath, "/")

	curVer := strings.TrimSpace(opts.CurrentVersion)
	if curVer == "" {
		curVer = wire.Version
	}
	goos := strings.TrimSpace(opts.GOOS)
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := strings.TrimSpace(opts.GOARCH)
	if goarch == "" {
		goarch = runtime.GOARCH
	}

	targetBin := strings.TrimSpace(opts.TargetBinary)
	if targetBin == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("update: resolve current executable: %w", err)
		}
		targetBin = StripOldBackupSuffix(exe)
	}
	binName := strings.TrimSpace(opts.BinaryName)
	if binName == "" {
		binName = filepath.Base(targetBin)
	}

	if opts.RepairNetHelper {
		if goos != "windows" || origin.Scheme != "https" || !strings.EqualFold(filepath.Base(targetBin), "relay-net-helper.exe") ||
			!filepath.IsAbs(targetBin) || opts.AssetName != "" || opts.BinaryName != "" || opts.ReleaseBasePath != "" {
			return nil, errors.New("update: invalid network helper repair target")
		}
		binName = "relay-net-helper.exe"
	}

	client, err := buildUpdateHTTPClient(opts)
	if err != nil {
		return nil, err
	}
	// Metadata, checksums and binaries must stay on the original server
	// for both manual and background updates, including redirected requests.
	{
		pinned := *client
		redirect := pinned.CheckRedirect
		pinned.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			origin := via[0].URL
			if len(via) >= 10 || req.URL.User != nil || req.URL.Scheme != origin.Scheme || !strings.EqualFold(req.URL.Host, origin.Host) {
				return http.ErrUseLastResponse
			}
			if redirect != nil {
				return redirect(req, via)
			}
			return nil
		}
		client = &pinned
	}

	// 1. Fetch latest.txt
	latestRaw, err := fetchSmallText(ctx, client, srv+basePath+"/latest.txt", 4096)
	if err != nil {
		return nil, fmt.Errorf("update: fetch latest.txt: %w", err)
	}
	latestVer := ReleaseVersion(latestRaw)
	if latestVer == "" {
		return nil, errors.New("update: latest.txt returned an invalid version")
	}

	avail := CompareVersions(latestVer, curVer) > 0
	res := &UpdateResult{
		CurrentVersion:  curVer,
		LatestVersion:   latestVer,
		UpdateAvailable: avail,
		TargetBinary:    targetBin,
	}
	if opts.RepairNetHelper {
		if latestVer != curVer {
			return nil, errors.New("update: client and network helper release must match")
		}
	} else if !avail {
		return res, nil
	}

	// 2. Fetch checksums.txt (mandatory for integrity verification)
	checksumRaw, err := fetchSmallText(ctx, client, srv+basePath+"/checksums.txt", 256*1024)
	if err != nil {
		return nil, fmt.Errorf("update: fetch checksums.txt: %w", err)
	}
	checksums := ParseChecksums(checksumRaw)
	if len(checksums) == 0 {
		return nil, errors.New("update: checksums.txt contains no valid SHA-256 entries")
	}

	assetName := strings.TrimSpace(opts.AssetName)
	if opts.RepairNetHelper {
		assetName = "chatgpt-relay-" + latestVer + "-windows-" + goarch + ".zip"
	} else if assetName == "" {
		assetName = selectReleaseAsset(checksums, binName, goos, goarch, latestVer)
	}
	if assetName == "" {
		return nil, fmt.Errorf("update: no matching release asset found in checksums.txt for %s (%s/%s)", binName, goos, goarch)
	}
	expectedSHA, ok := checksums[assetName]
	if !ok {
		return nil, fmt.Errorf("update: asset %q not listed in checksums.txt", assetName)
	}
	res.AssetName = assetName
	res.SHA256 = expectedSHA

	if opts.CheckOnly {
		return res, nil
	}

	// 3. Download asset and verify SHA-256 strictly before touching targetBinary.
	assetBytes, err := fetchReleaseAsset(ctx, client, srv+basePath, latestVer, assetName)
	if err != nil {
		return nil, err
	}
	if err := VerifySHA256(assetBytes, expectedSHA); err != nil {
		return nil, err
	}

	// 4. Stream the verified asset into a staging file on the target volume.
	targetDir := filepath.Dir(targetBin)
	backupPath, err := stageAndReplaceFromAsset(targetDir, targetBin, assetName, assetBytes, binName, goos, opts.BeforeInstall)
	if err != nil {
		return nil, err
	}
	res.Updated = true
	res.BackupPath = backupPath
	res.UpdatedBinaries = []string{filepath.Base(targetBin)}
	if opts.RepairNetHelper {
		// Never update or restart the running client as a side effect of a repair.
		return res, nil
	}
	res.RestartRequired = true

	// 5. If updating from a release bundle archive, also atomically update any
	// existing sibling bundle binaries (e.g., rcodex.exe, relay-tray.exe, relay-net-helper.exe)
	// in the same directory from the exact same SHA-256 verified archive.
	// New companion CLI launchers (rcodex / rcodex.exe) are also installed alongside
	// relay-client when upgrading from older bundles that did not include them.
	if isArchiveAsset(assetName) {
		for _, sib := range bundleSiblingNames(goos) {
			if strings.EqualFold(sib, filepath.Base(targetBin)) {
				continue
			}
			sibPath := filepath.Join(targetDir, sib)
			info, statErr := os.Lstat(sibPath)
			allowCreate := isCompanionCLIBinary(sib)
			if statErr != nil {
				if !allowCreate || !os.IsNotExist(statErr) {
					continue
				}
			} else if !info.Mode().IsRegular() {
				continue
			}
			if !archiveHasBinary(assetName, assetBytes, sib, goos) {
				continue
			}
			if _, serr := stageAndReplaceFromAsset(targetDir, sibPath, assetName, assetBytes, sib, goos, nil); serr != nil {
				res.SkippedBinaries = append(res.SkippedBinaries, sib)
				continue
			}
			res.UpdatedBinaries = append(res.UpdatedBinaries, sib)
		}
	}
	return res, nil
}

func isArchiveAsset(assetName string) bool {
	low := strings.ToLower(strings.TrimSpace(assetName))
	return strings.HasSuffix(low, ".zip") || strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz")
}

func bundleSiblingNames(goos string) []string {
	if goos == "windows" {
		return []string{"relay-client.exe", "rcodex.exe", "rclaude.exe", "relay-tray.exe", "relay-net-helper.exe"}
	}
	return []string{"relay-client", "rcodex", "rclaude", "relay-net-helper"}
}

func isCompanionCLIBinary(name string) bool {
	return strings.EqualFold(name, "rcodex") ||
		strings.EqualFold(name, "rcodex.exe") ||
		strings.EqualFold(name, "rclaude") ||
		strings.EqualFold(name, "rclaude.exe")
}

func stageAndReplaceFromAsset(targetDir, targetBin, assetName string, assetBytes []byte, binName, goos string, beforeInstall func() error) (string, error) {
	stagedFile, err := os.CreateTemp(targetDir, ".relay-update-*")
	if err != nil {
		return "", fmt.Errorf("update: create staged binary in %s: %w", targetDir, err)
	}
	stagedPath := stagedFile.Name()
	cleanupStaged := true
	defer func() {
		if cleanupStaged {
			_ = os.Remove(stagedPath)
		}
	}()
	if err := writeBinaryFromAsset(stagedFile, assetName, assetBytes, binName, goos); err != nil {
		_ = stagedFile.Close()
		return "", fmt.Errorf("update: write staged binary: %w", err)
	}
	if err := stagedFile.Sync(); err != nil {
		_ = stagedFile.Close()
		return "", fmt.Errorf("update: sync staged binary: %w", err)
	}
	if err := stagedFile.Chmod(0o755); err != nil && runtime.GOOS != "windows" {
		_ = stagedFile.Close()
		return "", fmt.Errorf("update: chmod staged binary: %w", err)
	}
	if err := stagedFile.Close(); err != nil {
		return "", err
	}
	if beforeInstall != nil {
		if err := beforeInstall(); err != nil {
			return "", err
		}
	}
	backupPath, _, err := ReplaceBinaryAtomic(targetBin, stagedPath)
	if err != nil {
		return "", err
	}
	cleanupStaged = false
	return backupPath, nil
}

func archiveHasBinary(assetName string, raw []byte, wantBinName, goos string) bool {
	low := strings.ToLower(assetName)
	wantBase := filepath.Base(wantBinName)
	if goos == "windows" && !strings.HasSuffix(strings.ToLower(wantBase), ".exe") {
		wantBase += ".exe"
	}
	switch {
	case strings.HasSuffix(low, ".zip"):
		zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			return false
		}
		for _, f := range zr.File {
			if f.Mode().IsRegular() && strings.EqualFold(path.Base(strings.ReplaceAll(f.Name, `\`, "/")), wantBase) {
				return true
			}
		}
	case strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz"):
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return false
		}
		defer gr.Close()
		tr := tar.NewReader(gr)
		for {
			hdr, err := tr.Next()
			if err != nil {
				return false
			}
			if hdr.Typeflag == tar.TypeReg && strings.EqualFold(path.Base(strings.ReplaceAll(hdr.Name, `\`, "/")), wantBase) {
				return true
			}
		}
	}
	return false
}

var (
	updateRenameFn      = os.Rename
	updateRenameBackoff = 120 * time.Millisecond
)

func renameWithLockRetry(oldPath, newPath string) error {
	var err error
	for attempt := 0; attempt < 10; attempt++ {
		err = updateRenameFn(oldPath, newPath)
		if err == nil || !IsTransientFileLockError(err) {
			return err
		}
		time.Sleep(updateRenameBackoff * time.Duration(attempt+1))
	}
	return err
}

// ReplaceBinaryAtomic atomically swaps newBinaryPath into targetPath by renaming
// targetPath to targetPath+".old" first (supported even for a running .exe on Windows)
// and rolling back if placing the new binary fails.
func ReplaceBinaryAtomic(targetPath, newBinaryPath string) (backupPath string, rollback func() error, err error) {
	backupPath = targetPath + ".old"
	staged, err := os.Lstat(newBinaryPath)
	if err != nil {
		return "", nil, fmt.Errorf("update: stat staged binary: %w", err)
	}
	if !staged.Mode().IsRegular() || staged.Size() == 0 {
		return "", nil, errors.New("update: staged binary must be a non-empty regular file")
	}
	hadOriginal := false
	if current, statErr := os.Lstat(targetPath); statErr == nil {
		if !current.Mode().IsRegular() || os.SameFile(current, staged) {
			return "", nil, errors.New("update: target must be a separate regular file")
		}
		if previous, err := os.Lstat(backupPath); err == nil {
			if os.SameFile(previous, staged) {
				return "", nil, errors.New("update: staged file cannot be the current backup")
			}
			_ = os.Remove(backupPath)
		}
		hadOriginal = true
		if rerr := renameWithLockRetry(targetPath, backupPath); rerr != nil {
			// On Windows, a previously renamed .old executable may still be held open by
			// an older process; fall back to a unique backup suffix so upgrades never stall.
			altBackup := fmt.Sprintf("%s.old.%d", targetPath, time.Now().UnixNano())
			if rerr2 := renameWithLockRetry(targetPath, altBackup); rerr2 != nil {
				return "", nil, fmt.Errorf("update: backup current binary to %s: %w", backupPath, rerr)
			}
			backupPath = altBackup
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return "", nil, fmt.Errorf("update: stat target binary: %w", statErr)
	}

	if rerr := renameWithLockRetry(newBinaryPath, targetPath); rerr != nil {
		if hadOriginal {
			if rbErr := renameWithLockRetry(backupPath, targetPath); rbErr != nil {
				return "", nil, fmt.Errorf("update: install new binary failed (%v) AND rollback failed (%v)", rerr, rbErr)
			}
		}
		return "", nil, fmt.Errorf("update: install new binary: %w", rerr)
	}

	rb := func() error {
		if !hadOriginal {
			return os.Remove(targetPath)
		}
		if err := renameWithLockRetry(backupPath, targetPath); err != nil {
			return fmt.Errorf("update: rollback failed: %w", err)
		}
		return nil
	}
	if !hadOriginal {
		backupPath = ""
	}
	return backupPath, rb, nil
}

func indexASCIIFoldString(haystack, lowerNeedle string) int {
	n := len(lowerNeedle)
	if n == 0 || len(haystack) < n {
		return -1
	}
	first := lowerNeedle[0]
	for i := 0; i <= len(haystack)-n; i++ {
		b := haystack[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != first {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			c := haystack[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != lowerNeedle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// StripOldBackupSuffix strips trailing ".old" or ".old.<ts>" backup suffixes from a binary path.
func StripOldBackupSuffix(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	dir := filepath.Dir(p)
	base := filepath.Base(p)
	if idx := indexASCIIFoldString(base, ".old"); idx > 0 {
		suffix := base[idx:]
		if len(suffix) == 4 || (len(suffix) > 4 && suffix[4] == '.') {
			return filepath.Join(dir, base[:idx])
		}
	}
	return p
}

// CleanupStaleBackups performs best-effort removal of previous ".old" / ".old.<ts>"
// executable backups left behind after an in-place Windows or Unix self-update.
func CleanupStaleBackups(binaryPath string) {
	binaryPath = strings.TrimSpace(binaryPath)
	if binaryPath == "" {
		return
	}
	dir := filepath.Dir(binaryPath)
	base := filepath.Base(binaryPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	exactOld := strings.ToLower(base + ".old")
	prefixOld := exactOld + "."
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		nameLow := strings.ToLower(entry.Name())
		if nameLow == exactOld || strings.HasPrefix(nameLow, prefixOld) {
			_ = os.Remove(filepath.Join(dir, entry.Name()))
		}
	}
}

// ParseChecksums parses standard sha256sum format (`<hex>  <filename>` or `<hex> *<filename>`).
func ParseChecksums(content string) map[string]string {
	content = strings.TrimPrefix(content, "\uFEFF")
	out := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(strings.TrimSpace(fields[0]))
		if len(sum) != 64 {
			continue
		}
		if _, err := hex.DecodeString(sum); err != nil {
			continue
		}
		name := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		name = strings.TrimPrefix(name, "./")
		name = path.Base(strings.ReplaceAll(name, `\`, "/"))
		if name != "" && name != "." && name != ".." && name != "/" {
			if previous, ok := out[name]; ok && previous != sum {
				return nil
			}
			out[name] = sum
		}
	}
	return out
}

// VerifySHA256 validates data against expectedHex using constant-time comparison.
func VerifySHA256(data []byte, expectedHex string) error {
	want := strings.ToLower(strings.TrimSpace(expectedHex))
	if len(want) != 64 {
		return fmt.Errorf("update: invalid expected SHA-256 digest %q", expectedHex)
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("update: SHA-256 checksum mismatch: got %s, expected %s", got, want)
	}
	return nil
}

// CompareVersions compares two semantic version strings (ignoring leading "v" and
// pre-release suffixes after "-"). Returns -1 if a < b, 0 if equal, 1 if a > b.
func CompareVersions(a, b string) int {
	pa := parseSemverParts(a)
	pb := parseSemverParts(b)
	maxLen := len(pa)
	if len(pb) > maxLen {
		maxLen = len(pb)
	}
	for i := 0; i < maxLen; i++ {
		var va, vb int
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

func parseSemverParts(v string) []int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "\uFEFF")
	v = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V"))
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	if v == "" {
		return nil
	}
	segs := strings.Split(v, ".")
	out := make([]int, 0, len(segs))
	for _, s := range segs {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil {
			n = 0
		}
		out = append(out, n)
	}
	return out
}

// DefaultReleaseAssetName returns the preferred platform archive/binary name for binaryName.
func DefaultReleaseAssetName(binaryName, goos, goarch string) string {
	base := strings.TrimSuffix(filepath.Base(binaryName), ".exe")
	if base == "" {
		base = "relay-client"
	}
	if goos == "windows" {
		return fmt.Sprintf("chatgpt-relay-%s-%s.zip", goos, goarch)
	}
	return fmt.Sprintf("chatgpt-relay-%s-%s.tar.gz", goos, goarch)
}

func selectReleaseAsset(checksums map[string]string, binName, goos, goarch, version string) string {
	base := strings.TrimSuffix(strings.ToLower(filepath.Base(binName)), ".exe")
	platform := goos + "-" + goarch
	version = strings.TrimLeft(version, "vV")
	ext := ""
	archive := ".tar.gz"
	if goos == "windows" {
		ext = ".exe"
		archive = ".zip"
	}
	// Prefer the exact bundle emitted by build-release.ps1. Keep explicit
	// unversioned names for deployments with a stable release URL. Never
	// guess by substring or by map iteration order when multiple releases exist.
	candidates := []string{
		"chatgpt-relay-" + version + "-" + platform + archive,
		base + "-" + version + "-" + platform + ext,
		base + "-" + version + "-" + platform + archive,
		base + "-" + platform + ext,
		base + "_" + goos + "_" + goarch + ext,
		"chatgpt-relay-" + platform + archive,
	}
	for _, prefix := range []string{"chatgpt-relay", base} {
		for _, suffix := range []string{".zip", ".tar.gz", ".tgz"} {
			candidates = append(candidates, prefix+"-"+platform+suffix)
		}
	}
	for _, candidate := range candidates {
		if _, ok := checksums[candidate]; ok {
			return candidate
		}
	}
	return ""
}

func buildUpdateHTTPClient(opts UpdateOptions) (*http.Client, error) {
	if opts.HTTPClient != nil {
		return opts.HTTPClient, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if len(opts.OrgCAPEM) > 0 {
		pool.AppendCertsFromPEM(opts.OrgCAPEM)
	}
	dialer, err := localnet.NewDialer(localnet.ResolveProxyURL(opts.UpstreamProxy))
	if err != nil {
		return nil, fmt.Errorf("update: upstream proxy config: %w", err)
	}
	tr := dialer.HTTPTransport(&tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
	})
	return &http.Client{
		Transport: tr,
		Timeout:   2 * time.Minute,
	}, nil
}

func fetchSmallText(ctx context.Context, client *http.Client, targetURL string, maxBytes int64) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := localnet.DoPublicGET(client, req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return "", err
	}
	if int64(len(raw)) > maxBytes {
		return "", fmt.Errorf("update: release metadata exceeds %d bytes", maxBytes)
	}
	return string(raw), nil
}

func fetchReleaseAsset(ctx context.Context, client *http.Client, baseURL, version, assetName string) ([]byte, error) {
	urls := []string{
		baseURL + "/" + url.PathEscape(assetName),
		baseURL + "/" + url.PathEscape(version) + "/" + url.PathEscape(assetName),
	}
	var lastErr error
	for _, u := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		resp, err := localnet.DoPublicGET(client, req)
		if err != nil {
			// Only a real 404 warrants trying the legacy versioned path.
			return nil, fmt.Errorf("update: download %s failed: %w", assetName, err)
		}
		if resp.StatusCode == http.StatusNotFound {
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("HTTP 404 from %s", u)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("update: download %s failed with HTTP %d", assetName, resp.StatusCode)
		}
		if resp.ContentLength > maxUpdateDownloadBytes {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("update: asset %s exceeds maximum allowed size (%d bytes)", assetName, maxUpdateDownloadBytes)
		}
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, maxUpdateDownloadBytes+1))
		_ = resp.Body.Close()
		if rerr != nil {
			return nil, fmt.Errorf("update: read %s: %w", assetName, rerr)
		}
		if int64(len(raw)) > maxUpdateDownloadBytes {
			return nil, fmt.Errorf("update: asset %s exceeds maximum allowed size (%d bytes)", assetName, maxUpdateDownloadBytes)
		}
		return raw, nil
	}
	return nil, fmt.Errorf("update: download %s failed: %w", assetName, lastErr)
}

func writeBinaryFromAsset(dst io.Writer, assetName string, raw []byte, wantBinName, goos string) error {
	low := strings.ToLower(assetName)
	wantBase := filepath.Base(wantBinName)
	if goos == "windows" && !strings.HasSuffix(strings.ToLower(wantBase), ".exe") {
		wantBase += ".exe"
	}
	write := func(src io.Reader, size int64) error {
		if size <= 0 || size > maxUpdateDownloadBytes {
			return fmt.Errorf("update: invalid binary size %d", size)
		}
		n, err := io.Copy(dst, io.LimitReader(src, size+1))
		if err != nil {
			return err
		}
		if n != size {
			return fmt.Errorf("update: extracted %d bytes, expected %d", n, size)
		}
		return nil
	}
	switch {
	case strings.HasSuffix(low, ".zip"):
		zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			return fmt.Errorf("update: open zip %s: %w", assetName, err)
		}
		for _, f := range zr.File {
			if !f.Mode().IsRegular() || !strings.EqualFold(path.Base(strings.ReplaceAll(f.Name, `\`, "/")), wantBase) {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return err
			}
			defer rc.Close()
			return write(rc, int64(f.UncompressedSize64))
		}
	case strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz"):
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return fmt.Errorf("update: open gzip %s: %w", assetName, err)
		}
		defer gr.Close()
		tr := tar.NewReader(gr)
		for {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return fmt.Errorf("update: read tar %s: %w", assetName, err)
			}
			if hdr.Typeflag == tar.TypeReg && strings.EqualFold(path.Base(strings.ReplaceAll(hdr.Name, `\`, "/")), wantBase) {
				return write(tr, hdr.Size)
			}
		}
	default:
		return write(bytes.NewReader(raw), int64(len(raw)))
	}
	return fmt.Errorf("update: binary %q not found inside %s", wantBase, assetName)
}
