//go:build windows

package launcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	skydiveEnvBackupFilename       = "skydive-env-backup.json"
	skydiveEnvLastBaselineFilename = "skydive-env-last-baseline.json"
	skydiveEnvCrossProcessMutex    = `Local\ChatGPTRelaySkydiveEnvLease`
	skydiveManagedStateFilename    = "skydive-managed.json"
	skydiveLaunchURI               = "codex://skydive"
	skydiveExecutionAliasExe       = "openai-skydive-taskbar.exe"
	skydiveEnvModeHandoff          = "handoff"
	skydiveEnvModeDesktopLease     = "desktop_lease"
)

var skydiveManagedEnvKeys = []string{
	"HTTP_PROXY",
	"HTTPS_PROXY",
	"ALL_PROXY",
	"NO_PROXY",
	"CODEX_CA_CERTIFICATE",
	"SSL_CERT_FILE",
	"CURL_CA_BUNDLE",
	"CODEX_APP_SERVER_CHATGPT_BASE_URL",
	"CODEX_APP_SERVER_OPENAI_BASE_URL",
	"CODEX_REFRESH_TOKEN_URL_OVERRIDE",
	"CODEX_REVOKE_TOKEN_URL_OVERRIDE",
}

// SkydiveEnvLeaseOptions configures a daemon-owned Windows Desktop-session
// HKCU\Environment lease so uiAccess=true Skydive.exe (launched via Desktop UI,
// global hotkey, taskbar alias, codex://skydive, or relaunch) and its child
// codex.exe app-server reliably route through the active Relay daemon.
type SkydiveEnvLeaseOptions struct {
	DaemonDir      string
	ProxyAddr      string
	LocalHTTPSAddr string
	CABundlePath   string
	Forced         bool
}

// SkydiveEnvLeaseState summarizes the active Windows Skydive HKCU\Environment lease.
type SkydiveEnvLeaseState struct {
	Active        bool
	Changed       bool
	Forced        bool
	PriorProxyURL string
	PriorNoProxy  string
	AdoptedPIDs   []uint32
	UnmanagedPIDs []uint32
}

type skydivePreExistingProc struct {
	PID          uint32 `json:"pid"`
	CreationTime int64  `json:"creation_time,omitempty"`
}

// managedSkydiveRecord tracks a Skydive.exe instance spawned through Relay's
// scoped handoff so short-lived CLI/Tray invocations and daemon restarts can
// recognize already-managed Skydive processes without PID-reuse spoofing.
type managedSkydiveRecord struct {
	PID          uint32    `json:"pid"`
	CreationTime int64     `json:"creation_time,omitempty"`
	ProxyAddr    string    `json:"proxy_addr,omitempty"`
	RecordedAt   time.Time `json:"recorded_at"`
}

type managedSkydiveState struct {
	Version int                    `json:"version"`
	Records []managedSkydiveRecord `json:"records"`
}

// SkydiveEnvBackupEntry captures the exact prior state of a single HKCU\Environment value.
type SkydiveEnvBackupEntry struct {
	Exists bool   `json:"exists"`
	Type   uint32 `json:"type,omitempty"` // registry.SZ (1) or registry.EXPAND_SZ (2)
	Value  string `json:"value,omitempty"`
}

// SkydiveEnvBackup records a crash-recoverable snapshot of HKCU\Environment before
// a scoped Skydive.exe (uiAccess=true) proxy/CA handoff or daemon Desktop-session lease.
type SkydiveEnvBackup struct {
	Version           int                              `json:"version"`
	Mode              string                           `json:"mode,omitempty"` // ""/"handoff" or "desktop_lease"
	Forced            bool                             `json:"forced,omitempty"`
	OwnerPID          int                              `json:"owner_pid"`
	OwnerCreationTime int64                            `json:"owner_creation_time,omitempty"`
	ProxyAddr         string                           `json:"proxy_addr,omitempty"`
	LocalHTTPSAddr    string                           `json:"local_https_addr,omitempty"`
	ActivatedAtNano   int64                            `json:"activated_at_nano,omitempty"`
	PreExisting       []skydivePreExistingProc         `json:"pre_existing,omitempty"`
	CreatedAt         time.Time                        `json:"created_at"`
	Keys              map[string]SkydiveEnvBackupEntry `json:"keys"`
}

func isSkydiveLeaseOwnerAlive(backup SkydiveEnvBackup) bool {
	if backup.OwnerPID <= 0 || !isProcessAliveFn(backup.OwnerPID) {
		return false
	}
	if backup.OwnerCreationTime != 0 {
		if ct, ok := querySkydiveCreateTimeFn(uint32(backup.OwnerPID)); ok && ct != backup.OwnerCreationTime {
			return false
		}
	}
	return true
}

type skydiveEnvStore interface {
	Get(name string) (SkydiveEnvBackupEntry, error)
	Set(name string, entry SkydiveEnvBackupEntry) error
	Delete(name string) error
	BroadcastChange()
}

type hkcuEnvStore struct{}

var (
	skydiveUser32              = windows.NewLazySystemDLL("user32.dll")
	skydiveShell32             = windows.NewLazySystemDLL("shell32.dll")
	procSkydiveSendMsgTimeoutW = skydiveUser32.NewProc("SendMessageTimeoutW")
	procSkydiveShellExecuteW   = skydiveShell32.NewProc("ShellExecuteW")
)

func (hkcuEnvStore) Get(name string) (SkydiveEnvBackupEntry, error) {
	if testing.Testing() || os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return SkydiveEnvBackupEntry{Exists: false}, nil
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return SkydiveEnvBackupEntry{Exists: false}, nil
		}
		return SkydiveEnvBackupEntry{}, err
	}
	defer k.Close()

	val, valType, err := k.GetStringValue(name)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return SkydiveEnvBackupEntry{Exists: false}, nil
		}
		return SkydiveEnvBackupEntry{}, err
	}
	if valType != registry.SZ && valType != registry.EXPAND_SZ {
		valType = registry.SZ
	}
	return SkydiveEnvBackupEntry{Exists: true, Type: valType, Value: val}, nil
}

func (hkcuEnvStore) Set(name string, entry SkydiveEnvBackupEntry) error {
	if testing.Testing() || os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return errors.New("launcher: refusing real HKCU\\Environment write during test execution")
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Environment`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if entry.Type == registry.EXPAND_SZ {
		return k.SetExpandStringValue(name, entry.Value)
	}
	return k.SetStringValue(name, entry.Value)
}

func (hkcuEnvStore) Delete(name string) error {
	if testing.Testing() || os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return errors.New("launcher: refusing real HKCU\\Environment delete during test execution")
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	defer k.Close()
	err = k.DeleteValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}

func (hkcuEnvStore) BroadcastChange() {
	if testing.Testing() || os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return
	}
	const (
		hwndBroadcast   = 0xffff
		wmSettingChange = 0x001A
		smtoAbortIfHung = 0x0002
	)
	envPtr, err := syscall.UTF16PtrFromString("Environment")
	if err != nil {
		return
	}
	var result uintptr
	_, _, _ = procSkydiveSendMsgTimeoutW.Call(
		uintptr(hwndBroadcast),
		uintptr(wmSettingChange),
		0,
		uintptr(unsafe.Pointer(envPtr)),
		uintptr(smtoAbortIfHung),
		1000, // 1s timeout so Explorer reliably reloads HKCU\Environment before exit returns
		uintptr(unsafe.Pointer(&result)),
	)
	runtime.KeepAlive(envPtr)
	runtime.KeepAlive(&result)
}

var (
	skydiveEnvMu         sync.Mutex
	skydiveLaunchMu      sync.Mutex
	skydiveHandoffActive bool
	managedSkydivePIDs   = map[uint32]managedSkydiveRecord{}

	// Overridable in unit tests so tests never touch host HKCU\Environment or spawn processes.
	skydiveEnvStoreImpl        skydiveEnvStore = hkcuEnvStore{}
	readWinINETFallbackProxyFn                 = readWinINETFallbackProxyDefault
	skydiveNowFn                               = func() time.Time { return time.Now().UTC() }
	discoverWindowsSkydiveFn                   = discoverWindowsSkydiveDefault
	snapshotSkydivePIDsFn                      = snapshotSkydivePIDsDefault
	querySkydiveCreateTimeFn                   = queryProcessCreationTimeDefault
	terminateSkydivePIDFn                      = terminateSkydivePIDDefault
	terminateSkydiveChildrenFn                 = terminateManagedSkydiveChildrenDefault
	triggerSkydiveOpenFn                       = triggerSkydiveOpenDefault
	openSkydiveURIFn                           = openSkydiveURIDefault
	launchDesktopForSkydiveFn  func(ctx context.Context, opts ManagedSubAppOptions) error
	skydivePollInterval         = 100 * time.Millisecond
	skydiveTerminateWaitTimeout = 2 * time.Second
	skydiveAttemptTimeout       = 5 * time.Second
	skydiveRetryGap            = 2 * time.Second
	skydiveWarmStartAttempts   = 2
	skydiveColdStartAttempts   = 4
	skydivePostSpawnSettle     = 1200 * time.Millisecond
	skydiveDesktopBootWait     = 5 * time.Second
	skydiveDesktopSettle       = 5 * time.Second
)

func skydiveManagedStatePath(daemonDir string) string {
	daemonDir = strings.TrimSpace(daemonDir)
	if daemonDir == "" {
		return ""
	}
	return filepath.Join(daemonDir, skydiveManagedStateFilename)
}

func queryProcessCreationTimeDefault(pid uint32) (int64, bool) {
	if pid == 0 {
		return 0, false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return 0, false
	}
	return creation.Nanoseconds(), true
}

func writeJSONAtomic0600(path string, v any, tmpPattern string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), tmpPattern)
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ClearManagedSkydiveState removes persisted managed Skydive PID metadata
// during daemon/tray shutdown rollback.
func ClearManagedSkydiveState(daemonDir string) {
	skydiveEnvMu.Lock()
	managedSkydivePIDs = map[uint32]managedSkydiveRecord{}
	skydiveEnvMu.Unlock()
	if statePath := skydiveManagedStatePath(daemonDir); statePath != "" {
		_ = os.Remove(statePath)
	}
}

func loadManagedSkydiveRecords(daemonDir string) map[uint32]managedSkydiveRecord {
	skydiveEnvMu.Lock()
	defer skydiveEnvMu.Unlock()
	return loadManagedSkydiveRecordsLocked(daemonDir)
}

func loadManagedSkydiveRecordsLocked(daemonDir string) map[uint32]managedSkydiveRecord {
	merged := make(map[uint32]managedSkydiveRecord, len(managedSkydivePIDs))
	for pid, rec := range managedSkydivePIDs {
		merged[pid] = rec
	}
	if statePath := skydiveManagedStatePath(daemonDir); statePath != "" {
		if raw, err := os.ReadFile(statePath); err == nil {
			var st managedSkydiveState
			if json.Unmarshal(raw, &st) == nil {
				for _, rec := range st.Records {
					if rec.PID == 0 {
						continue
					}
					if prev, ok := merged[rec.PID]; !ok || rec.RecordedAt.After(prev.RecordedAt) {
						merged[rec.PID] = rec
					}
				}
			}
		}
	}
	return merged
}

func saveManagedSkydiveRecords(daemonDir string, records map[uint32]managedSkydiveRecord) {
	skydiveEnvMu.Lock()
	defer skydiveEnvMu.Unlock()
	saveManagedSkydiveRecordsLocked(daemonDir, records)
}

func saveManagedSkydiveRecordsLocked(daemonDir string, records map[uint32]managedSkydiveRecord) {
	managedSkydivePIDs = make(map[uint32]managedSkydiveRecord, len(records))
	list := make([]managedSkydiveRecord, 0, len(records))
	for pid, rec := range records {
		managedSkydivePIDs[pid] = rec
		list = append(list, rec)
	}
	statePath := skydiveManagedStatePath(daemonDir)
	if statePath == "" {
		return
	}
	if len(list) == 0 {
		_ = os.Remove(statePath)
		return
	}
	_ = writeJSONAtomic0600(statePath, managedSkydiveState{
		Version: 1,
		Records: list,
	}, ".skydive-managed-*")
}

func isManagedSkydiveRecordMatch(rec managedSkydiveRecord, pid uint32, wantProxyAddr string) bool {
	if rec.PID != pid {
		return false
	}
	if want := normalizeLoopbackProxyAddr(wantProxyAddr); want != "" {
		if normalizeLoopbackProxyAddr(rec.ProxyAddr) != want {
			return false
		}
	}
	liveCT, ok := querySkydiveCreateTimeFn(pid)
	if rec.CreationTime != 0 {
		return ok && liveCT == rec.CreationTime
	}
	return !ok || liveCT == 0
}

func lockSkydiveEnvCrossProcess() func() {
	skydiveEnvMu.Lock()
	var mtx windows.Handle
	acquired := false
	if !testing.Testing() && os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") != "1" {
		if namePtr, err := windows.UTF16PtrFromString(skydiveEnvCrossProcessMutex); err == nil {
			if h, cerr := windows.CreateMutex(nil, false, namePtr); h != 0 && (cerr == nil || errors.Is(cerr, windows.ERROR_ALREADY_EXISTS)) {
				mtx = h
				if w, _ := windows.WaitForSingleObject(h, 5000); w == windows.WAIT_OBJECT_0 || w == windows.WAIT_ABANDONED {
					acquired = true
				}
			}
		}
	}
	return func() {
		if mtx != 0 {
			if acquired {
				_ = windows.ReleaseMutex(mtx)
			}
			_ = windows.CloseHandle(mtx)
		}
		skydiveEnvMu.Unlock()
	}
}

func skydiveEnvBackupPath(daemonDir string) string {
	daemonDir = strings.TrimSpace(daemonDir)
	if daemonDir == "" {
		return ""
	}
	return filepath.Join(daemonDir, skydiveEnvBackupFilename)
}

func skydiveEnvLastBaselinePath(daemonDir string) string {
	daemonDir = strings.TrimSpace(daemonDir)
	if daemonDir == "" {
		return ""
	}
	return filepath.Join(daemonDir, skydiveEnvLastBaselineFilename)
}

func saveDurableSkydiveBaseline(daemonDir string, keys map[string]SkydiveEnvBackupEntry) {
	basePath := skydiveEnvLastBaselinePath(daemonDir)
	if basePath == "" || len(keys) == 0 {
		return
	}
	hasAnyRealValue := false
	for _, entry := range keys {
		if entry.Exists && strings.TrimSpace(entry.Value) != "" {
			hasAnyRealValue = true
			break
		}
	}
	// Never clobber an existing non-empty user baseline with an all-empty snapshot.
	if !hasAnyRealValue {
		if existing, ok := loadDurableSkydiveBaseline(daemonDir); ok {
			for _, entry := range existing {
				if entry.Exists && strings.TrimSpace(entry.Value) != "" {
					return
				}
			}
		}
	}
	_ = writeJSONAtomic0600(basePath, SkydiveEnvBackup{
		Version:   1,
		Mode:      "baseline",
		CreatedAt: skydiveNowFn().UTC(),
		Keys:      keys,
	}, ".skydive-baseline-*")
}

func loadDurableSkydiveBaseline(daemonDir string) (map[string]SkydiveEnvBackupEntry, bool) {
	basePath := skydiveEnvLastBaselinePath(daemonDir)
	if basePath == "" {
		return nil, false
	}
	raw, err := os.ReadFile(basePath)
	if err != nil {
		return nil, false
	}
	var doc SkydiveEnvBackup
	if json.Unmarshal(raw, &doc) != nil || len(doc.Keys) == 0 {
		return nil, false
	}
	return doc.Keys, true
}

func isRelayOwnedSkydiveEnvEntry(key, rawVal, proxyAddr, localHTTPSAddr, caBundlePath string) bool {
	val := strings.TrimSpace(rawVal)
	if val == "" {
		return false
	}
	switch key {
	case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY":
		hp := extractNormalizedURLHostPort(val)
		if hp == "" {
			return false
		}
		if want := normalizeLoopbackProxyAddr(proxyAddr); want != "" && hp == want {
			return true
		}
		return hp == "127.0.0.1:19821"
	case "CODEX_APP_SERVER_CHATGPT_BASE_URL", "CODEX_APP_SERVER_OPENAI_BASE_URL", "CODEX_REFRESH_TOKEN_URL_OVERRIDE", "CODEX_REVOKE_TOKEN_URL_OVERRIDE":
		hp := extractNormalizedURLHostPort(val)
		if hp == "" {
			return false
		}
		if want := normalizeLoopbackProxyAddr(localHTTPSAddr); want != "" && hp == want {
			return true
		}
		if hp == "127.0.0.1:19822" {
			return true
		}
		low := strings.ToLower(val)
		return strings.HasPrefix(low, "https://127.0.0.1:") &&
			(strings.HasSuffix(low, "/backend-api") ||
				strings.HasSuffix(low, "/backend-api/codex") ||
				strings.HasSuffix(low, "/oauth/token") ||
				strings.HasSuffix(low, "/oauth/revoke"))
	case "CODEX_CA_CERTIFICATE", "SSL_CERT_FILE", "CURL_CA_BUNDLE":
		cleaned := filepath.Clean(val)
		if ca := strings.TrimSpace(caBundlePath); ca != "" && strings.EqualFold(cleaned, filepath.Clean(ca)) {
			return true
		}
		low := strings.ToLower(strings.ReplaceAll(cleaned, "/", `\`))
		return strings.Contains(low, `\.chatgpt-relay\ca\`) &&
			(strings.HasSuffix(low, `\ca-bundle.pem`) ||
				strings.HasSuffix(low, `\ca-extra.pem`) ||
				strings.HasSuffix(low, `\ca.pem`) ||
				strings.HasSuffix(low, `\local-ca.crt`))
	}
	return false
}

func writeSkydiveEnvBackupAtomic(path string, backup SkydiveEnvBackup) error {
	return writeJSONAtomic0600(path, backup, ".skydive-env-*")
}

func restoreSkydiveEnvFromBackup(store skydiveEnvStore, backup SkydiveEnvBackup) error {
	return restoreSkydiveEnvFromBackupSafe(store, backup, "", backup.ProxyAddr, backup.LocalHTTPSAddr, "")
}

func restoreSkydiveEnvFromBackupSafe(store skydiveEnvStore, backup SkydiveEnvBackup, daemonDir, proxyAddr, localHTTPSAddr, caBundlePath string) error {
	effProxy := strings.TrimSpace(proxyAddr)
	if effProxy == "" {
		effProxy = strings.TrimSpace(backup.ProxyAddr)
	}
	effHTTPS := strings.TrimSpace(localHTTPSAddr)
	if effHTTPS == "" {
		effHTTPS = strings.TrimSpace(backup.LocalHTTPSAddr)
	}
	var baseline map[string]SkydiveEnvBackupEntry
	var baselineLoaded bool
	loadBaseline := func() map[string]SkydiveEnvBackupEntry {
		if !baselineLoaded {
			baselineLoaded = true
			if strings.TrimSpace(daemonDir) != "" {
				baseline, _ = loadDurableSkydiveBaseline(daemonDir)
			}
		}
		return baseline
	}

	var firstErr error
	for _, key := range skydiveManagedEnvKeys {
		entry, ok := backup.Keys[key]
		if !ok {
			if key == "NO_PROXY" {
				continue
			}
			cur, gerr := store.Get(key)
			if gerr != nil || !cur.Exists || !isRelayOwnedSkydiveEnvEntry(key, cur.Value, effProxy, effHTTPS, caBundlePath) {
				continue
			}
			entry = SkydiveEnvBackupEntry{Exists: false}
			if baseEntry, hasBase := loadBaseline()[key]; hasBase {
				safeBase := sanitizeBaselineSkydiveEntry(key, baseEntry, effProxy, effHTTPS, caBundlePath)
				if safeBase.Exists && !isRelayOwnedSkydiveEnvEntry(key, safeBase.Value, effProxy, effHTTPS, caBundlePath) {
					entry = safeBase
				}
			}
		} else if entry.Exists && key != "NO_PROXY" && isRelayOwnedSkydiveEnvEntry(key, entry.Value, effProxy, effHTTPS, caBundlePath) {
			// Never restore a dead Relay proxy/local-HTTPS/CA entry back into HKCU\Environment.
			entry = SkydiveEnvBackupEntry{Exists: false}
			if baseEntry, hasBase := loadBaseline()[key]; hasBase {
				safeBase := sanitizeBaselineSkydiveEntry(key, baseEntry, effProxy, effHTTPS, caBundlePath)
				if safeBase.Exists && !isRelayOwnedSkydiveEnvEntry(key, safeBase.Value, effProxy, effHTTPS, caBundlePath) {
					entry = safeBase
				}
			}
		}
		if entry.Exists {
			if err := store.Set(key, entry); err != nil && firstErr == nil {
				firstErr = err
			}
		} else {
			if err := store.Delete(key); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	store.BroadcastChange()
	return firstErr
}

// ReconcileSkydiveEnvBackup restores HKCU\Environment if a prior scoped Skydive
// launch crashed or was power-interrupted before restoring the backup snapshot.
func ReconcileSkydiveEnvBackup(daemonDir string) (bool, error) {
	backupPath := skydiveEnvBackupPath(daemonDir)
	if backupPath == "" {
		return false, nil
	}
	unlock := lockSkydiveEnvCrossProcess()
	defer unlock()
	return reconcileSkydiveEnvBackupLocked(daemonDir)
}

func reconcileSkydiveEnvBackupLocked(daemonDir string) (bool, error) {
	backupPath := skydiveEnvBackupPath(daemonDir)
	if backupPath == "" || skydiveHandoffActive {
		return false, nil
	}
	raw, err := os.ReadFile(backupPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	var backup SkydiveEnvBackup
	if err := json.Unmarshal(raw, &backup); err != nil {
		return false, fmt.Errorf("launcher: parse skydive env backup: %w", err)
	}
	if err := restoreSkydiveEnvFromBackupSafe(skydiveEnvStoreImpl, backup, daemonDir, backup.ProxyAddr, backup.LocalHTTPSAddr, ""); err != nil {
		return false, err
	}
	_ = os.Remove(backupPath)
	return true, nil
}

// HasOrphanedSkydiveEnv reports whether HKCU\Environment still has either an
// unrestored backup snapshot or orphaned Relay-owned proxy/CA/Codex entries
// (even when skydive-env-backup.json was lost or deleted).
func HasOrphanedSkydiveEnv(daemonDir, proxyAddr, localHTTPSAddr, caBundlePath string) bool {
	if HasPendingSkydiveEnvBackup(daemonDir) {
		return true
	}
	unlock := lockSkydiveEnvCrossProcess()
	defer unlock()
	store := skydiveEnvStoreImpl
	for _, k := range skydiveManagedEnvKeys {
		if k == "NO_PROXY" {
			continue
		}
		cur, err := store.Get(k)
		if err == nil && cur.Exists && isRelayOwnedSkydiveEnvEntry(k, cur.Value, proxyAddr, localHTTPSAddr, caBundlePath) {
			return true
		}
	}
	return false
}

// ReconcileOrphanedSkydiveEnv restores HKCU\Environment from skydive-env-backup.json
// when present, OR — if the backup file was lost/deleted/corrupted while Relay keys remain in
// HKCU\Environment — cleans every Relay-owned key and restores the user's prior non-Relay
// values from the durable skydive-env-last-baseline.json snapshot.
func ReconcileOrphanedSkydiveEnv(daemonDir, proxyAddr, localHTTPSAddr, caBundlePath string) (bool, error) {
	return reconcileOrphanedSkydiveEnvWithPolicy(daemonDir, proxyAddr, localHTTPSAddr, caBundlePath, false, false)
}

// ForceReconcileSkydiveEnvOnShutdown unconditionally restores HKCU\Environment during
// Safe Exit / daemon stop (never skipping due to an in-flight handoff flag), removes
// skydive-env-backup.json, and sweeps any remaining Relay-owned keys against the durable
// baseline so reopened ChatGPT / Codex windows can never inherit dead loopback ports.
func ForceReconcileSkydiveEnvOnShutdown(daemonDir, proxyAddr, localHTTPSAddr, caBundlePath string) (bool, error) {
	return reconcileOrphanedSkydiveEnvWithPolicy(daemonDir, proxyAddr, localHTTPSAddr, caBundlePath, false, true)
}

// ReconcileDeadOwnerSkydiveEnv cleans up leaked HKCU\Environment keys when no live
// daemon owns the lease (safe to call from relay-client status/stop/doctor and relay-tray
// whenever the local daemon is unreachable). Owner liveness is checked strictly INSIDE
// the cross-process mutex to eliminate TOCTOU races with a starting daemon.
func ReconcileDeadOwnerSkydiveEnv(daemonDir, proxyAddr, localHTTPSAddr, caBundlePath string) (bool, error) {
	return reconcileOrphanedSkydiveEnvWithPolicy(daemonDir, proxyAddr, localHTTPSAddr, caBundlePath, true, false)
}

func reconcileOrphanedSkydiveEnvWithPolicy(daemonDir, proxyAddr, localHTTPSAddr, caBundlePath string, preserveLiveOtherOwner, forceShutdown bool) (bool, error) {
	unlock := lockSkydiveEnvCrossProcess()
	defer unlock()
	if forceShutdown {
		skydiveHandoffActive = false
	} else if skydiveHandoffActive {
		return false, nil
	}
	restoredFromBackup := false
	var firstErr error
	if backupPath := skydiveEnvBackupPath(daemonDir); backupPath != "" {
		raw, rerr := os.ReadFile(backupPath)
		if rerr == nil {
			var backup SkydiveEnvBackup
			if uerr := json.Unmarshal(raw, &backup); uerr != nil {
				// Corrupted/truncated backup file (e.g. power loss): remove it and fall
				// through to orphan key cleanup + durable baseline restoration.
				_ = os.Remove(backupPath)
			} else {
				if preserveLiveOtherOwner && backup.OwnerPID > 0 && backup.OwnerPID != os.Getpid() && isSkydiveLeaseOwnerAlive(backup) {
					return false, nil
				}
				if err := restoreSkydiveEnvFromBackupSafe(skydiveEnvStoreImpl, backup, daemonDir, proxyAddr, localHTTPSAddr, caBundlePath); err != nil {
					if !forceShutdown {
						return false, err
					}
					firstErr = err
				} else {
					_ = os.Remove(backupPath)
					restoredFromBackup = true
					if !forceShutdown {
						return true, nil
					}
				}
			}
		} else if !errors.Is(rerr, os.ErrNotExist) {
			if !forceShutdown {
				return false, rerr
			}
			firstErr = rerr
		}
	}

	store := skydiveEnvStoreImpl
	relayOwned := make(map[string]bool)
	for _, k := range skydiveManagedEnvKeys {
		if k == "NO_PROXY" {
			continue
		}
		cur, err := store.Get(k)
		if err == nil && cur.Exists && isRelayOwnedSkydiveEnvEntry(k, cur.Value, proxyAddr, localHTTPSAddr, caBundlePath) {
			relayOwned[k] = true
		}
	}
	if len(relayOwned) == 0 {
		return restoredFromBackup, firstErr
	}

	baseline, _ := loadDurableSkydiveBaseline(daemonDir)
	// Also reconcile NO_PROXY when Relay-owned proxy/CA keys were orphaned.
	relayOwned["NO_PROXY"] = true

	mutated := restoredFromBackup
	broadcastNeeded := false
	for _, k := range skydiveManagedEnvKeys {
		if !relayOwned[k] {
			continue
		}
		if baseEntry, ok := baseline[k]; ok {
			safeBase := sanitizeBaselineSkydiveEntry(k, baseEntry, proxyAddr, localHTTPSAddr, caBundlePath)
			if safeBase.Exists && !isRelayOwnedSkydiveEnvEntry(k, safeBase.Value, proxyAddr, localHTTPSAddr, caBundlePath) {
				if err := store.Set(k, safeBase); err != nil && firstErr == nil {
					firstErr = err
				} else if err == nil {
					mutated = true
					broadcastNeeded = true
				}
				continue
			}
		}
		if k == "NO_PROXY" {
			// Only delete NO_PROXY without a baseline if it equals Relay's default loopback-only list.
			cur, gerr := store.Get(k)
			if gerr != nil || !cur.Exists {
				continue
			}
			if !strings.EqualFold(strings.TrimSpace(cur.Value), "localhost,127.0.0.1,::1") {
				continue
			}
		}
		if err := store.Delete(k); err != nil && firstErr == nil {
			firstErr = err
		} else if err == nil {
			mutated = true
			broadcastNeeded = true
		}
	}
	if broadcastNeeded {
		store.BroadcastChange()
	}
	return mutated, firstErr
}

func isSkydiveManagedBypassHost(entry string) bool {
	s := strings.ToLower(strings.TrimSpace(entry))
	if s == "" {
		return true
	}
	if s == "*" {
		return true
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	if idx := strings.IndexByte(s, ':'); idx > 0 {
		// Strip optional :port on non-IPv6 hostnames.
		if !strings.Contains(s[idx+1:], ":") {
			s = s[:idx]
		}
	}
	s = strings.TrimSuffix(s, ".")
	for _, managed := range []string{
		"chatgpt.com",
		"openai.com",
		"openai.org",
		"chatgpt.ai",
		"chatgpt.site",
		"chatgpt-team.site",
		"chatgpt-staging.com",
		"oaistatic.com",
		"oaiusercontent.com",
		"challenges.cloudflare.com",
	} {
		if s == managed || strings.HasSuffix(s, "."+managed) {
			return true
		}
	}
	return false
}

// buildSkydiveNoProxy merges mandatory loopback bypass entries with any user-defined
// non-OpenAI intranet NO_PROXY entries, stripping wildcards (*) and ChatGPT/OpenAI
// domains so user NO_PROXY settings can never bypass Relay for Skydive.exe.
func buildSkydiveNoProxy(existing string) string {
	out := []string{"localhost", "127.0.0.1", "::1"}
	seen := map[string]struct{}{
		"localhost": {},
		"127.0.0.1": {},
		"::1":       {},
	}
	for _, part := range strings.FieldsFunc(existing, func(r rune) bool { return r == ',' || r == ';' }) {
		p := strings.TrimSpace(part)
		if p == "" || isSkydiveManagedBypassHost(p) {
			continue
		}
		lk := strings.ToLower(p)
		if _, dup := seen[lk]; dup {
			continue
		}
		seen[lk] = struct{}{}
		out = append(out, p)
	}
	return strings.Join(out, ",")
}

func buildSkydiveOverrides(proxyURL, localHTTPSAddr, caBundlePath, existingNoProxy string) map[string]string {
	overrides := map[string]string{
		"HTTP_PROXY":  proxyURL,
		"HTTPS_PROXY": proxyURL,
		"ALL_PROXY":   proxyURL,
		"NO_PROXY":    buildSkydiveNoProxy(existingNoProxy),
	}
	if ca := strings.TrimSpace(caBundlePath); ca != "" {
		overrides["CODEX_CA_CERTIFICATE"] = ca
		overrides["SSL_CERT_FILE"] = ca
		overrides["CURL_CA_BUNDLE"] = ca
	}
	if httpsAddr := strings.TrimSpace(localHTTPSAddr); httpsAddr != "" {
		httpsAddr = strings.TrimPrefix(httpsAddr, "https://")
		httpsAddr = strings.TrimPrefix(httpsAddr, "http://")
		httpsAddr = strings.TrimRight(httpsAddr, "/")
		if httpsAddr != "" {
			httpsBase := "https://" + httpsAddr
			overrides["CODEX_APP_SERVER_CHATGPT_BASE_URL"] = httpsBase + "/backend-api"
			overrides["CODEX_APP_SERVER_OPENAI_BASE_URL"] = httpsBase + "/backend-api/codex"
			overrides["CODEX_REFRESH_TOKEN_URL_OVERRIDE"] = httpsBase + "/oauth/token"
			overrides["CODEX_REVOKE_TOKEN_URL_OVERRIDE"] = httpsBase + "/oauth/revoke"
		}
	}
	return overrides
}

// ExtractPriorProxyFromBackup returns the user's pre-lease proxy URL captured from
// HKCU\Environment (preferring HTTPS_PROXY, then HTTP_PROXY, then ALL_PROXY), normalized
// with an http:// scheme when a bare host:port was stored.
func ExtractPriorProxyFromBackup(backup SkydiveEnvBackup) string {
	for _, key := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"} {
		entry, ok := backup.Keys[key]
		if !ok || !entry.Exists {
			continue
		}
		val := strings.TrimSpace(entry.Value)
		if val == "" {
			continue
		}
		if !strings.Contains(val, "://") {
			val = "http://" + val
		}
		return val
	}
	return ""
}

// parseWinINETProxyServer extracts a normalized proxy URL from a Windows WinINET
// ProxyServer string (supporting bare "127.0.0.1:7897", "http://127.0.0.1:7897",
// or per-protocol "http=127.0.0.1:7897;https=127.0.0.1:7897;socks=127.0.0.1:7898").
func parseWinINETProxyServer(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	normalizeSingle := func(val, defaultScheme string) string {
		v := strings.TrimSpace(val)
		if v == "" {
			return ""
		}
		if !strings.Contains(v, "://") {
			v = defaultScheme + "://" + v
		}
		u, err := url.Parse(v)
		if err != nil || strings.TrimSpace(u.Host) == "" {
			return ""
		}
		return u.String()
	}
	if !strings.Contains(s, "=") {
		return normalizeSingle(s, "http")
	}
	byProto := make(map[string]string)
	for _, part := range strings.Split(s, ";") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk != "" && strings.TrimSpace(v) != "" {
			byProto[lk] = strings.TrimSpace(v)
		}
	}
	for _, pref := range []struct {
		key    string
		scheme string
	}{
		{"https", "http"},
		{"http", "http"},
		{"socks", "socks5"},
		{"socks5", "socks5"},
	} {
		if val, ok := byProto[pref.key]; ok {
			if out := normalizeSingle(val, pref.scheme); out != "" {
				return out
			}
		}
	}
	return ""
}

func readWinINETFallbackProxyDefault() (proxyURL, noProxy string) {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return "", ""
	}
	defer k.Close()
	enabled, _, err := k.GetIntegerValue("ProxyEnable")
	if err != nil || enabled == 0 {
		return "", ""
	}
	server, _, err := k.GetStringValue("ProxyServer")
	if err != nil {
		return "", ""
	}
	proxyURL = parseWinINETProxyServer(server)
	if proxyURL == "" {
		return "", ""
	}
	override, _, _ := k.GetStringValue("ProxyOverride")
	return proxyURL, strings.TrimSpace(override)
}

func extractNormalizedURLHostPort(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		return normalizeLoopbackProxyAddr(s)
	}
	u, err := url.Parse(s)
	if err != nil || strings.TrimSpace(u.Host) == "" {
		return ""
	}
	return normalizeLoopbackProxyAddr(u.Host)
}

// sanitizeBaselineSkydiveEntry prevents snapshotting Relay's own stale proxy,
// local HTTPS override, or CA bundle path as the user's pre-lease baseline if a
// previous crash or manual cleanup removed skydive-env-backup.json while stale
// Relay values remained in HKCU\Environment.
func sanitizeBaselineSkydiveEntry(key string, entry SkydiveEnvBackupEntry, proxyAddr, localHTTPSAddr, caBundlePath string) SkydiveEnvBackupEntry {
	if !entry.Exists {
		return entry
	}
	val := strings.TrimSpace(entry.Value)
	if val == "" {
		return entry
	}
	switch key {
	case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY":
		want := normalizeLoopbackProxyAddr(proxyAddr)
		if want != "" && extractNormalizedURLHostPort(val) == want {
			return SkydiveEnvBackupEntry{Exists: false}
		}
	case "CODEX_APP_SERVER_CHATGPT_BASE_URL", "CODEX_APP_SERVER_OPENAI_BASE_URL", "CODEX_REFRESH_TOKEN_URL_OVERRIDE", "CODEX_REVOKE_TOKEN_URL_OVERRIDE":
		want := normalizeLoopbackProxyAddr(localHTTPSAddr)
		if want != "" && extractNormalizedURLHostPort(val) == want {
			return SkydiveEnvBackupEntry{Exists: false}
		}
	case "CODEX_CA_CERTIFICATE", "SSL_CERT_FILE", "CURL_CA_BUNDLE":
		if ca := strings.TrimSpace(caBundlePath); ca != "" && strings.EqualFold(filepath.Clean(val), filepath.Clean(ca)) {
			return SkydiveEnvBackupEntry{Exists: false}
		}
	}
	return entry
}

// HasForcedSkydiveEnvLease reports whether an existing persisted Desktop-session
// Skydive lease backup carries Forced=true (so explicit CLI/Skydive launches survive
// daemon hot-restart even if subapps.json has windows_skydive_unlock=false or mode=native).
func HasForcedSkydiveEnvLease(daemonDir string) bool {
	backupPath := skydiveEnvBackupPath(daemonDir)
	if backupPath == "" {
		return false
	}
	raw, err := os.ReadFile(backupPath)
	if err != nil {
		return false
	}
	var backup SkydiveEnvBackup
	if json.Unmarshal(raw, &backup) != nil {
		return false
	}
	return backup.Mode == skydiveEnvModeDesktopLease && backup.Forced
}

// HasPendingSkydiveEnvBackup reports whether a persisted HKCU\Environment backup
// currently exists in daemonDir.
func HasPendingSkydiveEnvBackup(daemonDir string) bool {
	backupPath := skydiveEnvBackupPath(daemonDir)
	if backupPath == "" {
		return false
	}
	_, err := os.Stat(backupPath)
	return err == nil
}

// HasActiveManagedSkydive reports whether any live Skydive.exe process is currently
// recorded as managed for wantProxyAddr.
func HasActiveManagedSkydive(daemonDir, wantProxyAddr string) bool {
	live := snapshotSkydivePIDsFn()
	if len(live) == 0 {
		return false
	}
	records := loadManagedSkydiveRecords(daemonDir)
	for _, pid := range live {
		if rec, ok := records[pid]; ok && isManagedSkydiveRecordMatch(rec, pid, wantProxyAddr) {
			return true
		}
	}
	return false
}

// FindUnmanagedSkydivePIDs returns live Skydive.exe PIDs that are not recorded as
// managed for wantProxyAddr.
func FindUnmanagedSkydivePIDs(daemonDir, wantProxyAddr string) []uint32 {
	live := snapshotSkydivePIDsFn()
	if len(live) == 0 {
		return nil
	}
	records := loadManagedSkydiveRecords(daemonDir)
	var unmanaged []uint32
	for _, pid := range live {
		if rec, ok := records[pid]; ok && isManagedSkydiveRecordMatch(rec, pid, wantProxyAddr) {
			continue
		}
		unmanaged = append(unmanaged, pid)
	}
	return unmanaged
}

// SnapshotManagedSkydiveChildPIDs returns child process PIDs (such as codex.exe
// app-servers) currently owned by live Relay-managed Skydive.exe instances.
// Call this BEFORE terminating ChatGPT.exe so that if a uiAccess=true Skydive.exe
// exits rapidly on Desktop pipe drop, its child codex.exe processes cannot become
// orphaned with dead Relay proxy environment variables.
func SnapshotManagedSkydiveChildPIDs(daemonDir, wantProxyAddr string) []int {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" || strings.TrimSpace(daemonDir) == "" {
		return nil
	}
	live := snapshotSkydivePIDsFn()
	if len(live) == 0 {
		return nil
	}
	records := loadManagedSkydiveRecords(daemonDir)
	if len(records) == 0 {
		return nil
	}
	var targetPIDs []uint32
	for _, pid := range live {
		rec, ok := records[pid]
		if !ok || !isManagedSkydiveRecordMatch(rec, pid, wantProxyAddr) {
			continue
		}
		targetPIDs = append(targetPIDs, pid)
	}
	if len(targetPIDs) == 0 || terminateSkydiveChildrenFn == nil {
		return nil
	}
	return terminateSkydiveChildrenFn(targetPIDs)
}

// TerminatePIDs best-effort terminates the given child process PIDs (skipping
// real OS termination during registry tests).
func TerminatePIDs(pids []int) {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" || len(pids) == 0 {
		return
	}
	for _, pid := range pids {
		if pid > 0 {
			_ = terminatePID(pid)
		}
	}
}

// TerminateManagedSkydiveInstances best-effort terminates live Skydive.exe processes
// (and any managed child processes such as codex.exe app-servers they spawned) whose
// persisted PID, kernel creation time, and proxy address prove they belong to this
// Relay daemon, strictly sparing any unmanaged personal Skydive.exe instances.
//
// When direct TerminateProcess fails (common for uiAccess=true Skydive.exe when called
// from a medium-integrity Relay client right after its parent ChatGPT.exe was closed),
// this function waits briefly to confirm whether Skydive.exe already exited cleanly on
// Desktop pipe teardown before surfacing an error.
func TerminateManagedSkydiveInstances(daemonDir, wantProxyAddr string) (int, error) {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" || strings.TrimSpace(daemonDir) == "" {
		return 0, nil
	}
	live := snapshotSkydivePIDsFn()
	if len(live) == 0 {
		return 0, nil
	}
	records := loadManagedSkydiveRecords(daemonDir)
	if len(records) == 0 {
		return 0, nil
	}
	var targetPIDs []uint32
	targetRecs := make(map[uint32]managedSkydiveRecord)
	for _, pid := range live {
		rec, ok := records[pid]
		if !ok || !isManagedSkydiveRecordMatch(rec, pid, wantProxyAddr) {
			continue
		}
		targetPIDs = append(targetPIDs, pid)
		targetRecs[pid] = rec
	}
	if len(targetPIDs) == 0 {
		return 0, nil
	}
	// Snapshot child processes BEFORE terminating Skydive.exe so parent-PID links are still intact.
	var pendingChildren []int
	if terminateSkydiveChildrenFn != nil {
		pendingChildren = terminateSkydiveChildrenFn(targetPIDs)
	}
	killed := 0
	failedPIDs := make(map[uint32]error)
	for _, pid := range targetPIDs {
		if err := terminateSkydivePIDFn(pid); err != nil {
			failedPIDs[pid] = err
		} else {
			killed++
		}
	}
	for _, childPID := range pendingChildren {
		_ = terminatePID(childPID)
	}
	if len(failedPIDs) > 0 && skydiveTerminateWaitTimeout > 0 {
		deadline := time.Now().Add(skydiveTerminateWaitTimeout)
		for len(failedPIDs) > 0 {
			liveNow := make(map[uint32]bool)
			for _, p := range snapshotSkydivePIDsFn() {
				liveNow[p] = true
			}
			for pid := range failedPIDs {
				if !liveNow[pid] || !isManagedSkydiveRecordMatch(targetRecs[pid], pid, wantProxyAddr) {
					delete(failedPIDs, pid)
					killed++
				}
			}
			if len(failedPIDs) == 0 || !time.Now().Before(deadline) {
				break
			}
			sleepDur := skydivePollInterval
			if sleepDur <= 0 || sleepDur > 100*time.Millisecond {
				sleepDur = 50 * time.Millisecond
			}
			time.Sleep(sleepDur)
		}
	}
	var firstErr error
	for _, pid := range targetPIDs {
		if err, stillFailed := failedPIDs[pid]; stillFailed {
			firstErr = err
			break
		}
	}
	return killed, firstErr
}

func terminateManagedSkydiveChildrenDefault(parentPIDs []uint32) []int {
	if testing.Testing() || len(parentPIDs) == 0 {
		return nil
	}
	targetMains := make(map[int]bool, len(parentPIDs))
	for _, pid := range parentPIDs {
		targetMains[int(pid)] = true
	}
	parentByPID, nameByPID := snapshotAllParentPIDs()
	var childPIDs []int
	for pid, name := range nameByPID {
		if targetMains[pid] || !isManagedDesktopChildExeName(name) {
			continue
		}
		if isOwnedByManagedDesktop(pid, targetMains, parentByPID) {
			childPIDs = append(childPIDs, pid)
		}
	}
	return childPIDs
}

func isPreExistingSkydiveProc(list []skydivePreExistingProc, pid uint32, ct int64) bool {
	for _, p := range list {
		if p.PID != pid {
			continue
		}
		if p.CreationTime == 0 || ct == 0 || p.CreationTime == ct {
			return true
		}
	}
	return false
}

func snapshotUnmanagedSkydivePreExistingLocked(daemonDir, wantProxyAddr string) []skydivePreExistingProc {
	live := snapshotSkydivePIDsFn()
	if len(live) == 0 {
		return nil
	}
	records := loadManagedSkydiveRecordsLocked(daemonDir)
	var pre []skydivePreExistingProc
	for _, pid := range live {
		if rec, ok := records[pid]; ok && isManagedSkydiveRecordMatch(rec, pid, wantProxyAddr) {
			continue
		}
		ct, _ := querySkydiveCreateTimeFn(pid)
		pre = append(pre, skydivePreExistingProc{PID: pid, CreationTime: ct})
	}
	return pre
}

func adoptManagedSkydiveUnderLeaseLocked(daemonDir, wantProxyAddr string, backup SkydiveEnvBackup) (adopted []uint32, unmanaged []uint32) {
	live := snapshotSkydivePIDsFn()
	records := loadManagedSkydiveRecordsLocked(daemonDir)
	pruned := pruneManagedSkydiveRecords(records, live)
	recordsDirty := len(pruned) != len(records)

	now := skydiveNowFn().UTC()
	for _, pid := range live {
		if rec, ok := pruned[pid]; ok && isManagedSkydiveRecordMatch(rec, pid, wantProxyAddr) {
			continue
		}
		ct, ok := querySkydiveCreateTimeFn(pid)
		if isPreExistingSkydiveProc(backup.PreExisting, pid, ct) {
			unmanaged = append(unmanaged, pid)
			continue
		}
		// Only auto-adopt Skydive.exe processes whose kernel creation timestamp proves
		// they started AFTER our Relay HKCU\Environment lease was applied.
		if backup.ActivatedAtNano > 0 && ok && ct >= backup.ActivatedAtNano {
			pruned[pid] = managedSkydiveRecord{
				PID:          pid,
				CreationTime: ct,
				ProxyAddr:    wantProxyAddr,
				RecordedAt:   now,
			}
			adopted = append(adopted, pid)
			recordsDirty = true
		} else {
			unmanaged = append(unmanaged, pid)
		}
	}

	if recordsDirty {
		saveManagedSkydiveRecordsLocked(daemonDir, pruned)
	}
	return adopted, unmanaged
}

// EnsureDesktopSkydiveEnvLease activates or idempotently maintains a daemon-owned
// Desktop-session HKCU\Environment lease so any uiAccess=true Skydive.exe spawned
// during a managed ChatGPT/Codex Desktop session inherits Relay's proxy/CA settings.
//
// In steady state (when HKCU\Environment already matches desired values), zero
// registry writes and zero WM_SETTINGCHANGE broadcasts occur. If a third-party proxy
// manager (such as Clash Verge) overwrites HKCU\Environment mid-session, this call
// heals the drift without clobbering the original user baseline stored on disk.
func EnsureDesktopSkydiveEnvLease(opts SkydiveEnvLeaseOptions) (SkydiveEnvLeaseState, error) {
	daemonDir := strings.TrimSpace(opts.DaemonDir)
	proxyAddr := normalizeLoopbackProxyAddr(opts.ProxyAddr)
	if daemonDir == "" || proxyAddr == "" {
		return SkydiveEnvLeaseState{}, nil
	}
	proxyURL := "http://" + proxyAddr

	unlock := lockSkydiveEnvCrossProcess()
	defer unlock()

	backupPath := skydiveEnvBackupPath(daemonDir)
	store := skydiveEnvStoreImpl

	var backup SkydiveEnvBackup
	loadedExisting := false
	if raw, err := os.ReadFile(backupPath); err == nil {
		var existing SkydiveEnvBackup
		if json.Unmarshal(raw, &existing) == nil && len(existing.Keys) > 0 {
			backup = existing
			loadedExisting = true
		}
	}

	backupDirty := false
	if !loadedExisting {
		durableBase, _ := loadDurableSkydiveBaseline(daemonDir)
		selfPID := os.Getpid()
		selfCT, _ := querySkydiveCreateTimeFn(uint32(selfPID))
		backup = SkydiveEnvBackup{
			Version:           1,
			Mode:              skydiveEnvModeDesktopLease,
			Forced:            opts.Forced,
			OwnerPID:          selfPID,
			OwnerCreationTime: selfCT,
			ProxyAddr:         proxyAddr,
			LocalHTTPSAddr:    strings.TrimSpace(opts.LocalHTTPSAddr),
			PreExisting:       snapshotUnmanagedSkydivePreExistingLocked(daemonDir, proxyAddr),
			CreatedAt:         skydiveNowFn().UTC(),
			Keys:              make(map[string]SkydiveEnvBackupEntry, len(skydiveManagedEnvKeys)),
		}
		sawRelayResidue := false
		for _, k := range skydiveManagedEnvKeys {
			entry, err := store.Get(k)
			if err != nil {
				return SkydiveEnvLeaseState{}, fmt.Errorf("launcher: read HKCU\\Environment %s: %w", k, err)
			}
			sanitized := sanitizeBaselineSkydiveEntry(k, entry, proxyAddr, opts.LocalHTTPSAddr, opts.CABundlePath)
			if entry.Exists && (!sanitized.Exists || isRelayOwnedSkydiveEnvEntry(k, entry.Value, proxyAddr, opts.LocalHTTPSAddr, opts.CABundlePath)) {
				sawRelayResidue = true
				sanitized = SkydiveEnvBackupEntry{Exists: false}
				if baseEntry, ok := durableBase[k]; ok {
					safeBase := sanitizeBaselineSkydiveEntry(k, baseEntry, proxyAddr, opts.LocalHTTPSAddr, opts.CABundlePath)
					if safeBase.Exists && !isRelayOwnedSkydiveEnvEntry(k, safeBase.Value, proxyAddr, opts.LocalHTTPSAddr, opts.CABundlePath) {
						sanitized = safeBase
					}
				}
			}
			backup.Keys[k] = sanitized
		}
		if sawRelayResidue {
			if curNoProxy, ok := backup.Keys["NO_PROXY"]; ok && curNoProxy.Exists &&
				strings.EqualFold(strings.TrimSpace(curNoProxy.Value), "localhost,127.0.0.1,::1") {
				if baseNP, hasBase := durableBase["NO_PROXY"]; hasBase {
					backup.Keys["NO_PROXY"] = baseNP
				}
			}
		}
		if err := writeSkydiveEnvBackupAtomic(backupPath, backup); err != nil {
			return SkydiveEnvLeaseState{}, fmt.Errorf("launcher: write skydive env lease backup: %w", err)
		}
		if !sawRelayResidue {
			saveDurableSkydiveBaseline(daemonDir, backup.Keys)
		}
	} else {
		// Upgrade older backups seamlessly while NEVER overwriting original baseline keys.
		for _, k := range skydiveManagedEnvKeys {
			if _, exists := backup.Keys[k]; !exists {
				entry, err := store.Get(k)
				if err == nil {
					backup.Keys[k] = sanitizeBaselineSkydiveEntry(k, entry, proxyAddr, opts.LocalHTTPSAddr, opts.CABundlePath)
					backupDirty = true
				}
			}
		}
		if backup.Mode != skydiveEnvModeDesktopLease {
			backup.Mode = skydiveEnvModeDesktopLease
			backupDirty = true
		}
		if opts.Forced && !backup.Forced {
			backup.Forced = true
			backupDirty = true
		}
		selfPID := os.Getpid()
		selfCT, _ := querySkydiveCreateTimeFn(uint32(selfPID))
		if backup.OwnerPID != selfPID || (selfCT != 0 && backup.OwnerCreationTime != selfCT) {
			backup.OwnerPID = selfPID
			backup.OwnerCreationTime = selfCT
			backupDirty = true
		}
		if normalizeLoopbackProxyAddr(backup.ProxyAddr) != proxyAddr {
			backup.ProxyAddr = proxyAddr
			backupDirty = true
		}
		if strings.TrimSpace(backup.LocalHTTPSAddr) != strings.TrimSpace(opts.LocalHTTPSAddr) {
			backup.LocalHTTPSAddr = strings.TrimSpace(opts.LocalHTTPSAddr)
			backupDirty = true
		}
		if backup.ActivatedAtNano == 0 && len(backup.PreExisting) == 0 {
			backup.PreExisting = snapshotUnmanagedSkydivePreExistingLocked(daemonDir, proxyAddr)
			backupDirty = true
		}
	}

	overrides := buildSkydiveOverrides(proxyURL, opts.LocalHTTPSAddr, opts.CABundlePath, backup.Keys["NO_PROXY"].Value)
	mutated := false
	for _, k := range skydiveManagedEnvKeys {
		want, ok := overrides[k]
		if !ok || strings.TrimSpace(want) == "" {
			continue
		}
		cur, gerr := store.Get(k)
		if gerr == nil && cur.Exists && cur.Type == registry.SZ && cur.Value == want {
			continue
		}
		if err := store.Set(k, SkydiveEnvBackupEntry{Exists: true, Type: registry.SZ, Value: want}); err != nil {
			if !loadedExisting {
				if restoreErr := restoreSkydiveEnvFromBackup(store, backup); restoreErr == nil {
					_ = os.Remove(backupPath)
				}
			}
			return SkydiveEnvLeaseState{}, fmt.Errorf("launcher: write HKCU\\Environment %s: %w", k, err)
		}
		mutated = true
	}

	if backup.ActivatedAtNano == 0 {
		// Subtract 100ms to absorb Windows coarse 15.6ms kernel process creation tick
		// quantization; pre-existing unmanaged processes are strictly excluded by PreExisting.
		backup.ActivatedAtNano = skydiveNowFn().UTC().Add(-100 * time.Millisecond).UnixNano()
		backupDirty = true
	}
	if backupDirty {
		_ = writeSkydiveEnvBackupAtomic(backupPath, backup)
	}
	if mutated {
		store.BroadcastChange()
	}

	adopted, unmanaged := adoptManagedSkydiveUnderLeaseLocked(daemonDir, proxyAddr, backup)
	priorProxy := ExtractPriorProxyFromBackup(backup)
	priorNoProxy := backup.Keys["NO_PROXY"].Value
	if priorProxy == "" && readWinINETFallbackProxyFn != nil {
		if winProxy, winNoProxy := readWinINETFallbackProxyFn(); winProxy != "" {
			priorProxy = winProxy
			if strings.TrimSpace(priorNoProxy) == "" {
				priorNoProxy = winNoProxy
			} else if strings.TrimSpace(winNoProxy) != "" {
				priorNoProxy = priorNoProxy + "," + winNoProxy
			}
		}
	}
	return SkydiveEnvLeaseState{
		Active:        true,
		Changed:       mutated,
		Forced:        backup.Forced,
		PriorProxyURL: priorProxy,
		PriorNoProxy:  priorNoProxy,
		AdoptedPIDs:   adopted,
		UnmanagedPIDs: unmanaged,
	}, nil
}

// ReleaseDesktopSkydiveEnvLease restores HKCU\Environment from backup and deletes
// the persisted lease snapshot once all managed Desktop and Skydive sessions exit.
func ReleaseDesktopSkydiveEnvLease(daemonDir string) (bool, error) {
	return ReconcileSkydiveEnvBackup(daemonDir)
}

func hasActiveDesktopSkydiveLease(daemonDir, wantProxyAddr string) bool {
	backupPath := skydiveEnvBackupPath(daemonDir)
	if backupPath == "" {
		return false
	}
	wantNorm := normalizeLoopbackProxyAddr(wantProxyAddr)
	if wantNorm == "" {
		return false
	}
	unlock := lockSkydiveEnvCrossProcess()
	defer unlock()

	raw, err := os.ReadFile(backupPath)
	if err != nil {
		return false
	}
	var backup SkydiveEnvBackup
	if json.Unmarshal(raw, &backup) != nil {
		return false
	}
	if backup.Mode != skydiveEnvModeDesktopLease {
		return false
	}
	if normalizeLoopbackProxyAddr(backup.ProxyAddr) != wantNorm {
		return false
	}
	if !isSkydiveLeaseOwnerAlive(backup) {
		return false
	}
	return true
}

func refreshActiveDesktopSkydiveLeaseEnv(daemonDir, proxyURL, localHTTPSAddr, caBundlePath string) error {
	backupPath := skydiveEnvBackupPath(daemonDir)
	if backupPath == "" {
		return nil
	}
	unlock := lockSkydiveEnvCrossProcess()
	defer unlock()

	raw, err := os.ReadFile(backupPath)
	if err != nil {
		return err
	}
	var backup SkydiveEnvBackup
	if err := json.Unmarshal(raw, &backup); err != nil {
		return err
	}
	// Never re-apply Relay env vars after the lease owner daemon has already exited.
	if backup.Mode != skydiveEnvModeDesktopLease || !isSkydiveLeaseOwnerAlive(backup) {
		return errors.New("launcher: desktop skydive env lease owner is no longer alive")
	}
	store := skydiveEnvStoreImpl
	overrides := buildSkydiveOverrides(proxyURL, localHTTPSAddr, caBundlePath, backup.Keys["NO_PROXY"].Value)
	mutated := false
	for _, k := range skydiveManagedEnvKeys {
		want, ok := overrides[k]
		if !ok || strings.TrimSpace(want) == "" {
			continue
		}
		cur, gerr := store.Get(k)
		if gerr == nil && cur.Exists && cur.Type == registry.SZ && cur.Value == want {
			continue
		}
		if err := store.Set(k, SkydiveEnvBackupEntry{Exists: true, Type: registry.SZ, Value: want}); err != nil {
			return fmt.Errorf("launcher: refresh HKCU\\Environment %s: %w", k, err)
		}
		mutated = true
	}
	if mutated {
		store.BroadcastChange()
	}
	return nil
}

// beginSkydiveEnvHandoff snapshots HKCU\Environment to disk (reusing any stale
// crash-recovery backup so the true user baseline is never overwritten), writes
// scoped relay proxy & CA overrides for uiAccess Skydive.exe startup, and returns
// an idempotent restore closure that reverts HKCU\Environment immediately.
func beginSkydiveEnvHandoff(daemonDir, proxyURL, caBundlePath string) (func() error, error) {
	return beginSkydiveEnvHandoffWithHTTPS(daemonDir, proxyURL, "", caBundlePath)
}

func beginSkydiveEnvHandoffWithHTTPS(daemonDir, proxyURL, localHTTPSAddr, caBundlePath string) (func() error, error) {
	unlock := lockSkydiveEnvCrossProcess()
	defer unlock()

	backupPath := skydiveEnvBackupPath(daemonDir)
	store := skydiveEnvStoreImpl

	var backup SkydiveEnvBackup
	loadedExisting := false
	if backupPath != "" {
		if raw, err := os.ReadFile(backupPath); err == nil {
			var existing SkydiveEnvBackup
			if json.Unmarshal(raw, &existing) == nil && len(existing.Keys) > 0 {
				backup = existing
				loadedExisting = true
			}
		}
	}
	proxyAddr := extractNormalizedURLHostPort(proxyURL)
	preserveLiveDaemonLease := false
	if !loadedExisting {
		durableBase, _ := loadDurableSkydiveBaseline(daemonDir)
		selfPID := os.Getpid()
		selfCT, _ := querySkydiveCreateTimeFn(uint32(selfPID))
		backup = SkydiveEnvBackup{
			Version:           1,
			Mode:              skydiveEnvModeHandoff,
			OwnerPID:          selfPID,
			OwnerCreationTime: selfCT,
			ProxyAddr:         proxyAddr,
			LocalHTTPSAddr:    strings.TrimSpace(localHTTPSAddr),
			CreatedAt:         skydiveNowFn().UTC(),
			Keys:              make(map[string]SkydiveEnvBackupEntry, len(skydiveManagedEnvKeys)),
		}
		sawRelayResidue := false
		for _, k := range skydiveManagedEnvKeys {
			entry, err := store.Get(k)
			if err != nil {
				return nil, fmt.Errorf("launcher: read HKCU\\Environment %s: %w", k, err)
			}
			sanitized := sanitizeBaselineSkydiveEntry(k, entry, proxyAddr, localHTTPSAddr, caBundlePath)
			if entry.Exists && (!sanitized.Exists || isRelayOwnedSkydiveEnvEntry(k, entry.Value, proxyAddr, localHTTPSAddr, caBundlePath)) {
				sawRelayResidue = true
				sanitized = SkydiveEnvBackupEntry{Exists: false}
				if baseEntry, ok := durableBase[k]; ok {
					safeBase := sanitizeBaselineSkydiveEntry(k, baseEntry, proxyAddr, localHTTPSAddr, caBundlePath)
					if safeBase.Exists && !isRelayOwnedSkydiveEnvEntry(k, safeBase.Value, proxyAddr, localHTTPSAddr, caBundlePath) {
						sanitized = safeBase
					}
				}
			}
			backup.Keys[k] = sanitized
		}
		if sawRelayResidue {
			if curNoProxy, ok := backup.Keys["NO_PROXY"]; ok && curNoProxy.Exists &&
				strings.EqualFold(strings.TrimSpace(curNoProxy.Value), "localhost,127.0.0.1,::1") {
				if baseNP, hasBase := durableBase["NO_PROXY"]; hasBase {
					backup.Keys["NO_PROXY"] = baseNP
				}
			}
		}
		if backupPath != "" {
			if err := writeSkydiveEnvBackupAtomic(backupPath, backup); err != nil {
				return nil, fmt.Errorf("launcher: write skydive env backup: %w", err)
			}
			if !sawRelayResidue {
				saveDurableSkydiveBaseline(daemonDir, backup.Keys)
			}
		}
	} else {
		if backup.Mode == skydiveEnvModeDesktopLease && backup.OwnerPID != os.Getpid() && isSkydiveLeaseOwnerAlive(backup) {
			// Another live daemon holds a desktop_lease; do not delete its lease on handoff exit.
			preserveLiveDaemonLease = true
		}
		for _, k := range skydiveManagedEnvKeys {
			if _, exists := backup.Keys[k]; !exists {
				if entry, err := store.Get(k); err == nil {
					backup.Keys[k] = sanitizeBaselineSkydiveEntry(k, entry, proxyAddr, localHTTPSAddr, caBundlePath)
				}
			}
		}
	}

	overrides := buildSkydiveOverrides(proxyURL, localHTTPSAddr, caBundlePath, backup.Keys["NO_PROXY"].Value)

	for _, k := range skydiveManagedEnvKeys {
		v, ok := overrides[k]
		if !ok || strings.TrimSpace(v) == "" {
			continue
		}
		if err := store.Set(k, SkydiveEnvBackupEntry{Exists: true, Type: registry.SZ, Value: v}); err != nil {
			if !preserveLiveDaemonLease {
				if restoreErr := restoreSkydiveEnvFromBackupSafe(store, backup, daemonDir, proxyAddr, localHTTPSAddr, caBundlePath); restoreErr == nil && backupPath != "" {
					_ = os.Remove(backupPath)
				}
			}
			return nil, fmt.Errorf("launcher: write temporary HKCU\\Environment %s: %w", k, err)
		}
	}
	store.BroadcastChange()
	skydiveHandoffActive = true

	var restoreOnce sync.Once
	restore := func() error {
		var rerr error
		restoreOnce.Do(func() {
			unlockRestore := lockSkydiveEnvCrossProcess()
			defer unlockRestore()
			skydiveHandoffActive = false
			if preserveLiveDaemonLease {
				// Re-verify inside the cross-process lock that the daemon's desktop_lease is
				// STILL live on disk. If the daemon safely exited during this handoff window,
				// restore HKCU\Environment immediately instead of leaving dead Relay keys behind.
				stillLive := false
				if backupPath != "" {
					if rawCur, err := os.ReadFile(backupPath); err == nil {
						var curBackup SkydiveEnvBackup
						if json.Unmarshal(rawCur, &curBackup) == nil &&
							curBackup.Mode == skydiveEnvModeDesktopLease &&
							isSkydiveLeaseOwnerAlive(curBackup) {
							stillLive = true
						}
					}
				}
				if stillLive {
					return
				}
			}
			rerr = restoreSkydiveEnvFromBackupSafe(store, backup, daemonDir, proxyAddr, localHTTPSAddr, caBundlePath)
			if rerr == nil && backupPath != "" {
				_ = os.Remove(backupPath)
			}
		})
		return rerr
	}
	return restore, nil
}

// DiscoverWindowsSkydiveAlias returns the path to openai-skydive-taskbar.exe or
// the bundled Skydive.exe inside an installed OpenAI.Codex MSIX package.
func DiscoverWindowsSkydiveAlias() string {
	return discoverWindowsSkydiveFn()
}

func discoverWindowsSkydiveDefault() string {
	if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localApp != "" {
		alias := filepath.Join(localApp, "Microsoft", "WindowsApps", skydiveExecutionAliasExe)
		if info, err := os.Stat(alias); err == nil && !info.IsDir() {
			return alias
		}
	}
	for _, root := range discoverWindowsCodexPackageRootsDefault() {
		cand := filepath.Join(root, "app", "resources", "skydive", "Skydive.exe")
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	return ""
}

func snapshotSkydivePIDsDefault() []uint32 {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil
	}
	var pids []uint32
	for {
		name := strings.ToLower(strings.TrimSpace(windows.UTF16ToString(pe.ExeFile[:])))
		if name == "skydive.exe" {
			pids = append(pids, pe.ProcessID)
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return pids
}

func terminateSkydivePIDDefault(pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.TerminateProcess(h, 0)
}

func triggerSkydiveOpenDefault(opts ManagedSubAppOptions) error {
	explicit := strings.TrimSpace(opts.Config.EffectiveDesktopPath())
	desktopBin := explicit
	if desktopBin == "" {
		desktopBin = strings.TrimSpace(discoverWindowsDesktopAliasFn())
	}
	if desktopBin != "" {
		args := []string{}
		if userDataDir := resolveWindowsCodexUserDataDirFn(desktopBin); userDataDir != "" {
			args = append(args, "--user-data-dir="+userDataDir)
		}
		transparent := strings.EqualFold(strings.TrimSpace(opts.Config.Mode), "transparent")
		if opts.Config.Mode != "native" && !transparent && opts.Binding != nil {
			bCopy := *opts.Binding
			bCopy.FillDefaults()
			if bCopy.DaemonProxyAddr != "" {
				args = append(args,
					"--proxy-server=http://"+bCopy.DaemonProxyAddr,
					"--proxy-bypass-list=localhost;127.0.0.1;::1",
				)
			}
		}
		args = append(args, "--open-skydive")
		cmd := exec.Command(desktopBin, args...)
		if opts.Config.Mode == "native" {
			cmd.Env = nativeEnvironment(os.Environ())
		} else if opts.Binding != nil {
			bCopy := *opts.Binding
			bCopy.FillDefaults()
			cmd.Env = buildDesktopEnv(os.Environ(), DesktopLaunchOptions{
				Target:               TargetDesktop,
				ExplicitAppPath:      explicit,
				ProxyURL:             "http://" + bCopy.DaemonProxyAddr,
				TransparentMode:      transparent,
				Bundles:              opts.Bundles,
				Paths:                opts.Paths,
				Binding:              &bCopy,
				UnlockWindowsSkydive: true,
				CodexHome:            opts.CodexHome,
			})
		}
		hideLauncherChildWindow(cmd)
		if err := cmd.Start(); err != nil {
			return err
		}
		if cmd.Process != nil {
			_ = cmd.Process.Release()
		}
		return nil
	}
	return openSkydiveURIFn(skydiveLaunchURI)
}

func openSkydiveURIDefault(uri string) error {
	if testing.Testing() || os.Getenv("CHATGPT_RELAY_NO_BROWSER") == "1" || os.Getenv("CHATGPT_RELAY_NO_UI") == "1" || os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return nil
	}
	verb, err := syscall.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	target, err := syscall.UTF16PtrFromString(uri)
	if err != nil {
		return err
	}
	r1, _, callErr := procSkydiveShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(target)),
		0,
		0,
		1, // SW_SHOWNORMAL
	)
	if r1 <= 32 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return fmt.Errorf("ShellExecuteW(%s) failed: %w", uri, callErr)
		}
		return fmt.Errorf("ShellExecuteW(%s) failed with code %d", uri, r1)
	}
	return nil
}

func pruneManagedSkydiveRecords(records map[uint32]managedSkydiveRecord, live []uint32) map[uint32]managedSkydiveRecord {
	liveSet := make(map[uint32]struct{}, len(live))
	for _, p := range live {
		liveSet[p] = struct{}{}
	}
	pruned := make(map[uint32]managedSkydiveRecord, len(records))
	for p, rec := range records {
		if _, ok := liveSet[p]; !ok {
			continue
		}
		if rec.CreationTime != 0 {
			if ct, ok := querySkydiveCreateTimeFn(p); !ok || ct != rec.CreationTime {
				continue
			}
		}
		pruned[p] = rec
	}
	return pruned
}

func hasManagedRunningDesktop() bool {
	for _, inst := range InspectRunningDesktopInstances() {
		if inst.Managed {
			return true
		}
	}
	return false
}

func isTransparentRelayDesktopHost(opts ManagedSubAppOptions) bool {
	if !HasRunningDesktopInstance() {
		return false
	}
	if strings.TrimSpace(opts.Paths.Home) != "" {
		return HasActiveTransparentDesktopLease(opts.Paths.CodexAuthBackupDir())
	}
	return strings.EqualFold(strings.TrimSpace(opts.Config.Mode), "transparent")
}

func hasRelayDesktopHost(opts ManagedSubAppOptions) bool {
	return hasManagedRunningDesktop() || isTransparentRelayDesktopHost(opts)
}

// LaunchWindowsSkydive launches Windows native Skydive.exe through the active
// local ChatGPT Relay proxy using brief (~1-5s), crash-recoverable scoped
// HKCU\Environment handoff windows so uiAccess=true Skydive.exe (and its child
// codex.exe) route through Relay instead of Clash/direct internet (preventing
// the 401 "Sign in to ChatGPT to continue" voice error).
func LaunchWindowsSkydive(ctx context.Context, opts ManagedSubAppOptions) error {
	skydiveLaunchMu.Lock()
	defer skydiveLaunchMu.Unlock()

	if opts.Binding == nil {
		return errors.New("请先完成设备接入")
	}
	if discoverWindowsSkydiveFn() == "" {
		return errors.New("未检测到 Windows Skydive 组件（请先安装或升级至支持 Skydive 的官方 ChatGPT / Codex 桌面端）。")
	}

	bCopy := *opts.Binding
	bCopy.FillDefaults()
	wantProxyAddr := normalizeLoopbackProxyAddr(bCopy.DaemonProxyAddr)

	if opts.Config.Mode == "native" {
		return triggerSkydiveOpenFn(opts)
	}

	daemonDir := ""
	if strings.TrimSpace(opts.Paths.Home) != "" {
		daemonDir = opts.Paths.DaemonDir()
	}

	// Only conflict on genuinely unmanaged Desktop instances; spare Relay-launched
	// transparent-mode Desktop instances that carry an active transparent lease.
	if !isTransparentRelayDesktopHost(opts) {
		if err := CheckAndResolveDesktopConflict(opts.RestartUnmanaged); err != nil {
			return err
		}
	}

	// Inspect running Skydive.exe instances using persisted PID + creation time + proxyAddr:
	// - If already spawned through our scoped handoff for this proxy address, reveal it immediately.
	// - If spawned outside Relay (e.g. direct hotkey/button with Clash env) or bound to an older
	//   proxy port, recycle it cleanly so it re-inherits the current relay proxy environment.
	existingSkydive := snapshotSkydivePIDsFn()
	managedRecords := pruneManagedSkydiveRecords(loadManagedSkydiveRecords(daemonDir), existingSkydive)
	saveManagedSkydiveRecords(daemonDir, managedRecords)

	if len(existingSkydive) > 0 {
		allManaged := true
		for _, pid := range existingSkydive {
			rec, ok := managedRecords[pid]
			if !ok || !isManagedSkydiveRecordMatch(rec, pid, wantProxyAddr) {
				allManaged = false
				break
			}
		}
		if allManaged {
			if !hasRelayDesktopHost(opts) {
				desktopOpts := opts
				desktopOpts.Target = "desktop"
				t := true
				desktopOpts.Config.WindowsSkydiveUnlock = &t
				launchDesktop := launchDesktopForSkydiveFn
				if launchDesktop == nil {
					launchDesktop = LaunchManagedSubApp
				}
				if err := launchDesktop(ctx, desktopOpts); err != nil {
					return err
				}
			}
			return triggerSkydiveOpenFn(opts)
		}
		for _, pid := range existingSkydive {
			_ = terminateSkydivePIDFn(pid)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if len(snapshotSkydivePIDsFn()) == 0 {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(skydivePollInterval):
			}
		}
		remaining := snapshotSkydivePIDsFn()
		if len(remaining) > 0 {
			// Medium-integrity processes cannot directly TerminateProcess a uiAccess=true
			// Skydive.exe, whereas closing its parent ChatGPT.exe tears down its desktop pipe
			// and cleanly exits Skydive.exe.
			if opts.RestartUnmanaged {
				_, _ = TerminateManagedDesktopInstancesForProxy(bCopy.DaemonProxyAddr)
				_, _ = TerminateManagedDesktopInstances()
				if isTransparentRelayDesktopHost(opts) {
					_, _ = TerminateTransparentDesktopInstances()
				}
				_, _ = TerminateUnmanagedDesktopInstances()
				waitEnd := time.Now().Add(4 * time.Second)
				for time.Now().Before(waitEnd) {
					if len(snapshotSkydivePIDsFn()) == 0 {
						break
					}
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-time.After(skydivePollInterval):
					}
				}
				for _, pid := range snapshotSkydivePIDsFn() {
					_ = terminateSkydivePIDFn(pid)
				}
				if still := snapshotSkydivePIDsFn(); len(still) > 0 {
					pidStrs := make([]string, 0, len(still))
					for _, pid := range still {
						pidStrs = append(pidStrs, strconv.FormatUint(uint64(pid), 10))
					}
					return fmt.Errorf("未通过中继启动的 Skydive 进程（PID: %s）仍未退出，请先点击 Skydive 界面关闭/停止按钮或在任务管理器结束 Skydive.exe 后重试。", strings.Join(pidStrs, ", "))
				}
				managedRecords = map[uint32]managedSkydiveRecord{}
				saveManagedSkydiveRecords(daemonDir, managedRecords)
			} else {
				var conflicts []DesktopInstanceInfo
				pidStrs := make([]string, 0, len(remaining))
				for _, pid := range remaining {
					conflicts = append(conflicts, DesktopInstanceInfo{
						PID:         int(pid),
						ProcessName: "Skydive.exe",
					})
					pidStrs = append(pidStrs, strconv.FormatUint(uint64(pid), 10))
				}
				return &DesktopConflictError{
					Instances: conflicts,
					Message:   fmt.Sprintf("检测到已有未通过中继启动或代理端口已变更的 Skydive 进程（PID: %s），可能绕过本地代理导致语音提示登录；点击确认将重启桌面端并通过中继重新启动 Skydive。", strings.Join(pidStrs, ", ")),
				}
			}
		}
	}

	// Ensure a Relay-managed ChatGPT/Codex Desktop host is running before invoking --open-skydive.
	coldStart := false
	if !hasRelayDesktopHost(opts) {
		coldStart = true
		desktopOpts := opts
		desktopOpts.Target = "desktop"
		t := true
		desktopOpts.Config.WindowsSkydiveUnlock = &t
		launchDesktop := launchDesktopForSkydiveFn
		if launchDesktop == nil {
			launchDesktop = LaunchManagedSubApp
		}
		if err := launchDesktop(ctx, desktopOpts); err != nil {
			return err
		}
		bootDeadline := time.Now().Add(skydiveDesktopBootWait)
		for time.Now().Before(bootDeadline) {
			if hasRelayDesktopHost(opts) {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(skydivePollInterval):
			}
		}
		if skydiveDesktopSettle > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(skydiveDesktopSettle):
			}
		}
	}

	proxyURL := "http://" + bCopy.DaemonProxyAddr
	caBundle := strings.TrimSpace(opts.Bundles.MergedBundlePath)
	if caBundle == "" {
		caBundle = strings.TrimSpace(opts.Bundles.ExtraCAPath)
	}

	maxAttempts := skydiveWarmStartAttempts
	if coldStart {
		maxAttempts = skydiveColdStartAttempts
	}
	if maxAttempts < 1 {
		maxAttempts = 1
	}

	var settledPIDs []uint32
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if attempt > 0 && skydiveRetryGap > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(skydiveRetryGap):
			}
		}

		beforeSet := make(map[uint32]struct{})
		for _, p := range snapshotSkydivePIDsFn() {
			beforeSet[p] = struct{}{}
		}

		var restore func() error
		if hasActiveDesktopSkydiveLease(daemonDir, wantProxyAddr) {
			if err := refreshActiveDesktopSkydiveLeaseEnv(daemonDir, proxyURL, bCopy.LocalHTTPSAddr, caBundle); err != nil {
				return err
			}
			restore = func() error { return nil }
		} else {
			var err error
			restore, err = beginSkydiveEnvHandoffWithHTTPS(daemonDir, proxyURL, bCopy.LocalHTTPSAddr, caBundle)
			if err != nil {
				return err
			}
		}
		attemptErr := func() error {
			defer func() { _ = restore() }()
			if err := triggerSkydiveOpenFn(opts); err != nil {
				return fmt.Errorf("无法唤起 Windows Skydive：%w", err)
			}
			var firstPID uint32
			spawnDeadline := time.Now().Add(skydiveAttemptTimeout)
			for time.Now().Before(spawnDeadline) {
				for _, p := range snapshotSkydivePIDsFn() {
					if _, existed := beforeSet[p]; !existed {
						firstPID = p
						break
					}
				}
				if firstPID != 0 {
					break
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(skydivePollInterval):
				}
			}
			if firstPID == 0 {
				return nil
			}
			if skydivePostSpawnSettle > 0 {
				select {
				case <-ctx.Done():
				case <-time.After(skydivePostSpawnSettle):
				}
			}
			collectNew := func() []uint32 {
				var out []uint32
				for _, p := range snapshotSkydivePIDsFn() {
					if _, existed := beforeSet[p]; !existed {
						out = append(out, p)
					}
				}
				return out
			}
			settledPIDs = collectNew()
			// Skydive.exe can briefly relaunch/replace its initial PID during startup pipe setup.
			// If a replacement PID appeared during settle, give it a brief extra settle window
			// while Relay HKCU\Environment is still active, then capture the final live PIDs.
			if len(settledPIDs) > 0 && (len(settledPIDs) > 1 || settledPIDs[0] != firstPID) && skydivePostSpawnSettle > 0 {
				extra := 500 * time.Millisecond
				if skydivePostSpawnSettle < extra {
					extra = skydivePostSpawnSettle
				}
				select {
				case <-ctx.Done():
				case <-time.After(extra):
				}
				if refreshed := collectNew(); len(refreshed) > 0 {
					settledPIDs = refreshed
				}
			}
			return nil
		}()
		if attemptErr != nil {
			return attemptErr
		}
		if len(settledPIDs) > 0 {
			break
		}
	}

	if len(settledPIDs) == 0 {
		return errors.New("已唤起桌面端但未检测到 Windows Skydive 进程启动，请确认桌面端已完成加载并在设置中启用 Skydive 后重试。")
	}

	now := time.Now().UTC()
	for _, pid := range settledPIDs {
		ct, _ := querySkydiveCreateTimeFn(pid)
		managedRecords[pid] = managedSkydiveRecord{
			PID:          pid,
			CreationTime: ct,
			ProxyAddr:    wantProxyAddr,
			RecordedAt:   now,
		}
	}
	saveManagedSkydiveRecords(daemonDir, managedRecords)
	return nil
}
