package launcher

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/dummyauth"
)

const (
	codexAuthBackupFilename  = "codex-auth-backup.json"
	defaultDesktopLeaseGrace = 20 * time.Second
)

var (
	authGuardMu      sync.Mutex
	authGuardNowFn   = func() time.Time { return time.Now().UTC() }
	authRestoreCount atomic.Uint64
)

// AuthRestoreCount returns a monotonically increasing count of completed
// ~/.codex/auth.json restorations in this process. Callers coordinating
// shutdown against asynchronous desktop process reapers can compare this
// counter across teardown to tell whether auth.json was restored during the
// stop window even when the reaper won the authGuardMu lock first.
func AuthRestoreCount() uint64 {
	return authRestoreCount.Load()
}

// AuthLease records an active managed consumer (CLI process or Desktop app)
// relying on the managed ~/.codex/auth.json so exiting one consumer never
// deletes auth.json while another managed consumer is still running.
type AuthLease struct {
	ID           string    `json:"id"`
	Owner        string    `json:"owner"`          // "cli" | "desktop"
	Mode         string    `json:"mode,omitempty"` // "proxy" | "transparent"
	PID          int       `json:"pid,omitempty"`
	ObservedPIDs []int     `json:"observed_pids,omitempty"`
	StartedAt    time.Time `json:"started_at"`
	SeenRunning  bool      `json:"seen_running,omitempty"`
}

type persistedAuthBackup struct {
	TargetPath             string                         `json:"target_path"`
	HadOriginal            bool                           `json:"had_original"`
	OriginalBase64         string                         `json:"original_base64,omitempty"`
	ManagedSHA256          string                         `json:"managed_sha256"`
	OrigCLIAuthStore       string                         `json:"orig_cli_auth_store,omitempty"`
	DesktopConfigOverrides []config.DesktopConfigOverride `json:"desktop_config_overrides,omitempty"`
	RelayAccountID         string                         `json:"relay_account_id,omitempty"`
	RelayUserID            string                         `json:"relay_user_id,omitempty"`
	ActiveLeases           []AuthLease                    `json:"active_leases,omitempty"`
	UpdatedAt              time.Time                      `json:"updated_at"`
}

// ManagedAuthSession tracks an atomically managed ~/.codex/auth.json write and
// enables Compare-And-Swap (CAS) restore of the user's original auth.json on exit
// without touching MCP servers, XAA config, MCP OAuth creds, or skills/.
type ManagedAuthSession struct {
	TargetPath             string
	BackupStatePath        string
	HadOriginal            bool
	originalBytes          []byte
	ManagedSHA256          string
	OrigCLIAuthStore       string
	DesktopConfigOverrides []config.DesktopConfigOverride
	RelayAccountID         string
	RelayUserID            string
	LeaseID                string
}

func mergeDesktopConfigOverrides(existing, added []config.DesktopConfigOverride) []config.DesktopConfigOverride {
	if len(existing) == 0 && len(added) == 0 {
		return nil
	}
	out := make([]config.DesktopConfigOverride, 0, len(existing)+len(added))
	seen := make(map[string]bool, len(existing)+len(added))
	keyOf := func(ov config.DesktopConfigOverride) string {
		return ov.Table + "\x00" + ov.Key + "\x00" + ov.Kind
	}
	for _, ov := range existing {
		if ov.Key == "" {
			continue
		}
		k := keyOf(ov)
		if !seen[k] {
			seen[k] = true
			out = append(out, ov)
		}
	}
	for _, ov := range added {
		if ov.Key == "" {
			continue
		}
		k := keyOf(ov)
		if !seen[k] {
			seen[k] = true
			out = append(out, ov)
		}
	}
	return out
}

func restoreDesktopConfigOverrides(codexHome, backupDir string, overrides []config.DesktopConfigOverride, origCLIAuthStore string) {
	codexHome = strings.TrimSpace(codexHome)
	if codexHome == "" {
		return
	}
	// If an unexpected OS crash/reboot zero-filled config.toml during the session,
	// preserve a forensic copy and recover from last-valid-config.toml automatically.
	if config.IsCodexConfigCorrupted(codexHome) && strings.TrimSpace(backupDir) != "" {
		_, _, _ = config.RecoverCorruptedCodexConfig(codexHome, backupDir)
	}
	hasTopLevelStoreOverride := false
	if len(overrides) > 0 {
		for _, ov := range overrides {
			if ov.Table == "" && ov.Key == "cli_auth_credentials_store" {
				hasTopLevelStoreOverride = true
				break
			}
		}
		_, _ = config.RestoreDesktopCodexSubscriptionConfig(codexHome, overrides)
	}
	if !hasTopLevelStoreOverride && strings.TrimSpace(origCLIAuthStore) != "" {
		_, _ = config.RestoreCLIAuthCredentialsStore(codexHome, origCLIAuthStore)
	}
}

func newLeaseID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

var scanDesktopLeaseInstancesFn = ScanDesktopInstances

func desktopMayBeRunning() (bool, error) {
	all, err := scanDesktopLeaseInstancesFn()
	if err != nil {
		return false, err
	}
	for _, inst := range all {
		if inst.Managed || inst.Uninspectable {
			return true, nil
		}
	}
	return false, nil
}

func pruneActiveLeasesWithGrace(leases []AuthLease, excludeID string, now time.Time, desktopGrace time.Duration) ([]AuthLease, bool) {
	kept, changed, _ := pruneWithScan(leases, excludeID, now, desktopGrace, func() ([]DesktopInstanceInfo, error) {
		return inspectRunningDesktopInstancesFn(), nil
	})
	return kept, changed
}

func pruneWithScan(leases []AuthLease, excludeID string, now time.Time, desktopGrace time.Duration, scan func() ([]DesktopInstanceInfo, error)) ([]AuthLease, bool, error) {
	var scanErr error
	out := make([]AuthLease, 0, len(leases))
	changed := false

	instancesChecked := false
	var runningInstances []DesktopInstanceInfo
	var runningPIDs map[int]bool
	var managedPIDs []int
	var allPIDs []int
	var anyInspectableUnmanaged bool
	var anyUninspectable bool
	ensureInstances := func() {
		if instancesChecked {
			return
		}
		instancesChecked = true
		runningInstances, scanErr = scan()
		runningPIDs = make(map[int]bool, len(runningInstances))
		for _, inst := range runningInstances {
			if inst.PID > 0 {
				runningPIDs[inst.PID] = true
				allPIDs = append(allPIDs, inst.PID)
				if inst.Managed {
					managedPIDs = append(managedPIDs, inst.PID)
				} else if inst.Uninspectable {
					anyUninspectable = true
				} else {
					anyInspectableUnmanaged = true
				}
			}
		}
	}

	for _, l := range leases {
		if l.ID == "" || l.ID == excludeID {
			changed = true
			continue
		}
		switch l.Owner {
		case "desktop":
			ensureInstances()
			if scanErr != nil {
				return leases, false, scanErr
			}
			anyDesktopRunning := len(runningInstances) > 0
			managedDesktopRunning := len(managedPIDs) > 0
			pidAlive := l.PID > 0 && (isProcessAliveFn(l.PID) || runningPIDs[l.PID])

			if strings.EqualFold(strings.TrimSpace(l.Mode), "transparent") {
				if l.PID > 0 {
					if pidAlive {
						if !l.SeenRunning {
							l.SeenRunning = true
							changed = true
						}
						out = append(out, l)
						continue
					}
					changed = true
					continue
				}
				if len(l.ObservedPIDs) > 0 {
					var aliveObserved []int
					for _, opid := range l.ObservedPIDs {
						if runningPIDs[opid] {
							aliveObserved = append(aliveObserved, opid)
						}
					}
					if len(aliveObserved) > 0 {
						if len(aliveObserved) != len(l.ObservedPIDs) || !l.SeenRunning {
							l.ObservedPIDs = aliveObserved
							l.SeenRunning = true
							changed = true
						}
						out = append(out, l)
						continue
					}
					// Previously observed transparent Desktop PID(s) have exited; expire immediately
					// even if a brand-new personal Desktop process has started with a different PID.
					changed = true
					continue
				}
				if anyDesktopRunning {
					l.SeenRunning = true
					if len(allPIDs) > 0 {
						l.ObservedPIDs = append([]int(nil), allPIDs...)
					}
					changed = true
					out = append(out, l)
					continue
				}
				if !l.SeenRunning && desktopGrace > 0 && !l.StartedAt.IsZero() && now.Sub(l.StartedAt) < desktopGrace {
					out = append(out, l)
					continue
				}
				changed = true
				continue
			}

			// Proxy-mode Desktop lease.
			if managedDesktopRunning || pidAlive {
				if !l.SeenRunning {
					l.SeenRunning = true
					changed = true
				}
				if len(managedPIDs) > 0 && len(l.ObservedPIDs) == 0 {
					l.ObservedPIDs = append([]int(nil), managedPIDs...)
					changed = true
				}
				out = append(out, l)
				continue
			}
			// If Desktop is running but command-line inspection was blocked by AV/360
			// (no provably unmanaged window detected), keep the active lease alive so
			// ~/.codex/auth.json is not deleted out from under the running Desktop app
			// (including right after an MSIX/wrapper handoff before SeenRunning flipped).
			if anyUninspectable && !anyInspectableUnmanaged {
				if !l.SeenRunning {
					l.SeenRunning = true
					changed = true
				}
				out = append(out, l)
				continue
			}
			// If a concrete non-wrapper PID exited, Desktop already ran and exited, or ONLY an
			// unmanaged personal Desktop window is running (single-instance lock conflict), expire immediately.
			if l.PID > 0 || l.SeenRunning || anyInspectableUnmanaged {
				changed = true
				continue
			}
			// Allow startup grace while MSIX / macOS open brings up the main managed Desktop process.
			if desktopGrace > 0 && !l.StartedAt.IsZero() && now.Sub(l.StartedAt) < desktopGrace {
				out = append(out, l)
				continue
			}
			changed = true
		default:
			if l.PID > 0 && isProcessAliveFn(l.PID) {
				out = append(out, l)
			} else {
				changed = true
			}
		}
	}
	return out, changed, nil
}

// PrepareManagedCodexAuth atomically backs up any pre-existing non-managed auth.json
// inside codexHome (defaulting to ~/.codex), writes the managed dummy auth.json atomically,
// and returns a ManagedAuthSession whose Release()/Restore() performs a safe CAS restore on exit.
func PrepareManagedCodexAuth(codexHome, backupDir string, b *config.Binding) (*ManagedAuthSession, error) {
	return PrepareManagedCodexAuthWithLease(codexHome, backupDir, b, "cli", "", os.Getpid())
}

// PrepareManagedCodexAuthWithOwner behaves like PrepareManagedCodexAuth while recording
// an explicit lease owner ("cli" or "desktop") so concurrent CLI and Desktop sessions
// protect ~/.codex/auth.json from premature removal.
func PrepareManagedCodexAuthWithOwner(codexHome, backupDir string, b *config.Binding, owner string, pid int) (*ManagedAuthSession, error) {
	return PrepareManagedCodexAuthWithLease(codexHome, backupDir, b, owner, "", pid)
}

// PrepareManagedCodexAuthWithLease behaves like PrepareManagedCodexAuthWithOwner while
// also recording launch mode ("proxy" or "transparent") so transparent-mode Desktop
// instances (which carry no --proxy-server flag) are accurately tracked across CLI exits
// and daemon shutdowns without mistaking unrelated personal Desktop windows for managed ones.
func PrepareManagedCodexAuthWithLease(codexHome, backupDir string, b *config.Binding, owner, mode string, pid int) (*ManagedAuthSession, error) {
	authGuardMu.Lock()
	defer authGuardMu.Unlock()

	if b == nil {
		return nil, errors.New("launcher: binding is required")
	}
	if strings.TrimSpace(codexHome) == "" {
		shared, err := config.SharedCodexHome()
		if err != nil {
			return nil, fmt.Errorf("launcher: resolve shared ~/.codex: %w", err)
		}
		codexHome = shared
	}
	if err := os.MkdirAll(codexHome, 0o700); err != nil {
		return nil, fmt.Errorf("launcher: mkdir %s: %w", codexHome, err)
	}

	targetPath := filepath.Join(codexHome, "auth.json")
	var backupPath string
	if strings.TrimSpace(backupDir) != "" {
		if err := os.MkdirAll(backupDir, 0o700); err != nil {
			return nil, fmt.Errorf("launcher: mkdir backup dir %s: %w", backupDir, err)
		}
		backupPath = filepath.Join(backupDir, codexAuthBackupFilename)
	}

	// Check for an existing backup state (e.g., after crash or concurrent desktop+CLI launch)
	// so we never overwrite the user's real original auth.json with our own dummy auth.json.
	var prevBackup *persistedAuthBackup
	if backupPath != "" {
		if rawBak, err := os.ReadFile(backupPath); err == nil {
			var pb persistedAuthBackup
			if json.Unmarshal(rawBak, &pb) != nil || filepath.Clean(pb.TargetPath) != filepath.Clean(targetPath) {
				return nil, errors.New("本机恢复记录异常或配置目录已改变，已停止启动以保护原配置。")
			}
			prevBackup = &pb
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("暂时无法读取本机恢复记录，请检查文件占用和权限后再试。")
		}
	}

	var leases []AuthLease
	if prevBackup != nil {
		var err error
		leases, _, err = pruneWithScan(prevBackup.ActiveLeases, "", authGuardNowFn(), defaultDesktopLeaseGrace, scanDesktopLeaseInstancesFn)
		if err != nil {
			return nil, errors.New("暂时无法核对桌面端进程，已保留原配置。请稍后重试。")
		}
	}

	var hadOriginal bool
	var origBytes []byte

	existingBytes, readErr := os.ReadFile(targetPath)
	switch {
	case readErr == nil:
		existingHash := sha256Hex(existingBytes)
		if prevBackup != nil && (existingHash == prevBackup.ManagedSHA256 || isManagedDummyAuthJSON(existingBytes)) {
			// Current file is still our managed dummy auth; preserve the original user backup.
			hadOriginal = prevBackup.HadOriginal
			if prevBackup.HadOriginal && prevBackup.OriginalBase64 != "" {
				decoded, derr := base64.StdEncoding.DecodeString(prevBackup.OriginalBase64)
				if derr != nil {
					return nil, errors.New("本机恢复记录不完整，已停止启动以保护原配置。")
				}
				origBytes = decoded
			}
		} else if !isManagedDummyAuthJSON(existingBytes) {
			hadOriginal = true
			origBytes = existingBytes
		}
	case errors.Is(readErr, os.ErrNotExist):
		if prevBackup != nil && prevBackup.HadOriginal && prevBackup.OriginalBase64 != "" {
			// Original existed before a crash that deleted auth.json? Treat current missing as no original.
			hadOriginal = false
		}
	default:
		return nil, fmt.Errorf("launcher: read existing %s: %w", targetPath, readErr)
	}

	dummyIdentity := dummyauth.Identity{
		DeviceID:       b.DeviceID,
		DummyAccountID: b.DummyAccountID,
		DummyUserID:    b.DummyUserID,
		Email:          b.EmployeeEmail,
		PlanType:       b.PlanType,
		HMACSecret:     b.DummyJWTSecret,
	}
	relayUserID, relayAccountID := dummyauth.ResolveIdentityIDs(dummyIdentity)
	managedBytes, _, err := dummyauth.BuildDesktopAuthJSON(dummyIdentity)
	if err != nil {
		return nil, err
	}
	managedHash := sha256Hex(managedBytes)

	leaseID := newLeaseID()
	if strings.TrimSpace(owner) == "" {
		owner = "cli"
	}
	var origCLIAuthStore string
	var desktopOverrides []config.DesktopConfigOverride
	if prevBackup != nil {
		origCLIAuthStore = strings.TrimSpace(prevBackup.OrigCLIAuthStore)
		desktopOverrides = mergeDesktopConfigOverrides(prevBackup.DesktopConfigOverrides, nil)
	}
	var newlyAppliedOverrides []config.DesktopConfigOverride
	if owner == "desktop" || owner == "capture" {
		if config.IsCodexConfigCorrupted(codexHome) && strings.TrimSpace(backupDir) != "" {
			_, _, _ = config.RecoverCorruptedCodexConfig(codexHome, backupDir)
		}
		_ = config.BackupValidCodexConfig(codexHome, backupDir)
		applied, serr := config.EnsureDesktopCodexSubscriptionConfig(codexHome)
		if serr != nil {
			if errors.Is(serr, config.ErrCodexConfigCorrupted) {
				return nil, errors.New("检测到 ~/.codex/config.toml 已损坏（包含空字节，常见于系统异常断电或重启），已拒绝覆盖。请从备份恢复 config.toml 后重新启动。")
			}
			return nil, errors.New("无法读取或保存桌面端 config.toml，请检查文件占用和目录权限后重新启动。")
		}
		if len(applied) > 0 {
			newlyAppliedOverrides = applied
			desktopOverrides = mergeDesktopConfigOverrides(desktopOverrides, applied)
			if origCLIAuthStore == "" {
				for _, ov := range desktopOverrides {
					if ov.Table == "" && ov.Key == "cli_auth_credentials_store" && ov.Kind == "replace_value" {
						origCLIAuthStore = strings.TrimSpace(ov.OriginalValue)
						break
					}
				}
			}
		}
		// Keep Relay-owned threads aligned with the active provider inside Relay too
		// (e.g. when re-entering Relay after Safe Exit reconciled threads to a 3P custom provider).
		_, _ = ReconcileManagedCodexThreadsForActiveConfig(codexHome, relayAccountID, relayUserID)
	}
	rollbackCLIAuthStore := func() {
		if len(newlyAppliedOverrides) > 0 {
			_, _ = config.RestoreDesktopCodexSubscriptionConfig(codexHome, newlyAppliedOverrides)
		}
	}
	// Replace any older lease for the same singleton owner ("desktop" or "capture")
	// so repeated launches or capture toggles do not accumulate duplicate leases.
	if owner == "desktop" || owner == "capture" {
		filtered := make([]AuthLease, 0, len(leases)+1)
		for _, l := range leases {
			if l.Owner != owner {
				filtered = append(filtered, l)
			}
		}
		leases = filtered
	}
	now := authGuardNowFn()
	leases = append(leases, AuthLease{
		ID:        leaseID,
		Owner:     owner,
		Mode:      strings.ToLower(strings.TrimSpace(mode)),
		PID:       pid,
		StartedAt: now,
	})

	// Persist backup state FIRST before overwriting targetPath so even a sudden crash
	// allows RestoreManagedCodexAuthFromDisk to recover the original auth.json.
	if backupPath != "" {
		pb := persistedAuthBackup{
			TargetPath:             targetPath,
			HadOriginal:            hadOriginal,
			ManagedSHA256:          managedHash,
			OrigCLIAuthStore:       origCLIAuthStore,
			DesktopConfigOverrides: desktopOverrides,
			RelayAccountID:         relayAccountID,
			RelayUserID:            relayUserID,
			ActiveLeases:           leases,
			UpdatedAt:              now,
		}
		if hadOriginal {
			pb.OriginalBase64 = base64.StdEncoding.EncodeToString(origBytes)
		}
		rawPB, err := json.MarshalIndent(pb, "", "  ")
		if err != nil {
			rollbackCLIAuthStore()
			return nil, err
		}
		if err := atomicWriteFile(backupPath, rawPB, 0o600); err != nil {
			rollbackCLIAuthStore()
			return nil, fmt.Errorf("launcher: write auth backup %s: %w", backupPath, err)
		}
	}

	if err := atomicWriteFile(targetPath, managedBytes, 0o600); err != nil {
		rollbackCLIAuthStore()
		return nil, fmt.Errorf("launcher: write managed %s: %w", targetPath, err)
	}

	return &ManagedAuthSession{
		TargetPath:             targetPath,
		BackupStatePath:        backupPath,
		HadOriginal:            hadOriginal,
		originalBytes:          origBytes,
		ManagedSHA256:          managedHash,
		OrigCLIAuthStore:       origCLIAuthStore,
		DesktopConfigOverrides: desktopOverrides,
		RelayAccountID:         relayAccountID,
		RelayUserID:            relayUserID,
		LeaseID:                leaseID,
	}, nil
}

// Release drops this session's lease and restores ~/.codex/auth.json ONLY when no other
// live managed consumer (such as a running managed ChatGPT/Codex Desktop window or another CLI
// process) still holds an active lease.
func (s *ManagedAuthSession) Release() (bool, error) {
	if s == nil || s.TargetPath == "" {
		return false, nil
	}
	authGuardMu.Lock()
	defer authGuardMu.Unlock()

	hasBackupState := false
	if s.BackupStatePath != "" {
		if raw, err := os.ReadFile(s.BackupStatePath); err == nil {
			var pb persistedAuthBackup
			if json.Unmarshal(raw, &pb) == nil && filepath.Clean(pb.TargetPath) == filepath.Clean(s.TargetPath) {
				hasBackupState = true
				if s.OrigCLIAuthStore == "" && strings.TrimSpace(pb.OrigCLIAuthStore) != "" {
					s.OrigCLIAuthStore = strings.TrimSpace(pb.OrigCLIAuthStore)
				}
				if len(pb.DesktopConfigOverrides) > 0 {
					s.DesktopConfigOverrides = mergeDesktopConfigOverrides(pb.DesktopConfigOverrides, s.DesktopConfigOverrides)
				}
				remaining, _, err := pruneWithScan(pb.ActiveLeases, s.LeaseID, authGuardNowFn(), defaultDesktopLeaseGrace, scanDesktopLeaseInstancesFn)
				if err != nil {
					return false, err
				}
				if len(remaining) > 0 {
					pb.ActiveLeases = remaining
					pb.UpdatedAt = time.Now().UTC()
					if encoded, merr := json.MarshalIndent(pb, "", "  "); merr == nil {
						_ = atomicWriteFile(s.BackupStatePath, encoded, 0o600)
					}
					// Even when another lease remains active (e.g. rcodex exiting while Desktop
					// runs under cc-switch official custom), reconcile Relay-owned threads against
					// the currently active config.toml provider immediately.
					_, _ = ReconcileManagedCodexThreadsForActiveConfig(filepath.Dir(s.TargetPath), s.RelayAccountID, s.RelayUserID)
					return false, nil
				}
			} else {
				return false, errors.New("launcher: recovery record does not match; cleanup postponed")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, errors.New("launcher: recovery record is unavailable; cleanup postponed")
		}
	}
	// Protect a running MANAGED Desktop instance when no backup state file tracks leases;
	// never let an unrelated unmanaged personal ChatGPT.exe block CLI auth.json restoration.
	if !hasBackupState {
		if running, err := desktopMayBeRunning(); running || err != nil {
			return false, err
		}
	}
	return s.restoreLocked()
}

// Restore performs a Compare-And-Swap (CAS) restore of auth.json.
// If the current auth.json still matches the managed hash (or dummy token format),
// it atomically restores the user's original auth.json (or removes auth.json if none
// existed previously) and returns (true, nil).
// If the user replaced auth.json manually during the session, Restore leaves the user's
// newer auth.json untouched and returns (false, nil).
func (s *ManagedAuthSession) Restore() (bool, error) {
	if s == nil || s.TargetPath == "" {
		return false, nil
	}
	authGuardMu.Lock()
	defer authGuardMu.Unlock()
	return s.restoreLocked()
}

func (s *ManagedAuthSession) restoreLocked() (bool, error) {
	if s == nil || s.TargetPath == "" {
		return false, nil
	}
	currentBytes, err := os.ReadFile(s.TargetPath)
	if errors.Is(err, os.ErrNotExist) {
		s.restoreCLIAuthStoreLocked()
		s.cleanupBackupFile()
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("launcher: read %s for CAS restore: %w", s.TargetPath, err)
	}

	currentHash := sha256Hex(currentBytes)
	if currentHash != s.ManagedSHA256 && !isManagedDummyAuthJSON(currentBytes) {
		// CAS conflict: user modified auth.json with their own credentials — do NOT clobber.
		s.restoreCLIAuthStoreLocked()
		s.cleanupBackupFile()
		return false, nil
	}

	if s.HadOriginal {
		if err := atomicWriteFile(s.TargetPath, s.originalBytes, 0o600); err != nil {
			return false, fmt.Errorf("launcher: restore original %s: %w", s.TargetPath, err)
		}
	} else {
		if err := os.Remove(s.TargetPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("launcher: remove managed %s: %w", s.TargetPath, err)
		}
	}
	s.restoreCLIAuthStoreLocked()
	s.cleanupBackupFile()
	authRestoreCount.Add(1)
	return true, nil
}

func (s *ManagedAuthSession) restoreCLIAuthStoreLocked() {
	if s == nil || strings.TrimSpace(s.TargetPath) == "" {
		return
	}
	codexHome := filepath.Dir(s.TargetPath)
	backupDir := ""
	if strings.TrimSpace(s.BackupStatePath) != "" {
		backupDir = filepath.Dir(s.BackupStatePath)
	}
	restoreDesktopConfigOverrides(codexHome, backupDir, s.DesktopConfigOverrides, s.OrigCLIAuthStore)
	_, _ = ReconcileManagedCodexThreadsOnRestore(codexHome, s.RelayAccountID, s.RelayUserID)
}

// UpdateLeasePID attaches a concrete child PID to this session's lease record
// when launching a direct non-wrapper Desktop executable.
func (s *ManagedAuthSession) UpdateLeasePID(pid int) {
	if s == nil || pid <= 0 || strings.TrimSpace(s.BackupStatePath) == "" || strings.TrimSpace(s.LeaseID) == "" {
		return
	}
	authGuardMu.Lock()
	defer authGuardMu.Unlock()

	raw, err := os.ReadFile(s.BackupStatePath)
	if err != nil {
		return
	}
	var pb persistedAuthBackup
	if json.Unmarshal(raw, &pb) != nil {
		return
	}
	updated := false
	for i := range pb.ActiveLeases {
		if pb.ActiveLeases[i].ID == s.LeaseID {
			pb.ActiveLeases[i].PID = pid
			updated = true
			break
		}
	}
	if !updated {
		return
	}
	pb.UpdatedAt = authGuardNowFn()
	if encoded, err := json.MarshalIndent(pb, "", "  "); err == nil {
		_ = atomicWriteFile(s.BackupStatePath, encoded, 0o600)
	}
}

func (s *ManagedAuthSession) cleanupBackupFile() {
	if s.BackupStatePath != "" {
		_ = os.Remove(s.BackupStatePath)
	}
}

// RestoreManagedCodexAuthFromDisk loads a persisted backup state from backupDir and
// executes CAS restore (used by Safe Exit, tray exit, logout, or crash recovery).
func RestoreManagedCodexAuthFromDisk(backupDir string) (bool, error) {
	return RestoreManagedCodexAuthWithFallback("", backupDir)
}

// RestoreManagedCodexAuthWithFallback restores ~/.codex/auth.json from backupDir's persisted
// backup state if present, and additionally removes any orphaned ChatGPT Relay dummy auth.json
// inside codexHome if the backup state file was lost or cleared. Real user credentials are
// never modified or deleted.
func RestoreManagedCodexAuthWithFallback(codexHome, backupDir string) (bool, error) {
	authGuardMu.Lock()
	defer authGuardMu.Unlock()

	restored := false
	var restoredTarget string
	if strings.TrimSpace(backupDir) != "" {
		backupPath := filepath.Join(backupDir, codexAuthBackupFilename)
		raw, err := os.ReadFile(backupPath)
		switch {
		case err == nil:
			var pb persistedAuthBackup
			if uerr := json.Unmarshal(raw, &pb); uerr != nil {
				return false, fmt.Errorf("launcher: parse auth backup %s: %w", backupPath, uerr)
			}
			var origBytes []byte
			if pb.HadOriginal && pb.OriginalBase64 != "" {
				decoded, derr := base64.StdEncoding.DecodeString(pb.OriginalBase64)
				if derr != nil {
					return false, fmt.Errorf("launcher: decode auth backup bytes: %w", derr)
				}
				origBytes = decoded
			}
			sess := &ManagedAuthSession{
				TargetPath:             pb.TargetPath,
				BackupStatePath:        backupPath,
				HadOriginal:            pb.HadOriginal,
				originalBytes:          origBytes,
				ManagedSHA256:          pb.ManagedSHA256,
				OrigCLIAuthStore:       pb.OrigCLIAuthStore,
				DesktopConfigOverrides: pb.DesktopConfigOverrides,
				RelayAccountID:         pb.RelayAccountID,
				RelayUserID:            pb.RelayUserID,
			}
			didRestore, rerr := sess.restoreLocked()
			if rerr != nil {
				return false, rerr
			}
			restored = didRestore
			restoredTarget = filepath.Clean(pb.TargetPath)
		case !errors.Is(err, os.ErrNotExist):
			return false, err
		}
	}

	if strings.TrimSpace(codexHome) != "" {
		authPath := filepath.Clean(filepath.Join(codexHome, "auth.json"))
		if authPath != restoredTarget {
			if config.IsCodexConfigCorrupted(codexHome) && strings.TrimSpace(backupDir) != "" {
				_, _, _ = config.RecoverCorruptedCodexConfig(codexHome, backupDir)
			}
			if raw, err := os.ReadFile(authPath); err == nil && isManagedDummyAuthJSON(raw) {
				if rmErr := os.Remove(authPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
					return restored, fmt.Errorf("launcher: remove orphaned managed %s: %w", authPath, rmErr)
				}
				authRestoreCount.Add(1)
				restored = true
			}
			// Always reconcile Relay-owned threads against restored config.toml even when
			// codex-auth-backup.json was already cleared (e.g., rcodex or prior partial stop).
			_, _ = ReconcileManagedCodexThreadsOnRestore(codexHome, "", "")
		}
	}
	return restored, nil
}

// IsManagedDummyAuthFile reports whether codexHome/auth.json currently exists and contains
// ChatGPT Relay dummy credentials rather than real official OpenAI credentials.
func IsManagedDummyAuthFile(codexHome string) (bool, error) {
	if strings.TrimSpace(codexHome) == "" {
		return false, nil
	}
	authPath := filepath.Join(codexHome, "auth.json")
	raw, err := os.ReadFile(authPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return isManagedDummyAuthJSON(raw), nil
}

// ReconcileStaleAuthLeases inspects codex-auth-backup.json inside backupDir,
// prunes exited CLI and Desktop leases, updates SeenRunning state for running
// Desktop instances, and automatically CAS-restores ~/.codex/auth.json (and
// cli_auth_credentials_store if temporarily switched) once no live managed
// consumers remain.
func ReconcileStaleAuthLeases(backupDir string, desktopGrace time.Duration) (restored bool, activeRemaining int, err error) {
	if strings.TrimSpace(backupDir) == "" {
		return false, 0, nil
	}
	authGuardMu.Lock()
	defer authGuardMu.Unlock()

	backupPath := filepath.Join(backupDir, codexAuthBackupFilename)
	raw, err := os.ReadFile(backupPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	var pb persistedAuthBackup
	if uerr := json.Unmarshal(raw, &pb); uerr != nil {
		return false, 0, fmt.Errorf("launcher: parse auth backup %s: %w", backupPath, uerr)
	}
	if strings.TrimSpace(pb.TargetPath) == "" {
		_ = os.Remove(backupPath)
		return false, 0, nil
	}

	// A failed desktop snapshot is not proof the last window exited.
	// Defer all cleanup until the next successful check.
	now := authGuardNowFn()
	remaining, changed, err := pruneWithScan(pb.ActiveLeases, "", now, desktopGrace, scanDesktopLeaseInstancesFn)
	if err != nil {
		return false, len(pb.ActiveLeases), err
	}
	managed, err := checkBackupTarget(pb)
	if err != nil {
		return false, len(pb.ActiveLeases), err
	}
	if !managed {
		restoreDesktopConfigOverrides(filepath.Dir(pb.TargetPath), backupDir, pb.DesktopConfigOverrides, pb.OrigCLIAuthStore)
		_, _ = ReconcileManagedCodexThreadsOnRestore(filepath.Dir(pb.TargetPath), pb.RelayAccountID, pb.RelayUserID)
		_ = os.Remove(backupPath)
		return false, 0, nil
	}

	if len(remaining) > 0 {
		if changed {
			pb.ActiveLeases = remaining
			pb.UpdatedAt = now
			if encoded, merr := json.MarshalIndent(pb, "", "  "); merr == nil {
				_ = atomicWriteFile(backupPath, encoded, 0o600)
			}
		}
		return false, len(remaining), nil
	}

	// Legacy backup file with empty ActiveLeases while a managed Desktop is actively running:
	// do not yank auth.json out from underneath an active managed Desktop.
	if len(pb.ActiveLeases) == 0 {
		if running, err := desktopMayBeRunning(); running || err != nil {
			return false, 1, err
		}
	}

	var origBytes []byte
	if pb.HadOriginal && pb.OriginalBase64 != "" {
		decoded, derr := base64.StdEncoding.DecodeString(pb.OriginalBase64)
		if derr != nil {
			return false, 0, fmt.Errorf("launcher: decode auth backup bytes: %w", derr)
		}
		origBytes = decoded
	}
	sess := &ManagedAuthSession{
		TargetPath:             pb.TargetPath,
		BackupStatePath:        backupPath,
		HadOriginal:            pb.HadOriginal,
		originalBytes:          origBytes,
		ManagedSHA256:          pb.ManagedSHA256,
		OrigCLIAuthStore:       pb.OrigCLIAuthStore,
		DesktopConfigOverrides: pb.DesktopConfigOverrides,
		RelayAccountID:         pb.RelayAccountID,
		RelayUserID:            pb.RelayUserID,
	}
	didRestore, rerr := sess.restoreLocked()
	return didRestore, 0, rerr
}

// ReleaseAuthLeasesByOwner drops all active leases matching owner (e.g., "capture"
// when disabling transparent capture) and CAS-restores ~/.codex/auth.json and
// ~/.codex/config.toml if no other live CLI/Desktop leases remain.
func ReleaseAuthLeasesByOwner(backupDir, owner string) (restored bool, activeRemaining int, err error) {
	owner = strings.TrimSpace(owner)
	if strings.TrimSpace(backupDir) == "" || owner == "" {
		return false, 0, nil
	}
	authGuardMu.Lock()
	defer authGuardMu.Unlock()

	backupPath := filepath.Join(backupDir, codexAuthBackupFilename)
	raw, err := os.ReadFile(backupPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	var pb persistedAuthBackup
	if uerr := json.Unmarshal(raw, &pb); uerr != nil {
		return false, 0, fmt.Errorf("launcher: parse auth backup %s: %w", backupPath, uerr)
	}
	if strings.TrimSpace(pb.TargetPath) == "" {
		_ = os.Remove(backupPath)
		return false, 0, nil
	}

	filtered := make([]AuthLease, 0, len(pb.ActiveLeases))
	removedAny := false
	for _, l := range pb.ActiveLeases {
		if strings.EqualFold(strings.TrimSpace(l.Owner), owner) {
			removedAny = true
			continue
		}
		filtered = append(filtered, l)
	}
	if !removedAny {
		return false, len(pb.ActiveLeases), nil
	}
	managed, err := checkBackupTarget(pb)
	if err != nil {
		return false, len(pb.ActiveLeases), err
	}
	if !managed {
		restoreDesktopConfigOverrides(filepath.Dir(pb.TargetPath), backupDir, pb.DesktopConfigOverrides, pb.OrigCLIAuthStore)
		_, _ = ReconcileManagedCodexThreadsOnRestore(filepath.Dir(pb.TargetPath), pb.RelayAccountID, pb.RelayUserID)
		_ = os.Remove(backupPath)
		return false, 0, nil
	}

	now := authGuardNowFn()
	remaining, _, err := pruneWithScan(filtered, "", now, defaultDesktopLeaseGrace, scanDesktopLeaseInstancesFn)
	if err != nil {
		return false, len(pb.ActiveLeases), err
	}
	if len(remaining) > 0 {
		pb.ActiveLeases = remaining
		pb.UpdatedAt = now
		if encoded, merr := json.MarshalIndent(pb, "", "  "); merr == nil {
			_ = atomicWriteFile(backupPath, encoded, 0o600)
		}
		return false, len(remaining), nil
	}

	var origBytes []byte
	if pb.HadOriginal && pb.OriginalBase64 != "" {
		decoded, derr := base64.StdEncoding.DecodeString(pb.OriginalBase64)
		if derr != nil {
			return false, 0, fmt.Errorf("launcher: decode auth backup bytes: %w", derr)
		}
		origBytes = decoded
	}
	sess := &ManagedAuthSession{
		TargetPath:             pb.TargetPath,
		BackupStatePath:        backupPath,
		HadOriginal:            pb.HadOriginal,
		originalBytes:          origBytes,
		ManagedSHA256:          pb.ManagedSHA256,
		OrigCLIAuthStore:       pb.OrigCLIAuthStore,
		DesktopConfigOverrides: pb.DesktopConfigOverrides,
		RelayAccountID:         pb.RelayAccountID,
		RelayUserID:            pb.RelayUserID,
	}
	didRestore, rerr := sess.restoreLocked()
	return didRestore, 0, rerr
}

func isBackupTargetStillManaged(pb persistedAuthBackup) bool {
	managed, _ := checkBackupTarget(pb)
	return managed
}

// Sharing violations and other I/O failures are not user edits.
func checkBackupTarget(pb persistedAuthBackup) (bool, error) {
	if strings.TrimSpace(pb.TargetPath) == "" {
		return false, nil
	}
	cur, err := os.ReadFile(pb.TargetPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, errors.New("launcher: cannot check current desktop configuration; cleanup postponed")
	}
	return sha256Hex(cur) == pb.ManagedSHA256 || isManagedDummyAuthJSON(cur), nil
}

// HasActiveTransparentDesktopLease reports whether backupDir records a live desktop
// lease launched by ChatGPT Relay in transparent mode (where the Desktop process carries no
// --proxy-server flag). Verifies both that ~/.codex/auth.json is still managed dummy auth
// and that the transparent lease is not stale/exited, strictly sparing personal Desktop windows.
func HasActiveTransparentDesktopLease(backupDir string) bool {
	if strings.TrimSpace(backupDir) == "" {
		return false
	}
	authGuardMu.Lock()
	defer authGuardMu.Unlock()

	backupPath := filepath.Join(backupDir, codexAuthBackupFilename)
	raw, err := os.ReadFile(backupPath)
	if err != nil {
		return false
	}
	var pb persistedAuthBackup
	if json.Unmarshal(raw, &pb) != nil {
		return false
	}
	if !isBackupTargetStillManaged(pb) {
		return false
	}
	remaining, _ := pruneActiveLeasesWithGrace(pb.ActiveLeases, "", authGuardNowFn(), defaultDesktopLeaseGrace)
	for _, l := range remaining {
		if l.Owner == "desktop" && strings.EqualFold(strings.TrimSpace(l.Mode), "transparent") {
			return true
		}
	}
	return false
}

// HasActiveDesktopAuthLease reports whether backupDir records any live managed
// ChatGPT/Codex Desktop lease (proxy or transparent mode) whose ~/.codex/auth.json
// is still managed dummy auth.
func HasActiveDesktopAuthLease(backupDir string) bool {
	if strings.TrimSpace(backupDir) == "" {
		return false
	}
	authGuardMu.Lock()
	defer authGuardMu.Unlock()

	backupPath := filepath.Join(backupDir, codexAuthBackupFilename)
	raw, err := os.ReadFile(backupPath)
	if err != nil {
		return false
	}
	var pb persistedAuthBackup
	if json.Unmarshal(raw, &pb) != nil {
		return false
	}
	if !isBackupTargetStillManaged(pb) {
		return false
	}
	remaining, _ := pruneActiveLeasesWithGrace(pb.ActiveLeases, "", authGuardNowFn(), defaultDesktopLeaseGrace)
	for _, l := range remaining {
		if l.Owner == "desktop" {
			return true
		}
	}
	return false
}

// HasPendingManagedCodexAuth reports whether either a persisted relay auth backup still points
// to a managed dummy auth.json on disk, or codexHome/auth.json contains an orphaned relay dummy
// token (which can block official Codex CLI / Desktop sign-in when the local daemon is stopped).
func HasPendingManagedCodexAuth(codexHome, backupDir string) (bool, string) {
	authGuardMu.Lock()
	defer authGuardMu.Unlock()

	if strings.TrimSpace(backupDir) != "" {
		backupPath := filepath.Join(backupDir, codexAuthBackupFilename)
		if raw, err := os.ReadFile(backupPath); err == nil {
			var pb persistedAuthBackup
			if json.Unmarshal(raw, &pb) == nil && strings.TrimSpace(pb.TargetPath) != "" {
				if cur, rerr := os.ReadFile(pb.TargetPath); rerr == nil {
					if sha256Hex(cur) == pb.ManagedSHA256 || isManagedDummyAuthJSON(cur) {
						return true, pb.TargetPath
					}
				}
			}
		}
	}
	if strings.TrimSpace(codexHome) != "" {
		authPath := filepath.Join(codexHome, "auth.json")
		if raw, err := os.ReadFile(authPath); err == nil && isManagedDummyAuthJSON(raw) {
			return true, authPath
		}
	}
	return false, ""
}

func isManagedDummyAuthJSON(raw []byte) bool {
	var doc struct {
		Tokens struct {
			RefreshToken string `json:"refresh_token"`
			AccessToken  string `json:"access_token"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false
	}
	if strings.HasPrefix(strings.TrimSpace(doc.Tokens.RefreshToken), "rly-dummy-refresh-") {
		return true
	}
	if claims, err := dummyauth.ParseUnverifiedClaims(doc.Tokens.AccessToken); err == nil && claims.DeviceID != "" {
		return true
	}
	return false
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func atomicWriteFile(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-auth-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	_ = tmp.Chmod(perm)
	if _, err := tmp.Write(data); err != nil {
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
	var renameErr error
	for attempt := 0; attempt < 6; attempt++ {
		renameErr = os.Rename(tmpName, targetPath)
		if renameErr == nil || !config.IsTransientFileLockError(renameErr) {
			break
		}
		time.Sleep(time.Duration(40*(attempt+1)) * time.Millisecond)
	}
	if renameErr != nil {
		return renameErr
	}
	cleanup = false
	return nil
}

// A subscription change must never use the generic "terminate unowned
// instances" path. Only a persisted, managed desktop lease can name a
// transparent instance. A newly discovered personal window is not a lease.
func TerminateLeasedTransparentDesktop(backupDir string) (int, error) {
	if backupDir == "" || os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return 0, nil
	}
	authGuardMu.Lock()
	raw, err := os.ReadFile(filepath.Join(backupDir, codexAuthBackupFilename))
	var pb persistedAuthBackup
	ok := err == nil && json.Unmarshal(raw, &pb) == nil && isBackupTargetStillManaged(pb)
	authGuardMu.Unlock()
	if !ok {
		return 0, nil
	}
	pids := map[int]time.Time{}
	for _, lease := range pb.ActiveLeases {
		if lease.Owner != "desktop" || lease.Mode != "transparent" || lease.StartedAt.IsZero() {
			continue
		}
		pid := lease.PID
		if pid == 0 && len(lease.ObservedPIDs) == 1 {
			pid = lease.ObservedPIDs[0]
		}
		if pid > 0 {
			pids[pid] = lease.StartedAt
		}
	}
	if len(pids) == 0 {
		return 0, nil
	}
	instances, err := ScanDesktopInstances()
	if err != nil {
		return 0, err
	}
	stopped := 0
	for _, inst := range instances {
		started, ok := pids[inst.PID]
		if !ok || inst.Managed || inst.Uninspectable {
			continue
		}
		if err := stopLeasedDesktop(inst.PID, started); err != nil {
			return stopped, err
		}
		stopped++
	}
	return stopped, nil
}
