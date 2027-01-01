package launcher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/dummyauth"
)

const (
	codexGlobalStateSQLiteName   = ".codex-global-state.sqlite"
	codexGlobalStateJSONName     = ".codex-global-state.json"
	ownerAtomsScopePrefix        = "electron-owner-atoms:"
	ownerValueKeyPrefix          = "electron-owner-value:"
	ownerRemotePrefKeyPrefix     = "electron-account-remote-preference:"
	rendererContentOwnerKey      = "electron-renderer-content-owner"
	sidebarRecentChatSourceKey   = "sidebar-recent-chat-source:chatgpt"
	sidebarRecentCodexSourceKey  = "sidebar-recent-chat-source:codex"
	legacySavedWorkspaceRootsKey = "electron-saved-workspace-roots"
	workspaceRootLabelsKey       = "electron-workspace-root-labels"
	signedOutOwnerID             = "signed-out"
	workspaceSeedLedgerFilename  = "workspace-seed-state.json"
	workspaceSeedSchemaVersion   = 2
)

var workspaceSeedMu sync.Mutex

// WorkspaceSeedResult reports what SeedDesktopWorkspaceState updated for the
// active ChatGPT Relay owner shard inside ~/.codex/.codex-global-state.{sqlite,json}.
type WorkspaceSeedResult struct {
	TargetOwnerHash string
	SourceOwnerHash string
	Backend         string // "sqlite" | "json" | ""
	AtomsWritten    int
	GlobalsWritten  int
	Skipped         bool
}

// DesktopOwnerHash computes OpenAI.Codex Desktop's exact owner-shard identifier:
// lowercase hex SHA-256(JSON.stringify([userId, accountId])).
func DesktopOwnerHash(userID, accountID string) string {
	userID = strings.TrimSpace(userID)
	accountID = strings.TrimSpace(accountID)
	if userID == "" || accountID == "" {
		return ""
	}
	raw, err := marshalCompactJSON([]string{userID, accountID})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func marshalCompactJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Strict allowlists for local Codex workspace UI & remote-SSH preferences.
// Cloud / account-coupled keys (chatgpt-sidebar-state-v2, sidebar-project-expanded-v1-chatgpt:*,
// cloud-aeon-sidebar-cache-v1, chatgpt-work-models-v1/*, new-task-project-by-computer,
// settings-workspace-owner-v1, sidebar-custom-sections-v3, query-seed:*, space-*, etc.)
// are intentionally excluded and MUST NEVER be copied.
var (
	allowCopyMissingAtoms = []string{
		"home-composer-mode-v1",
		"sidebar-width",
		"sidebar-collapsed-sections-v1",
		"flat-project-sidebar-preferences-v1",
		"chatgpt-work-flat-project-sidebar-mode-v2",
		"sidebar-organize-mode-v1",
		"sidebar-keep-projects-in-recent-v1",
		"projectless-sidebar-chats-first-v1",
		"sidebar-visible-recents-sections",
		"sidebar-list-project-chats",
		"sidebar-grouped-project-chats",
		"sidebar-hidden-recent-artifact-kinds",
		"sidebar-show-scheduled-runs",
		"sidebar-recent-dot-chats:chatgpt",
		"sidebar-recent-dot-chats:codex",
		"sidebar-project-list-expanded-v1",
		"app-shell-file-tree-open",
		"app-shell-summary-panel-pinned",
		"app-shell:right-panel-width:v3",
		"app-shell-bottom-panel-launcher-visible",
		"unified-floating-composer-dock-position-v1",
		"composer-auto-context-enabled",
		"composer-permission-mode-visibility",
		"composer-model-picker-selection-mode-v1",
		"thread-summary-panel-section-expanded-side-chats",
		sidebarRecentCodexSourceKey,
	}

	allowCopyNonEmptyListAtoms = []string{
		"app-server-pinned-thread-order-v1",
	}

	allowFilteredListAtoms = []string{
		"unified-sidebar-project-order-v1",
		"unified-sidebar-pinned-order-v1",
		"unified-sidebar-chat-order-v1",
	}

	allowPrefixCopyMissingAtoms = []string{
		"sidebar-project-expanded-v1-codex:",
		"permission-selection-by-host-id:",
		"thread-client-id-v1:local%3A",
		"thread-client-id-v1:remote%3A",
		"thread-reference-capability:",
	}

	allowMergeMapAtoms = []string{
		"agent-mode-by-host-id",
		"preferred-non-full-access-agent-mode-by-host-id",
		"thread-descriptions-v1",
		"client-thread-bindings-v1",
		"heartbeat-thread-permissions-by-id",
		"thread-user-activity-times-v1",
		"recent-workspace-files-v3",
	}

	allowCopyMissingOwnerValues = []string{
		"open-in-target-preferences",
		"worktree-repository-preferences",
	}

	allowCopyNonEmptyListOwnerValues = []string{
		legacySavedWorkspaceRootsKey,
		"active-workspace-roots",
	}

	allowMergeMapOwnerValues = []string{
		workspaceRootLabelsKey,
		"project-writable-roots",
		"thread-writable-roots",
		"thread-workspace-root-hints",
		"thread-projectless-output-directories",
	}

	allowCopyMissingRemotePrefs = []string{
		"selected-remote-host-id",
		"active-remote-project-id",
	}

	allowCopyNonEmptyListRemotePrefs = []string{
		"connection-group-order",
		"added-remote-control-env-ids",
	}

	allowMergeMapRemotePrefs = []string{
		"remote-connection-auto-connect-by-host-id",
		"remote-cwds-by-host-and-workspace",
		"host-id-remote-control-allowed",
	}
)

type workspaceSeedLedger struct {
	Shards map[string]workspaceSeedLedgerEntry `json:"shards"`
}

type workspaceSeedLedgerEntry struct {
	Version         int       `json:"version"`
	SourceOwnerHash string    `json:"source_owner_hash,omitempty"`
	SeededAt        time.Time `json:"seeded_at"`
}

func workspaceSeedLedgerKey(codexHome, targetHash string) string {
	return filepath.Clean(strings.TrimSpace(codexHome)) + "|" + strings.TrimSpace(targetHash)
}

func readWorkspaceSeedLedger(ledgerDir string) workspaceSeedLedger {
	out := workspaceSeedLedger{Shards: make(map[string]workspaceSeedLedgerEntry)}
	if strings.TrimSpace(ledgerDir) == "" {
		return out
	}
	raw, err := os.ReadFile(filepath.Join(ledgerDir, workspaceSeedLedgerFilename))
	if err != nil {
		return out
	}
	var parsed workspaceSeedLedger
	if json.Unmarshal(raw, &parsed) == nil && parsed.Shards != nil {
		out.Shards = parsed.Shards
	}
	return out
}

func writeWorkspaceSeedLedger(ledgerDir, codexHome, targetHash, sourceHash string) {
	if strings.TrimSpace(ledgerDir) == "" || strings.TrimSpace(targetHash) == "" {
		return
	}
	ledger := readWorkspaceSeedLedger(ledgerDir)
	ledger.Shards[workspaceSeedLedgerKey(codexHome, targetHash)] = workspaceSeedLedgerEntry{
		Version:         workspaceSeedSchemaVersion,
		SourceOwnerHash: sourceHash,
		SeededAt:        time.Now().UTC(),
	}
	raw, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		return
	}
	_ = atomicWriteFile(filepath.Join(ledgerDir, workspaceSeedLedgerFilename), raw, 0o600)
}

func isShardAlreadySeeded(ledgerDir, codexHome, targetHash string, globalRows map[string]string, atomScopes map[string]map[string]string) bool {
	if strings.TrimSpace(ledgerDir) == "" {
		return false
	}
	ledger := readWorkspaceSeedLedger(ledgerDir)
	entry, ok := ledger.Shards[workspaceSeedLedgerKey(codexHome, targetHash)]
	if !ok || entry.Version < workspaceSeedSchemaVersion {
		return false
	}
	// Only honor the ledger when the target shard still exists in the global state store;
	// if the store was reset or the shard was wiped, re-seed cleanly.
	targetScope := ownerAtomsScopePrefix + targetHash
	if len(atomScopes[targetScope]) > 0 {
		return true
	}
	if _, hasMarker := globalRows[targetScope]; hasMarker {
		return true
	}
	return false
}

// SeedDesktopWorkspaceState seeds local workspace UI state, project ordering,
// pinned threads, saved workspace roots, SSH remote auto-connect preferences,
// and sidebar Recents visibility into the active ChatGPT Relay owner shard
// inside codexHome/.codex-global-state.sqlite (or legacy .codex-global-state.json).
//
// Invariants:
//   - Never creates .codex-global-state.{sqlite,json} if absent.
//   - Never modifies any row belonging to the user's personal or other source shards.
//   - Never copies cloud/account-coupled keys (chatgpt-sidebar-state-v2, etc.).
//   - Never overwrites settings already chosen in the target Relay shard.
func SeedDesktopWorkspaceState(codexHome string, b *config.Binding) (*WorkspaceSeedResult, error) {
	return SeedDesktopWorkspaceStateWithLedger(codexHome, "", b)
}

// SeedDesktopWorkspaceStateWithLedger behaves like SeedDesktopWorkspaceState while
// recording a one-time per-shard ledger entry inside ledgerDir (e.g. ~/.chatgpt-relay)
// so intentional user deletions or emptied arrays (e.g. unpinning all threads or
// clearing workspace roots) inside the Relay shard are never resurrected on future launches.
func SeedDesktopWorkspaceStateWithLedger(codexHome, ledgerDir string, b *config.Binding) (*WorkspaceSeedResult, error) {
	if b == nil {
		return &WorkspaceSeedResult{Skipped: true}, nil
	}
	userID, accountID := dummyauth.ResolveIdentityIDs(dummyauth.Identity{
		DeviceID:       b.DeviceID,
		DummyAccountID: b.DummyAccountID,
		DummyUserID:    b.DummyUserID,
		Email:          b.EmployeeEmail,
		PlanType:       b.PlanType,
		HMACSecret:     b.DummyJWTSecret,
	})
	targetHash := DesktopOwnerHash(userID, accountID)
	if targetHash == "" {
		return &WorkspaceSeedResult{Skipped: true}, nil
	}

	if strings.TrimSpace(codexHome) == "" {
		shared, err := config.SharedCodexHome()
		if err != nil {
			return &WorkspaceSeedResult{Skipped: true}, err
		}
		codexHome = shared
	}

	workspaceSeedMu.Lock()
	defer workspaceSeedMu.Unlock()

	sqlitePath := filepath.Join(codexHome, codexGlobalStateSQLiteName)
	if info, err := os.Stat(sqlitePath); err == nil && !info.IsDir() {
		return seedDesktopWorkspaceSQLite(codexHome, ledgerDir, sqlitePath, targetHash)
	}

	jsonPath := filepath.Join(codexHome, codexGlobalStateJSONName)
	if info, err := os.Stat(jsonPath); err == nil && !info.IsDir() {
		return seedDesktopWorkspaceJSON(codexHome, ledgerDir, jsonPath, targetHash)
	}

	return &WorkspaceSeedResult{
		TargetOwnerHash: targetHash,
		Skipped:         true,
	}, nil
}

type workspaceSeedPlan struct {
	sourceOwnerHash string
	atomWrites      map[string]string
	globalWrites    map[string]string
}

func seedDesktopWorkspaceSQLite(codexHome, ledgerDir, dbPath, targetHash string) (*WorkspaceSeedResult, error) {
	res := &WorkspaceSeedResult{
		TargetOwnerHash: targetHash,
		Backend:         "sqlite",
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return res, fmt.Errorf("workspace state: open sqlite: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return res, fmt.Errorf("workspace state: acquire sqlite conn: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "PRAGMA busy_timeout = 3000"); err != nil {
		return res, fmt.Errorf("workspace state: set busy_timeout: %w", err)
	}

	var userVersion int
	if err := conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&userVersion); err != nil {
		return res, fmt.Errorf("workspace state: read user_version: %w", err)
	}
	if userVersion != 1 {
		res.Skipped = true
		return res, nil
	}

	var tableName string
	if err := conn.QueryRowContext(ctx, "SELECT name FROM sqlite_master WHERE type='table' AND name='settings'").Scan(&tableName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			res.Skipped = true
			return res, nil
		}
		return res, fmt.Errorf("workspace state: inspect schema: %w", err)
	}

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return res, fmt.Errorf("workspace state: begin immediate: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()

	globalRows := make(map[string]string)
	atomScopes := make(map[string]map[string]string)

	rows, err := conn.QueryContext(ctx, "SELECT scope, key, value FROM settings")
	if err != nil {
		return res, fmt.Errorf("workspace state: read settings: %w", err)
	}
	for rows.Next() {
		var scope, key, val string
		if err := rows.Scan(&scope, &key, &val); err != nil {
			_ = rows.Close()
			return res, fmt.Errorf("workspace state: scan row: %w", err)
		}
		if scope == "global" {
			globalRows[key] = val
		} else if strings.HasPrefix(scope, ownerAtomsScopePrefix) {
			m := atomScopes[scope]
			if m == nil {
				m = make(map[string]string)
				atomScopes[scope] = m
			}
			m[key] = val
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return res, fmt.Errorf("workspace state: iterate rows: %w", err)
	}
	_ = rows.Close()

	if isShardAlreadySeeded(ledgerDir, codexHome, targetHash, globalRows, atomScopes) {
		res.Skipped = true
		return res, nil
	}

	plan := planDesktopWorkspaceSeed(targetHash, globalRows, atomScopes)
	res.SourceOwnerHash = plan.sourceOwnerHash
	if len(plan.atomWrites) == 0 && len(plan.globalWrites) == 0 {
		if plan.sourceOwnerHash != "" || len(atomScopes[ownerAtomsScopePrefix+targetHash]) > 0 {
			writeWorkspaceSeedLedger(ledgerDir, codexHome, targetHash, plan.sourceOwnerHash)
		}
		return res, nil
	}

	upsertStmt, err := conn.PrepareContext(ctx, `INSERT INTO settings(scope, key, value) VALUES (?, ?, ?)
		ON CONFLICT(scope, key) DO UPDATE SET value = excluded.value
		WHERE settings.value IS NOT excluded.value`)
	if err != nil {
		return res, fmt.Errorf("workspace state: prepare upsert: %w", err)
	}
	defer upsertStmt.Close()

	targetScope := ownerAtomsScopePrefix + targetHash
	if len(plan.atomWrites) > 0 {
		// Mirror Desktop's GlobalStateStore.apply(): ensure the empty global marker row
		// exists alongside the scoped atom rows.
		if _, err := conn.ExecContext(ctx,
			`INSERT OR IGNORE INTO settings(scope, key, value) VALUES ('global', ?, '{}')`,
			targetScope,
		); err != nil {
			return res, fmt.Errorf("workspace state: write owner marker: %w", err)
		}
		atomKeys := sortedKeys(plan.atomWrites)
		for _, k := range atomKeys {
			if _, err := upsertStmt.ExecContext(ctx, targetScope, k, plan.atomWrites[k]); err != nil {
				return res, fmt.Errorf("workspace state: write atom %q: %w", k, err)
			}
			res.AtomsWritten++
		}
	}

	globalKeys := sortedKeys(plan.globalWrites)
	for _, k := range globalKeys {
		if _, err := upsertStmt.ExecContext(ctx, "global", k, plan.globalWrites[k]); err != nil {
			return res, fmt.Errorf("workspace state: write global %q: %w", k, err)
		}
		res.GlobalsWritten++
	}

	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return res, fmt.Errorf("workspace state: commit: %w", err)
	}
	committed = true
	writeWorkspaceSeedLedger(ledgerDir, codexHome, targetHash, plan.sourceOwnerHash)
	return res, nil
}

func seedDesktopWorkspaceJSON(codexHome, ledgerDir, jsonPath, targetHash string) (*WorkspaceSeedResult, error) {
	res := &WorkspaceSeedResult{
		TargetOwnerHash: targetHash,
		Backend:         "json",
	}

	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		return res, fmt.Errorf("workspace state: read json: %w", err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		res.Skipped = true
		return res, nil
	}

	globalRows := make(map[string]string, len(doc))
	atomScopes := make(map[string]map[string]string)

	for k, v := range doc {
		if strings.HasPrefix(k, ownerAtomsScopePrefix) {
			var atoms map[string]json.RawMessage
			if json.Unmarshal(v, &atoms) == nil && atoms != nil {
				m := make(map[string]string, len(atoms))
				for ak, av := range atoms {
					m[ak] = string(av)
				}
				atomScopes[k] = m
			}
			continue
		}
		globalRows[k] = string(v)
	}

	if isShardAlreadySeeded(ledgerDir, codexHome, targetHash, globalRows, atomScopes) {
		res.Skipped = true
		return res, nil
	}

	plan := planDesktopWorkspaceSeed(targetHash, globalRows, atomScopes)
	res.SourceOwnerHash = plan.sourceOwnerHash
	if len(plan.atomWrites) == 0 && len(plan.globalWrites) == 0 {
		if plan.sourceOwnerHash != "" || len(atomScopes[ownerAtomsScopePrefix+targetHash]) > 0 {
			writeWorkspaceSeedLedger(ledgerDir, codexHome, targetHash, plan.sourceOwnerHash)
		}
		return res, nil
	}

	targetScope := ownerAtomsScopePrefix + targetHash
	if len(plan.atomWrites) > 0 {
		targetAtoms := make(map[string]json.RawMessage)
		if existingRaw, ok := doc[targetScope]; ok {
			_ = json.Unmarshal(existingRaw, &targetAtoms)
			if targetAtoms == nil {
				targetAtoms = make(map[string]json.RawMessage)
			}
		}
		for _, k := range sortedKeys(plan.atomWrites) {
			targetAtoms[k] = json.RawMessage(plan.atomWrites[k])
			res.AtomsWritten++
		}
		encoded, err := marshalCompactJSON(targetAtoms)
		if err != nil {
			return res, fmt.Errorf("workspace state: encode target atoms: %w", err)
		}
		doc[targetScope] = json.RawMessage(encoded)
	}

	for _, k := range sortedKeys(plan.globalWrites) {
		doc[k] = json.RawMessage(plan.globalWrites[k])
		res.GlobalsWritten++
	}

	out, err := marshalCompactJSON(doc)
	if err != nil {
		return res, fmt.Errorf("workspace state: encode json: %w", err)
	}
	if err := atomicWriteFile(jsonPath, out, 0o600); err != nil {
		return res, fmt.Errorf("workspace state: write json: %w", err)
	}
	writeWorkspaceSeedLedger(ledgerDir, codexHome, targetHash, plan.sourceOwnerHash)
	return res, nil
}

func planDesktopWorkspaceSeed(targetHash string, globalRows map[string]string, atomScopes map[string]map[string]string) workspaceSeedPlan {
	plan := workspaceSeedPlan{
		atomWrites:   make(map[string]string),
		globalWrites: make(map[string]string),
	}

	targetScope := ownerAtomsScopePrefix + targetHash
	targetAtoms := atomScopes[targetScope]
	sourceHash := selectBestSourceOwnerHash(targetHash, globalRows, atomScopes)
	plan.sourceOwnerHash = sourceHash

	var sourceAtoms map[string]string
	if sourceHash != "" {
		sourceAtoms = atomScopes[ownerAtomsScopePrefix+sourceHash]
	}

	// 1. Copy missing scalar / UI layout atoms from source shard.
	if sourceAtoms != nil {
		for _, key := range allowCopyMissingAtoms {
			if _, exists := targetAtoms[key]; exists {
				continue
			}
			if val, ok := sourceAtoms[key]; ok && !isJSONNullOrEmpty(val) {
				plan.atomWrites[key] = val
			}
		}

		// Copy non-empty list atoms when missing or empty in target.
		for _, key := range allowCopyNonEmptyListAtoms {
			if !isMissingOrEmptyJSONArray(targetAtoms[key]) {
				continue
			}
			if val, ok := sourceAtoms[key]; ok && !isMissingOrEmptyJSONArray(val) {
				plan.atomWrites[key] = val
			}
		}

		// Copy unified sidebar list atoms strictly keeping local/remote Codex entries
		// (codex:*) and stripping cloud/account-coupled entries (chatgpt:*, space:*,
		// space-filter:*, dot:*, library:*, site:*, code-review:*, content-tab:*).
		for _, key := range allowFilteredListAtoms {
			if !isMissingOrEmptyJSONArray(targetAtoms[key]) {
				continue
			}
			if val, ok := sourceAtoms[key]; ok {
				if filtered, ok := filterLocalCodexStringArray(val); ok {
					plan.atomWrites[key] = filtered
				}
			}
		}

		// Copy prefix-matched local Codex atoms (e.g. sidebar-project-expanded-v1-codex:*).
		for _, key := range sortedKeys(sourceAtoms) {
			if !hasAnyPrefix(key, allowPrefixCopyMissingAtoms) {
				continue
			}
			if isCloudOrChatGPTHostKey(key) {
				continue
			}
			if _, exists := targetAtoms[key]; exists {
				continue
			}
			if val := sourceAtoms[key]; !isJSONNullOrEmpty(val) {
				plan.atomWrites[key] = val
			}
		}

		// Target-wins merge for map-valued local thread/workspace metadata atoms.
		for _, key := range allowMergeMapAtoms {
			srcVal, ok := sourceAtoms[key]
			if !ok || isJSONNullOrEmpty(srcVal) {
				continue
			}
			skipChatGPTHostObj := key == "recent-workspace-files-v3"
			if merged, changed := mergeLocalJSONObject(targetAtoms[key], srcVal, skipChatGPTHostObj); changed {
				plan.atomWrites[key] = merged
			}
		}
	}

	// 2. Recents visibility guard: in sidebarMode === "chatgpt" (driven by upstream
	// /backend-api/wham/work/settings), missing sidebar-recent-chat-source:chatgpt
	// defaults to { chatgpt: true, codex: false }, hiding all local Codex threads.
	// Seed "all" (or inherit "codex"/"all" from source) ONLY when missing/null in target.
	if isJSONNullOrEmpty(targetAtoms[sidebarRecentChatSourceKey]) {
		hasExistingState := sourceHash != "" ||
			len(targetAtoms) > 0 ||
			!isJSONNullOrEmpty(globalRows["local-projects"]) ||
			!isJSONNullOrEmpty(globalRows[legacySavedWorkspaceRootsKey])
		if hasExistingState {
			desired := `"all"`
			if sourceAtoms != nil {
				if srcChoice, ok := parseJSONString(sourceAtoms[sidebarRecentChatSourceKey]); ok && (srcChoice == "all" || srcChoice == "codex") {
					if enc, err := marshalCompactJSON(srcChoice); err == nil {
						desired = string(enc)
					}
				}
			}
			plan.atomWrites[sidebarRecentChatSourceKey] = desired
		}
	}

	// 3. Global owner-value keys (electron-owner-value:<name>:<hash>).
	if sourceHash != "" {
		for _, name := range allowCopyMissingOwnerValues {
			dstKey := ownerValueKeyPrefix + name + ":" + targetHash
			srcKey := ownerValueKeyPrefix + name + ":" + sourceHash
			if !isJSONNullOrEmpty(globalRows[dstKey]) {
				continue
			}
			if val, ok := globalRows[srcKey]; ok && !isJSONNullOrEmpty(val) {
				plan.globalWrites[dstKey] = val
			}
		}

		// selected-project: copy ONLY if type is NOT "chatgpt" (preserve local/remote project focus).
		dstSelKey := ownerValueKeyPrefix + "selected-project:" + targetHash
		srcSelKey := ownerValueKeyPrefix + "selected-project:" + sourceHash
		if isJSONNullOrEmpty(globalRows[dstSelKey]) {
			if val, ok := globalRows[srcSelKey]; ok && isNonChatGPTSelectedProject(val) {
				plan.globalWrites[dstSelKey] = val
			}
		}

		for _, name := range allowCopyNonEmptyListOwnerValues {
			dstKey := ownerValueKeyPrefix + name + ":" + targetHash
			srcKey := ownerValueKeyPrefix + name + ":" + sourceHash
			if !isMissingOrEmptyJSONArray(globalRows[dstKey]) {
				continue
			}
			if val, ok := globalRows[srcKey]; ok && !isMissingOrEmptyJSONArray(val) {
				plan.globalWrites[dstKey] = val
			}
		}

		for _, name := range allowMergeMapOwnerValues {
			dstKey := ownerValueKeyPrefix + name + ":" + targetHash
			srcKey := ownerValueKeyPrefix + name + ":" + sourceHash
			srcVal, ok := globalRows[srcKey]
			if !ok || isJSONNullOrEmpty(srcVal) {
				continue
			}
			if merged, changed := mergeLocalJSONObject(globalRows[dstKey], srcVal, false); changed {
				plan.globalWrites[dstKey] = merged
			}
		}

		// 4. Global account remote preferences (SSH auto-connect & remote workspace mappings).
		for _, name := range allowCopyMissingRemotePrefs {
			dstKey := ownerRemotePrefKeyPrefix + name + ":" + targetHash
			srcKey := ownerRemotePrefKeyPrefix + name + ":" + sourceHash
			if !isJSONNullOrEmpty(globalRows[dstKey]) {
				continue
			}
			if val, ok := globalRows[srcKey]; ok && !isJSONNullOrEmpty(val) {
				plan.globalWrites[dstKey] = val
			}
		}

		for _, name := range allowCopyNonEmptyListRemotePrefs {
			dstKey := ownerRemotePrefKeyPrefix + name + ":" + targetHash
			srcKey := ownerRemotePrefKeyPrefix + name + ":" + sourceHash
			if !isMissingOrEmptyJSONArray(globalRows[dstKey]) {
				continue
			}
			if val, ok := globalRows[srcKey]; ok && !isMissingOrEmptyJSONArray(val) {
				plan.globalWrites[dstKey] = val
			}
		}

		for _, name := range allowMergeMapRemotePrefs {
			dstKey := ownerRemotePrefKeyPrefix + name + ":" + targetHash
			srcKey := ownerRemotePrefKeyPrefix + name + ":" + sourceHash
			srcVal, ok := globalRows[srcKey]
			if !ok || isJSONNullOrEmpty(srcVal) {
				continue
			}
			if merged, changed := mergeLocalJSONObject(globalRows[dstKey], srcVal, false); changed {
				plan.globalWrites[dstKey] = merged
			}
		}
	}

	// 5. Fallback for older unmigrated Desktop builds: if target still lacks
	// electron-saved-workspace-roots, inherit legacy unsharded global key if present.
	dstRootsKey := ownerValueKeyPrefix + legacySavedWorkspaceRootsKey + ":" + targetHash
	if _, planned := plan.globalWrites[dstRootsKey]; !planned && isMissingOrEmptyJSONArray(globalRows[dstRootsKey]) {
		if legacyRoots, ok := globalRows[legacySavedWorkspaceRootsKey]; ok && !isMissingOrEmptyJSONArray(legacyRoots) {
			plan.globalWrites[dstRootsKey] = legacyRoots
		}
	}

	return plan
}

func selectBestSourceOwnerHash(targetHash string, globalRows map[string]string, atomScopes map[string]map[string]string) string {
	candidates := make(map[string]struct{})
	addCandidate := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" || h == targetHash || h == signedOutOwnerID {
			return
		}
		candidates[h] = struct{}{}
	}

	for scope := range atomScopes {
		if strings.HasPrefix(scope, ownerAtomsScopePrefix) {
			addCandidate(strings.TrimPrefix(scope, ownerAtomsScopePrefix))
		}
	}
	for k := range globalRows {
		if strings.HasPrefix(k, ownerValueKeyPrefix) || strings.HasPrefix(k, ownerRemotePrefKeyPrefix) {
			if idx := strings.LastIndexByte(k, ':'); idx > 0 && idx+1 < len(k) {
				addCandidate(k[idx+1:])
			}
		}
	}
	if len(candidates) == 0 {
		return ""
	}

	currentOwner, _ := parseJSONString(globalRows[rendererContentOwnerKey])

	bestHash := ""
	bestScore := -1
	for _, h := range sortedSetKeys(candidates) {
		score := scoreOwnerShard(h, currentOwner, globalRows, atomScopes[ownerAtomsScopePrefix+h])
		if score > bestScore {
			bestScore = score
			bestHash = h
		}
	}
	if bestScore <= 0 {
		return ""
	}
	return bestHash
}

func scoreOwnerShard(ownerHash, currentOwner string, globalRows map[string]string, atoms map[string]string) int {
	score := 0
	if atoms != nil {
		score += len(atoms)
		if v, ok := atoms["unified-sidebar-project-order-v1"]; ok {
			if n := countLocalCodexArrayItems(v); n > 0 {
				score += 1000 + n*10
			}
		}
		if v, ok := atoms["app-server-pinned-thread-order-v1"]; ok {
			if n := countJSONArrayItems(v); n > 0 {
				score += 300 + n*5
			}
		}
		if !isJSONNullOrEmpty(atoms["home-composer-mode-v1"]) {
			score += 100
		}
		for k := range atoms {
			if strings.HasPrefix(k, "sidebar-project-expanded-v1-codex:") {
				score += 20
			}
		}
	}
	if v, ok := globalRows[ownerValueKeyPrefix+legacySavedWorkspaceRootsKey+":"+ownerHash]; ok {
		if n := countJSONArrayItems(v); n > 0 {
			score += 500 + n*5
		}
	}
	if v, ok := globalRows[ownerRemotePrefKeyPrefix+"remote-connection-auto-connect-by-host-id:"+ownerHash]; ok {
		if n := countJSONObjectKeys(v); n > 0 {
			score += 200 + n*10
		}
	}
	if v, ok := globalRows[ownerValueKeyPrefix+"thread-workspace-root-hints:"+ownerHash]; ok {
		if n := countJSONObjectKeys(v); n > 0 {
			bonus := n
			if bonus > 200 {
				bonus = 200
			}
			score += bonus
		}
	}
	if ownerHash != "" && ownerHash == currentOwner && score > 0 {
		score += 50
	}
	return score
}

func isJSONNullOrEmpty(raw string) bool {
	s := strings.TrimSpace(raw)
	return s == "" || s == "null"
}

func isMissingOrEmptyJSONArray(raw string) bool {
	if isJSONNullOrEmpty(raw) {
		return true
	}
	var arr []json.RawMessage
	if err := json.Unmarshal([]byte(raw), &arr); err != nil {
		return true
	}
	return len(arr) == 0
}

func countJSONArrayItems(raw string) int {
	var arr []json.RawMessage
	if err := json.Unmarshal([]byte(raw), &arr); err != nil {
		return 0
	}
	return len(arr)
}

func isLocalCodexUnifiedItem(item string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(item)), "codex:")
}

func countLocalCodexArrayItems(raw string) int {
	var arr []string
	if err := json.Unmarshal([]byte(raw), &arr); err != nil {
		return 0
	}
	n := 0
	for _, item := range arr {
		if isLocalCodexUnifiedItem(item) {
			n++
		}
	}
	return n
}

func countJSONObjectKeys(raw string) int {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return 0
	}
	return len(obj)
}

func parseJSONString(raw string) (string, bool) {
	if isJSONNullOrEmpty(raw) {
		return "", false
	}
	var s string
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return "", false
	}
	return s, true
}

func filterLocalCodexStringArray(raw string) (string, bool) {
	var arr []string
	if err := json.Unmarshal([]byte(raw), &arr); err != nil || len(arr) == 0 {
		return "", false
	}
	filtered := make([]string, 0, len(arr))
	for _, item := range arr {
		if !isLocalCodexUnifiedItem(item) {
			continue
		}
		filtered = append(filtered, item)
	}
	if len(filtered) == 0 {
		return "", false
	}
	enc, err := marshalCompactJSON(filtered)
	if err != nil {
		return "", false
	}
	return string(enc), true
}

func isNonChatGPTSelectedProject(raw string) bool {
	if isJSONNullOrEmpty(raw) {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil || obj == nil {
		return false
	}
	typ, _ := obj["type"].(string)
	typ = strings.ToLower(strings.TrimSpace(typ))
	return typ != "" && typ != "chatgpt"
}

func mergeLocalJSONObject(targetRaw, sourceRaw string, skipChatGPTHostObj bool) (string, bool) {
	var src map[string]json.RawMessage
	if err := json.Unmarshal([]byte(sourceRaw), &src); err != nil || len(src) == 0 {
		return "", false
	}
	dst := make(map[string]json.RawMessage)
	if !isJSONNullOrEmpty(targetRaw) {
		if err := json.Unmarshal([]byte(targetRaw), &dst); err != nil || dst == nil {
			// Target holds a non-object value: do not clobber.
			return "", false
		}
	}
	added := false
	for k, v := range src {
		if _, exists := dst[k]; exists {
			continue
		}
		if isCloudOrChatGPTHostKey(k) {
			continue
		}
		if skipChatGPTHostObj && isChatGPTHostJSONObject(v) {
			continue
		}
		dst[k] = v
		added = true
	}
	if !added {
		return "", false
	}
	enc, err := marshalCompactJSON(dst)
	if err != nil {
		return "", false
	}
	return string(enc), true
}

func isCloudOrChatGPTHostKey(key string) bool {
	low := strings.ToLower(strings.TrimSpace(key))
	if low == "" {
		return false
	}
	if low == "chatgpt" || low == "durable" ||
		strings.HasSuffix(low, ":chatgpt") ||
		strings.HasSuffix(low, ":durable") ||
		strings.Contains(low, "chatgpt:") ||
		strings.Contains(low, `"chatgpt"`) ||
		strings.Contains(low, `"durable"`) {
		return true
	}
	for _, prefix := range []string{"space:", "space-filter:", "dot:", "library:", "site:"} {
		if strings.HasPrefix(low, prefix) || strings.Contains(low, `"`+prefix) {
			return true
		}
	}
	return false
}

func isChatGPTHostJSONObject(raw json.RawMessage) bool {
	var obj struct {
		HostID   string `json:"hostId"`
		ThreadID string `json:"threadId"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return false
	}
	return isCloudOrChatGPTHostKey(obj.HostID) || isCloudOrChatGPTHostKey(obj.ThreadID)
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedSetKeys(m map[string]struct{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
