package launcher

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"chatgpt-relay/internal/client/config"
)

const (
	codexStateSQLiteName      = "state_5.sqlite"
	codexRolloutHeaderMaxLine = 16
)

// ReconcileManagedCodexThreadsOnRestore ensures conversations created while under
// ChatGPT Relay control can be seamlessly listed, resumed, and continued after
// Safe Exit / config restoration.
func ReconcileManagedCodexThreadsOnRestore(codexHome, relayAccountID, relayUserID string) (int, error) {
	return ReconcileManagedCodexThreadsForActiveConfig(codexHome, relayAccountID, relayUserID)
}

// ReconcileManagedCodexThreadsForActiveConfig aligns all Relay-owned threads in
// Codex's state_<N>.sqlite database(s) and rollout-*.jsonl session_meta headers
// with the currently active model_provider in codexHome/config.toml.
//
// Works symmetrically in BOTH directions:
//   - On Safe Exit / restore: migrates Relay-owned threads to the user's restored
//     provider (e.g. cc-switch "custom", third-party "custom", or "openai").
//   - On entering/re-entering Relay: if Relay neutralized a third-party custom
//     provider to "openai", aligns previously restored Relay-owned threads back
//     to "openai" so they remain visible in thread/list and directly continuable.
//
// Strictly scopes mutations to Relay-owned threads (creator_account_id matching
// acc_rly_* or relayAccountID, creator_user_id matching user-relay-* or
// relayUserID, or model_provider="relay") and NEVER touches personal non-Relay
// threads. To prevent SQLite/rollout desync (which causes Codex Desktop to drop
// a thread from thread/list), a thread's SQLite row is updated ONLY when its
// rollout file either does not exist or succeeded in rewriting atomically.
func ReconcileManagedCodexThreadsForActiveConfig(codexHome, relayAccountID, relayUserID string) (int, error) {
	codexHome = strings.TrimSpace(codexHome)
	if codexHome == "" {
		return 0, nil
	}
	dbPaths := discoverCodexStateSQLitePaths(codexHome)
	if len(dbPaths) == 0 {
		return 0, nil
	}

	targetProvider, configuredProviders, err := config.ResolveActiveCodexModelProvider(codexHome)
	if err != nil {
		// Never mutate thread metadata if config.toml is unreadable or corrupted.
		return 0, nil
	}
	targetProvider = strings.TrimSpace(targetProvider)
	if targetProvider == "" || !configuredProviders[targetProvider] {
		targetProvider = "openai"
	}

	totalUpdated := 0
	var firstErr error
	for _, dbPath := range dbPaths {
		n, rerr := reconcileCodexStateSQLiteFile(dbPath, targetProvider, relayAccountID, relayUserID)
		totalUpdated += n
		if rerr != nil && firstErr == nil {
			firstErr = rerr
		}
	}
	return totalUpdated, firstErr
}

// discoverCodexStateSQLitePaths finds all Codex state_<N>.sqlite databases inside
// codexHome (e.g. state_5.sqlite, future state_6.sqlite), sorted by schema number
// descending while strictly ignoring .bak / .wal / .shm files.
func discoverCodexStateSQLitePaths(codexHome string) []string {
	entries, err := os.ReadDir(codexHome)
	if err != nil {
		return nil
	}
	type numberedDB struct {
		num  int
		path string
	}
	var found []numberedDB
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		low := strings.ToLower(name)
		if !strings.HasPrefix(low, "state_") || !strings.HasSuffix(low, ".sqlite") {
			continue
		}
		mid := low[len("state_") : len(low)-len(".sqlite")]
		if mid == "" {
			continue
		}
		num, perr := strconv.Atoi(mid)
		if perr != nil || num < 0 {
			continue
		}
		found = append(found, numberedDB{
			num:  num,
			path: filepath.Join(codexHome, name),
		})
	}
	slices.SortFunc(found, func(a, b numberedDB) int {
		if a.num != b.num {
			return b.num - a.num
		}
		return strings.Compare(a.path, b.path)
	})
	out := make([]string, 0, len(found))
	for _, item := range found {
		out = append(out, item.path)
	}
	return out
}

func reconcileCodexStateSQLiteFile(dbPath, targetProvider, relayAccountID, relayUserID string) (int, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return 0, fmt.Errorf("launcher: open %s: %w", dbPath, err)
	}
	defer db.Close()
	// Pin to one SQLite connection so PRAGMA busy_timeout applies to every query
	// and transaction, and avoid URI query-string encoding pitfalls on Windows paths
	// containing spaces, CJK usernames, '#', or '%'.
	db.SetMaxOpenConns(1)
	_, _ = db.Exec("PRAGMA busy_timeout = 5000")

	hasCreatorAcct, hasCreatorUser, hasRolloutPath, hasModelProvider, err := inspectCodexThreadsSchema(db)
	if err != nil || !hasModelProvider {
		return 0, err
	}

	type candidateThread struct {
		id            string
		modelProvider string
		rolloutPath   string
	}

	var conds []string
	var args []any
	conds = append(conds, "model_provider = 'relay'")
	if hasCreatorAcct {
		conds = append(conds, "creator_account_id LIKE 'acc_rly_%'")
		if acct := strings.TrimSpace(relayAccountID); acct != "" {
			conds = append(conds, "creator_account_id = ?")
			args = append(args, acct)
		}
	}
	if hasCreatorUser {
		conds = append(conds, "creator_user_id LIKE 'user-relay-%'")
		if uid := strings.TrimSpace(relayUserID); uid != "" {
			conds = append(conds, "creator_user_id = ?")
			args = append(args, uid)
		}
	}

	rolloutCol := "''"
	if hasRolloutPath {
		rolloutCol = "COALESCE(rollout_path, '')"
	}
	query := fmt.Sprintf(
		"SELECT id, COALESCE(model_provider, ''), %s FROM threads WHERE (%s) AND COALESCE(model_provider, '') <> ?",
		rolloutCol,
		strings.Join(conds, " OR "),
	)
	args = append(args, targetProvider)

	rows, err := db.Query(query, args...)
	if err != nil {
		return 0, fmt.Errorf("launcher: query managed codex threads: %w", err)
	}
	var candidates []candidateThread
	for rows.Next() {
		var c candidateThread
		if scanErr := rows.Scan(&c.id, &c.modelProvider, &c.rolloutPath); scanErr != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("launcher: scan managed codex thread: %w", scanErr)
		}
		if strings.TrimSpace(c.modelProvider) == targetProvider {
			continue
		}
		candidates = append(candidates, c)
	}
	if closeErr := rows.Close(); closeErr != nil {
		return 0, closeErr
	}
	if len(candidates) == 0 {
		return 0, nil
	}

	// 1. Update rollout JSONL session_meta atomically first via O(1)-RAM streaming.
	//    If an existing rollout file fails to update (e.g. locked by a running process),
	//    do NOT update that thread's SQLite row so SQLite and rollout never desync.
	var ready []candidateThread
	var firstRolloutErr error
	for _, c := range candidates {
		rp := normalizeCodexRolloutPath(c.rolloutPath)
		if rp != "" {
			if rerr := updateCodexRolloutSessionProvider(rp, strings.TrimSpace(c.modelProvider), targetProvider); rerr != nil {
				if firstRolloutErr == nil {
					firstRolloutErr = fmt.Errorf("launcher: update rollout %s: %w", rp, rerr)
				}
				continue
			}
		}
		ready = append(ready, c)
	}
	if len(ready) == 0 {
		return 0, firstRolloutErr
	}

	// 2. Update state_<N>.sqlite inside a single transaction for all ready threads.
	tx, err := db.Begin()
	if err != nil {
		return 0, fmt.Errorf("launcher: begin codex thread provider reconcile tx: %w", err)
	}
	stmt, err := tx.Prepare("UPDATE threads SET model_provider = ? WHERE id = ?")
	if err != nil {
		_ = tx.Rollback()
		return 0, fmt.Errorf("launcher: prepare codex thread provider update: %w", err)
	}
	updated := 0
	for _, c := range ready {
		res, execErr := stmt.Exec(targetProvider, c.id)
		if execErr != nil {
			_ = stmt.Close()
			_ = tx.Rollback()
			return 0, fmt.Errorf("launcher: update thread %s model_provider: %w", c.id, execErr)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			updated++
		}
	}
	if err := stmt.Close(); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("launcher: commit codex thread provider reconcile tx: %w", err)
	}
	// Best-effort WAL checkpoint so newly launched Codex Desktop sees committed rows cleanly.
	_, _ = db.Exec("PRAGMA wal_checkpoint(PASSIVE)")
	return updated, firstRolloutErr
}

func inspectCodexThreadsSchema(db *sql.DB) (hasCreatorAcct, hasCreatorUser, hasRolloutPath, hasModelProvider bool, err error) {
	rows, err := db.Query("PRAGMA table_info(threads)")
	if err != nil {
		return false, false, false, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull int
		var dflt sql.NullString
		var pk int
		if scanErr := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); scanErr != nil {
			return false, false, false, false, scanErr
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "creator_account_id":
			hasCreatorAcct = true
		case "creator_user_id":
			hasCreatorUser = true
		case "rollout_path":
			hasRolloutPath = true
		case "model_provider":
			hasModelProvider = true
		}
	}
	return hasCreatorAcct, hasCreatorUser, hasRolloutPath, hasModelProvider, rows.Err()
}

func normalizeCodexRolloutPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	// Strip standard Windows extended-length prefix when path length is ordinary
	// so os.CreateTemp in the sibling directory works cleanly across Go/Windows APIs.
	if strings.HasPrefix(p, `\\?\`) && len(p) < 240 && !strings.HasPrefix(strings.ToLower(p), `\\?\unc\`) {
		p = p[4:]
	}
	return p
}

// updateCodexRolloutSessionProvider rewrites payload.model_provider on leading
// session_meta JSONL lines using O(1)-RAM streaming (bufio.Reader + io.CopyBuffer
// + fsync + atomic rename), preserving all remaining lines, line endings, HTML
// characters, and large integers verbatim. Untouched files are closed immediately
// after reading only the leading header lines.
func updateCodexRolloutSessionProvider(rolloutPath, expectedOld, targetProvider string) error {
	srcFile, err := os.Open(rolloutPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	closedSrc := false
	closeSrc := func() {
		if !closedSrc {
			closedSrc = true
			_ = srcFile.Close()
		}
	}
	defer closeSrc()

	br := bufio.NewReaderSize(srcFile, 64*1024)
	var headerOut bytes.Buffer
	changed := false
	eofReached := false

	for lineNum := 1; lineNum <= codexRolloutHeaderMaxLine; lineNum++ {
		rawLine, rerr := br.ReadBytes('\n')
		if len(rawLine) == 0 && errors.Is(rerr, io.EOF) {
			eofReached = true
			break
		}
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return rerr
		}
		// Never touch a NUL-corrupted header.
		if bytes.IndexByte(rawLine, 0) >= 0 {
			return nil
		}

		seg := rawLine
		var eol []byte
		if len(seg) > 0 && seg[len(seg)-1] == '\n' {
			if len(seg) >= 2 && seg[len(seg)-2] == '\r' {
				eol = seg[len(seg)-2:]
				seg = seg[:len(seg)-2]
			} else {
				eol = seg[len(seg)-1:]
				seg = seg[:len(seg)-1]
			}
		}

		if bytes.Contains(seg, []byte(`"session_meta"`)) {
			if updatedLine, ok := rewriteSessionMetaProviderLine(seg, expectedOld, targetProvider); ok {
				headerOut.Write(updatedLine)
				headerOut.Write(eol)
				changed = true
				if errors.Is(rerr, io.EOF) {
					eofReached = true
					break
				}
				continue
			}
		}
		headerOut.Write(seg)
		headerOut.Write(eol)
		if errors.Is(rerr, io.EOF) {
			eofReached = true
			break
		}
	}

	if !changed {
		return nil
	}

	dir := filepath.Dir(rolloutPath)
	tmp, err := os.CreateTemp(dir, ".tmp-rollout-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()
	_ = tmp.Chmod(0o600)

	if _, err := tmp.Write(headerOut.Bytes()); err != nil {
		_ = tmp.Close()
		return err
	}
	if !eofReached {
		copyBuf := make([]byte, 64*1024)
		if _, err := io.CopyBuffer(tmp, br, copyBuf); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// Release source handle before os.Rename (required on Windows).
	closeSrc()

	var renameErr error
	for attempt := 0; attempt < 6; attempt++ {
		renameErr = os.Rename(tmpName, rolloutPath)
		if renameErr == nil || !config.IsTransientFileLockError(renameErr) {
			break
		}
		time.Sleep(time.Duration(40*(attempt+1)) * time.Millisecond)
	}
	if renameErr != nil {
		return renameErr
	}
	cleanupTmp = false
	return nil
}

func rewriteSessionMetaProviderLine(line []byte, expectedOld, targetProvider string) ([]byte, bool) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var envelope map[string]any
	if err := dec.Decode(&envelope); err != nil {
		return nil, false
	}
	if typ, _ := envelope["type"].(string); typ != "session_meta" {
		return nil, false
	}
	payload, ok := envelope["payload"].(map[string]any)
	if !ok || payload == nil {
		return nil, false
	}
	cur, _ := payload["model_provider"].(string)
	if cur == targetProvider {
		return nil, false
	}
	if expectedOld != "" && cur != "" && cur != expectedOld && cur != "openai" && cur != "relay" {
		return nil, false
	}
	payload["model_provider"] = targetProvider
	var buf bytes.Buffer
	buf.Grow(len(line) + 32)
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(envelope); err != nil {
		return nil, false
	}
	encoded := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	return encoded, true
}
