package launcher

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
)

const codexMaxCtxCacheETagSuffix = "-maxctx"

// PromoteCachedCodexModelContextWindows updates an existing models_cache.json
// inside codexHome (if present) so every cached model whose upstream metadata
// reports max_context_window > context_window immediately starts at its official
// maximum context window even before the background /backend-api/codex/models
// refresh completes.
//
// It never creates models_cache.json if missing, never touches config.toml, and
// uses zero hardcoded model slugs or fixed context numbers.
func PromoteCachedCodexModelContextWindows(codexHome string) bool {
	codexHome = strings.TrimSpace(codexHome)
	if codexHome == "" {
		return false
	}
	cachePath := filepath.Join(codexHome, "models_cache.json")
	raw, err := os.ReadFile(cachePath)
	if err != nil || len(raw) == 0 {
		return false
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false
	}
	modelsAny, ok := doc["models"].([]any)
	if !ok || len(modelsAny) == 0 {
		return false
	}
	changed := false
	for _, entry := range modelsAny {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		maxCtx, okMax := jsonPositiveInt64(m["max_context_window"])
		if !okMax || maxCtx <= 0 {
			continue
		}
		origCtx, okCtx := jsonPositiveInt64(m["context_window"])
		if okCtx && origCtx >= maxCtx {
			continue
		}
		m["context_window"] = maxCtx
		changed = true
		if origAuto, okAuto := jsonPositiveInt64(m["auto_compact_token_limit"]); okAuto && okCtx && origCtx > 0 && origAuto < origCtx {
			scaled := int64(math.Round(float64(origAuto) * float64(maxCtx) / float64(origCtx)))
			if scaled > maxCtx {
				scaled = maxCtx
			}
			if scaled > origAuto {
				m["auto_compact_token_limit"] = scaled
			}
		}
	}
	if !changed {
		return false
	}
	// Clear pre-maxctx cached ETag so the next refresh cleanly adopts the
	// gateway's -maxctx ETag rather than keeping an outdated tag.
	if etag, ok := doc["etag"].(string); ok && etag != "" && !strings.Contains(etag, codexMaxCtxCacheETagSuffix) {
		doc["etag"] = nil
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		return false
	}
	if err := atomicWriteFile(cachePath, encoded, 0o600); err != nil {
		return false
	}
	return true
}

func jsonPositiveInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if n > 0 && n < float64(math.MaxInt64/2) && math.Trunc(n) == n {
			return int64(n), true
		}
	case int64:
		if n > 0 {
			return n, true
		}
	case int:
		if n > 0 {
			return int64(n), true
		}
	case json.Number:
		if iv, err := n.Int64(); err == nil && iv > 0 {
			return iv, true
		}
	}
	return 0, false
}
