package wire

import "time"

// UsageTotals contains additive metadata only. Cached tokens are a subset of
// input tokens. CacheInputTokens excludes inputs with no reported breakdown.
// CacheRate* measures this request's cached share of reported input.
// CacheHits counts requests with a positive read. An explicit zero read is
// included in both denominators, missing or invalid samples in neither.
// Writes partition input separately. CacheWrite12hTokens is a subset of writes.
type UsageTotals struct {
	StandardSpeedCredits      float64 `json:"standard_speed_credits,omitempty"`
	StandardSpeedRequests     int64   `json:"standard_speed_requests,omitempty"`
	ImageInputTokens          int64   `json:"image_input_tokens,omitempty"`
	ImageTextInputTokens      int64   `json:"image_text_input_tokens,omitempty"`
	ImageUnsplitTokens        int64   `json:"image_unsplit_tokens,omitempty"`
	PlanAdjustmentUSD         float64 `json:"plan_adjustment_usd,omitempty"`
	MissingPlanRates          int64   `json:"missing_plan_rates,omitempty"`
	FastPurchasedCredits      float64 `json:"fast_purchased_credits,omitempty"`
	UltrafastPurchasedCredits float64 `json:"ultrafast_purchased_credits,omitempty"`

	// Plan estimates are additive and separate from API-equivalent USD.
	FastIncludedRequests      int64   `json:"fast_included_requests,omitempty"`
	FastStandardCredits       float64 `json:"fast_standard_credits,omitempty"`
	FastIncludedCredits       float64 `json:"fast_included_credits,omitempty"`
	UltrafastIncludedRequests int64   `json:"ultrafast_included_requests,omitempty"`
	UltrafastStandardCredits  float64 `json:"ultrafast_standard_credits,omitempty"`
	UltrafastIncludedCredits  float64 `json:"ultrafast_included_credits,omitempty"`
	MissingSpeedCredits       int64   `json:"missing_speed_credits,omitempty"`

	FastSelectedRequests      int64   `json:"fast_selected_requests,omitempty"`
	UltrafastSelectedRequests int64   `json:"ultrafast_selected_requests,omitempty"`
	TierChangedRequests       int64   `json:"tier_changed_requests,omitempty"`
	TierEstimatedRequests     int64   `json:"tier_estimated_requests,omitempty"`
	FastStandardUSD           float64 `json:"fast_standard_usd,omitempty"`
	UltrafastStandardUSD      float64 `json:"ultrafast_standard_usd,omitempty"`
	FastRequests              int64   `json:"fast_requests,omitempty"`
	UltrafastRequests         int64   `json:"ultrafast_requests,omitempty"`
	TierUnpricedRequests      int64   `json:"tier_unpriced_requests,omitempty"`
	FastUSD                   float64 `json:"fast_usd,omitempty"`
	UltrafastUSD              float64 `json:"ultrafast_usd,omitempty"`
	StandardUSD               float64 `json:"standard_usd,omitempty"`
	TierExtraUSD              float64 `json:"tier_extra_usd,omitempty"`
	LocalRequests             int64   `json:"local_requests,omitempty"`
	LocalInputTokens          int64   `json:"local_input_tokens,omitempty"`
	LocalOutputTokens         int64   `json:"local_output_tokens,omitempty"`
	RequestCount              int64   `json:"request_count"`
	ErrorCount                int64   `json:"error_count"`
	MeteredRequests           int64   `json:"metered_requests"`
	InputTokens               int64   `json:"input_tokens"`
	OutputTokens              int64   `json:"output_tokens"`
	CachedTokens              int64   `json:"cached_tokens"`
	CacheInputTokens          int64   `json:"cache_input_tokens"`
	CacheReports              int64   `json:"cache_reports"`
	CacheWriteTokens          int64   `json:"cache_write_tokens,omitempty"`
	CacheWrite1hTokens        int64   `json:"cache_write_1h_tokens,omitempty"`
	OutputSplitReports        int64   `json:"output_split_reports,omitempty"`
	ReasoningOutputTokens     int64   `json:"reasoning_output_tokens"`
	TextOutputTokens          int64   `json:"text_output_tokens"`
	CacheWrite12hTokens       int64   `json:"cache_write_12h_tokens,omitempty"`
	CacheWriteUSD             float64 `json:"cache_write_usd,omitempty"`
	CacheHits                 int64   `json:"cache_hits"`
	CacheRateTokens           int64   `json:"cache_rate_tokens"`
	CacheRateBaseTokens       int64   `json:"cache_rate_base_tokens"`
	CacheRateReports          int64   `json:"cache_rate_reports"`
	PricedTokens              int64   `json:"priced_tokens"`
	PricedCacheReports        int64   `json:"priced_cache_reports"`
	InputUSD                  float64 `json:"input_usd"`
	CacheUSD                  float64 `json:"cache_usd"`
	OutputUSD                 float64 `json:"output_usd"`
	EstimatedUSD              float64 `json:"estimated_usd"`
	SavedUSD                  float64 `json:"saved_usd"`
}

func (t *UsageTotals) Add(v UsageTotals) {
	t.StandardSpeedCredits += v.StandardSpeedCredits
	t.StandardSpeedRequests += v.StandardSpeedRequests
	t.ImageInputTokens += v.ImageInputTokens
	t.ImageTextInputTokens += v.ImageTextInputTokens
	t.ImageUnsplitTokens += v.ImageUnsplitTokens
	t.PlanAdjustmentUSD += v.PlanAdjustmentUSD
	t.MissingPlanRates += v.MissingPlanRates
	t.FastPurchasedCredits += v.FastPurchasedCredits
	t.UltrafastPurchasedCredits += v.UltrafastPurchasedCredits
	t.FastIncludedRequests += v.FastIncludedRequests
	t.FastStandardCredits += v.FastStandardCredits
	t.FastIncludedCredits += v.FastIncludedCredits
	t.UltrafastIncludedRequests += v.UltrafastIncludedRequests
	t.UltrafastStandardCredits += v.UltrafastStandardCredits
	t.UltrafastIncludedCredits += v.UltrafastIncludedCredits
	t.MissingSpeedCredits += v.MissingSpeedCredits

	t.FastSelectedRequests += v.FastSelectedRequests
	t.UltrafastSelectedRequests += v.UltrafastSelectedRequests
	t.TierChangedRequests += v.TierChangedRequests
	t.TierEstimatedRequests += v.TierEstimatedRequests
	t.FastStandardUSD += v.FastStandardUSD
	t.UltrafastStandardUSD += v.UltrafastStandardUSD
	t.FastRequests += v.FastRequests
	t.UltrafastRequests += v.UltrafastRequests
	t.TierUnpricedRequests += v.TierUnpricedRequests
	t.FastUSD += v.FastUSD
	t.UltrafastUSD += v.UltrafastUSD
	t.StandardUSD += v.StandardUSD
	t.TierExtraUSD += v.TierExtraUSD
	t.RequestCount += v.RequestCount
	t.ErrorCount += v.ErrorCount
	t.MeteredRequests += v.MeteredRequests
	t.LocalRequests += v.LocalRequests
	t.LocalInputTokens += v.LocalInputTokens
	t.LocalOutputTokens += v.LocalOutputTokens
	t.InputTokens += v.InputTokens
	t.OutputTokens += v.OutputTokens
	t.CachedTokens += v.CachedTokens
	t.CacheInputTokens += v.CacheInputTokens
	t.CacheReports += v.CacheReports
	t.CacheWriteTokens += v.CacheWriteTokens
	t.CacheWrite12hTokens += v.CacheWrite12hTokens
	t.CacheWrite1hTokens += v.CacheWrite1hTokens
	t.OutputSplitReports += v.OutputSplitReports
	t.ReasoningOutputTokens += v.ReasoningOutputTokens
	t.TextOutputTokens += v.TextOutputTokens
	t.CacheWriteUSD += v.CacheWriteUSD
	t.CacheHits += v.CacheHits
	t.CacheRateTokens += v.CacheRateTokens
	t.CacheRateBaseTokens += v.CacheRateBaseTokens
	t.CacheRateReports += v.CacheRateReports
	t.PricedTokens += v.PricedTokens
	t.PricedCacheReports += v.PricedCacheReports
	t.InputUSD += v.InputUSD
	t.CacheUSD += v.CacheUSD
	t.OutputUSD += v.OutputUSD
	t.EstimatedUSD += v.EstimatedUSD
	t.SavedUSD += v.SavedUSD
}

type UsageGroup struct {
	Key string `json:"key"`
	UsageTotals
}

// UsageSnapshot may be returned to one employee or device. It deliberately
// contains no employee, account or device identifiers, paths or request text.
type UsageSnapshot struct {
	Since          time.Time `json:"since"`
	Until          time.Time `json:"until"`
	HistoryLimited bool      `json:"history_limited,omitempty"`
	UsageTotals
	ByProduct []UsageGroup `json:"by_product"`
	ByModel   []UsageGroup `json:"by_model"`
}

// OutputSplit partitions the existing billable output. Missing details stay
// unknown. The non-reasoning remainder may include tool arguments and formatting.
func OutputSplit(total int64, reasoning *int64) (*int64, *int64) {
	if reasoning == nil || *reasoning < 0 || *reasoning > total {
		return nil, nil
	}
	return reasoning, new(total - *reasoning)
}
