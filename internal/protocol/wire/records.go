package wire

import "time"

// AuditSnapshot holds only observations associated with this turn. Never serialize
// upstream JSON, error text, account identifiers or the current live quota here.
type AuditSnapshot struct {
	RequestIssue         string `json:"request_issue,omitempty"`
	RequestedServiceTier string `json:"requested_service_tier,omitempty"`
	ServiceTier          string `json:"service_tier,omitempty"`
	ServiceTierSource    string `json:"service_tier_source,omitempty"`
	TransportFailure     string `json:"transport_failure,omitempty"`
	CacheHintKind        string `json:"cache_hint_kind,omitempty"`
	// Closed diagnostic categories only. No client identifiers or parameter names.
	CacheBaseline      string `json:"cache_baseline,omitempty"`
	ValidationScope    string `json:"validation_scope,omitempty"`
	ValidationByte     int64  `json:"validation_byte,omitempty"`
	TelemetryTagErrors int    `json:"telemetry_tag_errors,omitempty"`
	// An explicit provider zero is a measurement; a missing field is not.
	ProviderUsage      bool   `json:"provider_usage,omitempty"`
	FirstAttemptStatus int    `json:"first_attempt_status,omitempty"`
	ReadTimeoutRetry   bool   `json:"read_timeout_retry,omitempty"`
	UploadRetry        bool   `json:"upload_retry,omitempty"`
	SearchRetrySkip    string `json:"search_retry_skip,omitempty"`
	WSCloseCode        uint16 `json:"ws_close_code,omitempty"`
	// Visible-only counts are never provider billing or cache observations.
	LocalInputTokens      int64          `json:"local_input_tokens,omitempty"`
	LocalOutputTokens     int64          `json:"local_output_tokens,omitempty"`
	ImageInputTokens      *int64         `json:"image_input_tokens,omitempty"`
	PreviousInputTokens   *int64         `json:"previous_input_tokens,omitempty"`
	PreviousCachedTokens  *int64         `json:"previous_cached_tokens,omitempty"`
	PreviousOutputTokens  *int64         `json:"previous_output_tokens,omitempty"`
	ReasoningOutputTokens *int64         `json:"reasoning_output_tokens,omitempty"`
	CacheWrite1hTokens    *int64         `json:"cache_write_1h_tokens,omitempty"`
	CacheWrite12hTokens   *int64         `json:"cache_write_12h_tokens,omitempty"`
	CacheWriteTokens      *int64         `json:"cache_write_tokens,omitempty"`
	Windows               []RecordWindow `json:"windows,omitempty"`
	PlanType              string         `json:"plan_type,omitempty"`
	ModelCount            *int           `json:"model_count,omitempty"`
	Stream                *bool          `json:"stream,omitempty"`
	ReasoningEffort       string         `json:"reasoning_effort,omitempty"`
	RequestBodyMS         *int64         `json:"request_body_ms,omitempty"`
	PreparedMS            *int64         `json:"prepared_ms,omitempty"`
	UpstreamBodyBytes     *int64         `json:"upstream_body_bytes,omitempty"`
	UpstreamSendMS        *int64         `json:"upstream_send_ms,omitempty"`
	UpstreamHeadersMS     *int64         `json:"upstream_headers_ms,omitempty"`
	FirstResponseMS       *int64         `json:"first_response_ms,omitempty"`
	StreamEnd             string         `json:"stream_end,omitempty"`
	FirstOutputMS         *int64         `json:"first_output_ms,omitempty"`
	FirstTextMS           *int64         `json:"first_text_ms,omitempty"`
	LastTextMS            *int64         `json:"last_text_ms,omitempty"`
	HTTPStatus            int            `json:"http_status,omitempty"`
	Client                string         `json:"client,omitempty"`
	RequestedModel        string         `json:"requested_model,omitempty"`
	ResponseModel         string         `json:"response_model,omitempty"`
	// Interval between comparable turns, excluding this turn's generation.
	PreviousTurnGapSeconds *int64 `json:"previous_turn_gap_seconds,omitempty"`
}

// PreviousTurnTokens describes historical context only. Input already includes
// cache reads. Both counters must be present before calling this function.
// Zero means the pair cannot be represented exactly by browser clients.
func PreviousTurnTokens(input, output int64) int64 {
	const maxSafeInteger = 1<<53 - 1
	if input <= 0 || output < 0 || input > maxSafeInteger-output {
		return 0
	}
	return input + output
}

type RecordWindow struct {
	Kind               string     `json:"kind"`
	LimitWindowSeconds int64      `json:"limit_window_seconds"`
	RemainingPercent   float64    `json:"remaining_percent"`
	ResetAt            *time.Time `json:"reset_at,omitempty"`
}

// RecordRow is a projection of one audit event. The two views share the same
// ID and prices. Nil denotes an unreported measurement or unavailable price.
type RecordRow struct {
	// The customer-facing subscription, never the upstream account label.
	SubscriptionID       string   `json:"subscription_id,omitempty"`
	SubscriptionLabel    string   `json:"subscription_label,omitempty"`
	RequestedServiceTier string   `json:"requested_service_tier,omitempty"`
	ServiceTier          string   `json:"service_tier,omitempty"`
	ServiceTierSource    string   `json:"service_tier_source,omitempty"`
	BillingServiceTier   string   `json:"billing_service_tier,omitempty"`
	BillingMultiplier    *float64 `json:"billing_multiplier,omitempty"`
	IncludedMultiplier   *float64 `json:"included_multiplier,omitempty"`
	// Speed estimates use the plan at event time. Do not infer a wallet debit.
	IncludedTier          string         `json:"included_tier,omitempty"`
	IncludedTierSource    string         `json:"included_tier_source,omitempty"`
	CreditMultiplier      *float64       `json:"credit_multiplier,omitempty"`
	StandardCredits       *float64       `json:"standard_credits,omitempty"`
	IncludedCredits       *float64       `json:"included_credits,omitempty"`
	PlanEquivalentUSD     *float64       `json:"plan_equivalent_usd,omitempty"`
	ImageEstimateUpperUSD *float64       `json:"image_estimate_upper_usd,omitempty"`
	PurchasedCredits      *float64       `json:"purchased_credits,omitempty"`
	StandardUSD           *float64       `json:"standard_usd,omitempty"`
	TierExtraUSD          *float64       `json:"tier_extra_usd,omitempty"`
	UsageSource           string         `json:"usage_source,omitempty"`
	ID                    string         `json:"id"`
	Timestamp             time.Time      `json:"timestamp"`
	Kind                  string         `json:"kind"`
	Operation             string         `json:"operation,omitempty"`
	Endpoint              string         `json:"endpoint,omitempty"`
	Product               string         `json:"product"`
	Model                 string         `json:"model,omitempty"`
	RequestedModel        string         `json:"requested_model,omitempty"`
	ResponseModel         string         `json:"response_model,omitempty"`
	Result                string         `json:"result"`
	StatusCode            int            `json:"status_code"`
	LatencyMS             int64          `json:"latency_ms"`
	Error                 string         `json:"error,omitempty"`
	InputTokens           int64          `json:"input_tokens"`
	OutputTokens          int64          `json:"output_tokens"`
	ReasoningOutputTokens *int64         `json:"reasoning_output_tokens,omitempty"`
	TextOutputTokens      *int64         `json:"text_output_tokens,omitempty"`
	CachedTokens          *int64         `json:"cached_tokens,omitempty"`
	InputUSD              *float64       `json:"input_usd,omitempty"`
	CacheRatePercent      *float64       `json:"cache_rate_percent,omitempty"`
	CacheWriteUSD         *float64       `json:"cache_write_usd,omitempty"`
	LongContext           bool           `json:"long_context,omitempty"`
	CacheUSD              *float64       `json:"cache_usd,omitempty"`
	OutputUSD             *float64       `json:"output_usd,omitempty"`
	EstimatedUSD          *float64       `json:"estimated_usd,omitempty"`
	SavedUSD              *float64       `json:"saved_usd,omitempty"`
	Snapshot              *AuditSnapshot `json:"snapshot,omitempty"`
	DeviceID              string         `json:"device_id,omitempty"`

	// Administrative fields. Omitted from employee and device responses.
	EmployeeID        string `json:"employee_id,omitempty"`
	UpstreamAccountID string `json:"upstream_account_id,omitempty"`
	Surface           string `json:"surface,omitempty"`
	Method            string `json:"method,omitempty"`
	Path              string `json:"path,omitempty"`
	OriginalHost      string `json:"original_host,omitempty"`
	OriginalPort      uint16 `json:"original_port,omitempty"`
	AuthMode          string `json:"auth_mode,omitempty"`
	TrackingID        string `json:"tracking_id,omitempty"`
}

type RecordBucket struct {
	Start  time.Time `json:"start"`
	Count  int64     `json:"count"`
	Errors int64     `json:"errors"`
	Tokens int64     `json:"tokens"`
}

type RecordEntities struct {
	Employees map[string]string `json:"employees,omitempty"`
	Accounts  map[string]string `json:"accounts,omitempty"`
	Devices   map[string]string `json:"devices,omitempty"`
}

type RecordPage struct {
	Rows           []RecordRow     `json:"rows"`
	Total          int             `json:"total"`
	Page           int             `json:"page"`
	Limit          int             `json:"limit"`
	Since          time.Time       `json:"since"`
	Until          time.Time       `json:"until"`
	HistoryLimited bool            `json:"history_limited,omitempty"`
	Models         []string        `json:"models"`
	Totals         UsageTotals     `json:"totals"`
	Buckets        []RecordBucket  `json:"buckets"`
	Entities       *RecordEntities `json:"entities,omitempty"`
}
