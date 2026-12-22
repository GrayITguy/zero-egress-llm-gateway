package proxy

import (
	"encoding/json"
	"math"
	"strings"
	"sync"
	"time"

	"compliance-gateway/gateway/internal/config"
)

// BudgetCaps defines optional daily and monthly USD and token spend limits for one API key.
type BudgetCaps struct {
	DailyUSDCap     float64
	MonthlyUSDCap   float64
	DailyTokenCap   int64
	MonthlyTokenCap int64
}

func (c BudgetCaps) HasAny() bool {
	return c.DailyUSDCap > 0 || c.MonthlyUSDCap > 0 || c.DailyTokenCap > 0 || c.MonthlyTokenCap > 0
}

// BudgetSnapshot is the non-secret JSON summary exposed on GET /admin/api/v1/keys.
type BudgetSnapshot struct {
	DailyUSDUsed      float64 `json:"daily_usd_used"`
	DailyUSDCap       float64 `json:"daily_usd_cap"`
	MonthlyUSDUsed    float64 `json:"monthly_usd_used"`
	MonthlyUSDCap     float64 `json:"monthly_usd_cap"`
	DailyTokensUsed   int64   `json:"daily_tokens_used"`
	DailyTokenCap     int64   `json:"daily_token_cap"`
	MonthlyTokensUsed int64   `json:"monthly_tokens_used"`
	MonthlyTokenCap   int64   `json:"monthly_token_cap"`
	Exceeded          bool    `json:"exceeded"`
}

type keyBudgetState struct {
	caps          BudgetCaps
	dayKey        string
	monthKey      string
	dailyTokens   int64
	monthlyTokens int64
	dailyUSD      float64
	monthlyUSD    float64
}

// BudgetTracker enforces per-key UTC daily and monthly USD and token spend caps.
type BudgetTracker struct {
	mu    sync.Mutex
	clock func() time.Time
	keys  map[string]*keyBudgetState
}

// NewBudgetTracker builds a BudgetTracker from configured API keys.
func NewBudgetTracker(apiKeys []config.APIKeyConfig) *BudgetTracker {
	bt := &BudgetTracker{
		clock: func() time.Time { return time.Now().UTC() },
		keys:  make(map[string]*keyBudgetState),
	}
	for _, k := range apiKeys {
		caps := BudgetCaps{
			DailyUSDCap:     k.DailyUSDCap,
			MonthlyUSDCap:   k.MonthlyUSDCap,
			DailyTokenCap:   k.DailyTokenCap,
			MonthlyTokenCap: k.MonthlyTokenCap,
		}
		if !caps.HasAny() {
			continue
		}
		keyID := strings.TrimSpace(k.KeyID)
		if keyID == "" {
			keyID = config.SynthesizeKeyID(strings.TrimSpace(k.Secret))
		}
		now := bt.clock().UTC()
		bt.keys[keyID] = &keyBudgetState{
			caps:     caps,
			dayKey:   now.Format("2006-01-02"),
			monthKey: now.Format("2006-01"),
		}
	}
	return bt
}

// SetClock overrides the clock (for deterministic UTC rollover tests).
func (b *BudgetTracker) SetClock(fn func() time.Time) {
	if b == nil || fn == nil {
		return
	}
	b.mu.Lock()
	b.clock = fn
	b.mu.Unlock()
}

func (b *BudgetTracker) rolloverLocked(st *keyBudgetState, now time.Time) {
	utc := now.UTC()
	dk := utc.Format("2006-01-02")
	mk := utc.Format("2006-01")
	if st.dayKey != dk {
		st.dayKey = dk
		st.dailyTokens = 0
		st.dailyUSD = 0
	}
	if st.monthKey != mk {
		st.monthKey = mk
		st.monthlyTokens = 0
		st.monthlyUSD = 0
	}
}

func isExceeded(st *keyBudgetState) (bool, string) {
	if st.caps.DailyTokenCap > 0 && st.dailyTokens >= st.caps.DailyTokenCap {
		return true, "daily_token_cap_exceeded"
	}
	if st.caps.MonthlyTokenCap > 0 && st.monthlyTokens >= st.caps.MonthlyTokenCap {
		return true, "monthly_token_cap_exceeded"
	}
	if st.caps.DailyUSDCap > 0 && st.dailyUSD >= st.caps.DailyUSDCap {
		return true, "daily_usd_cap_exceeded"
	}
	if st.caps.MonthlyUSDCap > 0 && st.monthlyUSD >= st.caps.MonthlyUSDCap {
		return true, "monthly_usd_cap_exceeded"
	}
	return false, ""
}

// CheckPreFlight verifies whether keyID has already exceeded any configured cap or
// would exceed a cap with the estimated prompt tokens of the current request.
func (b *BudgetTracker) CheckPreFlight(keyID string, estPromptTokens int64, model string) (bool, string) {
	if b == nil || keyID == "" {
		return false, ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	st, ok := b.keys[keyID]
	if !ok {
		return false, ""
	}
	b.rolloverLocked(st, b.clock())

	if exc, reason := isExceeded(st); exc {
		return true, reason
	}
	if estPromptTokens < 0 {
		estPromptTokens = 0
	}
	estUSD := EstimateUSD(model, estPromptTokens, 0)
	if st.caps.DailyTokenCap > 0 && st.dailyTokens+estPromptTokens > st.caps.DailyTokenCap {
		return true, "daily_token_cap_exceeded"
	}
	if st.caps.MonthlyTokenCap > 0 && st.monthlyTokens+estPromptTokens > st.caps.MonthlyTokenCap {
		return true, "monthly_token_cap_exceeded"
	}
	if st.caps.DailyUSDCap > 0 && st.dailyUSD+estUSD > st.caps.DailyUSDCap {
		return true, "daily_usd_cap_exceeded"
	}
	if st.caps.MonthlyUSDCap > 0 && st.monthlyUSD+estUSD > st.caps.MonthlyUSDCap {
		return true, "monthly_usd_cap_exceeded"
	}
	return false, ""
}

// RecordUsage adds real upstream token usage and estimated USD spend for keyID.
func (b *BudgetTracker) RecordUsage(keyID string, promptTokens, completionTokens int64, model string) {
	if b == nil || keyID == "" {
		return
	}
	if promptTokens < 0 {
		promptTokens = 0
	}
	if completionTokens < 0 {
		completionTokens = 0
	}
	totalTokens := promptTokens + completionTokens
	usd := EstimateUSD(model, promptTokens, completionTokens)

	b.mu.Lock()
	defer b.mu.Unlock()

	st, ok := b.keys[keyID]
	if !ok {
		return
	}
	b.rolloverLocked(st, b.clock())
	st.dailyTokens += totalTokens
	st.monthlyTokens += totalTokens
	st.dailyUSD += usd
	st.monthlyUSD += usd
}

// Snapshot returns the current UTC daily/monthly spend snapshot for keyID, or nil if
// no budget caps are configured for keyID.
func (b *BudgetTracker) Snapshot(keyID string) *BudgetSnapshot {
	if b == nil || keyID == "" {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	st, ok := b.keys[keyID]
	if !ok {
		return nil
	}
	b.rolloverLocked(st, b.clock())
	exc, _ := isExceeded(st)
	return &BudgetSnapshot{
		DailyUSDUsed:      roundUSD(st.dailyUSD),
		DailyUSDCap:       st.caps.DailyUSDCap,
		MonthlyUSDUsed:    roundUSD(st.monthlyUSD),
		MonthlyUSDCap:     st.caps.MonthlyUSDCap,
		DailyTokensUsed:   st.dailyTokens,
		DailyTokenCap:     st.caps.DailyTokenCap,
		MonthlyTokensUsed: st.monthlyTokens,
		MonthlyTokenCap:   st.caps.MonthlyTokenCap,
		Exceeded:          exc,
	}
}

func roundUSD(v float64) float64 {
	return math.Round(v*1e6) / 1e6
}

// EstimateUSD estimates conservative USD spend for prompt and completion tokens.
func EstimateUSD(model string, promptTokens, completionTokens int64) float64 {
	m := strings.ToLower(strings.TrimSpace(model))
	// Per-1M token pricing (input, output) in USD.
	inPerM, outPerM := 2.50, 10.00
	switch {
	case strings.Contains(m, "gpt-4o-mini"), strings.Contains(m, "gpt-4.1-mini"):
		inPerM, outPerM = 0.15, 0.60
	case strings.Contains(m, "claude-3-5-haiku"), strings.Contains(m, "claude-haiku"):
		inPerM, outPerM = 0.80, 4.00
	case strings.Contains(m, "claude"):
		inPerM, outPerM = 3.00, 15.00
	case strings.Contains(m, "gemini") && strings.Contains(m, "flash"):
		inPerM, outPerM = 0.10, 0.40
	case strings.Contains(m, "gemini"):
		inPerM, outPerM = 1.25, 5.00
	}
	return (float64(promptTokens)*inPerM + float64(completionTokens)*outPerM) / 1_000_000.0
}

// ExtractUpstreamUsage parses real token counts from OpenAI, Anthropic, or Gemini JSON responses.
func ExtractUpstreamUsage(provider Provider, respBody []byte) (promptTokens, completionTokens int64, ok bool) {
	if len(respBody) == 0 {
		return 0, 0, false
	}
	if provider == ProviderGemini {
		var gem struct {
			UsageMetadata *struct {
				PromptTokenCount     int64 `json:"promptTokenCount"`
				CandidatesTokenCount int64 `json:"candidatesTokenCount"`
			} `json:"usageMetadata"`
		}
		if err := json.Unmarshal(respBody, &gem); err == nil && gem.UsageMetadata != nil {
			return gem.UsageMetadata.PromptTokenCount, gem.UsageMetadata.CandidatesTokenCount, true
		}
		return 0, 0, false
	}

	var std struct {
		Usage *struct {
			PromptTokens     int64 `json:"prompt_tokens"`
			CompletionTokens int64 `json:"completion_tokens"`
			InputTokens      int64 `json:"input_tokens"`
			OutputTokens     int64 `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(respBody, &std); err != nil || std.Usage == nil {
		return 0, 0, false
	}
	inTok := std.Usage.PromptTokens
	if inTok == 0 {
		inTok = std.Usage.InputTokens
	}
	outTok := std.Usage.CompletionTokens
	if outTok == 0 {
		outTok = std.Usage.OutputTokens
	}
	return inTok, outTok, true
}
