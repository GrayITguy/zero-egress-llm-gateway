package metrics

import (
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	telemetryRingHours = 168  // 7 days of fixed hourly buckets
	latencyRingCap     = 4096 // bounded exact latency sample ring
)

// EntityObservation records one entity type/tier/action count from a single request.
type EntityObservation struct {
	EntityType string
	Tier       string // "tier1" or "tier2"
	Action     string
	Count      int
}

// TelemetryEvent is a zero-PHI, zero-secret metadata event emitted per proxied request.
type TelemetryEvent struct {
	Timestamp         time.Time
	Provider          string
	Model             string
	KeyID             string
	KeyLabel          string
	TenantID          string
	Pack              string
	Mode              string
	ActionTaken       string
	LatencyMs         float64
	RehydratedTokens  int
	Entities          []EntityObservation
	PromptTokens      int64
	CompletionTokens  int64
	TokensSaved       int64
	EstimatedUSDSaved float64
}

type entityAggKey struct {
	entityType string
	tier       string
	action     string
}

type modelAggKey struct {
	provider string
	model    string
}

type modelAgg struct {
	requests          uint64
	promptTokens      int64
	completionTokens  int64
	tokensSaved       int64
	estimatedUSDSaved float64
}

type keyAgg struct {
	keyID             string
	label             string
	tenantID          string
	pack              string
	mode              string
	requests          uint64
	redactedEntities  uint64
	tokensSaved       int64
	estimatedUSDSaved float64
}

type hourBucket struct {
	hourUnix int64

	totalRequests      uint64
	redactedRequests   uint64
	blockedRequests    uint64
	shadowRequests     uint64
	failClosedRequests uint64
	rehydratedTokens   uint64

	entitiesByType map[string]uint64
	tier1Entities  uint64
	tier2Entities  uint64
	entityDetails  map[entityAggKey]uint64

	byModel map[modelAggKey]*modelAgg
	byKey   map[string]*keyAgg

	shadowWouldRedact uint64
	shadowWouldBlock  uint64
	shadowByEntity    map[string]uint64
	shadowTokensSaved int64
	shadowUSDSaved    float64
}

func (b *hourBucket) reset(hourUnix int64) {
	b.hourUnix = hourUnix
	b.totalRequests = 0
	b.redactedRequests = 0
	b.blockedRequests = 0
	b.shadowRequests = 0
	b.failClosedRequests = 0
	b.rehydratedTokens = 0
	b.entitiesByType = make(map[string]uint64)
	b.tier1Entities = 0
	b.tier2Entities = 0
	b.entityDetails = make(map[entityAggKey]uint64)
	b.byModel = make(map[modelAggKey]*modelAgg)
	b.byKey = make(map[string]*keyAgg)
	b.shadowWouldRedact = 0
	b.shadowWouldBlock = 0
	b.shadowByEntity = make(map[string]uint64)
	b.shadowTokensSaved = 0
	b.shadowUSDSaved = 0
}

// TelemetryRings holds fixed-size, zero-PHI hourly aggregate buckets and a bounded
// latency sample ring for the Admin Console API.
type TelemetryRings struct {
	mu         sync.RWMutex
	startedAt  time.Time
	now        func() time.Time
	buckets    [telemetryRingHours]hourBucket
	latSamples [latencyRingCap]float64
	latCount   int
	latNext    int
}

// NewTelemetryRings constructs a bounded 7-day hourly ring + 4,096-sample latency ring.
func NewTelemetryRings() *TelemetryRings {
	nowFn := time.Now
	return &TelemetryRings{
		startedAt: nowFn().UTC(),
		now:       nowFn,
	}
}

// UptimeSeconds returns seconds elapsed since telemetry initialization.
func (t *TelemetryRings) UptimeSeconds() int64 {
	if t == nil {
		return 0
	}
	d := t.now().UTC().Sub(t.startedAt)
	if d < 0 {
		return 0
	}
	return int64(d.Seconds())
}

// Record ingests one zero-PHI TelemetryEvent into the active hourly bucket and latency ring.
func (t *TelemetryRings) Record(ev TelemetryEvent) {
	if t == nil {
		return
	}
	ts := ev.Timestamp.UTC()
	if ts.IsZero() {
		ts = t.now().UTC()
	}
	hourUnix := ts.Truncate(time.Hour).Unix()
	slot := int((hourUnix / 3600) % telemetryRingHours)
	if slot < 0 {
		slot += telemetryRingHours
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	b := &t.buckets[slot]
	if b.hourUnix != hourUnix {
		b.reset(hourUnix)
	}

	b.totalRequests++
	switch ev.ActionTaken {
	case "REDACTED_AND_FORWARDED":
		b.redactedRequests++
	case "BLOCKED":
		b.blockedRequests++
	case "SHADOW_LOGGED":
		b.shadowRequests++
	case "FAILED_CLOSED":
		b.failClosedRequests++
	}
	if ev.RehydratedTokens > 0 {
		b.rehydratedTokens += uint64(ev.RehydratedTokens)
	}

	var reqEntities uint64
	for _, obs := range ev.Entities {
		if obs.Count <= 0 || obs.EntityType == "" {
			continue
		}
		c := uint64(obs.Count)
		reqEntities += c
		b.entitiesByType[obs.EntityType] += c
		if obs.Tier == "tier2" {
			b.tier2Entities += c
		} else {
			b.tier1Entities += c
		}
		ek := entityAggKey{entityType: obs.EntityType, tier: obs.Tier, action: obs.Action}
		b.entityDetails[ek] += c

		if ev.Mode == "shadow-audit" || ev.ActionTaken == "SHADOW_LOGGED" {
			b.shadowByEntity[obs.EntityType] += c
			if obs.Action == "BLOCK" {
				b.shadowWouldBlock += c
			} else {
				b.shadowWouldRedact += c
			}
		}
	}

	if ev.Mode == "shadow-audit" || ev.ActionTaken == "SHADOW_LOGGED" {
		if ev.TokensSaved > 0 {
			b.shadowTokensSaved += ev.TokensSaved
		}
		if ev.EstimatedUSDSaved > 0 {
			b.shadowUSDSaved += ev.EstimatedUSDSaved
		}
	}

	provider := ev.Provider
	if provider == "" {
		provider = "unknown"
	}
	model := ev.Model
	if model == "" {
		model = "unknown"
	}
	mk := modelAggKey{provider: provider, model: model}
	ma, ok := b.byModel[mk]
	if !ok {
		ma = &modelAgg{}
		b.byModel[mk] = ma
	}
	ma.requests++
	ma.promptTokens += nonNegInt64(ev.PromptTokens)
	ma.completionTokens += nonNegInt64(ev.CompletionTokens)
	ma.tokensSaved += nonNegInt64(ev.TokensSaved)
	ma.estimatedUSDSaved += nonNegFloat(ev.EstimatedUSDSaved)

	keyID := ev.KeyID
	if keyID == "" {
		keyID = "default"
	}
	ka, ok := b.byKey[keyID]
	if !ok {
		ka = &keyAgg{
			keyID:    keyID,
			label:    ev.KeyLabel,
			tenantID: ev.TenantID,
			pack:     ev.Pack,
			mode:     ev.Mode,
		}
		b.byKey[keyID] = ka
	}
	if ev.KeyLabel != "" {
		ka.label = ev.KeyLabel
	}
	if ev.TenantID != "" {
		ka.tenantID = ev.TenantID
	}
	if ev.Pack != "" {
		ka.pack = ev.Pack
	}
	if ev.Mode != "" {
		ka.mode = ev.Mode
	}
	ka.requests++
	ka.redactedEntities += reqEntities
	ka.tokensSaved += nonNegInt64(ev.TokensSaved)
	ka.estimatedUSDSaved += nonNegFloat(ev.EstimatedUSDSaved)

	if !math.IsNaN(ev.LatencyMs) && !math.IsInf(ev.LatencyMs, 0) && ev.LatencyMs >= 0 {
		t.latSamples[t.latNext] = ev.LatencyMs
		t.latNext = (t.latNext + 1) % latencyRingCap
		if t.latCount < latencyRingCap {
			t.latCount++
		}
	}
}

// ParseWindowHours maps "1h"|"24h"|"48h"|"7d" to hours (defaulting to defaultHours).
func ParseWindowHours(window string, defaultHours int) (string, int) {
	switch strings.ToLower(strings.TrimSpace(window)) {
	case "1h":
		return "1h", 1
	case "24h":
		return "24h", 24
	case "48h":
		return "48h", 48
	case "7d":
		return "7d", 168
	default:
		switch defaultHours {
		case 48:
			return "48h", 48
		case 168:
			return "7d", 168
		case 1:
			return "1h", 1
		default:
			return "24h", 24
		}
	}
}

// SummarySnapshot is the telemetry portion of GET /admin/api/v1/summary.
type SummarySnapshot struct {
	Window             string            `json:"window"`
	TotalRequests      uint64            `json:"total_requests"`
	RedactedRequests   uint64            `json:"redacted_requests"`
	BlockedRequests    uint64            `json:"blocked_requests"`
	ShadowRequests     uint64            `json:"shadow_requests"`
	FailClosedRequests uint64            `json:"fail_closed_requests"`
	RehydratedTokens   uint64            `json:"rehydrated_tokens"`
	EntitiesByType     map[string]uint64 `json:"entities_by_type"`
	EntitiesByTier     TierCounts        `json:"entities_by_tier"`
	LatencyMs          LatencySummary    `json:"latency_ms"`
}

type TierCounts struct {
	Tier1 uint64 `json:"tier1"`
	Tier2 uint64 `json:"tier2"`
}

type LatencySummary struct {
	P50   float64 `json:"p50"`
	P95   float64 `json:"p95"`
	Exact bool    `json:"exact"`
}

// Summary aggregates metrics over the requested window (1h|24h|48h|7d).
func (t *TelemetryRings) Summary(window string) SummarySnapshot {
	label, hours := ParseWindowHours(window, 24)
	out := SummarySnapshot{
		Window:         label,
		EntitiesByType: make(map[string]uint64),
		LatencyMs:      LatencySummary{Exact: true},
	}
	if t == nil {
		return out
	}

	t.mu.RLock()
	defer t.mu.RUnlock()

	cutoff := t.now().UTC().Truncate(time.Hour).Add(-time.Duration(hours-1) * time.Hour).Unix()
	for i := range t.buckets {
		b := &t.buckets[i]
		if b.hourUnix < cutoff || b.hourUnix == 0 {
			continue
		}
		out.TotalRequests += b.totalRequests
		out.RedactedRequests += b.redactedRequests
		out.BlockedRequests += b.blockedRequests
		out.ShadowRequests += b.shadowRequests
		out.FailClosedRequests += b.failClosedRequests
		out.RehydratedTokens += b.rehydratedTokens
		out.EntitiesByTier.Tier1 += b.tier1Entities
		out.EntitiesByTier.Tier2 += b.tier2Entities
		for et, c := range b.entitiesByType {
			out.EntitiesByType[et] += c
		}
	}

	out.LatencyMs.P50, out.LatencyMs.P95 = t.percentilesLocked()
	return out
}

func (t *TelemetryRings) percentilesLocked() (float64, float64) {
	if t.latCount == 0 {
		return 0, 0
	}
	cp := make([]float64, t.latCount)
	copy(cp, t.latSamples[:t.latCount])
	sort.Float64s(cp)
	p50Idx := int(math.Ceil(0.50*float64(len(cp)))) - 1
	p95Idx := int(math.Ceil(0.95*float64(len(cp)))) - 1
	if p50Idx < 0 {
		p50Idx = 0
	}
	if p95Idx < 0 {
		p95Idx = 0
	}
	if p95Idx >= len(cp) {
		p95Idx = len(cp) - 1
	}
	return round3(cp[p50Idx]), round3(cp[p95Idx])
}

// EntityRow is one item in GET /admin/api/v1/entities.
type EntityRow struct {
	EntityType string `json:"entity_type"`
	Tier       string `json:"tier"`
	Action     string `json:"action"`
	Count      uint64 `json:"count"`
}

// EntitiesSnapshot is the response for GET /admin/api/v1/entities.
type EntitiesSnapshot struct {
	Window   string      `json:"window"`
	Total    uint64      `json:"total"`
	Entities []EntityRow `json:"entities"`
}

func (t *TelemetryRings) Entities(window string) EntitiesSnapshot {
	label, hours := ParseWindowHours(window, 24)
	out := EntitiesSnapshot{Window: label, Entities: []EntityRow{}}
	if t == nil {
		return out
	}

	t.mu.RLock()
	defer t.mu.RUnlock()

	cutoff := t.now().UTC().Truncate(time.Hour).Add(-time.Duration(hours-1) * time.Hour).Unix()
	merged := make(map[entityAggKey]uint64)
	for i := range t.buckets {
		b := &t.buckets[i]
		if b.hourUnix < cutoff || b.hourUnix == 0 {
			continue
		}
		for k, c := range b.entityDetails {
			merged[k] += c
			out.Total += c
		}
	}
	for k, c := range merged {
		out.Entities = append(out.Entities, EntityRow{
			EntityType: k.entityType,
			Tier:       k.tier,
			Action:     k.action,
			Count:      c,
		})
	}
	sort.Slice(out.Entities, func(i, j int) bool {
		if out.Entities[i].Count != out.Entities[j].Count {
			return out.Entities[i].Count > out.Entities[j].Count
		}
		return out.Entities[i].EntityType < out.Entities[j].EntityType
	})
	return out
}

// ModelUsageRow is one per-model row in GET /admin/api/v1/usage.
type ModelUsageRow struct {
	Provider          string  `json:"provider"`
	Model             string  `json:"model"`
	Requests          uint64  `json:"requests"`
	PromptTokens      int64   `json:"prompt_tokens"`
	CompletionTokens  int64   `json:"completion_tokens"`
	TokensSaved       int64   `json:"tokens_saved"`
	EstimatedUSDSaved float64 `json:"estimated_usd_saved"`
}

// KeyUsageRow is one per-key row in GET /admin/api/v1/usage.
type KeyUsageRow struct {
	KeyID             string  `json:"key_id"`
	Label             string  `json:"label"`
	TenantID          string  `json:"tenant_id"`
	Pack              string  `json:"pack"`
	Mode              string  `json:"mode"`
	Requests          uint64  `json:"requests"`
	RedactedEntities  uint64  `json:"redacted_entities"`
	TokensSaved       int64   `json:"tokens_saved"`
	EstimatedUSDSaved float64 `json:"estimated_usd_saved"`
}

// UsageSnapshot is the response for GET /admin/api/v1/usage.
type UsageSnapshot struct {
	Window  string          `json:"window"`
	ByModel []ModelUsageRow `json:"by_model"`
	ByKey   []KeyUsageRow   `json:"by_key"`
}

func (t *TelemetryRings) Usage(window string) UsageSnapshot {
	label, hours := ParseWindowHours(window, 24)
	out := UsageSnapshot{
		Window:  label,
		ByModel: []ModelUsageRow{},
		ByKey:   []KeyUsageRow{},
	}
	if t == nil {
		return out
	}

	t.mu.RLock()
	defer t.mu.RUnlock()

	cutoff := t.now().UTC().Truncate(time.Hour).Add(-time.Duration(hours-1) * time.Hour).Unix()
	models := make(map[modelAggKey]*modelAgg)
	keys := make(map[string]*keyAgg)

	for i := range t.buckets {
		b := &t.buckets[i]
		if b.hourUnix < cutoff || b.hourUnix == 0 {
			continue
		}
		for mk, ma := range b.byModel {
			dst, ok := models[mk]
			if !ok {
				dst = &modelAgg{}
				models[mk] = dst
			}
			dst.requests += ma.requests
			dst.promptTokens += ma.promptTokens
			dst.completionTokens += ma.completionTokens
			dst.tokensSaved += ma.tokensSaved
			dst.estimatedUSDSaved += ma.estimatedUSDSaved
		}
		for kid, ka := range b.byKey {
			dst, ok := keys[kid]
			if !ok {
				cp := *ka
				keys[kid] = &cp
			} else {
				dst.requests += ka.requests
				dst.redactedEntities += ka.redactedEntities
				dst.tokensSaved += ka.tokensSaved
				dst.estimatedUSDSaved += ka.estimatedUSDSaved
				if ka.mode != "" {
					dst.mode = ka.mode
				}
				if ka.pack != "" {
					dst.pack = ka.pack
				}
			}
		}
	}

	for mk, ma := range models {
		out.ByModel = append(out.ByModel, ModelUsageRow{
			Provider:          mk.provider,
			Model:             mk.model,
			Requests:          ma.requests,
			PromptTokens:      ma.promptTokens,
			CompletionTokens:  ma.completionTokens,
			TokensSaved:       ma.tokensSaved,
			EstimatedUSDSaved: round4(ma.estimatedUSDSaved),
		})
	}
	sort.Slice(out.ByModel, func(i, j int) bool {
		if out.ByModel[i].Requests != out.ByModel[j].Requests {
			return out.ByModel[i].Requests > out.ByModel[j].Requests
		}
		return out.ByModel[i].Model < out.ByModel[j].Model
	})

	for _, ka := range keys {
		out.ByKey = append(out.ByKey, KeyUsageRow{
			KeyID:             ka.keyID,
			Label:             ka.label,
			TenantID:          ka.tenantID,
			Pack:              ka.pack,
			Mode:              ka.mode,
			Requests:          ka.requests,
			RedactedEntities:  ka.redactedEntities,
			TokensSaved:       ka.tokensSaved,
			EstimatedUSDSaved: round4(ka.estimatedUSDSaved),
		})
	}
	sort.Slice(out.ByKey, func(i, j int) bool {
		if out.ByKey[i].Requests != out.ByKey[j].Requests {
			return out.ByKey[i].Requests > out.ByKey[j].Requests
		}
		return out.ByKey[i].KeyID < out.ByKey[j].KeyID
	})
	return out
}

// ShadowROISnapshot is the response for GET /admin/api/v1/shadow-roi.
type ShadowROISnapshot struct {
	Window                 string            `json:"window"`
	ShadowRequests         uint64            `json:"shadow_requests"`
	WouldHaveRedactedTotal uint64            `json:"would_have_redacted_total"`
	WouldHaveBlockedTotal  uint64            `json:"would_have_blocked_total"`
	ByEntity               map[string]uint64 `json:"by_entity"`
	ProjectedTokensSaved   int64             `json:"projected_tokens_saved"`
	ProjectedUSDSaved      float64           `json:"projected_usd_saved"`
}

func (t *TelemetryRings) ShadowROI(window string) ShadowROISnapshot {
	label, hours := ParseWindowHours(window, 48)
	out := ShadowROISnapshot{
		Window:   label,
		ByEntity: make(map[string]uint64),
	}
	if t == nil {
		return out
	}

	t.mu.RLock()
	defer t.mu.RUnlock()

	cutoff := t.now().UTC().Truncate(time.Hour).Add(-time.Duration(hours-1) * time.Hour).Unix()
	for i := range t.buckets {
		b := &t.buckets[i]
		if b.hourUnix < cutoff || b.hourUnix == 0 {
			continue
		}
		out.ShadowRequests += b.shadowRequests
		out.WouldHaveRedactedTotal += b.shadowWouldRedact
		out.WouldHaveBlockedTotal += b.shadowWouldBlock
		out.ProjectedTokensSaved += b.shadowTokensSaved
		out.ProjectedUSDSaved += b.shadowUSDSaved
		for et, c := range b.shadowByEntity {
			out.ByEntity[et] += c
		}
	}
	out.ProjectedUSDSaved = round4(out.ProjectedUSDSaved)
	return out
}

// EstimateUSDSaved returns a deterministic conservative USD savings estimate for saved input tokens.
func EstimateUSDSaved(model string, tokensSaved int64) float64 {
	if tokensSaved <= 0 {
		return 0
	}
	m := strings.ToLower(strings.TrimSpace(model))
	var pricePerMillion float64
	switch {
	case strings.Contains(m, "claude-3-5-sonnet"), strings.Contains(m, "claude-sonnet"):
		pricePerMillion = 3.00
	case strings.Contains(m, "claude-opus"):
		pricePerMillion = 15.00
	case strings.Contains(m, "claude-haiku"):
		pricePerMillion = 0.80
	case strings.Contains(m, "gpt-4o-mini"):
		pricePerMillion = 0.15
	case strings.Contains(m, "gpt-4o"):
		pricePerMillion = 2.50
	case strings.Contains(m, "o1"), strings.Contains(m, "o3"):
		pricePerMillion = 10.00
	default:
		pricePerMillion = 2.50
	}
	return round4((float64(tokensSaved) / 1_000_000.0) * pricePerMillion)
}

func nonNegInt64(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}

func nonNegFloat(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}

func round3(v float64) float64 {
	return math.Round(v*1000) / 1000
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}
