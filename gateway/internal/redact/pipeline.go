package redact

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/policy"
	"compliance-gateway/gateway/internal/vault"
)

// ErrFailClosed is returned whenever redaction errors, panics, or exceeds its deadline.
// Callers MUST abort and return HTTP 503 — NEVER forward unredacted payloads upstream.
var ErrFailClosed = errors.New("redaction failed closed")

// ErrBlocked is returned when a policy rule with action BLOCK matches (e.g. credentials/secrets).
// Callers MUST abort and return HTTP 422 without forwarding anything upstream.
var ErrBlocked = errors.New("request blocked by redaction policy")

// BlockedError carries the blocked canonical entity category (never the raw secret value).
type BlockedError struct {
	EntityType string
}

func (e *BlockedError) Error() string {
	return fmt.Sprintf("request blocked by policy: %s detected", e.EntityType)
}

func (e *BlockedError) Unwrap() error {
	return ErrBlocked
}

// CountKey tracks redaction metrics by (EntityType, Mode).
type CountKey struct {
	EntityType string
	Mode       Mode
}

// Result holds the redacted text and structured redaction counts (metadata only).
type Result struct {
	Text              string
	Counts            map[CountKey]int
	ByType            map[string]int
	TotalRedacted     int
	IrreversibleCount int
	ReversibleCount   int
	AuditOnlyCount    int
	TierDeterministic int
	TierExactLiteral  int
	TierNER           int
}

// Pipeline executes Tier 1 deterministic redaction with strict fail-closed & policy enforcement.
type Pipeline struct {
	timeout    time.Duration
	tenantAC   map[string]*AhoCorasick
	ner        NERDetector
	policy     *policy.ActivePolicy
	beforeHook func(ctx context.Context) error
}

// NewPipeline compiles per-tenant Aho-Corasick dictionaries and prepares the redaction pipeline
// using the default embedded hipaa-strict policy.
func NewPipeline(timeout time.Duration, dicts map[string]config.TenantDictionary, ner NERDetector) *Pipeline {
	pol, _ := policy.LoadDefault("hipaa-strict")
	return NewPipelineWithPolicy(timeout, dicts, ner, pol)
}

// NewPipelineWithPolicy constructs a Pipeline bound to a specific validated ActivePolicy.
func NewPipelineWithPolicy(timeout time.Duration, dicts map[string]config.TenantDictionary, ner NERDetector, pol *policy.ActivePolicy) *Pipeline {
	if timeout <= 0 {
		timeout = 250 * time.Millisecond
	}
	if pol == nil {
		pol, _ = policy.LoadDefault("hipaa-strict")
	}
	compiled := make(map[string]*AhoCorasick, len(dicts))
	for tenant, d := range dicts {
		if len(d.Literals) > 0 {
			compiled[tenant] = NewAhoCorasick(d.Literals, d.CaseInsensitive)
		}
	}
	return &Pipeline{
		timeout:  timeout,
		tenantAC: compiled,
		ner:      ner,
		policy:   pol,
	}
}

// Policy returns the active policy bound to this pipeline.
func (p *Pipeline) Policy() *policy.ActivePolicy {
	return p.policy
}

// SetBeforeHook installs an optional hook invoked inside the fail-closed boundary (for testing).
func (p *Pipeline) SetBeforeHook(fn func(ctx context.Context) error) {
	p.beforeHook = fn
}

// Redact normalizes, escapes spoofed placeholders, detects, applies policy actions,
// resolves overlaps, and replaces spans. Any error, panic, or deadline returns ErrFailClosed.
// Any BLOCK match returns *BlockedError (wrapping ErrBlocked).
func (p *Pipeline) Redact(ctx context.Context, tenantID, input string, store vault.Store) (Result, error) {
	if store == nil {
		return Result{}, fmt.Errorf("%w: nil vault store", ErrFailClosed)
	}
	return p.redactInternal(ctx, tenantID, input, store, false)
}

// RedactIrreversible executes the full fail-closed pipeline (normalization, all-syntax
// anti-spoofing, Tier 1/2 detection, BLOCK enforcement) WITHOUT touching any reversible vault.
// Every REDACT_REVERSIBLE span is emitted as an irreversible [[PII:<ENTITY>_REDACTED]] marker.
// Used for non-message fields (metadata, user, id, tool_call_id) to enforce cross-field
// blind-synthesis isolation (CSA Gate 1.9 / Condition #4).
func (p *Pipeline) RedactIrreversible(ctx context.Context, tenantID, input string) (Result, error) {
	return p.redactInternal(ctx, tenantID, input, nil, true)
}

func (p *Pipeline) redactInternal(ctx context.Context, tenantID, input string, store vault.Store, forceIrreversible bool) (res Result, err error) {
	if !forceIrreversible && store == nil {
		return Result{}, fmt.Errorf("%w: nil vault store", ErrFailClosed)
	}
	if p.policy == nil {
		return Result{}, fmt.Errorf("%w: nil redaction policy", ErrFailClosed)
	}

	rctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	defer func() {
		if rec := recover(); rec != nil {
			res = Result{}
			err = fmt.Errorf("%w: panic: %v", ErrFailClosed, rec)
		}
	}()

	if err := rctx.Err(); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrFailClosed, err)
	}

	if p.beforeHook != nil {
		if err := p.beforeHook(rctx); err != nil {
			return Result{}, fmt.Errorf("%w: %v", ErrFailClosed, err)
		}
		if err := rctx.Err(); err != nil {
			return Result{}, fmt.Errorf("%w: %v", ErrFailClosed, err)
		}
	}

	if input == "" {
		return Result{Text: "", Counts: map[CountKey]int{}, ByType: map[string]int{}}, nil
	}

	// Step 1: Pre-detection normalization (strip zero-width/invisible + Unicode NFKC).
	normalized := Normalize(input)
	if err := rctx.Err(); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrFailClosed, err)
	}

	// Step 2: Pre-scan placeholder-spoofing escape across ALL placeholder syntaxes.
	var phFmt config.PlaceholderFormat
	if store != nil {
		phFmt = store.Format()
	}
	escaped := EscapeSpoofedPlaceholders(normalized, phFmt)
	if err := rctx.Err(); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrFailClosed, err)
	}

	// Step 3: Extract candidate spans.
	var candidates []Span
	candidates = append(candidates, extractIrreversible(escaped)...)
	if err := rctx.Err(); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrFailClosed, err)
	}

	if tenantID == "" {
		tenantID = "default"
	}
	candidates = append(candidates, extractReversible(escaped, p.tenantAC[tenantID])...)
	if err := rctx.Err(); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrFailClosed, err)
	}

	if p.ner != nil {
		nerSpans, nerErr := p.ner.Detect(rctx, escaped)
		if nerErr != nil {
			return Result{}, fmt.Errorf("%w: ner: %v", ErrFailClosed, nerErr)
		}
		for i := range nerSpans {
			nerSpans[i].Tier = "ner"
		}
		candidates = append(candidates, nerSpans...)
	}

	// Apply policy action mapping to every candidate span.
	filtered := make([]Span, 0, len(candidates))
	for _, sp := range candidates {
		if act, ok := p.policy.ActionFor(sp.EntityType); ok {
			sp.Mode = Mode(act)
			if sp.Mode == ModeBlock {
				sp.Priority = PriorityBlock
			}
		}
		if sp.Mode == ModeAllow {
			continue
		}
		filtered = append(filtered, sp)
	}

	if len(filtered) == 0 {
		return Result{Text: escaped, Counts: map[CountKey]int{}, ByType: map[string]int{}}, nil
	}

	selected := resolveOverlaps(filtered)

	// Check for any BLOCK span first (strict fail-fast before forwarding or vaulting).
	for _, sp := range selected {
		if sp.Mode == ModeBlock {
			return Result{}, &BlockedError{EntityType: sp.EntityType}
		}
	}

	counts := make(map[CountKey]int)
	byType := make(map[string]int)
	var out strings.Builder
	out.Grow(len(escaped))

	cursor := 0
	total := 0
	irrev := 0
	rev := 0
	auditOnly := 0
	tierDet := 0
	tierExact := 0
	tierNER := 0

	for _, sp := range selected {
		if err := rctx.Err(); err != nil {
			return Result{}, fmt.Errorf("%w: %v", ErrFailClosed, err)
		}
		if sp.Start < cursor || sp.End > len(escaped) || sp.Start >= sp.End {
			continue
		}
		out.WriteString(escaped[cursor:sp.Start])

		rawVal := escaped[sp.Start:sp.End]
		switch sp.Mode {
		case ModeIrreversible:
			out.WriteString("[[PII:" + sp.EntityType + "_REDACTED]]")
			irrev++
			total++
		case ModeReversible:
			if forceIrreversible {
				out.WriteString("[[PII:" + sp.EntityType + "_REDACTED]]")
				irrev++
				total++
			} else {
				tok, putErr := store.Put(sp.EntityType, []byte(rawVal))
				if putErr != nil {
					return Result{}, fmt.Errorf("%w: vault put: %v", ErrFailClosed, putErr)
				}
				out.WriteString(tok)
				rev++
				total++
			}
		case ModeAuditOnly:
			out.WriteString(rawVal)
			auditOnly++
		default:
			out.WriteString(rawVal)
		}

		counts[CountKey{EntityType: sp.EntityType, Mode: sp.Mode}]++
		byType[sp.EntityType]++
		switch sp.Tier {
		case "exact_literal":
			tierExact++
		case "ner":
			tierNER++
		default:
			tierDet++
		}
		cursor = sp.End
	}
	out.WriteString(escaped[cursor:])

	return Result{
		Text:              out.String(),
		Counts:            counts,
		ByType:            byType,
		TotalRedacted:     total,
		IrreversibleCount: irrev,
		ReversibleCount:   rev,
		AuditOnlyCount:    auditOnly,
		TierDeterministic: tierDet,
		TierExactLiteral:  tierExact,
		TierNER:           tierNER,
	}, nil
}

// resolveOverlaps picks non-overlapping spans, preferring:
// 1) Higher priority (BLOCK > REDACT_IRREVERSIBLE > TenantDict > Healthcare > GeneralPII > NER)
// 2) Longer span length
// 3) Earlier start offset
func resolveOverlaps(spans []Span) []Span {
	ordered := make([]Span, len(spans))
	copy(ordered, spans)

	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Priority != ordered[j].Priority {
			return ordered[i].Priority > ordered[j].Priority
		}
		lenI := ordered[i].End - ordered[i].Start
		lenJ := ordered[j].End - ordered[j].Start
		if lenI != lenJ {
			return lenI > lenJ
		}
		return ordered[i].Start < ordered[j].Start
	})

	selected := make([]Span, 0, len(ordered))
	for _, cand := range ordered {
		overlaps := false
		for _, kept := range selected {
			if cand.Start < kept.End && cand.End > kept.Start {
				overlaps = true
				break
			}
		}
		if !overlaps {
			selected = append(selected, cand)
		}
	}

	sort.Slice(selected, func(i, j int) bool {
		return selected[i].Start < selected[j].Start
	})
	return selected
}
