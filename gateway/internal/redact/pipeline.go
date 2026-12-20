package redact

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/vault"
)

// ErrFailClosed is returned whenever redaction errors, panics, or exceeds its deadline.
// Callers MUST abort and return HTTP 503 — NEVER forward unredacted payloads upstream.
var ErrFailClosed = errors.New("redaction failed closed")

// CountKey tracks redaction metrics by (EntityType, Mode).
type CountKey struct {
	EntityType string
	Mode       Mode
}

// Result holds the redacted text and structured redaction counts (metadata only).
type Result struct {
	Text          string
	Counts        map[CountKey]int
	TotalRedacted int
}

// Pipeline executes Tier 1 deterministic redaction with strict fail-closed guarantees.
type Pipeline struct {
	timeout    time.Duration
	tenantAC   map[string]*AhoCorasick
	ner        NERDetector
	beforeHook func(ctx context.Context) error // Optional test hook for simulating errors/timeouts/panics
}

// NewPipeline compiles per-tenant Aho-Corasick dictionaries and prepares the redaction pipeline.
func NewPipeline(timeout time.Duration, dicts map[string]config.TenantDictionary, ner NERDetector) *Pipeline {
	if timeout <= 0 {
		timeout = 250 * time.Millisecond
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
	}
}

// SetBeforeHook installs an optional hook invoked inside the fail-closed boundary (for testing).
func (p *Pipeline) SetBeforeHook(fn func(ctx context.Context) error) {
	p.beforeHook = fn
}

// Redact normalizes, escapes spoofed placeholders, detects, resolves overlaps, and replaces spans.
// Any error, panic, or context deadline returns an error wrapping ErrFailClosed.
func (p *Pipeline) Redact(ctx context.Context, tenantID, input string, store vault.Store) (res Result, err error) {
	if store == nil {
		return Result{}, fmt.Errorf("%w: nil vault store", ErrFailClosed)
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
		return Result{Text: "", Counts: map[CountKey]int{}}, nil
	}

	// Step 1: Pre-detection normalization (strip zero-width/invisible + Unicode NFKC).
	normalized := Normalize(input)
	if err := rctx.Err(); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrFailClosed, err)
	}

	// Step 2: Pre-scan placeholder-spoofing escape.
	escaped := EscapeSpoofedPlaceholders(normalized, store.Format())
	if err := rctx.Err(); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrFailClosed, err)
	}

	// Step 3: Extract candidate spans (Irreversible + Tenant AC + Healthcare/PII + optional NER).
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
		candidates = append(candidates, nerSpans...)
	}

	if len(candidates) == 0 {
		return Result{Text: escaped, Counts: map[CountKey]int{}}, nil
	}

	// Step 4: Deterministic overlap resolution.
	chosen := resolveOverlaps(candidates)

	// Step 5: Replace spans in ascending byte order.
	var out strings.Builder
	out.Grow(len(escaped))
	counts := make(map[CountKey]int)
	cursor := 0

	for _, sp := range chosen {
		if err := rctx.Err(); err != nil {
			return Result{}, fmt.Errorf("%w: %v", ErrFailClosed, err)
		}
		if sp.Start < cursor {
			continue
		}
		out.WriteString(escaped[cursor:sp.Start])

		var replacement string
		if sp.Mode == ModeIrreversible {
			// NEVER stored in vault.
			replacement = fmt.Sprintf("[REDACTED:%s]", sp.EntityType)
		} else {
			literal := []byte(escaped[sp.Start:sp.End])
			tok, putErr := store.Put(sp.EntityType, literal)
			clear(literal)
			if putErr != nil {
				return Result{}, fmt.Errorf("%w: vault put: %v", ErrFailClosed, putErr)
			}
			replacement = tok
		}
		out.WriteString(replacement)
		counts[CountKey{EntityType: sp.EntityType, Mode: sp.Mode}]++
		res.TotalRedacted++
		cursor = sp.End
	}
	out.WriteString(escaped[cursor:])

	res.Text = out.String()
	res.Counts = counts
	return res, nil
}

// resolveOverlaps enforces:
// 1. REDACT_IRREVERSIBLE strictly beats REDACT_REVERSIBLE on any overlap (secrets never enter the vault).
// 2. Within the same mode, longest match wins.
// 3. Ties break by higher Priority, then earliest Start.
func resolveOverlaps(spans []Span) []Span {
	sorted := make([]Span, len(spans))
	copy(sorted, spans)

	sort.Slice(sorted, func(i, j int) bool {
		iIrr := sorted[i].Mode == ModeIrreversible
		jIrr := sorted[j].Mode == ModeIrreversible
		if iIrr != jIrr {
			return iIrr
		}
		li := sorted[i].End - sorted[i].Start
		lj := sorted[j].End - sorted[j].Start
		if li != lj {
			return li > lj
		}
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority > sorted[j].Priority
		}
		return sorted[i].Start < sorted[j].Start
	})

	accepted := make([]Span, 0, len(sorted))
	for _, cand := range sorted {
		if cand.End <= cand.Start {
			continue
		}
		overlaps := false
		for _, acc := range accepted {
			if cand.Start < acc.End && acc.Start < cand.End {
				overlaps = true
				break
			}
		}
		if !overlaps {
			accepted = append(accepted, cand)
		}
	}

	sort.Slice(accepted, func(i, j int) bool {
		return accepted[i].Start < accepted[j].Start
	})
	return accepted
}
