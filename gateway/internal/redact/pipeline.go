package redact

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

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

// NERSegmentTask describes one post-Tier-1 prose segment queued for batched Tier 2 NER.
type NERSegmentTask struct {
	Text              string
	ForceIrreversible bool
}

// Pipeline executes Tier 1 deterministic redaction followed by isolated post-Tier-1 Tier 2 NER
// with strict fail-closed & policy enforcement.
type Pipeline struct {
	timeout                time.Duration
	tenantAC               map[string]*AhoCorasick
	ner                    NERDetector
	nerRequired            bool
	nerAllowedEngines      []string
	nerExpectedModelSHA256 string
	nerDegradedHook        func(reason, engine string)
	policy                 *policy.ActivePolicy
	beforeHook             func(ctx context.Context) error
}

// NewPipeline compiles per-tenant Aho-Corasick dictionaries and prepares the redaction pipeline
// using the default embedded hipaa-strict policy (which defaults to ner_required: true).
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
		timeout:                timeout,
		tenantAC:               compiled,
		ner:                    ner,
		nerRequired:            pol.NERRequired,
		nerAllowedEngines:      []string{config.DefaultNERAllowedEngine},
		nerExpectedModelSHA256: config.DefaultNERExpectedModelSHA256,
		policy:                 pol,
	}
}

// Policy returns the active policy bound to this pipeline.
func (p *Pipeline) Policy() *policy.ActivePolicy {
	return p.policy
}

// hasPack reports whether the active policy includes packID (directly or in a composed pack ID).
func (p *Pipeline) hasPack(packID string) bool {
	if p == nil || p.policy == nil {
		return false
	}
	for _, id := range p.policy.PackIDs {
		if id == packID {
			return true
		}
	}
	if p.policy.ProfileID == packID {
		return true
	}
	for _, part := range strings.Split(p.policy.ProfileID, "+") {
		if part == packID {
			return true
		}
	}
	return false
}

// WithPolicy returns a lightweight shallow clone of the pipeline bound to pol,
// sharing compiled tenant dictionaries and the NER client while enforcing pol's rules
// and ner_required floor.
func (p *Pipeline) WithPolicy(pol *policy.ActivePolicy) *Pipeline {
	if p == nil || pol == nil || pol == p.policy {
		return p
	}
	cp := *p
	cp.policy = pol
	cp.nerRequired = pol.NERRequired || pol.Regulated
	return &cp
}

// NERRequired reports whether Tier 2 NER failures or unavailability must fail closed (HTTP 503).
func (p *Pipeline) NERRequired() bool {
	return p != nil && p.nerRequired
}

// SetNERRequired overrides the policy default for Tier 2 NER fail-closed enforcement.
func (p *Pipeline) SetNERRequired(required bool) {
	if p != nil {
		p.nerRequired = required
	}
}

// SetNERVerification configures the exact allowed ML engine IDs and pinned expected
// weights SHA-256 enforced when ner_required is true (CSA Carry-Forward #1).
func (p *Pipeline) SetNERVerification(allowedEngines []string, expectedModelSHA256 string) {
	if p == nil {
		return
	}
	if len(allowedEngines) > 0 {
		cp := make([]string, len(allowedEngines))
		copy(cp, allowedEngines)
		p.nerAllowedEngines = cp
	}
	if strings.TrimSpace(expectedModelSHA256) != "" {
		p.nerExpectedModelSHA256 = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(expectedModelSHA256)), "sha256:")
	}
}

// SetNERDegradedHook registers a callback invoked whenever a non-regulated policy
// (ner_required: false) drops a malformed/errored NER response (CSA Carry-Forward #2).
func (p *Pipeline) SetNERDegradedHook(fn func(reason, engine string)) {
	if p != nil {
		p.nerDegradedHook = fn
	}
}

// HasNER reports whether a Tier 2 NER detector is configured on this pipeline.
func (p *Pipeline) HasNER() bool {
	return p != nil && p.ner != nil
}

// SetBeforeHook installs an optional hook invoked inside the fail-closed boundary (for testing).
func (p *Pipeline) SetBeforeHook(fn func(ctx context.Context) error) {
	p.beforeHook = fn
}

// Redact executes Tier 1 deterministic redaction and (when configured or required) Tier 2 NER
// strictly on the post-Tier-1 prose. Any error, panic, or deadline returns ErrFailClosed.
// Any BLOCK match returns *BlockedError (wrapping ErrBlocked).
func (p *Pipeline) Redact(ctx context.Context, tenantID, input string, store vault.Store) (Result, error) {
	if store == nil {
		return Result{}, fmt.Errorf("%w: nil vault store", ErrFailClosed)
	}
	return p.redactFull(ctx, tenantID, input, store, false)
}

// RedactIrreversible executes the full fail-closed pipeline (normalization, all-syntax
// anti-spoofing, Tier 1 detection, post-Tier-1 Tier 2 NER, BLOCK enforcement) WITHOUT touching
// any reversible vault. Every REDACT_REVERSIBLE span is emitted as [[PII:<ENTITY>_REDACTED]].
// Used for non-message fields (metadata, user, id, tool_call_id) to enforce cross-field
// blind-synthesis isolation (CSA Gate 1.9 / Condition #4).
func (p *Pipeline) RedactIrreversible(ctx context.Context, tenantID, input string) (Result, error) {
	return p.redactFull(ctx, tenantID, input, nil, true)
}

func (p *Pipeline) redactFull(ctx context.Context, tenantID, input string, store vault.Store, forceIrreversible bool) (Result, error) {
	t1, err := p.RedactTier1(ctx, tenantID, input, store, forceIrreversible)
	if err != nil {
		return Result{}, err
	}
	if t1.Text == "" || (!p.nerRequired && p.ner == nil) {
		return t1, nil
	}
	nerResults, err := p.ApplyNERBatch(ctx, []NERSegmentTask{{Text: t1.Text, ForceIrreversible: forceIrreversible}}, store)
	if err != nil {
		return Result{}, err
	}
	if len(nerResults) == 0 {
		return t1, nil
	}
	return mergeResults(t1, nerResults[0]), nil
}

// RedactTier1 runs normalization, all-syntax anti-spoofing, Tier 1 deterministic + tenant
// exact-literal detection, BLOCK enforcement, and Tier 1 replacement ONLY (no Tier 2 NER).
// Callers batching multiple segments per request (e.g. proxy JSON walker) run RedactTier1
// across all fields first, then invoke ApplyNERBatch ONCE on the resulting post-Tier-1 prose.
func (p *Pipeline) RedactTier1(ctx context.Context, tenantID, input string, store vault.Store, forceIrreversible bool) (res Result, err error) {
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

	// Step 0: Fail-closed stress limits (256 KiB / 1200-char unspaced token / 96 NER chunks).
	if err := ValidateTextLimits(input); err != nil {
		return Result{}, err
	}

	// Step 1: Pre-detection normalization (Bidi RLO un-reversal, invisible strip, NFKC, homoglyphs).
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

	// Step 3: Extract Tier 1 candidate spans (deterministic + tenant exact literals).
	var candidates []Span
	candidates = append(candidates, extractIrreversible(escaped)...)
	if err := rctx.Err(); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrFailClosed, err)
	}

	if tenantID == "" {
		tenantID = "default"
	}
	legalPack := p.hasPack("legal-nda")
	finservPack := p.hasPack("finserv-pci")

	candidates = append(candidates, extractReversible(escaped, p.tenantAC[tenantID])...)
	candidates = append(candidates, extractLegalDeterministicSpans(escaped)...)
	candidates = append(candidates, extractFinServDeterministicSpans(escaped, finservPack)...)
	if legalPack {
		candidates = append(candidates, extractLegalHybridSpans(escaped)...)
	}
	candidates = append(candidates, extractHL7v2Spans(escaped)...)
	candidates = append(candidates, extractFHIRSpans(escaped)...)
	candidates = append(candidates, extractClinicalAllowSpans(escaped)...)
	candidates = append(candidates, extractLegalAllowSpans(escaped)...)
	if finservPack {
		candidates = append(candidates, extractFinServAllowSpans(escaped)...)
	}
	candidates = appendRequestMRNCoreferences(ctx, escaped, candidates)

	// Shadow-unescape pass (up to 2 passes) for URL %XX, HTML entities, and JSON \uXXXX
	// obfuscated PII/secrets. Mapped spans cover exact original bytes.
	if decoded, starts, ends, changed := unescapeForDetection(escaped); changed {
		var shadowSpans []Span
		shadowSpans = append(shadowSpans, extractIrreversible(decoded)...)
		shadowSpans = append(shadowSpans, extractReversible(decoded, p.tenantAC[tenantID])...)
		shadowSpans = append(shadowSpans, extractLegalDeterministicSpans(decoded)...)
		shadowSpans = append(shadowSpans, extractFinServDeterministicSpans(decoded, finservPack)...)
		if legalPack {
			shadowSpans = append(shadowSpans, extractLegalHybridSpans(decoded)...)
		}
		shadowSpans = append(shadowSpans, extractHL7v2Spans(decoded)...)
		shadowSpans = append(shadowSpans, extractFHIRSpans(decoded)...)
		if len(requestMRNsFromContext(ctx)) > 0 {
			shadowSpans = append(shadowSpans, appendRequestMRNCoreferences(ctx, decoded, nil)...)
		}
		for _, sp := range shadowSpans {
			if sp.Start < 0 || sp.End <= sp.Start || sp.End > len(starts) {
				continue
			}
			os := starts[sp.Start]
			oe := ends[sp.End-1]
			if os < 0 || oe <= os || oe > len(escaped) {
				continue
			}
			if !utf8.ValidString(escaped[os:oe]) {
				continue
			}
			sp.Start = os
			sp.End = oe
			candidates = append(candidates, sp)
		}
	}
	if err := rctx.Err(); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrFailClosed, err)
	}

	return p.applySpans(rctx, escaped, candidates, store, forceIrreversible)
}

// ApplyNERBatch executes Tier 2 NER on post-Tier-1 prose segments in ONE batched RPC
// (when the detector implements BatchNERDetector), validates and applies policy actions,
// and fails closed (ErrFailClosed) when ner_required is true and the sidecar is unavailable,
// times out, or returns invalid/malformed spans.
func (p *Pipeline) ApplyNERBatch(ctx context.Context, segments []NERSegmentTask, store vault.Store) (results []Result, err error) {
	if len(segments) == 0 {
		return nil, nil
	}
	if p.policy == nil {
		return nil, fmt.Errorf("%w: nil redaction policy", ErrFailClosed)
	}

	defer func() {
		if rec := recover(); rec != nil {
			results = nil
			err = fmt.Errorf("%w: ner panic: %v", ErrFailClosed, rec)
		}
	}()

	passthrough := func() []Result {
		out := make([]Result, len(segments))
		for i, seg := range segments {
			out[i] = Result{
				Text:   seg.Text,
				Counts: map[CountKey]int{},
				ByType: map[string]int{},
			}
		}
		return out
	}

	notifyDegraded := func(reason, eng string) {
		if p.nerDegradedHook != nil {
			p.nerDegradedHook(reason, eng)
		}
	}

	if p.ner == nil {
		if p.nerRequired {
			return nil, fmt.Errorf("%w: tier 2 ner required by policy %q but sidecar is unavailable", ErrFailClosed, p.policy.ProfileID)
		}
		notifyDegraded("sidecar_unavailable", "")
		return passthrough(), nil
	}

	rctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	if err := rctx.Err(); err != nil {
		if p.nerRequired {
			return nil, fmt.Errorf("%w: %v", ErrFailClosed, err)
		}
		notifyDegraded("context_expired", "")
		return passthrough(), nil
	}

	// Narrative-only NER routing for structured HL7v2 and FHIR R4 payloads:
	// route ONLY free-text narrative fields (OBX-5 TX/FT/ST > 20 chars; FHIR note[].text,
	// text.div, DocumentReference.description) to Tier 2 NER.
	type nerSliceMap struct {
		segIdx int
		offset int
	}
	var texts []string
	var sliceMaps []nerSliceMap
	structuredNoNarrative := false
	for i, seg := range segments {
		kind := wholeStructuredKind(seg.Text)
		if kind == "hl7" {
			rngs := hl7v2NarrativeRanges(seg.Text)
			if len(rngs) == 0 {
				structuredNoNarrative = true
			}
			for _, rng := range rngs {
				texts = append(texts, seg.Text[rng.s:rng.e])
				sliceMaps = append(sliceMaps, nerSliceMap{segIdx: i, offset: rng.s})
			}
			continue
		}
		if kind == "fhir" {
			rngs := fhirNarrativeRanges(seg.Text)
			if len(rngs) == 0 {
				structuredNoNarrative = true
			}
			for _, rng := range rngs {
				texts = append(texts, seg.Text[rng.s:rng.e])
				sliceMaps = append(sliceMaps, nerSliceMap{segIdx: i, offset: rng.s})
			}
			continue
		}
		texts = append(texts, seg.Text)
		sliceMaps = append(sliceMaps, nerSliceMap{segIdx: i, offset: 0})
	}

	if len(texts) == 0 {
		// Wholly structured HL7v2/FHIR document with zero narrative fields: there is no
		// free text to send to Tier 2, but when ner_required is set we still health-check
		// the sidecar so a down NER never silently passes (fail closed -> HTTP 503).
		if structuredNoNarrative && p.nerRequired {
			if _, herr := p.ner.Detect(rctx, "ner health check"); herr != nil {
				return nil, fmt.Errorf("%w: ner required health check failed for structured payload: %v", ErrFailClosed, herr)
			}
		}
		return passthrough(), nil
	}

	var batchSpans [][]Span
	var meta NERMetadata
	metaKnown := false
	if metaRep, ok := p.ner.(EngineMetadataReporter); ok {
		batchSpans, meta, err = metaRep.DetectBatchWithMeta(rctx, texts)
		metaKnown = true
	} else if reporter, ok := p.ner.(EngineReporter); ok {
		batchSpans, meta.Engine, err = reporter.DetectBatchWithEngine(rctx, texts)
		metaKnown = true
	} else if batcher, ok := p.ner.(BatchNERDetector); ok {
		batchSpans, err = batcher.DetectBatch(rctx, texts)
	} else {
		batchSpans = make([][]Span, len(texts))
		for i, t := range texts {
			batchSpans[i], err = p.ner.Detect(rctx, t)
			if err != nil {
				break
			}
		}
	}
	if err != nil {
		if p.nerRequired {
			return nil, fmt.Errorf("%w: ner: %v", ErrFailClosed, err)
		}
		notifyDegraded(classifyNERDegradedReason(err), meta.Engine)
		return passthrough(), nil
	}
	// CSA Carry-Forward #1: when the policy requires Tier 2 NER, bind acceptance to
	// an exact engine ID allowlist AND a pinned expected weights SHA-256 (constant-time).
	if p.nerRequired {
		if !metaKnown || !IsAllowedMLEngine(meta.Engine, p.nerAllowedEngines) {
			return nil, fmt.Errorf("%w: %v", ErrFailClosed, ErrNEREngineNotVerifiedML)
		}
		if !VerifyModelSHA256Match(meta.ModelSHA256, p.nerExpectedModelSHA256) {
			return nil, fmt.Errorf("%w: %v", ErrFailClosed, ErrNERModelSHA256Mismatch)
		}
		if !meta.HasMinConfidence || math.IsNaN(meta.MinConfidence) || math.IsInf(meta.MinConfidence, 0) ||
			meta.MinConfidence <= 0 || meta.MinConfidence > config.DefaultNERMinConfidence {
			return nil, fmt.Errorf("%w: %v (got %.4f, max %.2f)", ErrFailClosed, ErrNERMinConfidenceTooHigh, meta.MinConfidence, config.DefaultNERMinConfidence)
		}
	}
	if len(batchSpans) != len(texts) {
		if p.nerRequired {
			return nil, fmt.Errorf("%w: ner result count mismatch (%d != %d)", ErrFailClosed, len(batchSpans), len(texts))
		}
		notifyDegraded("result_count_mismatch", meta.Engine)
		return passthrough(), nil
	}

	// Reassemble mapped spans per original segment.
	perSegSpans := make([][]Span, len(segments))
	for idx, rawSpans := range batchSpans {
		m := sliceMaps[idx]
		for _, sp := range rawSpans {
			sp.Start += m.offset
			sp.End += m.offset
			sp.Tier = "ner"
			perSegSpans[m.segIdx] = append(perSegSpans[m.segIdx], sp)
		}
	}

	// Filter clinical ALLOW codes & clinical eponyms, and collect confirmed multi-token
	// PERSON names for forward & reverse cross-message repeat propagation.
	var confirmedPersons []string
	seenPersons := make(map[string]bool)
	for i, seg := range segments {
		spans := p.filterNERClinicalAllow(seg.Text, perSegSpans[i])
		spans = filterClinicalEponyms(seg.Text, spans)
		perSegSpans[i] = spans
		for _, sp := range spans {
			if sp.EntityType != "PERSON" || sp.Start < 0 || sp.End > len(seg.Text) || sp.Start >= sp.End {
				continue
			}
			val := strings.TrimSpace(seg.Text[sp.Start:sp.End])
			if len(val) >= 5 && len(strings.Fields(val)) >= 2 && !seenPersons[val] {
				seenPersons[val] = true
				confirmedPersons = append(confirmedPersons, val)
			}
		}
	}

	// Forward & reverse repeat propagation for confirmed multi-token PERSON spans across
	// all NER-eligible segments in the request.
	if len(confirmedPersons) > 0 {
		for i, seg := range segments {
			for _, person := range confirmedPersons {
				searchFrom := 0
				for searchFrom < len(seg.Text) {
					idx := strings.Index(seg.Text[searchFrom:], person)
					if idx < 0 {
						break
					}
					s := searchFrom + idx
					e := s + len(person)
					searchFrom = e
					if s > 0 && isASCIILetterOrDigit(seg.Text[s-1]) {
						continue
					}
					if e < len(seg.Text) && isASCIILetterOrDigit(seg.Text[e]) {
						continue
					}
					perSegSpans[i] = append(perSegSpans[i], Span{
						Start: s, End: e, EntityType: "PERSON",
						Mode: ModeReversible, Priority: PriorityNER, Tier: "ner",
					})
				}
			}
		}
	}

	out := make([]Result, len(segments))
	for i, seg := range segments {
		segRes, applyErr := p.applySpans(rctx, seg.Text, perSegSpans[i], store, seg.ForceIrreversible)
		if applyErr != nil {
			return nil, applyErr
		}
		out[i] = segRes
	}
	return out, nil
}

func (p *Pipeline) applySpans(rctx context.Context, text string, candidates []Span, store vault.Store, forceIrreversible bool) (Result, error) {
	if !forceIrreversible && store == nil {
		return Result{}, fmt.Errorf("%w: nil vault store", ErrFailClosed)
	}

	// Apply policy action mapping to every candidate span while keeping ModeAllow spans
	// through resolveOverlaps so PriorityExplicitZIPMRN (95) > PriorityStructured (93) >
	// PriorityClinicalAllow (92) > Tier1 (40-80) > Tier2 NER (30) is enforced deterministically.
	filtered := make([]Span, 0, len(candidates))
	for _, sp := range candidates {
		if act, ok := p.policy.ActionFor(sp.EntityType); ok {
			if sp.ForceIrreversible && act == policy.ActionRedactReversible {
				sp.Mode = ModeIrreversible
			} else {
				sp.Mode = Mode(act)
			}
			if sp.Mode == ModeBlock {
				sp.Priority = PriorityBlock
			}
		}
		filtered = append(filtered, sp)
	}

	if len(filtered) == 0 {
		return Result{Text: text, Counts: map[CountKey]int{}, ByType: map[string]int{}}, nil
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
	out.Grow(len(text))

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
		if sp.Start < cursor || sp.End > len(text) || sp.Start >= sp.End {
			continue
		}
		out.WriteString(text[cursor:sp.Start])

		rawVal := text[sp.Start:sp.End]
		if sp.Mode == ModeAllow {
			out.WriteString(rawVal)
			cursor = sp.End
			continue
		}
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
	out.WriteString(text[cursor:])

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

func mergeResults(first, second Result) Result {
	merged := Result{
		Text:              second.Text,
		Counts:            make(map[CountKey]int, len(first.Counts)+len(second.Counts)),
		ByType:            make(map[string]int, len(first.ByType)+len(second.ByType)),
		TotalRedacted:     first.TotalRedacted + second.TotalRedacted,
		IrreversibleCount: first.IrreversibleCount + second.IrreversibleCount,
		ReversibleCount:   first.ReversibleCount + second.ReversibleCount,
		AuditOnlyCount:    first.AuditOnlyCount + second.AuditOnlyCount,
		TierDeterministic: first.TierDeterministic + second.TierDeterministic,
		TierExactLiteral:  first.TierExactLiteral + second.TierExactLiteral,
		TierNER:           first.TierNER + second.TierNER,
	}
	for k, v := range first.Counts {
		merged.Counts[k] += v
	}
	for k, v := range second.Counts {
		merged.Counts[k] += v
	}
	for k, v := range first.ByType {
		merged.ByType[k] += v
	}
	for k, v := range second.ByType {
		merged.ByType[k] += v
	}
	return merged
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

func classifyNERDegradedReason(err error) string {
	switch {
	case errors.Is(err, ErrNERMalformedResponse):
		return "malformed_response"
	case errors.Is(err, ErrNERInvalidSpanBounds), errors.Is(err, ErrNERInvalidUTF8Boundary):
		return "invalid_span_bounds"
	case errors.Is(err, ErrNERDisallowedEntityType):
		return "disallowed_entity_type"
	case errors.Is(err, ErrNERInvalidScore):
		return "invalid_score"
	case errors.Is(err, ErrNERSpanOverlapsPlaceholder):
		return "placeholder_overlap"
	case errors.Is(err, ErrNERTooManySpans):
		return "too_many_spans"
	case errors.Is(err, ErrNERResponseTooLarge):
		return "response_too_large"
	case errors.Is(err, ErrNERRequestTooLarge):
		return "request_too_large"
	case errors.Is(err, ErrNERInvalidEngineID), errors.Is(err, ErrNERInvalidModelSHA256):
		return "invalid_metadata"
	case errors.Is(err, ErrNERUnexpectedStatus):
		return "unexpected_status"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		return "rpc_error"
	}
}

// filterNERClinicalAllow protects ICD-10 / CPT codes whose active policy action is ALLOW
// from being clobbered by Tier 2 NER, WITHOUT leaking PHI that a NER span also covers.
//
// CSA PR #7 B1: a NER span that merely PARTIALLY overlaps a clinical ALLOW code (e.g.
// PERSON "Johnathan E11.9 Mercer") is no longer discarded wholesale. Instead the ALLOW
// code span(s) are subtracted from the NER span:
//   - a NER span strictly contained inside an ALLOW span is suppressed;
//   - otherwise the NER span is split around the ALLOW span(s), each remaining sub-span
//     is trimmed of leading/trailing whitespace and boundary punctuation, sub-spans of
//     <= 1 rune are dropped, and the remaining PHI sub-spans are kept.
func (p *Pipeline) filterNERClinicalAllow(text string, spans []Span) []Span {
	if len(spans) == 0 || p.policy == nil {
		return spans
	}
	allowCode := func(et string, defaultAllow bool) bool {
		if act, ok := p.policy.ActionFor(et); ok {
			return act == policy.ActionAllow
		}
		return defaultAllow
	}
	allowICD := allowCode("ICD10_CODE", false)
	allowCPT := allowCode("CPT_CODE", false)
	allowLOINC := allowCode("LOINC_CODE", true)
	allowNDC := allowCode("NDC_CODE", true)
	allowRxNorm := allowCode("RXNORM_CODE", true)
	allowLegal := true
	allowFinServ := p.hasPack("finserv-pci")
	if !allowICD && !allowCPT && !allowLOINC && !allowNDC && !allowRxNorm && !allowLegal && !allowFinServ {
		return spans
	}
	var shields []Span
	if allowLegal {
		shields = append(shields, extractLegalAllowSpans(text)...)
	}
	if allowFinServ {
		shields = append(shields, extractFinServAllowSpans(text)...)
	}
	for _, cs := range extractClinicalAllowSpans(text) {
		switch cs.EntityType {
		case "ICD10_CODE":
			if allowICD {
				shields = append(shields, cs)
			}
		case "CPT_CODE":
			if allowCPT {
				shields = append(shields, cs)
			}
		case "LOINC_CODE":
			if allowLOINC {
				shields = append(shields, cs)
			}
		case "NDC_CODE":
			if allowNDC {
				shields = append(shields, cs)
			}
		case "RXNORM_CODE":
			if allowRxNorm {
				shields = append(shields, cs)
			}
		}
	}
	if len(shields) == 0 {
		return spans
	}
	sort.Slice(shields, func(i, j int) bool { return shields[i].Start < shields[j].Start })

	type iv struct{ s, e int }
	out := make([]Span, 0, len(spans))
	for _, sp := range spans {
		if sp.Start < 0 || sp.End > len(text) || sp.Start >= sp.End {
			continue
		}
		overlaps := false
		contained := false
		for _, sh := range shields {
			if sp.Start < sh.End && sh.Start < sp.End {
				overlaps = true
				if sp.Start >= sh.Start && sp.End <= sh.End {
					contained = true
					break
				}
			}
		}
		if contained {
			continue
		}
		if !overlaps {
			out = append(out, sp)
			continue
		}
		pieces := []iv{{sp.Start, sp.End}}
		for _, sh := range shields {
			var next []iv
			for _, pc := range pieces {
				if pc.e <= sh.Start || pc.s >= sh.End {
					next = append(next, pc)
					continue
				}
				if pc.s < sh.Start {
					next = append(next, iv{pc.s, sh.Start})
				}
				if pc.e > sh.End {
					next = append(next, iv{sh.End, pc.e})
				}
			}
			pieces = next
		}
		keptAny := false
		for _, pc := range pieces {
			s, e := trimNERSubSpan(text, pc.s, pc.e)
			if s >= e || utf8.RuneCountInString(text[s:e]) <= 1 {
				continue
			}
			sub := sp
			sub.Start, sub.End = s, e
			out = append(out, sub)
			keptAny = true
		}
		// Live GLiNER frequently ends a PERSON span INSIDE the clinical code that splits a
		// name ("Johnathan E11.9 Mercer" -> NER span "Johnathan E11"), so the surname after
		// the code is never proposed by NER. When the NER span ends within an ALLOW code
		// (or is immediately followed by one) and a PHI sub-span before the code survived,
		// recover adjacent Capitalized name tokens directly after the code.
		if keptAny && sp.EntityType == "PERSON" {
			for _, sh := range shields {
				endsInside := sp.End > sh.Start && sp.End <= sh.End
				followedBy := sp.End <= sh.Start && strings.Trim(text[sp.End:sh.Start], " 	") == ""
				if !endsInside && !followedBy {
					continue
				}
				for _, ns := range trailingNameTokensAfter(text, sh.End) {
					sub := sp
					sub.Start, sub.End = ns.s, ns.e
					out = append(out, sub)
				}
				break
			}
		}
	}
	return out
}

// nerBoundaryTrimCutset is the set of whitespace and boundary punctuation trimmed from
// NER sub-spans produced by subtracting clinical ALLOW spans.
const nerBoundaryTrimCutset = " \t\n\r" + "\"" + "'.,;:()[]"

func trimNERSubSpan(text string, s, e int) (int, int) {
	for s < e {
		r, size := utf8.DecodeRuneInString(text[s:e])
		if !strings.ContainsRune(nerBoundaryTrimCutset, r) {
			break
		}
		s += size
	}
	for s < e {
		r, size := utf8.DecodeLastRuneInString(text[s:e])
		if !strings.ContainsRune(nerBoundaryTrimCutset, r) {
			break
		}
		e -= size
	}
	return s, e
}

type byteRange struct{ s, e int }

var reNameStopWords = map[string]bool{
	"The": true, "A": true, "An": true, "And": true, "Or": true, "Patient": true, "Pt": true,
	"Diagnosis": true, "Dx": true, "Dr": true, "Mr": true, "Mrs": true, "Ms": true, "DOB": true,
	"MRN": true, "ICD": true, "CPT": true, "SSN": true, "DOA": true,
}

// trailingNameTokensAfter returns up to two consecutive Capitalized alphabetic tokens
// (each >= 2 runes, not a common non-name capitalized word) separated by single spaces,
// starting immediately after optional spaces following pos.
func trailingNameTokensAfter(text string, pos int) []byteRange {
	var out []byteRange
	i := pos
	for len(out) < 2 {
		j := i
		for j < len(text) && text[j] == ' ' {
			j++
		}
		if j == i && len(out) > 0 {
			break
		}
		if j >= len(text) || text[j] < 'A' || text[j] > 'Z' {
			break
		}
		k := j + 1
		for k < len(text) && ((text[k] >= 'a' && text[k] <= 'z') || text[k] == '\'' || text[k] == '-') {
			k++
		}
		if k < len(text) && isASCIILetterOrDigit(text[k]) {
			break
		}
		tok := strings.Trim(text[j:k], "'-")
		if utf8.RuneCountInString(tok) < 2 || reNameStopWords[tok] {
			break
		}
		out = append(out, byteRange{j, k})
		i = k
	}
	return out
}

var clinicalEponymRoots = map[string]bool{
	"parkinson": true, "parkinson's": true,
	"cushing": true, "cushing's": true,
	"babinski": true, "babinski's": true,
	"foley": true,
	"apgar": true,
	"whipple": true, "whipple's": true,
	"hashimoto": true, "hashimoto's": true,
	"bell": true, "bell's": true,
	"crohn": true, "crohn's": true,
	"addison": true, "addison's": true,
	"graves": true, "graves'": true,
	"hodgkin": true, "hodgkin's": true,
}

var clinicalEponymFollowers = map[string]bool{
	"disease": true, "syndrome": true, "sign": true, "catheter": true,
	"score": true, "procedure": true, "thyroiditis": true, "palsy": true,
	"lymphoma": true,
}

// filterClinicalEponyms suppresses Tier 2 NER PERSON false positives on standard
// medical eponyms (e.g. "Parkinson's disease", "Foley catheter", "Apgar score").
func filterClinicalEponyms(text string, spans []Span) []Span {
	if len(spans) == 0 {
		return spans
	}
	out := make([]Span, 0, len(spans))
	for _, sp := range spans {
		if sp.EntityType == "PERSON" && sp.Start >= 0 && sp.End <= len(text) && sp.Start < sp.End {
			tok := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(text[sp.Start:sp.End], "’", "'")))
			if clinicalEponymRoots[tok] {
				tail := strings.TrimLeft(text[sp.End:], " 	")
				nextEnd := 0
				for nextEnd < len(tail) && ((tail[nextEnd] >= 'a' && tail[nextEnd] <= 'z') || (tail[nextEnd] >= 'A' && tail[nextEnd] <= 'Z')) {
					nextEnd++
				}
				if nextEnd > 0 && clinicalEponymFollowers[strings.ToLower(tail[:nextEnd])] {
					continue
				}
			}
		}
		out = append(out, sp)
	}
	return out
}
