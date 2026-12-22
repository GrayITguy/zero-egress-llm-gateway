package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/redact"
	"compliance-gateway/gateway/internal/sse"
	"compliance-gateway/gateway/internal/vault"
)

type Provider string

const (
	ProviderOpenAIChat      Provider = "openai_chat"
	ProviderOpenAIResponses Provider = "openai_responses"
	ProviderAnthropic       Provider = "anthropic"
	ProviderGemini          Provider = "google_gemini"
)

func (p Provider) AuditProvider() string {
	switch p {
	case ProviderOpenAIChat, ProviderOpenAIResponses:
		return "openai"
	case ProviderAnthropic:
		return "anthropic"
	case ProviderGemini:
		return "google"
	default:
		return "custom"
	}
}

var ErrInvalidRequest = errors.New("invalid JSON request")

type redactStats struct {
	Counts            map[redact.CountKey]int
	ByType            map[string]int
	TotalRedacted     int
	IrreversibleCount int
	ReversibleCount   int
	AuditOnlyCount    int
	TierDeterministic int
	TierExactLiteral  int
	TierNER           int
	Stream            bool
	Model             string
}

var (
	reSafeStructuralVal = regexp.MustCompile("^[a-zA-Z0-9_.:/-]{1,128}$")
	reSafeNameVal       = regexp.MustCompile("^[a-zA-Z0-9_.-]{1,64}$")
)

// safeEnumKeys are protocol enum keys whose values are skipped ONLY when the value is a
// strict non-PII enum token (letters, '_', '-', '.', max 32 chars, no '@', no ':').
// Identifier-bearing keys such as "id", "tool_call_id" and "model" are NEVER exempt:
// they always go through the redaction pipeline (opaque IDs like "msg_01XYZ" match no
// detector and pass through untouched, while "123-45-6789" or "bob@example.com" are redacted).
var safeEnumKeys = map[string]bool{
	"role":             true,
	"type":             true,
	"tool_choice":      true,
	"encoding_format":  true,
	"stop_reason":      true,
	"finish_reason":    true,
	"service_tier":     true,
	"reasoning_effort": true,
	"media_type":       true,
	"source_type":      true,
}

// llmVisibleTopKeys are top-level request fields whose content is directly visible to the
// LLM and eligible for reversible placeholder vaulting. All other top-level fields
// (e.g. metadata, user, id, previous_response_id, unknown keys) are redacted irreversibly
// so a blind-synthesis prompt injection in messages can NEVER exfiltrate them (CSA Condition #4).
var llmVisibleTopKeys = map[string]bool{
	"messages":     true,
	"system":       true,
	"input":        true,
	"instructions": true,
	"tools":        true,
	"functions":    true,
	"prompt":             true,
	"contents":           true,
	"systemInstruction":  true,
	"system_instruction": true,
	"generationConfig":   true,
}

// nonMessageFieldKeys are field names that MUST ALWAYS be redacted irreversibly even when
// nested inside messages/input/tools (e.g. id, tool_call_id, metadata, user).
var nonMessageFieldKeys = map[string]bool{
	"metadata":             true,
	"user":                 true,
	"id":                   true,
	"tool_call_id":         true,
	"tool_use_id":          true,
	"call_id":              true,
	"previous_response_id": true,
}

var (
	reSafeEnumVal    = regexp.MustCompile("^[a-zA-Z][a-zA-Z_.-]{0,31}$")
	reSafeModelSlug  = regexp.MustCompile("^[a-zA-Z0-9._:/-]{1,128}$")
	reModelPIIDigits = regexp.MustCompile("(^|[^0-9])([0-9]{3}-?[0-9]{2}-?[0-9]{4}|[0-9]{3}-[0-9]{3}-[0-9]{4}|[0-9]{10,})([^0-9]|$)")
)

func shouldSkipRedaction(key, val string) bool {
	if val == "" {
		return true
	}
	if key == "name" {
		return reSafeNameVal.MatchString(val) && !reModelPIIDigits.MatchString(val)
	}
	if safeEnumKeys[key] {
		return reSafeEnumVal.MatchString(val)
	}
	return false
}

// safeModelForAudit returns the model only if it is a safe slug with no PII-like content.
func safeModelForAudit(m string) string {
	if !reSafeModelSlug.MatchString(m) || strings.Contains(m, "@") || reModelPIIDigits.MatchString(m) {
		return "unknown"
	}
	return audit.SanitizeModel(m)
}

// staticSystemMatcher matches operator-verified static system prompt prefixes/hashes
// so Tier 2 NER can be skipped ONLY on verified system-role prompts (CSA Condition #6).
// Untrusted user, assistant, and tool/function content is NEVER skipped.
type staticSystemMatcher struct {
	prefixes []string
	sha256s  map[string]bool
}

func newStaticSystemMatcher(prefixes, sha256s []string) *staticSystemMatcher {
	m := &staticSystemMatcher{
		sha256s: make(map[string]bool, len(sha256s)),
	}
	for _, p := range prefixes {
		if p != "" {
			m.prefixes = append(m.prefixes, p)
		}
	}
	// Longest prefix first for deterministic greedy matching.
	sort.Slice(m.prefixes, func(i, j int) bool {
		return len(m.prefixes[i]) > len(m.prefixes[j])
	})
	for _, h := range sha256s {
		clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), "sha256:")
		if len(clean) == 64 {
			m.sha256s[clean] = true
		}
	}
	return m
}

// splitForNER separates an operator-verified static system prefix from any dynamic remainder.
// When isSystemRole is false, it ALWAYS returns the full text unchanged (never skips).
func (m *staticSystemMatcher) splitForNER(text string, isSystemRole bool) (prefix, remainder string, skipAll bool) {
	if m == nil || !isSystemRole || text == "" {
		return "", text, false
	}
	if len(m.sha256s) > 0 {
		sum := sha256.Sum256([]byte(text))
		if m.sha256s[hex.EncodeToString(sum[:])] {
			return text, "", true
		}
	}
	for _, p := range m.prefixes {
		if strings.HasPrefix(text, p) {
			rem := text[len(p):]
			if rem == "" {
				return p, "", true
			}
			return p, rem, false
		}
	}
	return "", text, false
}

// nerPatchTarget records a location in the redacted JSON tree to patch after the single
// batched Tier 2 NER RPC completes.
type nerPatchTarget struct {
	prefix string
	apply  func(newText string) error
}

type nerCollector struct {
	matcher   *staticSystemMatcher
	tasks     []redact.NERSegmentTask
	targets   []nerPatchTarget
	postHooks []func() error
}

func (c *nerCollector) addPostHook(fn func() error) {
	if c != nil && fn != nil {
		c.postHooks = append(c.postHooks, fn)
	}
}

func (c *nerCollector) add(postTier1 string, isSystemRole, reversibleAllowed bool, apply func(string) error) {
	if postTier1 == "" {
		return
	}
	prefix, remainder, skipAll := c.matcher.splitForNER(postTier1, isSystemRole)
	if skipAll || remainder == "" {
		return
	}
	c.tasks = append(c.tasks, redact.NERSegmentTask{
		Text:              remainder,
		ForceIrreversible: !reversibleAllowed,
	})
	c.targets = append(c.targets, nerPatchTarget{
		prefix: prefix,
		apply:  apply,
	})
}

// redactJSONRequest validates top-level request structure and recursively redacts
// ALL JSON string values anywhere in the payload in two phases:
//
//	Phase 1: Tier 1 deterministic + tenant exact-literal redaction across all strings/keys.
//	Phase 2: ONE batched Tier 2 NER RPC strictly on the post-Tier-1 prose segments
//	         (skipping only operator-verified static system-role prefixes).
//
// Non-message fields (metadata, user, id, tool_call_id, etc.) are strictly redacted
// irreversibly (never entering the reversible vault) to enforce CSA Condition #4.
func redactJSONRequest(
	ctx context.Context,
	provider Provider,
	tenantID string,
	rawBody []byte,
	pipeline *redact.Pipeline,
	store vault.Store,
	sysMatcher *staticSystemMatcher,
) ([]byte, redactStats, error) {
	stats := redactStats{
		Counts: make(map[redact.CountKey]int),
		ByType: make(map[string]int),
		Model:  "unknown",
	}

	// P0 fail-closed 256 KiB payload ceiling (GO_PARSING_SPEC_V02.md Section 4.4 / 6.3).
	if err := redact.ValidatePayloadSize(len(rawBody)); err != nil {
		return nil, stats, err
	}

	dec := json.NewDecoder(bytes.NewReader(rawBody))
	dec.UseNumber()

	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, stats, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	// Reject trailing data after top-level JSON value.
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, stats, fmt.Errorf("%w: trailing data", ErrInvalidRequest)
	}

	top, ok := root.(map[string]any)
	if !ok {
		return nil, stats, fmt.Errorf("%w: root must be a JSON object", ErrInvalidRequest)
	}

	// Validate required structural shapes (fail-closed 400 on malformed shapes).
	if provider == ProviderOpenAIChat || provider == ProviderAnthropic {
		if msgs, exists := top["messages"]; exists {
			if _, isArr := msgs.([]any); !isArr {
				return nil, stats, fmt.Errorf("%w: 'messages' must be a JSON array", ErrInvalidRequest)
			}
		}
	}

	if streamVal, ok := top["stream"].(bool); ok {
		stats.Stream = streamVal
	}
	if modelVal, ok := top["model"].(string); ok && modelVal != "" {
		// Never copy the raw caller-supplied model into audit metadata before redaction.
		stats.Model = safeModelForAudit(modelVal)
	}

	// CSA PR #7 B3: collect labeled MRNs across ALL text fields of this request first so
	// bare repeats in other messages / content parts / input items are redacted too.
	// Request-scoped only (carried on ctx); zero cross-request or cross-tenant state.
	if pipeline != nil {
		ctx = redact.WithRequestMRNScope(ctx, collectRequestStrings(top))
	}

	var collector *nerCollector
	if pipeline != nil && (pipeline.HasNER() || pipeline.NERRequired()) {
		collector = &nerCollector{matcher: sysMatcher}
	}

	redactedRoot, err := walkRedactValue(ctx, "", top, tenantID, pipeline, store, &stats, true, false, false, false, collector)
	if err != nil {
		return nil, stats, err
	}

	// Phase 2: Single batched Tier 2 NER RPC on post-Tier-1 prose segments.
	if collector != nil && len(collector.tasks) > 0 {
		nerResults, nerErr := pipeline.ApplyNERBatch(ctx, collector.tasks, store)
		if nerErr != nil {
			return nil, stats, nerErr
		}
		for i, nr := range nerResults {
			mergeStats(&stats, nr)
			if err := collector.targets[i].apply(collector.targets[i].prefix + nr.Text); err != nil {
				return nil, stats, err
			}
		}
		for _, hook := range collector.postHooks {
			if err := hook(); err != nil {
				return nil, stats, err
			}
		}
	}

	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(redactedRoot); err != nil {
		return nil, stats, fmt.Errorf("%w: marshal redacted body: %v", redact.ErrFailClosed, err)
	}
	return bytes.TrimRight(out.Bytes(), "\n"), stats, nil
}

func walkRedactValue(
	ctx context.Context,
	key string,
	val any,
	tenantID string,
	pipeline *redact.Pipeline,
	store vault.Store,
	stats *redactStats,
	isRoot bool,
	reversibleAllowed bool,
	inSystemRole bool,
	topLevelMessageList bool,
	collector *nerCollector,
) (any, error) {
	switch v := val.(type) {
	case string:
		if key == "model" && safeModelForAudit(v) == v {
			// Safe model slug (no '@', no spaces, no SSN/phone-like digits). Dated slugs
			// such as "gpt-4o-2024-08-06" must reach the provider untouched.
			return v, nil
		}
		if shouldSkipRedaction(key, v) {
			return v, nil
		}
		res, err := pipeline.RedactTier1(ctx, tenantID, v, store, !reversibleAllowed)
		if err != nil {
			return nil, err
		}
		mergeStats(stats, res)
		return res.Text, nil

	case []any:
		out := make([]any, len(v))
		for i, elem := range v {
			if s, isStr := elem.(string); isStr {
				if shouldSkipRedaction("", s) {
					out[i] = s
					continue
				}
				res, err := pipeline.RedactTier1(ctx, tenantID, s, store, !reversibleAllowed)
				if err != nil {
					return nil, err
				}
				mergeStats(stats, res)
				out[i] = res.Text
				if collector != nil {
					idx := i
					collector.add(res.Text, inSystemRole, reversibleAllowed, func(updated string) error {
						out[idx] = updated
						return nil
					})
				}
				continue
			}
			rw, err := walkRedactValue(ctx, "", elem, tenantID, pipeline, store, stats, false, reversibleAllowed, inSystemRole, topLevelMessageList, collector)
			if err != nil {
				return nil, err
			}
			out[i] = rw
		}
		return out, nil

	case map[string]any:
		// Determine whether this object is a verified system-role message.
		// CSA #6 hardening: the "role" field is honored ONLY on top-level message objects
		// (direct elements of the top-level "messages"/"input" arrays). Nested objects such as
		// user content parts, tool results, or metadata can NEVER become system-role by
		// carrying a nested "role": "system" field.
		objSystemRole := inSystemRole
		if roleVal, hasRole := v["role"]; hasRole && topLevelMessageList {
			roleStr, isStr := roleVal.(string)
			objSystemRole = isStr && roleStr == "system"
		}

		// Sort keys deterministically so §P<seq> assignment order is 100% deterministic
		// across requests and preserves KV-cache prefix stability.
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		out := make(map[string]any, len(v))
		for _, k := range keys {
			elem := v[k]
			childReversible := reversibleAllowed
			childSystemRole := objSystemRole
			if isRoot {
				childReversible = llmVisibleTopKeys[k] && !nonMessageFieldKeys[k]
				// Top-level "system" (Anthropic) and "instructions" (OpenAI Responses) are system-role;
				// all other top-level keys start with childSystemRole = false.
				childSystemRole = k == "system" || k == "instructions"
			} else if nonMessageFieldKeys[k] {
				childReversible = false
				childSystemRole = false
			}

			// Redact object keys as well as values: PII used as a key (e.g.
			// metadata: {"bob@example.com": "x"}) must never reach upstream raw,
			// and a credential used as a key triggers the policy BLOCK.
			// Keys in non-message subtrees are redacted irreversibly (never vaulted).
			rk := k
			if k != "" && !safeSchemaKeys[k] {
				res, err := pipeline.RedactTier1(ctx, tenantID, k, store, !childReversible)
				if err != nil {
					return nil, err
				}
				mergeStats(stats, res)
				rk = res.Text
			}
			if _, dup := out[rk]; dup {
				return nil, fmt.Errorf("%w: object key collision after redaction", redact.ErrFailClosed)
			}

			if s, isStr := elem.(string); isStr {
				if k == "model" && safeModelForAudit(s) == s {
					out[rk] = s
					continue
				}
				if shouldSkipRedaction(k, s) {
					out[rk] = s
					continue
				}
				// Recursively parse & redact stringified JSON inside tool_calls[].function.arguments
				// (and partial_json) so double-encoded keys/values are redacted without breaking JSON.
				if k == "arguments" || k == "partial_json" {
					if parsed, ok := tryParseEmbeddedJSON(s); ok {
						rwSub, err := walkRedactValue(ctx, "", parsed, tenantID, pipeline, store, stats, false, childReversible, false, false, collector)
						if err != nil {
							return nil, err
						}
						reencoded, err := marshalCompactJSON(rwSub)
						if err != nil {
							return nil, fmt.Errorf("%w: re-encode tool arguments: %v", redact.ErrFailClosed, err)
						}
						out[rk] = reencoded
						if collector != nil {
							mapKey := rk
							subRef := rwSub
							collector.addPostHook(func() error {
								finalJSON, merr := marshalCompactJSON(subRef)
								if merr != nil {
									return fmt.Errorf("%w: re-encode tool arguments after ner: %v", redact.ErrFailClosed, merr)
								}
								out[mapKey] = finalJSON
								return nil
							})
						}
						continue
					}
				}
				res, err := pipeline.RedactTier1(ctx, tenantID, s, store, !childReversible)
				if err != nil {
					return nil, err
				}
				mergeStats(stats, res)
				out[rk] = res.Text
				if collector != nil {
					mapKey := rk
					collector.add(res.Text, childSystemRole, childReversible, func(updated string) error {
						out[mapKey] = updated
						return nil
					})
				}
				continue
			}

			childTopLevelMessageList := isRoot && (k == "messages" || k == "input")
			rw, err := walkRedactValue(ctx, k, elem, tenantID, pipeline, store, stats, false, childReversible, childSystemRole, childTopLevelMessageList, collector)
			if err != nil {
				return nil, err
			}
			out[rk] = rw
		}
		return out, nil

	default:
		return v, nil
	}
}

func mergeStats(dst *redactStats, res redact.Result) {
	dst.TotalRedacted += res.TotalRedacted
	dst.IrreversibleCount += res.IrreversibleCount
	dst.ReversibleCount += res.ReversibleCount
	dst.AuditOnlyCount += res.AuditOnlyCount
	dst.TierDeterministic += res.TierDeterministic
	dst.TierExactLiteral += res.TierExactLiteral
	dst.TierNER += res.TierNER
	for k, c := range res.Counts {
		dst.Counts[k] += c
	}
	for et, c := range res.ByType {
		dst.ByType[et] += c
	}
}

// rehydrateJSONResponse recursively restores reversible placeholders and unescapes
// anti-spoofing markers in a non-streaming JSON response body.
func rehydrateJSONResponse(rawResp []byte, store vault.Store) ([]byte, int, error) {
	dec := json.NewDecoder(bytes.NewReader(rawResp))
	dec.UseNumber()

	var root any
	if err := dec.Decode(&root); err != nil {
		return rawResp, 0, err
	}

	rehydrated := 0
	restored := walkRehydrateValue("", root, store, &rehydrated)

	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(restored); err != nil {
		return rawResp, rehydrated, err
	}
	return bytes.TrimRight(out.Bytes(), "\n"), rehydrated, nil
}

func walkRehydrateValue(key string, val any, store vault.Store, rehydrated *int) any {
	switch v := val.(type) {
	case string:
		jsonEsc := key == "arguments" || key == "partial_json"
		ri := sse.NewReInjector(store.Format(), store.Lookup, jsonEsc)
		res := ri.Feed(v) + ri.Flush()
		*rehydrated += ri.RehydratedCount()
		return res
	case []any:
		out := make([]any, len(v))
		for i, elem := range v {
			out[i] = walkRehydrateValue("", elem, store, rehydrated)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, elem := range v {
			rk := k
			if !safeSchemaKeys[k] {
				rk = walkRehydrateValue("", k, store, rehydrated).(string)
			}
			if _, dup := out[rk]; dup {
				rk = k
			}
			out[rk] = walkRehydrateValue(k, elem, store, rehydrated)
		}
		return out
	default:
		return v
	}
}

// safeSchemaKeys are fixed protocol field names that are never caller-controlled PII
// and are skipped by key redaction purely as a fast path. Any other key is scanned.
var safeSchemaKeys = map[string]bool{
	"model": true, "messages": true, "role": true, "content": true, "type": true,
	"stream": true, "temperature": true, "max_tokens": true, "tools": true,
	"function": true, "parameters": true, "system": true, "input": true,
	"instructions": true, "metadata": true, "user": true, "id": true,
	"tool_call_id": true, "tool_use_id": true,
}

// collectRequestStrings returns every JSON object key and string value in the request tree.
func collectRequestStrings(v any) []string {
	var out []string
	var walk func(x any)
	walk = func(x any) {
		switch t := x.(type) {
		case string:
			out = append(out, t)
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			for k, e := range t {
				out = append(out, k)
				if (k == "arguments" || k == "partial_json") {
					if s, ok := e.(string); ok {
						if parsed, ok2 := tryParseEmbeddedJSON(s); ok2 {
							walk(parsed)
							continue
						}
					}
				}
				walk(e)
			}
		}
	}
	walk(v)
	return out
}

func tryParseEmbeddedJSON(s string) (any, bool) {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 2 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, false
	}
	switch parsed.(type) {
	case map[string]any, []any:
		return parsed, true
	default:
		return nil, false
	}
}

func marshalCompactJSON(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}
