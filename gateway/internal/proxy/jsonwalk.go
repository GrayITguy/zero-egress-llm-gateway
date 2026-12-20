package proxy

import (
	"bytes"
	"context"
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
)

func (p Provider) AuditProvider() string {
	switch p {
	case ProviderOpenAIChat, ProviderOpenAIResponses:
		return "openai"
	case ProviderAnthropic:
		return "anthropic"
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
	"prompt":       true,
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

// redactJSONRequest validates top-level request structure and recursively redacts
// ALL JSON string values anywhere in the payload (including tools[].function.description,
// metadata, user, non-text content parts, thinking/redacted_thinking, and unknown keys).
// Non-message fields (metadata, user, id, tool_call_id, etc.) are strictly redacted
// irreversibly (never entering the reversible vault) to enforce CSA Condition #4
// (cross-field blind-synthesis isolation).
func redactJSONRequest(
	ctx context.Context,
	provider Provider,
	tenantID string,
	rawBody []byte,
	pipeline *redact.Pipeline,
	store vault.Store,
) ([]byte, redactStats, error) {
	stats := redactStats{
		Counts: make(map[redact.CountKey]int),
		ByType: make(map[string]int),
		Model:  "unknown",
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

	redactedRoot, err := walkRedactValue(ctx, "", top, tenantID, pipeline, store, &stats, true, false)
	if err != nil {
		return nil, stats, err
	}

	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(redactedRoot); err != nil {
		return nil, stats, fmt.Errorf("%w: marshal redacted body: %v", redact.ErrFailClosed, err)
	}
	return bytes.TrimRight(out.Bytes(), "\n"), stats, nil
}

func redactString(
	ctx context.Context,
	tenantID string,
	s string,
	pipeline *redact.Pipeline,
	store vault.Store,
	reversibleAllowed bool,
) (redact.Result, error) {
	if reversibleAllowed {
		return pipeline.Redact(ctx, tenantID, s, store)
	}
	return pipeline.RedactIrreversible(ctx, tenantID, s)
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
		res, err := redactString(ctx, tenantID, v, pipeline, store, reversibleAllowed)
		if err != nil {
			return nil, err
		}
		mergeStats(stats, res)
		return res.Text, nil

	case []any:
		out := make([]any, len(v))
		for i, elem := range v {
			rw, err := walkRedactValue(ctx, "", elem, tenantID, pipeline, store, stats, false, reversibleAllowed)
			if err != nil {
				return nil, err
			}
			out[i] = rw
		}
		return out, nil

	case map[string]any:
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
			if isRoot {
				childReversible = llmVisibleTopKeys[k] && !nonMessageFieldKeys[k]
			} else if nonMessageFieldKeys[k] {
				childReversible = false
			}

			// Redact object keys as well as values: PII used as a key (e.g.
			// metadata: {"bob@example.com": "x"}) must never reach upstream raw,
			// and a credential used as a key triggers the policy BLOCK.
			// Keys in non-message subtrees are redacted irreversibly (never vaulted).
			rk := k
			if k != "" && !safeSchemaKeys[k] {
				res, err := redactString(ctx, tenantID, k, pipeline, store, childReversible)
				if err != nil {
					return nil, err
				}
				mergeStats(stats, res)
				rk = res.Text
			}
			if _, dup := out[rk]; dup {
				return nil, fmt.Errorf("%w: object key collision after redaction", redact.ErrFailClosed)
			}
			rw, err := walkRedactValue(ctx, k, elem, tenantID, pipeline, store, stats, false, childReversible)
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
