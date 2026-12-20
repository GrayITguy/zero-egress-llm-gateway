package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"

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

// safeStructuralKeys are well-known protocol enum/identifier keys that MUST NOT be mutated
// ONLY when their value matches reSafeStructuralVal. Any value containing spaces, emails,
// or other free text still goes through full redaction.
var safeStructuralKeys = map[string]bool{
	"model":            true,
	"role":             true,
	"type":             true,
	"id":               true,
	"tool_call_id":     true,
	"tool_choice":      true,
	"encoding_format":  true,
	"stop_reason":      true,
	"finish_reason":    true,
	"service_tier":     true,
	"reasoning_effort": true,
	"media_type":       true,
	"source_type":      true,
}

func shouldSkipRedaction(key, val string) bool {
	if val == "" {
		return true
	}
	if key == "name" {
		return reSafeNameVal.MatchString(val)
	}
	if safeStructuralKeys[key] {
		return reSafeStructuralVal.MatchString(val)
	}
	return false
}

// redactJSONRequest validates top-level request structure and recursively redacts
// ALL JSON string values anywhere in the payload (including tools[].function.description,
// metadata, user, non-text content parts, thinking/redacted_thinking, and unknown keys).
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
		stats.Model = modelVal
	}

	redactedRoot, err := walkRedactValue(ctx, "", top, tenantID, pipeline, store, &stats)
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

func walkRedactValue(
	ctx context.Context,
	key string,
	val any,
	tenantID string,
	pipeline *redact.Pipeline,
	store vault.Store,
	stats *redactStats,
) (any, error) {
	switch v := val.(type) {
	case string:
		if shouldSkipRedaction(key, v) {
			return v, nil
		}
		res, err := pipeline.Redact(ctx, tenantID, v, store)
		if err != nil {
			return nil, err
		}
		mergeStats(stats, res)
		return res.Text, nil

	case []any:
		out := make([]any, len(v))
		for i, elem := range v {
			rw, err := walkRedactValue(ctx, "", elem, tenantID, pipeline, store, stats)
			if err != nil {
				return nil, err
			}
			out[i] = rw
		}
		return out, nil

	case map[string]any:
		out := make(map[string]any, len(v))
		for k, elem := range v {
			rw, err := walkRedactValue(ctx, k, elem, tenantID, pipeline, store, stats)
			if err != nil {
				return nil, err
			}
			out[k] = rw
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
			out[k] = walkRehydrateValue(k, elem, store, rehydrated)
		}
		return out
	default:
		return v
	}
}
