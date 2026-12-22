package redact

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"compliance-gateway/gateway/internal/config"
)

const nerBatchEndpointURL = "http://unix/v1/ner/batch"

var (
	ErrNERRequestTooLarge         = errors.New("ner request exceeds max_request_bytes")
	ErrNERResponseTooLarge        = errors.New("ner response exceeds max_response_bytes")
	ErrNERUnexpectedStatus        = errors.New("ner sidecar returned non-200 status")
	ErrNERMalformedResponse       = errors.New("ner sidecar returned malformed JSON response")
	ErrNERTooManySpans            = errors.New("ner sidecar returned more spans than max_spans_per_segment")
	ErrNERInvalidSpanBounds       = errors.New("ner span has invalid byte bounds")
	ErrNERInvalidUTF8Boundary     = errors.New("ner span splits a multibyte UTF-8 rune")
	ErrNERDisallowedEntityType    = errors.New("ner span has disallowed entity_type")
	ErrNERInvalidScore            = errors.New("ner span has invalid confidence score")
	ErrNERSpanOverlapsPlaceholder = errors.New("ner span overlaps existing placeholder or spoof-escape token")
	ErrNERInvalidEngineID         = errors.New("ner sidecar returned missing or invalid engine identifier")
	ErrNEREngineNotVerifiedML     = errors.New("ner sidecar engine is not in exact verified ML engine allowlist (required by policy)")
	ErrNERInvalidModelSHA256      = errors.New("ner sidecar returned invalid model_sha256 digest")
	ErrNERModelSHA256Mismatch     = errors.New("ner sidecar model_sha256 does not match pinned expected weights digest")
	ErrNERInvalidMinConfidence    = errors.New("ner sidecar returned invalid min_confidence")
	ErrNERMinConfidenceTooHigh    = errors.New("ner sidecar min_confidence is missing or exceeds regulated policy floor")
)

// reEngineID is the strict bounded ASCII schema for sidecar engine identifiers.
var reEngineID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// reSHA256Hex is the strict 64-char lowercase hex schema for model_sha256.
var reSHA256Hex = regexp.MustCompile("^[0-9a-f]{64}$")

// IsVerifiedMLEngine reports whether engine matches the default exact verified ML engine ID.
// CSA Carry-Forward #1: loose "onnx-*" prefix matching is no longer accepted.
func IsVerifiedMLEngine(engine string) bool {
	return IsAllowedMLEngine(engine, []string{config.DefaultNERAllowedEngine})
}

// IsAllowedMLEngine checks engine against an exact allowlist of verified ML engine IDs.
func IsAllowedMLEngine(engine string, allowlist []string) bool {
	if !reEngineID.MatchString(engine) {
		return false
	}
	if len(allowlist) == 0 {
		allowlist = []string{config.DefaultNERAllowedEngine}
	}
	for _, allowed := range allowlist {
		if engine == allowed {
			return true
		}
	}
	return false
}

// VerifyModelSHA256Match performs strict 64-char lowercase hex validation and constant-time comparison.
func VerifyModelSHA256Match(actual, expected string) bool {
	normExp := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(expected)), "sha256:")
	if !reSHA256Hex.MatchString(actual) || !reSHA256Hex.MatchString(normExp) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(actual), []byte(normExp)) == 1
}

// NERMetadata holds the verified sidecar identity reported on each batch response.
type NERMetadata struct {
	Engine           string
	ModelSHA256      string
	MinConfidence    float64
	HasMinConfidence bool
}

// EngineReporter is optionally implemented by BatchNERDetector implementations that
// report the sidecar's active engine identifier for each batch.
type EngineReporter interface {
	DetectBatchWithEngine(ctx context.Context, texts []string) ([][]Span, string, error)
}

// EngineMetadataReporter is implemented by BatchNERDetector implementations that
// report both the exact engine identifier and the verified model_sha256 digest.
type EngineMetadataReporter interface {
	DetectBatchWithMeta(ctx context.Context, texts []string) ([][]Span, NERMetadata, error)
}

// canonicalTier2Allowlist is the closed set of Tier 2 NER entity types aligned with
// compliance/redaction-policy-defaults.yaml and compliance/audit-log-schema.json.
var canonicalTier2Allowlist = map[string]bool{
	"PERSON":         true,
	"DOB":            true,
	"AGE_OVER_89":    true,
	"CLINICAL_DATE":  true,
	"FACILITY":       true,
	"STREET_ADDRESS": true,
}

// reProtectedToken matches active placeholders (§P<seq>, §<8hex>, [[PII:...]]) and
// anti-spoofing escaped tokens (§~..., <~P:, [[~PII) so NER spans can NEVER overlap them.
var reProtectedToken = regexp.MustCompile("(?:§~*P[0-9a-fA-F]+|§~*[0-9a-fA-F]{4,}|\\[\\[~*PII:[^\\]]*\\]\\]|\\[\\[~*PII_[A-Z0-9_]*|<~*P:)")

// NERBatchRequest is the JSON wire payload sent from the gateway to the NER sidecar.
type NERBatchRequest struct {
	Segments []NERSegmentInput `json:"segments"`
}

// NERSegmentInput is one post-Tier-1 prose segment in a batched NER RPC.
type NERSegmentInput struct {
	ID   int    `json:"id"`
	Text string `json:"text"`
}

// NERBatchResponse is the JSON wire payload returned by the NER sidecar.
type NERBatchResponse struct {
	Engine        string             `json:"engine"`
	ModelSHA256   string             `json:"model_sha256,omitempty"`
	MinConfidence *float64           `json:"min_confidence,omitempty"`
	Results       []NERSegmentResult `json:"results"`
}

// NERSegmentResult holds the untrusted spans detected for one segment.
type NERSegmentResult struct {
	ID    int           `json:"id"`
	Spans []NERSpanWire `json:"spans"`
}

// NERSpanWire is a single untrusted span returned by the NER sidecar.
type NERSpanWire struct {
	Start      int     `json:"start"`
	End        int     `json:"end"`
	EntityType string  `json:"entity_type"`
	Score      float64 `json:"score"`
}

// UDSNERClient calls an isolated Tier 2 NER sidecar over a local Unix Domain Socket.
// Every response is treated as untrusted input and strictly validated before use.
type UDSNERClient struct {
	socketPath         string
	timeout            time.Duration
	maxRequestBytes    int64
	maxResponseBytes   int64
	maxSpansPerSegment int
	minConfidence      float64
	allowedTypes       map[string]bool
	client             *http.Client
}

// NewUDSNERClient creates a hardened Unix-domain-socket client for the Tier 2 NER sidecar.
func NewUDSNERClient(cfg config.NERConfig) (*UDSNERClient, error) {
	sock := strings.TrimSpace(cfg.SocketPath)
	if sock == "" {
		return nil, errors.New("ner.socket_path must not be empty")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = config.DefaultNERTimeout
	}
	if timeout > config.MaxNERTimeout {
		return nil, fmt.Errorf("ner.timeout %s exceeds max %s", timeout, config.MaxNERTimeout)
	}
	maxReq := cfg.MaxRequestBytes
	if maxReq <= 0 {
		maxReq = config.DefaultNERMaxRequestBytes
	}
	maxResp := cfg.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = config.DefaultNERMaxResponseBytes
	}
	maxSpans := cfg.MaxSpansPerSegment
	if maxSpans <= 0 {
		maxSpans = config.DefaultNERMaxSpansPerSegment
	}
	minConf := cfg.MinConfidence
	if math.IsNaN(minConf) || math.IsInf(minConf, 0) || minConf < 0 || minConf > 1 {
		return nil, fmt.Errorf("invalid ner.min_confidence %v", minConf)
	}

	allowed := make(map[string]bool, len(canonicalTier2Allowlist))
	if len(cfg.AllowedEntityTypes) == 0 {
		for k := range canonicalTier2Allowlist {
			allowed[k] = true
		}
	} else {
		for _, et := range cfg.AllowedEntityTypes {
			norm := strings.ToUpper(strings.TrimSpace(et))
			if !canonicalTier2Allowlist[norm] {
				return nil, fmt.Errorf("ner.allowed_entity_types contains non-canonical entity %q", et)
			}
			allowed[norm] = true
		}
	}

	dialer := &net.Dialer{}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", sock)
		},
		DisableCompression:    true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: timeout,
	}

	hc := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are disabled for NER UDS client")
		},
	}

	return &UDSNERClient{
		socketPath:         sock,
		timeout:            timeout,
		maxRequestBytes:    maxReq,
		maxResponseBytes:   maxResp,
		maxSpansPerSegment: maxSpans,
		minConfidence:      minConf,
		allowedTypes:       allowed,
		client:             hc,
	}, nil
}

// Detect satisfies NERDetector for single-segment callers by delegating to DetectBatch.
func (c *UDSNERClient) Detect(ctx context.Context, text string) ([]Span, error) {
	if text == "" {
		return nil, nil
	}
	res, err := c.DetectBatch(ctx, []string{text})
	if err != nil {
		return nil, err
	}
	if len(res) == 0 {
		return nil, nil
	}
	return res[0], nil
}

// DetectBatch sends all post-Tier-1 prose segments in ONE batched UDS HTTP/JSON RPC
// under a single end-to-end deadline (connect + write + read) and validates every span.
func (c *UDSNERClient) DetectBatch(ctx context.Context, texts []string) ([][]Span, error) {
	spans, _, err := c.DetectBatchWithEngine(ctx, texts)
	return spans, err
}

// DetectBatchWithEngine performs the batched RPC and returns the validated sidecar engine id.
func (c *UDSNERClient) DetectBatchWithEngine(ctx context.Context, texts []string) ([][]Span, string, error) {
	spans, meta, err := c.DetectBatchWithMeta(ctx, texts)
	return spans, meta.Engine, err
}

// DetectBatchWithMeta performs the batched RPC and returns the validated sidecar engine id and model_sha256.
func (c *UDSNERClient) DetectBatchWithMeta(ctx context.Context, texts []string) ([][]Span, NERMetadata, error) {
	if len(texts) == 0 {
		return nil, NERMetadata{}, nil
	}

	reqBody := NERBatchRequest{
		Segments: make([]NERSegmentInput, len(texts)),
	}
	for i, t := range texts {
		reqBody.Segments[i] = NERSegmentInput{ID: i, Text: t}
	}

	payload, err := json.Marshal(reqBody)
	if err != nil {
		return nil, NERMetadata{}, fmt.Errorf("marshal ner batch request: %w", err)
	}
	if int64(len(payload)) > c.maxRequestBytes {
		return nil, NERMetadata{}, fmt.Errorf("%w: %d > %d", ErrNERRequestTooLarge, len(payload), c.maxRequestBytes)
	}

	// Single end-to-end deadline covering connect + write + read.
	rctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(rctx, http.MethodPost, nerBatchEndpointURL, bytes.NewReader(payload))
	if err != nil {
		return nil, NERMetadata{}, fmt.Errorf("construct ner request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("Accept-Encoding", "identity")

	resp, err := c.client.Do(httpReq)
	if err != nil {
		return nil, NERMetadata{}, fmt.Errorf("ner uds rpc failed: %w", err)
	}
	defer resp.Body.Close()

	// Enforce strict response byte cap.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, c.maxResponseBytes+1))
	if err != nil {
		return nil, NERMetadata{}, fmt.Errorf("read ner response: %w", err)
	}
	if int64(len(raw)) > c.maxResponseBytes {
		return nil, NERMetadata{}, fmt.Errorf("%w: exceeded %d bytes", ErrNERResponseTooLarge, c.maxResponseBytes)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, NERMetadata{}, fmt.Errorf("%w: status=%d", ErrNERUnexpectedStatus, resp.StatusCode)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var parsed NERBatchResponse
	if err := dec.Decode(&parsed); err != nil {
		return nil, NERMetadata{}, fmt.Errorf("%w: %v", ErrNERMalformedResponse, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, NERMetadata{}, fmt.Errorf("%w: trailing data", ErrNERMalformedResponse)
	}

	if !reEngineID.MatchString(parsed.Engine) {
		return nil, NERMetadata{}, fmt.Errorf("%w: engine id must match strict ASCII schema", ErrNERInvalidEngineID)
	}
	if parsed.ModelSHA256 != "" && !reSHA256Hex.MatchString(parsed.ModelSHA256) {
		return nil, NERMetadata{}, fmt.Errorf("%w: model_sha256 must be 64 lowercase hex chars", ErrNERInvalidModelSHA256)
	}
	var sidecarMinConf float64
	var hasMinConf bool
	if parsed.MinConfidence != nil {
		v := *parsed.MinConfidence
		if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 || v > 1.0 {
			return nil, NERMetadata{}, fmt.Errorf("%w: must be finite in (0, 1.0]", ErrNERInvalidMinConfidence)
		}
		sidecarMinConf = v
		hasMinConf = true
	}
	if len(parsed.Results) != len(texts) {
		return nil, NERMetadata{}, fmt.Errorf("%w: expected %d results, got %d", ErrNERMalformedResponse, len(texts), len(parsed.Results))
	}

	seen := make([]bool, len(texts))
	out := make([][]Span, len(texts))
	for _, segRes := range parsed.Results {
		if segRes.ID < 0 || segRes.ID >= len(texts) {
			return nil, NERMetadata{}, fmt.Errorf("%w: invalid segment id %d", ErrNERMalformedResponse, segRes.ID)
		}
		if seen[segRes.ID] {
			return nil, NERMetadata{}, fmt.Errorf("%w: duplicate segment id %d", ErrNERMalformedResponse, segRes.ID)
		}
		seen[segRes.ID] = true

		validated, err := ValidateNERSpans(
			texts[segRes.ID],
			segRes.Spans,
			c.allowedTypes,
			c.minConfidence,
			c.maxSpansPerSegment,
		)
		if err != nil {
			return nil, NERMetadata{}, err
		}
		out[segRes.ID] = validated
	}

	return out, NERMetadata{
		Engine:           parsed.Engine,
		ModelSHA256:      parsed.ModelSHA256,
		MinConfidence:    sidecarMinConf,
		HasMinConfidence: hasMinConf,
	}, nil
}

// ValidateNERSpans strictly validates untrusted spans returned by the NER sidecar
// against text bounds, UTF-8 rune boundaries, entity allowlist, finite score range,
// max span count, and zero overlap with existing placeholders or spoof-escape tokens.
func ValidateNERSpans(
	text string,
	rawSpans []NERSpanWire,
	allowedTypes map[string]bool,
	minConfidence float64,
	maxSpans int,
) ([]Span, error) {
	if maxSpans > 0 && len(rawSpans) > maxSpans {
		return nil, fmt.Errorf("%w: %d > %d", ErrNERTooManySpans, len(rawSpans), maxSpans)
	}
	if len(rawSpans) == 0 {
		return nil, nil
	}

	protected := reProtectedToken.FindAllStringIndex(text, -1)
	valid := make([]Span, 0, len(rawSpans))

	for _, sp := range rawSpans {
		if sp.Start < 0 || sp.End <= sp.Start || sp.End > len(text) {
			return nil, fmt.Errorf("%w: [%d,%d) for len=%d", ErrNERInvalidSpanBounds, sp.Start, sp.End, len(text))
		}
		if !utf8.RuneStart(text[sp.Start]) {
			return nil, fmt.Errorf("%w: start=%d", ErrNERInvalidUTF8Boundary, sp.Start)
		}
		if sp.End < len(text) && !utf8.RuneStart(text[sp.End]) {
			return nil, fmt.Errorf("%w: end=%d", ErrNERInvalidUTF8Boundary, sp.End)
		}
		if !utf8.ValidString(text[sp.Start:sp.End]) {
			return nil, fmt.Errorf("%w: invalid UTF-8 slice [%d,%d)", ErrNERInvalidUTF8Boundary, sp.Start, sp.End)
		}

		if !allowedTypes[sp.EntityType] {
			return nil, fmt.Errorf("%w: %q", ErrNERDisallowedEntityType, sp.EntityType)
		}

		if math.IsNaN(sp.Score) || math.IsInf(sp.Score, 0) || sp.Score < 0 || sp.Score > 1 {
			return nil, fmt.Errorf("%w: %v", ErrNERInvalidScore, sp.Score)
		}

		for _, r := range protected {
			if sp.Start < r[1] && sp.End > r[0] {
				return nil, fmt.Errorf("%w: span [%d,%d) overlaps protected token [%d,%d)", ErrNERSpanOverlapsPlaceholder, sp.Start, sp.End, r[0], r[1])
			}
		}

		if sp.Score < minConfidence {
			continue
		}

		valid = append(valid, Span{
			Start:      sp.Start,
			End:        sp.End,
			EntityType: sp.EntityType,
			Mode:       ModeReversible,
			Priority:   PriorityNER,
			Tier:       "ner",
		})
	}

	return valid, nil
}
