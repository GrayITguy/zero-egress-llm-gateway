package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"
	"sync"
	"time"

	"compliance-gateway/gateway/internal/auditcanon"
)

const SchemaVersion = "0.1"

const (
	ActionAllowed              = "ALLOWED"
	ActionRedactedAndForwarded = "REDACTED_AND_FORWARDED"
	ActionBlocked              = "BLOCKED"
	ActionShadowLogged         = "SHADOW_LOGGED"
	ActionFailedClosed         = "FAILED_CLOSED"
)

// ValidEntityTypes is the closed list of v0.1 canonical entity types from audit-log-schema.json.
var ValidEntityTypes = map[string]bool{
	"SSN": true, "EIN": true, "ITIN": true, "US_PASSPORT": true, "DRIVERS_LICENSE": true,
	"CREDIT_CARD_PAN": true, "BANK_ROUTING": true, "BANK_ACCOUNT": true, "IBAN": true,
	"AWS_ACCESS_KEY": true, "API_SECRET_TOKEN": true, "PEM_PRIVATE_KEY": true, "JWT_TOKEN": true,
	"AUTH_HEADER": true, "DB_CONN_STRING": true, "URL_WITH_CREDS": true,
	"EMAIL": true, "PHONE": true, "IPV4": true, "IPV6": true, "MAC_ADDRESS": true,
	"NPI": true, "DEA": true, "MBI": true, "MRN": true, "ICD10_CODE": true, "CPT_CODE": true,
	"EXACT_LITERAL": true,
	"PERSON": true, "DOB": true, "AGE_OVER_89": true, "CLINICAL_DATE": true,
	"STREET_ADDRESS": true, "ZIP_CODE": true, "FACILITY": true,
}

type ByTier struct {
	Deterministic int
	NER           int
	ExactLiteral  int
}

type RedactionSummary struct {
	TotalEntitiesDetected     int
	ByType                    map[string]int
	ByTier                    ByTier
	IrreversibleCount         int
	ReversibleCount           int
	RehydratedInResponseCount int
}

type CompressionSummary struct {
	Enabled            bool
	TokensInRaw        int
	TokensInCompressed int
	ReductionPct       float64
}

type PayloadDigests struct {
	SanitizedPromptSHA256 string
	RawPromptSHA256       string
}

type LatencyMs struct {
	Redact    float64
	Compress  float64
	Upstream  float64
	Rehydrate float64
	Total     float64
}

// Entry represents one gateway audit log entry matching audit-log-schema.json v0.1.
type Entry struct {
	TenantID           string
	ActorIDHash        string
	RequestID          string
	UpstreamProvider   string
	UpstreamModel      string
	PolicyID           string
	PolicyVersionHash  string
	ActionTaken        string
	RedactionSummary   RedactionSummary
	CompressionSummary CompressionSummary
	PayloadDigests     PayloadDigests
	LatencyMs          LatencyMs
	HTTPStatus         int
}

// Logger is a thread-safe hash-chained NDJSON audit logger.
type Logger struct {
	mu       sync.Mutex
	w        io.Writer
	hmacKey  []byte
	prevHash string
	required bool
}

// NewLogger constructs a tamper-evident NDJSON audit logger.
// If hmacKey is non-empty, it must be at least 32 bytes.
func NewLogger(w io.Writer, hmacKey []byte, required bool) (*Logger, error) {
	if w == nil {
		w = io.Discard
	}
	if len(hmacKey) > 0 && len(hmacKey) < 32 {
		return nil, errors.New("audit HMAC signing key must be at least 32 bytes")
	}
	var keyCopy []byte
	if len(hmacKey) > 0 {
		keyCopy = make([]byte, len(hmacKey))
		copy(keyCopy, hmacKey)
	}
	return &Logger{
		w:        w,
		hmacKey:  keyCopy,
		prevHash: "GENESIS",
		required: required,
	}, nil
}

// Required returns whether audit write failures must fail closed.
func (l *Logger) Required() bool {
	if l == nil {
		return false
	}
	return l.required
}

// Emit seals and writes a single hash-chained NDJSON audit record.
func (l *Logger) Emit(e Entry) (string, error) {
	if l == nil {
		return "", nil
	}

	byType := make(map[string]any, len(e.RedactionSummary.ByType))
	for k, v := range e.RedactionSummary.ByType {
		if ValidEntityTypes[k] && v >= 0 {
			byType[k] = v
		}
	}

	digests := map[string]any{
		"sanitized_prompt_sha256": ensureSHA256(e.PayloadDigests.SanitizedPromptSHA256),
	}
	if e.PayloadDigests.RawPromptSHA256 != "" {
		digests["raw_prompt_sha256"] = ensureSHA256(e.PayloadDigests.RawPromptSHA256)
	}

	httpStatus := e.HTTPStatus
	if e.ActionTaken == ActionFailedClosed {
		httpStatus = 503
	}
	if httpStatus < 100 || httpStatus > 599 {
		httpStatus = 500
	}

	m := map[string]any{
		"schema_version":      SchemaVersion,
		"event_id":            auditcanon.NewUUIDv7(),
		"timestamp_utc":       time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z"),
		"tenant_id":           sanitizeToken(e.TenantID, "default", 64),
		"actor_id_hash":       ensureSHA256(e.ActorIDHash),
		"request_id":          sanitizeToken(e.RequestID, "req-unknown", 128),
		"upstream_provider":   normalizeProvider(e.UpstreamProvider),
		"upstream_model":      sanitizeModel(e.UpstreamModel),
		"policy_id":           sanitizePolicyID(e.PolicyID),
		"policy_version_hash": ensureSHA256(e.PolicyVersionHash),
		"action_taken":        normalizeAction(e.ActionTaken),
		"redaction_summary": map[string]any{
			"total_entities_detected": nonNegInt(e.RedactionSummary.TotalEntitiesDetected),
			"by_type":                 byType,
			"by_tier": map[string]any{
				"deterministic": nonNegInt(e.RedactionSummary.ByTier.Deterministic),
				"ner":           nonNegInt(e.RedactionSummary.ByTier.NER),
				"exact_literal": nonNegInt(e.RedactionSummary.ByTier.ExactLiteral),
			},
			"irreversible_count":           nonNegInt(e.RedactionSummary.IrreversibleCount),
			"reversible_count":             nonNegInt(e.RedactionSummary.ReversibleCount),
			"rehydrated_in_response_count": nonNegInt(e.RedactionSummary.RehydratedInResponseCount),
		},
		"compression_summary": map[string]any{
			"enabled":              e.CompressionSummary.Enabled,
			"tokens_in_raw":        nonNegInt(e.CompressionSummary.TokensInRaw),
			"tokens_in_compressed": nonNegInt(e.CompressionSummary.TokensInCompressed),
			"reduction_pct":        clampFloat(e.CompressionSummary.ReductionPct, 0, 100),
		},
		"payload_digests": digests,
		"latency_ms": map[string]any{
			"redact":    roundMs(e.LatencyMs.Redact),
			"compress":  roundMs(e.LatencyMs.Compress),
			"upstream":  roundMs(e.LatencyMs.Upstream),
			"rehydrate": roundMs(e.LatencyMs.Rehydrate),
			"total":     roundMs(e.LatencyMs.Total),
		},
		"http_status": httpStatus,
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	line, entryHash, err := auditcanon.Seal(m, l.prevHash, l.hmacKey)
	if err != nil {
		return "", fmt.Errorf("seal audit entry: %w", err)
	}
	line = append(line, '\n')
	if _, err := l.w.Write(line); err != nil {
		return "", fmt.Errorf("write audit entry: %w", err)
	}
	l.prevHash = entryHash
	return entryHash, nil
}

// SHA256Prefixed returns "sha256:" + lowercase hex SHA-256 of b.
func SHA256Prefixed(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

var (
	reSHA256   = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
	reToken    = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
	// reModel deliberately excludes "@" and whitespace so emails/free text can never be written as upstream_model.
	reModel    = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
	reModelSSN = regexp.MustCompile("(^|[^0-9])[0-9]{3}-?[0-9]{2}-?[0-9]{4}([^0-9]|$)")
	reModelTel = regexp.MustCompile("(^|[^0-9])[0-9]{3}-[0-9]{3}-[0-9]{4}([^0-9]|$)")
	rePolicyID = regexp.MustCompile("^[a-z0-9][a-z0-9._+-]{0,63}$")
)

var emptySHA256 = SHA256Prefixed(nil)

func ensureSHA256(s string) string {
	if reSHA256.MatchString(s) {
		return s
	}
	return emptySHA256
}

func sanitizeToken(s, fallback string, maxLen int) string {
	if len(s) > maxLen {
		s = s[:maxLen]
	}
	if reToken.MatchString(s) {
		return s
	}
	return fallback
}

// SanitizeModel returns s only if it is a safe model slug (no "@", no spaces) and
// does not embed SSN/phone-like digit patterns; otherwise "unknown".
func SanitizeModel(s string) string {
	if s == "" || len(s) > 128 || !reModel.MatchString(s) {
		return "unknown"
	}
	if strings.Contains(s, "@") || reModelSSN.MatchString(s) || reModelTel.MatchString(s) {
		return "unknown"
	}
	return s
}

func sanitizeModel(s string) string {
	return SanitizeModel(s)
}

func sanitizePolicyID(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	if rePolicyID.MatchString(s) {
		return s
	}
	return "hipaa-strict"
}

func normalizeProvider(p string) string {
	switch p {
	case "openai", "anthropic", "google", "azure_openai", "aws_bedrock", "custom":
		return p
	default:
		return "custom"
	}
}

func normalizeAction(a string) string {
	switch a {
	case ActionAllowed, ActionRedactedAndForwarded, ActionBlocked, ActionShadowLogged, ActionFailedClosed:
		return a
	default:
		return ActionFailedClosed
	}
}

func nonNegInt(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

func roundMs(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return math.Round(v*1000) / 1000
}

func clampFloat(v, lo, hi float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return math.Round(v*100) / 100
}
