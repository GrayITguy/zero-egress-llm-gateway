package nersidecar

import (
	"context"
	"regexp"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/redact"
)

// Engine is the pluggable Tier 2 NER inference seam.
// PR #5 ships BaselineEngine, a deterministic pure-Go scaffold for protocol/E2E verification;
// it is NOT ML inference. The quantized INT8 ONNX Runtime engine (PR #6) plugs in via this
// interface without changing the UDS boundary or gateway binary.
type Engine interface {
	Name() string
	Detect(ctx context.Context, text string) ([]redact.NERSpanWire, error)
}

var (
	// Context-anchored PERSON name patterns (post-Tier-1 prose; avoids false positives on generic prose).
	rePersonTitled = regexp.MustCompile("\\b(?:Dr|Mr|Mrs|Ms|Prof|Patient|Name|Clinician|Provider)\\.?\\s*:?\\s+([A-Z][a-z]{1,20}(?:\\s+[A-Z][a-z]{1,20}){1,2})\\b")

	// Date of birth anchored by explicit DOB labels.
	reDOB = regexp.MustCompile("(?i)\\b(?:DOB|date of birth|born on)\\s*:?\\s*(\\d{1,2}[/-]\\d{1,2}[/-]\\d{2,4}|\\d{4}-\\d{2}-\\d{2}|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\\s+\\d{1,2},?\\s+\\d{4})\\b")

	// HIPAA Safe Harbor: ages over 89.
	reAgeOver89 = regexp.MustCompile("(?i)\\b(9\\d|1[0-2]\\d)[\\s-]*(?:year[\\s-]*old|yo|y/o|years\\s+old)\\b")

	// Clinical dates anchored by admission/discharge/visit/procedure context.
	reClinicalDate = regexp.MustCompile("(?i)\\b(?:admitted|discharged|seen|evaluated|visited|surgery|procedure)\\s+(?:on\\s+)?(\\d{4}-\\d{2}-\\d{2}|\\d{1,2}/\\d{1,2}/\\d{2,4})\\b")

	// Healthcare facility names.
	reFacility = regexp.MustCompile("\\b([A-Z][A-Za-z0-9'.-]+(?:\\s+[A-Z][A-Za-z0-9'.-]+){0,4}\\s+(?:Hospital|Medical Center|Health Center|Clinic|Infirmary|Health System|Memorial))\\b")
)

// BaselineEngine is a pure-Go, zero-dependency deterministic scaffold engine
// suitable for UDS protocol/E2E verification only. It reports "baseline-pure-go-v0.1",
// which gateways under ner_required: true reject (fail closed).
type BaselineEngine struct{}

func NewBaselineEngine() *BaselineEngine { return &BaselineEngine{} }

func (e *BaselineEngine) Name() string { return "baseline-pure-go-v0.1" }

func (e *BaselineEngine) MinConfidence() float64 { return config.DefaultNERMinConfidence }

func (e *BaselineEngine) Detect(ctx context.Context, text string) ([]redact.NERSpanWire, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if text == "" {
		return nil, nil
	}

	var spans []redact.NERSpanWire
	addSubmatch := func(re *regexp.Regexp, group int, entityType string, score float64) {
		matches := re.FindAllStringSubmatchIndex(text, -1)
		for _, m := range matches {
			if len(m) >= 2*(group+1) && m[2*group] >= 0 && m[2*group+1] > m[2*group] {
				spans = append(spans, redact.NERSpanWire{
					Start:      m[2*group],
					End:        m[2*group+1],
					EntityType: entityType,
					Score:      score,
				})
			}
		}
	}

	addSubmatch(rePersonTitled, 1, "PERSON", 0.92)
	addSubmatch(reDOB, 1, "DOB", 0.95)
	addSubmatch(reAgeOver89, 0, "AGE_OVER_89", 0.94)
	addSubmatch(reClinicalDate, 1, "CLINICAL_DATE", 0.88)
	addSubmatch(reFacility, 1, "FACILITY", 0.90)

	return spans, nil
}
