package redact

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Security gate: appending a structured marker to prose must NOT switch
// ApplyNERBatch into narrative-only routing (which skipped Tier 2 NER entirely).

type downNER struct{ calls int }

func (d *downNER) Detect(context.Context, string) ([]Span, error) {
	d.calls++
	return nil, errors.New("ner sidecar down")
}

const b1Prose = "Referral note: patient Sarah Connor was seen by Dr. Marcus Vance today. Please follow up. "

func TestSecurity_StructuredSuffixSmugglingStillHitsTier2NER(t *testing.T) {
	cases := map[string]string{
		"xml <Patient suffix":       b1Prose + "<Patient",
		"json resourceType suffix":  b1Prose + `{"resourceType":"x"}`,
		"json valid type suffix":    b1Prose + `{"resourceType":"Patient"}`,
		"xml trailing prose":        "<Patient xmlns=\"http://hl7.org/fhir\"><id value=\"1\"/></Patient> trailing prose about Sarah Connor",
		"unknown resourceType json": `{"resourceType":"x","note":"Sarah Connor"}`,
		"prose then HL7 line":       b1Prose + "\nMSH|^~\\&|HIS|HOSP|EHR|DEST|20261220||ADT^A01|MSG1|P|2.5",
		"HL7 then trailing prose":   "MSH|^~\\&|HIS|HOSP|EHR|DEST|20261220||ADT^A01|MSG1|P|2.5\nPID|1||MRN1\nSarah Connor visited",
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			spy := &spyBatchNER{}
			pipe := newTestHIPAAPipeline(t, spy)
			store := newTestStore(t)
			if _, err := pipe.ApplyNERBatch(context.Background(), []NERSegmentTask{{Text: text}}, store); err != nil {
				t.Fatalf("ApplyNERBatch: %v", err)
			}
			found := false
			for _, seen := range spy.seenTexts {
				if strings.Contains(seen, "Sarah Connor") {
					found = true
				}
			}
			if !found {
				t.Fatalf("prose must reach Tier 2 NER in full, NER saw %#v", spy.seenTexts)
			}
		})
	}
}

func TestSecurity_StructuredSuffixSmugglingFailsClosedWhenNERRequiredAndDown(t *testing.T) {
	for name, text := range map[string]string{
		"xml <Patient suffix":      b1Prose + "<Patient",
		"json resourceType suffix": b1Prose + `{"resourceType":"x"}`,
	} {
		t.Run(name, func(t *testing.T) {
			pipe := newTestHIPAAPipeline(t, &downNER{})
			store := newTestStore(t)
			pipe.SetNERRequired(true)
			_, err := pipe.ApplyNERBatch(context.Background(), []NERSegmentTask{{Text: text}}, store)
			if !errors.Is(err, ErrFailClosed) {
				t.Fatalf("expected ErrFailClosed with NER down + ner_required, got %v", err)
			}
			// Sidecar entirely unavailable (nil NER) must also fail closed.
			pipeNil := newTestHIPAAPipeline(t, &spyBatchNER{})
			pipeNil.ner = nil
			pipeNil.SetNERRequired(true)
			if _, err := pipeNil.ApplyNERBatch(context.Background(), []NERSegmentTask{{Text: text}}, store); !errors.Is(err, ErrFailClosed) {
				t.Fatalf("expected ErrFailClosed with nil NER + ner_required, got %v", err)
			}
		})
	}
}

func TestSecurity_WholeStructuredDocumentsKeepNarrativeOnlyRouting(t *testing.T) {
	whole := []string{
		"MSH|^~\\&|HIS|HOSP|EHR|DEST|20261220||ORU^R01|MSG1|P|2.5\rPID|1||MRN1^^^H||DOE^JANE\rOBX|1|TX|N||Patient Sarah Connor called.",
		`{"resourceType":"Patient","id":"p1","note":[{"text":"Seen with Sarah Connor"}]}`,
		"<?xml version=\"1.0\"?><Patient xmlns=\"http://hl7.org/fhir\"><id value=\"1\"/></Patient>",
		"<Bundle xmlns=\"http://hl7.org/fhir\"><type value=\"collection\"/></Bundle>",
	}
	for _, doc := range whole {
		if wholeStructuredKind(doc) == "" {
			t.Fatalf("expected whole structured document: %q", doc)
		}
	}
	notWhole := []string{
		b1Prose + "<Patient",
		b1Prose + `{"resourceType":"Patient"}`,
		`{"resourceType":"x"}`,
		"<Patient xmlns=\"http://hl7.org/fhir\"></Patient> trailing",
		"<PatientX></PatientX>",
		"MSH|^~\\&|A\nprose line",
	}
	for _, doc := range notWhole {
		if k := wholeStructuredKind(doc); k != "" {
			t.Fatalf("expected NOT whole structured (%s): %q", k, doc)
		}
	}

	// Whole FHIR JSON: only the narrative note is sent to NER.
	spy := &spyBatchNER{}
	pipe := newTestHIPAAPipeline(t, spy)
	store := newTestStore(t)
	if _, err := pipe.ApplyNERBatch(context.Background(), []NERSegmentTask{{Text: whole[1]}}, store); err != nil {
		t.Fatal(err)
	}
	for _, seen := range spy.seenTexts {
		if strings.Contains(seen, "resourceType") {
			t.Fatalf("whole FHIR JSON should route narrative-only, NER saw %q", seen)
		}
	}
}

func TestSecurity_WholeStructuredZeroNarrativeHealthChecksNERWhenRequired(t *testing.T) {
	doc := "<Patient xmlns=\"http://hl7.org/fhir\"><id value=\"1\"/></Patient>"
	if len(fhirNarrativeRanges(doc)) != 0 {
		t.Skip("fixture unexpectedly has narrative ranges")
	}
	pipe := newTestHIPAAPipeline(t, &downNER{})
	store := newTestStore(t)
	pipe.SetNERRequired(true)
	if _, err := pipe.ApplyNERBatch(context.Background(), []NERSegmentTask{{Text: doc}}, store); !errors.Is(err, ErrFailClosed) {
		t.Fatalf("structured-only doc with NER down + ner_required must fail closed, got %v", err)
	}
	// Healthy NER: structured-only doc passes.
	ok := newTestHIPAAPipeline(t, &spyBatchNER{})
	store = newTestStore(t)
	ok.SetNERRequired(true)
	if _, err := ok.ApplyNERBatch(context.Background(), []NERSegmentTask{{Text: doc}}, store); err != nil {
		t.Fatalf("healthy NER should pass structured-only doc, got %v", err)
	}
	// ner_required=false: down NER does not fail closed.
	lax := newTestHIPAAPipeline(t, &downNER{})
	store = newTestStore(t)
	lax.SetNERRequired(false)
	if _, err := lax.ApplyNERBatch(context.Background(), []NERSegmentTask{{Text: doc}}, store); err != nil {
		t.Fatalf("ner_required=false should not fail closed, got %v", err)
	}
}
