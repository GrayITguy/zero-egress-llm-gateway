package redact

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/policy"
	"compliance-gateway/gateway/internal/vault"
)

type spyBatchNER struct {
	seenTexts []string
	fn        func(texts []string) [][]Span
}

func (s *spyBatchNER) Detect(_ context.Context, text string) ([]Span, error) {
	s.seenTexts = append(s.seenTexts, text)
	if s.fn != nil {
		return s.fn([]string{text})[0], nil
	}
	return nil, nil
}

func (s *spyBatchNER) DetectBatchWithMeta(_ context.Context, texts []string) ([][]Span, NERMetadata, error) {
	s.seenTexts = append(s.seenTexts, texts...)
	meta := NERMetadata{
		Engine:           config.DefaultNERAllowedEngine,
		ModelSHA256:      config.DefaultNERExpectedModelSHA256,
		MinConfidence:    config.DefaultNERMinConfidence,
		HasMinConfidence: true,
	}
	if s.fn != nil {
		return s.fn(texts), meta, nil
	}
	return make([][]Span, len(texts)), meta, nil
}

func newTestStore(t *testing.T) vault.Store {
	t.Helper()
	st, err := vault.NewEphemeral(config.FormatSectionSeq, 1024)
	if err != nil {
		t.Fatalf("new ephemeral vault: %v", err)
	}
	t.Cleanup(st.Close)
	return st
}

func newTestHIPAAPipeline(t *testing.T, ner NERDetector) *Pipeline {
	t.Helper()
	pol, err := policy.LoadDefault("hipaa-strict")
	if err != nil {
		t.Fatalf("load hipaa-strict: %v", err)
	}
	if ner == nil {
		polClone := *pol
		polClone.NERRequired = false
		return NewPipelineWithPolicy(2*time.Second, nil, nil, &polClone)
	}
	return NewPipelineWithPolicy(2*time.Second, nil, ner, pol)
}

func TestWave2_NormalizeV02_BidiHomoglyphUnescape(t *testing.T) {
	pipe := newTestHIPAAPipeline(t, nil)

	t.Run("Bidi RLO SSN un-reversal", func(t *testing.T) {
		store := newTestStore(t)
		in := "Patient SSN is \u202e9876-54-321\u202c on file."
		res, err := pipe.RedactTier1(context.Background(), "default", in, store, false)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if strings.Contains(res.Text, "123-45-6789") || strings.Contains(res.Text, "9876-54-321") {
			t.Fatalf("bidi RLO SSN leaked: %q", res.Text)
		}
		if !strings.Contains(res.Text, "[[PII:SSN_REDACTED]]") {
			t.Fatalf("expected SSN_REDACTED marker, got %q", res.Text)
		}
	})

	t.Run("JSON-escaped and URL-encoded Bidi RLO SSN", func(t *testing.T) {
		for _, in := range []string{
			"SSN: \\u202e9876-54-321\\u202c",
			"SSN: %E2%80%AE9876-54-321%E2%80%AC",
		} {
			store := newTestStore(t)
			res, err := pipe.RedactTier1(context.Background(), "default", in, store, false)
			if err != nil {
				t.Fatalf("unexpected err for %q: %v", in, err)
			}
			if !strings.Contains(res.Text, "[[PII:SSN_REDACTED]]") {
				t.Fatalf("encoded bidi RLO SSN not redacted for %q -> %q", in, res.Text)
			}
		}
	})

	t.Run("Cyrillic and Greek homoglyph folding", func(t *testing.T) {
		norm, starts, ends := NormalizeWithMap("\u039cR\u039d: 998877 \u0430lice@\u0435xample.c\u043em")
		if norm != "MRN: 998877 alice@example.com" {
			t.Fatalf("homoglyph fold mismatch: got %q", norm)
		}
		if len(starts) != len(norm) || len(ends) != len(norm) {
			t.Fatalf("offset map length mismatch: norm=%d starts=%d ends=%d", len(norm), len(starts), len(ends))
		}
		store := newTestStore(t)
		res, err := pipe.RedactTier1(context.Background(), "default", "\u039cR\u039d: 998877 \u0430lice@\u0435xample.c\u043em", store, false)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if strings.Contains(res.Text, "998877") || strings.Contains(res.Text, "alice@example.com") {
			t.Fatalf("homoglyph-obfuscated PHI leaked: %q", res.Text)
		}
	})

	t.Run("2-pass URL and HTML entity unescaping", func(t *testing.T) {
		cases := []string{
			"SSN 123%252D45%252D6789",
			"SSN 123&#45;45&#x2D;6789",
			"SSN 123&amp;#45;45&amp;#x2D;6789",
			"SSN 123\\u002d45\\u002d6789",
		}
		for _, in := range cases {
			store := newTestStore(t)
			res, err := pipe.RedactTier1(context.Background(), "default", in, store, false)
			if err != nil {
				t.Fatalf("unexpected err for %q: %v", in, err)
			}
			if !strings.Contains(res.Text, "[[PII:SSN_REDACTED]]") {
				t.Fatalf("2-pass escaped SSN not redacted for %q -> %q", in, res.Text)
			}
		}
	})
}

func TestWave2_HardenedBase64SubScanner(t *testing.T) {
	pipe := newTestHIPAAPipeline(t, nil)

	// 1. Standard Base64 secret -> BLOCK
	secretB64 := base64.StdEncoding.EncodeToString([]byte("sk-proj-abcdefghijklmnopqrstuvwxyz123456"))
	if _, err := pipe.RedactTier1(context.Background(), "default", "token="+secretB64, newTestStore(t), false); !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected ErrBlocked for Base64 secret, got %v", err)
	}

	// 2. MIME-wrapped Base64 embedded SSN -> ModeIrreversible (never vaulted!)
	longPayload := "Patient record header padding for MIME wrap test: SSN 123-45-6789 end of record."
	b64Full := base64.StdEncoding.EncodeToString([]byte(longPayload))
	mimeWrapped := b64Full[:40] + "\r\n" + b64Full[40:]
	store := newTestStore(t)
	res, err := pipe.RedactTier1(context.Background(), "default", "blob: "+mimeWrapped, store, false)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !strings.Contains(res.Text, "[[PII:SSN_REDACTED]]") || res.ReversibleCount != 0 {
		t.Fatalf("MIME Base64 SSN should be irreversible & unvaulted: out=%q vaultSize=%d", res.Text, res.ReversibleCount)
	}

	// 3. 1-char prefix evasion on Base64 SSN
	ssnB64 := base64.StdEncoding.EncodeToString([]byte("SSN: 123-45-6789"))
	prefixed := "X" + ssnB64
	store2 := newTestStore(t)
	res2, err := pipe.RedactTier1(context.Background(), "default", "val="+prefixed, store2, false)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !strings.Contains(res2.Text, "[[PII:SSN_REDACTED]]") || res2.ReversibleCount != 0 {
		t.Fatalf("1-char prefixed Base64 SSN leaked: out=%q vaultSize=%d", res2.Text, res2.ReversibleCount)
	}

	// 4. Double Base64 embedded MRN -> ModeIrreversible (never vaulted!)
	mrnDouble := base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString([]byte("MRN: 88442211"))))
	store3 := newTestStore(t)
	res3, err := pipe.RedactTier1(context.Background(), "default", "enc="+mrnDouble, store3, false)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !strings.Contains(res3.Text, "[[PII:MRN_REDACTED]]") || res3.ReversibleCount != 0 {
		t.Fatalf("double Base64 MRN should be irreversible & unvaulted: out=%q vaultSize=%d", res3.Text, res3.ReversibleCount)
	}

	// 5. Embedded DOB in Base64 -> ModeIrreversible
	dobB64 := base64.RawURLEncoding.EncodeToString([]byte("DOB: 1978-04-19"))
	store4 := newTestStore(t)
	res4, err := pipe.RedactTier1(context.Background(), "default", "dob="+dobB64, store4, false)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !strings.Contains(res4.Text, "[[PII:DOB_REDACTED]]") || res4.ReversibleCount != 0 {
		t.Fatalf("Base64 DOB should be irreversible & unvaulted: out=%q vaultSize=%d", res4.Text, res4.ReversibleCount)
	}

	// 6. Plain English long word must NOT trigger false positive
	store5 := newTestStore(t)
	res5, err := pipe.RedactTier1(context.Background(), "default", "Internationalization and Electrocardiography", store5, false)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if res5.TotalRedacted != 0 {
		t.Fatalf("false positive on plain English words: %q", res5.Text)
	}
}

func TestWave2_FailClosedLimits(t *testing.T) {
	pipe := newTestHIPAAPipeline(t, nil)

	// 1. > 256 KiB payload
	oversized := strings.Repeat("a ", (MaxRedactionPayloadBytes/2)+10)
	if _, err := pipe.RedactTier1(context.Background(), "default", oversized, newTestStore(t), false); !errors.Is(err, ErrFailClosed) || !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("expected ErrFailClosed+ErrPayloadTooLarge, got %v", err)
	}

	// 2. Single unspaced token >= 1,200 chars (512-subtoken DoS guard)
	unspaced := "prefix " + strings.Repeat("A", MaxUnspacedTokenChars) + " suffix"
	if _, err := pipe.RedactTier1(context.Background(), "default", unspaced, newTestStore(t), false); !errors.Is(err, ErrFailClosed) || !errors.Is(err, ErrUnspacedTokenTooLong) {
		t.Fatalf("expected ErrFailClosed+ErrUnspacedTokenTooLong, got %v", err)
	}

	// 3. > 96 estimated NER chunks (20,300 words -> 97+ chunks, still < 256 KiB)
	manyWords := strings.Repeat("x ", 20300)
	if len(manyWords) > MaxRedactionPayloadBytes {
		t.Fatalf("test setup error: manyWords=%d > MaxRedactionPayloadBytes", len(manyWords))
	}
	if _, err := pipe.RedactTier1(context.Background(), "default", manyWords, newTestStore(t), false); !errors.Is(err, ErrFailClosed) || !errors.Is(err, ErrChunkLimitExceeded) {
		t.Fatalf("expected ErrFailClosed+ErrChunkLimitExceeded, got %v", err)
	}
}

func TestWave2_HL7v2SchemaParserAndNarrativeOnlyNER(t *testing.T) {
	spy := &spyBatchNER{
		fn: func(texts []string) [][]Span {
			out := make([][]Span, len(texts))
			for i, txt := range texts {
				if idx := strings.Index(txt, "Sarah Connor"); idx >= 0 {
					out[i] = []Span{{Start: idx, End: idx + len("Sarah Connor"), EntityType: "PERSON", Mode: ModeReversible, Priority: PriorityNER}}
				}
			}
			return out
		},
	}
	pipe := newTestHIPAAPipeline(t, spy)
	store := newTestStore(t)

	hl7 := strings.Join([]string{
		"MSH|^~\\&|HIS|Mercy General Hospital|EHR|DEST|20261220||ORU^R01|MSG001|P|2.5",
		"PID|1||MRN778899^^^HOSP||DOE^JANE||19820315|F|||440 Oak Ave^^Boston^MA^02115||617-555-0199|617-555-0188||||ACCT445566|123-45-6789",
		"NK1|1|DOE^JOHN|SPOUSE|440 Oak Ave|617-555-0177",
		"PV1|1|I|WARD||||1234567893^VANCE^MARCUS",
		"DG1|1||E11.9^Type 2 diabetes||20261220",
		"PR1|1||99213^Office visit||20261220",
		"OBX|1|NM|4548-4^Hemoglobin A1c||7.2|%",
		"OBX|2|TX|11506-3^Progress note||Patient spoke with Sarah Connor regarding follow-up care.",
	}, "\n")

	res, err := pipe.Redact(context.Background(), "default", hl7, store)
	if err != nil {
		t.Fatalf("HL7v2 redact error: %v", err)
	}

	for _, secret := range []string{
		"Mercy General Hospital", "MRN778899", "DOE^JANE", "19820315",
		"440 Oak Ave", "02115", "617-555-0199", "617-555-0188",
		"ACCT445566", "123-45-6789", "DOE^JOHN", "617-555-0177",
		"1234567893", "VANCE^MARCUS", "Sarah Connor",
	} {
		if strings.Contains(res.Text, secret) {
			t.Fatalf("HL7v2 PHI leaked %q in:\n%s", secret, res.Text)
		}
	}
	if !strings.Contains(res.Text, "[[PII:SSN_REDACTED]]") {
		t.Fatalf("expected irreversible SSN marker for PID-19 in:\n%s", res.Text)
	}
	for _, code := range []string{"E11.9", "99213", "4548-4"} {
		if !strings.Contains(res.Text, code) {
			t.Fatalf("HL7v2 clinical code %q was clobbered in:\n%s", code, res.Text)
		}
	}
	if len(spy.seenTexts) != 1 || !strings.Contains(spy.seenTexts[0], "Sarah Connor") || strings.Contains(spy.seenTexts[0], "MSH|") {
		t.Fatalf("expected narrative-only NER routing (1 OBX-5 segment), got %#v", spy.seenTexts)
	}
}

func TestWave2_FHIRR4JSONAndXMLSchemaParser(t *testing.T) {
	spy := &spyBatchNER{
		fn: func(texts []string) [][]Span {
			out := make([][]Span, len(texts))
			for i, txt := range texts {
				if idx := strings.Index(txt, "Elena Rostova"); idx >= 0 {
					out[i] = []Span{{Start: idx, End: idx + len("Elena Rostova"), EntityType: "PERSON", Mode: ModeReversible, Priority: PriorityNER}}
				}
			}
			return out
		},
	}
	pipe := newTestHIPAAPipeline(t, spy)
	store := newTestStore(t)

	fhirJSON := "{" +
		"\"resourceType\": \"Bundle\"," +
		"\"entry\": [" +
		"  {\"resource\": {" +
		"    \"resourceType\": \"Patient\"," +
		"    \"identifier\": [" +
		"      {\"system\": \"http://hospital.example.org/mrn\", \"value\": \"MRN654321\"}," +
		"      {\"system\": \"http://hl7.org/fhir/sid/us-ssn\", \"value\": \"123-45-6789\"}" +
		"    ]," +
		"    \"name\": [{\"family\": \"Mercer\", \"given\": [\"Alice\"]}]," +
		"    \"telecom\": [" +
		"      {\"system\": \"phone\", \"value\": \"404-555-0123\"}," +
		"      {\"system\": \"email\", \"value\": \"alice.mercer@example.com\"}" +
		"    ]," +
		"    \"birthDate\": \"1975-08-22\"," +
		"    \"address\": [{\"line\": [\"742 Evergreen Ter\"], \"postalCode\": \"30301\"}]" +
		"  }}," +
		"  {\"resource\": {" +
		"    \"resourceType\": \"Observation\"," +
		"    \"code\": {\"coding\": [" +
		"      {\"system\": \"http://loinc.org\", \"code\": \"4548-4\"}," +
		"      {\"system\": \"http://hl7.org/fhir/sid/icd-10-cm\", \"code\": \"E11.9\"}," +
		"      {\"system\": \"http://www.ama-assn.org/go/cpt\", \"code\": \"99213\"}," +
		"      {\"system\": \"http://hl7.org/fhir/sid/ndc\", \"code\": \"00093-3109-05\"}," +
		"      {\"system\": \"http://www.nlm.nih.gov/research/umls/rxnorm\", \"code\": \"860975\"}" +
		"    ]}," +
		"    \"performer\": [{\"display\": \"Dr. Marcus Vance\"}]," +
		"    \"note\": [{\"text\": \"Discussed lab trends with Elena Rostova during clinic visit.\"}]" +
		"  }}" +
		"]}"

	res, err := pipe.Redact(context.Background(), "default", fhirJSON, store)
	if err != nil {
		t.Fatalf("FHIR JSON redact error: %v", err)
	}

	for _, leaked := range []string{
		"MRN654321", "123-45-6789", "Mercer", "Alice", "404-555-0123",
		"alice.mercer@example.com", "1975-08-22", "742 Evergreen Ter", "30301",
		"Marcus Vance", "Elena Rostova",
	} {
		if strings.Contains(res.Text, leaked) {
			t.Fatalf("FHIR PHI leaked %q in:\n%s", leaked, res.Text)
		}
	}
	if !strings.Contains(res.Text, "\"Dr. ") {
		t.Fatalf("expected Dr. prefix preserved on performer.display in:\n%s", res.Text)
	}
	if !strings.Contains(res.Text, "[[PII:SSN_REDACTED]]") {
		t.Fatalf("expected SSN_REDACTED for us-ssn identifier")
	}
	for _, code := range []string{"4548-4", "E11.9", "99213", "00093-3109-05", "860975"} {
		if !strings.Contains(res.Text, code) {
			t.Fatalf("FHIR clinical code %q was clobbered in:\n%s", code, res.Text)
		}
	}
	if len(spy.seenTexts) != 1 || !strings.Contains(spy.seenTexts[0], "Elena Rostova") || strings.Contains(spy.seenTexts[0], "resourceType") {
		t.Fatalf("expected narrative-only NER routing for FHIR JSON, got %#v", spy.seenTexts)
	}

	fhirXML := "<Patient xmlns=\"http://hl7.org/fhir\"><identifier><system value=\"http://hl7.org/fhir/sid/us-ssn\"/><value value=\"123-45-6789\"/></identifier><name><family value=\"Vance\"/><given value=\"Marcus\"/></name><birthDate value=\"1968-11-02\"/><coding><system value=\"http://loinc.org\"/><code value=\"4548-4\"/></coding></Patient>"
	storeXML := newTestStore(t)
	resXML, err := pipe.RedactTier1(context.Background(), "default", fhirXML, storeXML, false)
	if err != nil {
		t.Fatalf("FHIR XML redact error: %v", err)
	}
	if strings.Contains(resXML.Text, "123-45-6789") || strings.Contains(resXML.Text, "Vance") || strings.Contains(resXML.Text, "1968-11-02") {
		t.Fatalf("FHIR XML PHI leaked: %s", resXML.Text)
	}
	if !strings.Contains(resXML.Text, "4548-4") {
		t.Fatalf("FHIR XML LOINC code clobbered: %s", resXML.Text)
	}
}

func TestWave2_PrecedenceAndTier1ExtensionsAndEponyms(t *testing.T) {
	spy := &spyBatchNER{
		fn: func(texts []string) [][]Span {
			out := make([][]Span, len(texts))
			for i, txt := range texts {
				for _, fp := range []string{"4548-4", "00093-3109-05", "860975"} {
					if idx := strings.Index(txt, fp); idx >= 0 {
						out[i] = append(out[i], Span{Start: idx, End: idx + len(fp), EntityType: "FACILITY", Mode: ModeReversible, Priority: PriorityNER})
					}
				}
				for _, ep := range []string{"Parkinson's", "Foley"} {
					if idx := strings.Index(txt, ep); idx >= 0 {
						out[i] = append(out[i], Span{Start: idx, End: idx + len(ep), EntityType: "PERSON", Mode: ModeReversible, Priority: PriorityNER})
					}
				}
				if i == 0 {
					if idx := strings.Index(txt, "Julian Alvarez"); idx >= 0 {
						out[i] = append(out[i], Span{Start: idx, End: idx + len("Julian Alvarez"), EntityType: "PERSON", Mode: ModeReversible, Priority: PriorityNER})
					}
				}
			}
			return out
		},
	}
	pipe := newTestHIPAAPipeline(t, spy)

	// 1. Precedence: EXPLICIT_ZIP_MRN (95) > CLINICAL_ALLOW (92) > TIER2_NER (30)
	store := newTestStore(t)
	precInput := "Procedure CPT 99213 billed; patient ZIP 99213 and MRN 99213. Labs LOINC: 4548-4, NDC: 00093-3109-05, RxNorm: 860975."
	res, err := pipe.Redact(context.Background(), "default", precInput, store)
	if err != nil {
		t.Fatalf("precedence redact err: %v", err)
	}
	if !strings.Contains(res.Text, "CPT 99213") {
		t.Fatalf("CPT 99213 should be preserved verbatim: %q", res.Text)
	}
	if strings.Contains(res.Text, "ZIP 99213") || strings.Contains(res.Text, "MRN 99213") {
		t.Fatalf("EXPLICIT_ZIP_MRN must beat CPT 99213 clinical shield: %q", res.Text)
	}
	for _, code := range []string{"4548-4", "00093-3109-05", "860975"} {
		if !strings.Contains(res.Text, code) {
			t.Fatalf("clinical ALLOW code %q should beat Tier 2 NER: %q", code, res.Text)
		}
	}

	// 2. Spaced / dotted / slashed / newline SSNs
	for _, ssnCase := range []string{
		"SSN 123.45.6789",
		"SSN 123 / 45 / 6789",
		"SSN 1 2 3 - 4 5 - 6 7 8 9",
		"SSN 123\n45\n6789",
	} {
		r, err := pipe.RedactTier1(context.Background(), "default", ssnCase, newTestStore(t), false)
		if err != nil {
			t.Fatalf("err for %q: %v", ssnCase, err)
		}
		if !strings.Contains(r.Text, "[[PII:SSN_REDACTED]]") {
			t.Fatalf("obfuscated SSN not redacted for %q -> %q", ssnCase, r.Text)
		}
	}

	// 3. Indirect Age > 89
	for _, ageCase := range []string{
		"Patient is 94yo female.",
		"92-year-old male admitted.",
		"Subject was born in 1931.",
		"Patient aged 95 years.",
	} {
		r, err := pipe.RedactTier1(context.Background(), "default", ageCase, newTestStore(t), false)
		if err != nil {
			t.Fatalf("err for %q: %v", ageCase, err)
		}
		if r.ByType["AGE_OVER_89"] < 1 {
			t.Fatalf("indirect age > 89 missed for %q -> %q", ageCase, r.Text)
		}
	}

	// 4. Capitalized duration-word street address vs lowercase prose
	rAddr, err := pipe.RedactTier1(context.Background(), "default", "Lives at 5 Min Drive; please take 5 min walk and allow a 15 min drive.", newTestStore(t), false)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if strings.Contains(rAddr.Text, "5 Min Drive") {
		t.Fatalf("capitalized duration street address should be redacted: %q", rAddr.Text)
	}
	if !strings.Contains(rAddr.Text, "5 min walk") || !strings.Contains(rAddr.Text, "15 min drive") {
		t.Fatalf("lowercase duration prose should be preserved: %q", rAddr.Text)
	}

	// 5. Clinical Eponym Guard + cross-message PERSON repeat propagation
	storeBat := newTestStore(t)
	batRes, err := pipe.ApplyNERBatch(context.Background(), []NERSegmentTask{
		{Text: "Julian Alvarez has Parkinson's disease and a Foley catheter."},
		{Text: "Follow-up scheduled for Julian Alvarez next Tuesday."},
	}, storeBat)
	if err != nil {
		t.Fatalf("ApplyNERBatch err: %v", err)
	}
	if !strings.Contains(batRes[0].Text, "Parkinson's disease") || !strings.Contains(batRes[0].Text, "Foley catheter") {
		t.Fatalf("clinical eponyms should be preserved: %q", batRes[0].Text)
	}
	if strings.Contains(batRes[0].Text, "Julian Alvarez") || strings.Contains(batRes[1].Text, "Julian Alvarez") {
		t.Fatalf("multi-token PERSON repeat propagation failed: seg0=%q seg1=%q", batRes[0].Text, batRes[1].Text)
	}
}
