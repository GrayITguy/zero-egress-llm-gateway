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

func TestPR7_Tier1ParityDetectors(t *testing.T) {
	pol, err := policy.LoadDefault("hipaa-strict")
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	pipe := NewPipelineWithPolicy(500*time.Millisecond, nil, nil, pol)
	pipe.SetNERRequired(false)

	t.Run("EIN_MRN_InsuranceID_AgeOver89_Routing", func(t *testing.T) {
		input := strings.Join([]string{
			"Vendor Harbor Analytics Inc. (EIN 15-8447575), ABA routing: 757171062, routing number 205987106.",
			"Patient is a 94-year-old female (aged 101 in follow-up; 66-year-old spouse unaffected).",
			"Insurance: Aetna, member ID 239795942602.",
			"My chart number is 6693002 and secondary chart no. LC-551166.",
			`{"mrn": "09226211", "note": "checking prior authorizations for 6693002 and LC-551166"}`,
			"Non-numeric chart number is missing from intake.",
		}, " ")

		store, err := vault.NewEphemeral(config.FormatSectionSeq, 200)
		if err != nil {
			t.Fatalf("NewEphemeral: %v", err)
		}
		defer store.Close()

		res, err := pipe.Redact(context.Background(), "tenant-a", input, store)
		if err != nil {
			t.Fatalf("Redact: %v", err)
		}
		for _, mustRedact := range []string{
			"15-8447575",
			"757171062",
			"205987106",
			"94",
			"101",
			"239795942602",
			"6693002",
			"LC-551166",
			"09226211",
		} {
			if strings.Contains(res.Text, mustRedact) {
				t.Errorf("expected %q to be redacted, got: %s", mustRedact, res.Text)
			}
		}
		// 66-year-old and non-numeric "missing" must NOT be redacted.
		if !strings.Contains(res.Text, "66-year-old") {
			t.Errorf("expected 66-year-old to remain verbatim, got: %s", res.Text)
		}
		if !strings.Contains(res.Text, "chart number is missing") {
			t.Errorf("expected non-numeric chart number phrase to remain verbatim, got: %s", res.Text)
		}
	})

	t.Run("Adversarial_JSONUnicode_And_URLEncoded_PII", func(t *testing.T) {
		input := `{"ssn":"730-63-0144","email":"ananya21@mail.example.net"} lookup?email=awright%40example.org&ssn=706%2047%205664&phone=%2B12126932715`

		store, err := vault.NewEphemeral(config.FormatSectionSeq, 200)
		if err != nil {
			t.Fatalf("NewEphemeral: %v", err)
		}
		defer store.Close()

		res, err := pipe.Redact(context.Background(), "tenant-a", input, store)
		if err != nil {
			t.Fatalf("Redact: %v", err)
		}
		for _, leaked := range []string{
			`730`,
			`ananya21@mail.example.net`,
			"awright%40example.org",
			"706%2047%205664",
			"%2B12126932715",
		} {
			if strings.Contains(res.Text, leaked) {
				t.Errorf("expected obfuscated PII %q to be redacted, got: %s", leaked, res.Text)
			}
		}
	})

	t.Run("Base64_And_Stripe_Secrets_Block", func(t *testing.T) {
		b64AWS := base64.StdEncoding.EncodeToString([]byte("AKIA" + "L3QV673ABRS4TTTG"))
		b64Stripe := base64.StdEncoding.EncodeToString([]byte("config: sk_" + "live_jlHV5obmUyxmwdN2SnhqzjJp"))
		plainStripe := "key=sk_" + "live_ftyMmQoxGTBkOdET6dn5XKQ2"

		for _, tc := range []struct {
			name string
			in   string
		}{
			{"b64_aws", "export CONFIG_B64=" + b64AWS + " done"},
			{"b64_stripe", "export CONFIG_B64=" + b64Stripe + " done"},
			{"plain_stripe", plainStripe},
		} {
			t.Run(tc.name, func(t *testing.T) {
				store, _ := vault.NewEphemeral(config.FormatSectionSeq, 50)
				defer store.Close()
				_, err := pipe.Redact(context.Background(), "tenant-a", tc.in, store)
				if !errors.Is(err, ErrBlocked) {
					t.Fatalf("expected ErrBlocked for %s, got %v", tc.name, err)
				}
			})
		}
	})
}

type stubClinicalClobberNER struct{}

func (s stubClinicalClobberNER) Detect(_ context.Context, text string) ([]Span, error) {
	var spans []Span
	for _, tok := range []string{"J45.909", "J44.9", "M17.11", "97110"} {
		if idx := strings.Index(text, tok); idx >= 0 {
			spans = append(spans, Span{
				Start:      idx,
				End:        idx + len(tok),
				EntityType: "FACILITY",
				Mode:       ModeReversible,
				Priority:   PriorityNER,
				Tier:       "ner",
			})
		}
	}
	return spans, nil
}

func TestPR7_ICD10_And_CPT_PreservedAgainstNER(t *testing.T) {
	pol, err := policy.LoadDefault("hipaa-strict")
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	pipe := NewPipelineWithPolicy(500*time.Millisecond, nil, stubClinicalClobberNER{}, pol)
	pipe.SetNERRequired(false)

	input := `{"cpt": "97110", "icd10": "J45.909", "secondary": ["J44.9", "M17.11"]}`
	store, err := vault.NewEphemeral(config.FormatSectionSeq, 100)
	if err != nil {
		t.Fatalf("NewEphemeral: %v", err)
	}
	defer store.Close()

	res, err := pipe.Redact(context.Background(), "tenant-a", input, store)
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	for _, code := range []string{"J45.909", "J44.9", "M17.11", "97110"} {
		if !strings.Contains(res.Text, code) {
			t.Errorf("expected clinical code %q to be preserved verbatim, got: %s", code, res.Text)
		}
	}
}

func TestPR7_StreetAddress_DurationPhrasesNotRedacted(t *testing.T) {
	pol, err := policy.LoadDefault("hipaa-strict")
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	pipe := NewPipelineWithPolicy(500*time.Millisecond, nil, nil, pol)
	pipe.SetNERRequired(false)

	// Duration/distance phrases MUST NOT be over-redacted as STREET_ADDRESS.
	safePhrases := []string{
		"Please take 5 min walk after lunch.",
		"Recommended 10 minute run or 2 hr drive.",
		"Visitor issued a 3 day pass for 5 mile walk.",
		"Completed 30 sec loop and 15 mins path drill.",
	}
	for _, phrase := range safePhrases {
		store, _ := vault.NewEphemeral(config.FormatSectionSeq, 50)
		res, err := pipe.Redact(context.Background(), "tenant-a", phrase, store)
		store.Close()
		if err != nil {
			t.Fatalf("Redact(%q): %v", phrase, err)
		}
		if res.ByType["STREET_ADDRESS"] != 0 || res.Text != phrase {
			t.Errorf("duration phrase %q was over-redacted: out=%q byType=%v", phrase, res.Text, res.ByType)
		}
	}

	// Real street addresses (including lowercase and Walk suffix) MUST still be redacted.
	realAddrs := []string{
		"123 Oak Walk",
		"123 main st",
		"742 Evergreen Terrace",
		"PO Box 1234",
	}
	for _, addr := range realAddrs {
		input := "Ship records to " + addr + " promptly."
		store, _ := vault.NewEphemeral(config.FormatSectionSeq, 50)
		res, err := pipe.Redact(context.Background(), "tenant-a", input, store)
		store.Close()
		if err != nil {
			t.Fatalf("Redact(%q): %v", input, err)
		}
		if strings.Contains(res.Text, addr) || res.ByType["STREET_ADDRESS"] != 1 {
			t.Errorf("expected real address %q to be redacted, out=%q byType=%v", addr, res.Text, res.ByType)
		}
	}
}
