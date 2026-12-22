package redact

import (
	"context"
	"strings"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/policy"
	"compliance-gateway/gateway/internal/vault"
)

// clobberingNER simulates a Tier 2 model that returns ONE PERSON span covering the whole
// "<name> <ICD-10> <name>" phrase, i.e. partially overlapping the clinical ALLOW code.
type clobberingNER struct{ phrases []string }

func (c clobberingNER) Detect(_ context.Context, text string) ([]Span, error) {
	var spans []Span
	for _, ph := range c.phrases {
		if idx := strings.Index(text, ph); idx >= 0 {
			spans = append(spans, Span{Start: idx, End: idx + len(ph), EntityType: "PERSON", Mode: ModeReversible, Priority: PriorityNER, Tier: "ner"})
		}
	}
	return spans, nil
}

func TestCSAPR7B1_PartialOverlapClinicalAllowKeepsPHI(t *testing.T) {
	pol, err := policy.LoadDefault("hipaa-strict")
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	cases := []struct {
		text     string
		phi      []string
		clinical string
	}{
		{"Johnathan E11.9 Mercer", []string{"Johnathan", "Mercer"}, "E11.9"},
		{"Patient Robert M54.5 Chen was discharged.", []string{"Robert", "Chen"}, "M54.5"},
		{"Jane Z99.9 Doe", []string{"Jane", "Doe"}, "Z99.9"},
	}
	for _, tc := range cases {
		t.Run(tc.text, func(t *testing.T) {
			ner := clobberingNER{phrases: []string{strings.TrimSuffix(strings.TrimPrefix(tc.text, "Patient "), " was discharged.")}}
			pipe := NewPipelineWithPolicy(time.Second, nil, ner, pol)
			pipe.SetNERRequired(false)
			store, _ := vault.NewEphemeral(config.FormatSectionSeq, 100)
			defer store.Close()
			res, err := pipe.Redact(context.Background(), "t", tc.text, store)
			if err != nil {
				t.Fatalf("Redact: %v", err)
			}
			for _, name := range tc.phi {
				if strings.Contains(res.Text, name) {
					t.Errorf("PHI %q leaked (NER span dropped on partial ALLOW overlap): %q", name, res.Text)
				}
			}
			if !strings.Contains(res.Text, tc.clinical) {
				t.Errorf("clinical code %q must remain verbatim: %q", tc.clinical, res.Text)
			}
		})
	}

	t.Run("live_span_ending_inside_code_recovers_surname", func(t *testing.T) {
		// Mirrors live GLiNER output: PERSON span "Johnathan E11" ends inside the ICD-10 code.
		pipe := NewPipelineWithPolicy(time.Second, nil, nil, pol)
		in := "Johnathan E11.9 Mercer"
		got := pipe.filterNERClinicalAllow(in, []Span{{Start: 0, End: 13, EntityType: "PERSON", Tier: "ner"}})
		var parts []string
		for _, sp := range got {
			parts = append(parts, in[sp.Start:sp.End])
		}
		if strings.Join(parts, "|") != "Johnathan|Mercer" {
			t.Fatalf("expected [Johnathan Mercer], got %v", parts)
		}
	})

	t.Run("contained_ner_span_suppressed", func(t *testing.T) {
		pipe := NewPipelineWithPolicy(time.Second, nil, clobberingNER{phrases: []string{"E11.9"}}, pol)
		in := "Diagnosis E11.9 noted."
		got := pipe.filterNERClinicalAllow(in, []Span{{Start: 10, End: 15, EntityType: "PERSON"}})
		if len(got) != 0 {
			t.Fatalf("NER span contained in ALLOW code must be suppressed, got %+v", got)
		}
	})

	t.Run("filter_splits_and_trims", func(t *testing.T) {
		pipe := NewPipelineWithPolicy(time.Second, nil, nil, pol)
		in := "(Johnathan E11.9 Mercer)"
		got := pipe.filterNERClinicalAllow(in, []Span{{Start: 0, End: len(in), EntityType: "PERSON", Tier: "ner"}})
		var parts []string
		for _, sp := range got {
			parts = append(parts, in[sp.Start:sp.End])
		}
		if strings.Join(parts, "|") != "Johnathan|Mercer" {
			t.Fatalf("expected split [Johnathan Mercer], got %v", parts)
		}
	})
}

func TestCSAPR7B2_RealStreetSuffixesNeverSkipped(t *testing.T) {
	pol, err := policy.LoadDefault("hipaa-strict")
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	pipe := NewPipelineWithPolicy(time.Second, nil, nil, pol)
	pipe.SetNERRequired(false)
	run := func(in string) Result {
		store, _ := vault.NewEphemeral(config.FormatSectionSeq, 50)
		defer store.Close()
		res, err := pipe.Redact(context.Background(), "t", in, store)
		if err != nil {
			t.Fatalf("Redact(%q): %v", in, err)
		}
		return res
	}
	for _, addr := range []string{"5 Min Way", "7 Day Rd", "12 Step Lane", "3 Mile Rd", "4 Second Ave", "5 Min Way Apt 2"} {
		res := run("Mail the chart to " + addr + " today.")
		if strings.Contains(res.Text, addr) || res.ByType["STREET_ADDRESS"] == 0 {
			t.Errorf("real street address %q leaked: %q", addr, res.Text)
		}
	}
	for _, phrase := range []string{"Please take 5 min walk after lunch.", "Allow a 15 min drive.", "Try a 10 minute run.", "Visitor got a 3 day pass."} {
		res := run(phrase)
		if res.Text != phrase || res.ByType["STREET_ADDRESS"] != 0 {
			t.Errorf("duration phrase %q over-redacted: %q", phrase, res.Text)
		}
	}
}
