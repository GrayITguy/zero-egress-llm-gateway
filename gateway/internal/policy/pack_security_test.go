package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func overlayFromBuiltin(t *testing.T, id string, edits map[string]string) string {
	t.Helper()
	raw, err := embeddedPacksFS.ReadFile("packs/" + id + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for from, to := range edits {
		if !strings.Contains(s, from) {
			t.Fatalf("builtin %s missing %q", id, from)
		}
		s = strings.Replace(s, from, to, 1)
	}
	return s
}

func TestSF1RegulatedOverlayCannotDowngradeEntityFloor(t *testing.T) {
	cases := []struct {
		name    string
		id      string
		edits   map[string]string
		wantErr string
	}{
		{"hipaa_ssn_downgraded", "hipaa-phi", map[string]string{
			"SSN:              { action: REDACT_IRREVERSIBLE": "SSN:              { action: AUDIT_ONLY"}, "downgrades"},
		{"hipaa_block_downgraded", "hipaa-phi", map[string]string{
			"AWS_ACCESS_KEY:   { action: BLOCK": "AWS_ACCESS_KEY:   { action: REDACT_REVERSIBLE"}, "downgrades"},
		{"hipaa_tier2_downgraded", "hipaa-phi", map[string]string{
			"PERSON:           { action: REDACT_REVERSIBLE": "PERSON:           { action: ALLOW"}, "downgrades"},
		{"finserv_pan_downgraded", "finserv-pci", map[string]string{
			"CREDIT_CARD_PAN:  { action: REDACT_IRREVERSIBLE": "CREDIT_CARD_PAN:  { action: REDACT_REVERSIBLE"}, "downgrades"},
		{"hipaa_entity_dropped", "hipaa-phi", map[string]string{
			"  MRN:              { action: REDACT_REVERSIBLE, min_confidence: 0.80, customer_pattern_recommended: true }\n": ""}, "drops"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			overlay := overlayFromBuiltin(t, tc.id, tc.edits)
			if err := os.WriteFile(filepath.Join(dir, tc.id+".yaml"), []byte(overlay), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := NewPackRegistry(dir); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("NewPackRegistry err = %v, want error containing %q", err, tc.wantErr)
			}

			// Reload path: rejected reload must keep the previous snapshot active.
			reg, err := NewPackRegistry("")
			if err != nil {
				t.Fatal(err)
			}
			before, _ := reg.Get(tc.id)
			if err := reg.ReloadFromDir(dir, nil); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ReloadFromDir err = %v, want error containing %q", err, tc.wantErr)
			}
			after, _ := reg.Get(tc.id)
			if before != after {
				t.Fatal("rejected reload swapped the live snapshot")
			}
		})
	}

	t.Run("strengthening_overlay_accepted", func(t *testing.T) {
		dir := t.TempDir()
		overlay := overlayFromBuiltin(t, "hipaa-phi", map[string]string{
			"EMAIL:            { action: REDACT_REVERSIBLE": "EMAIL:            { action: BLOCK",
		})
		if err := os.WriteFile(filepath.Join(dir, "hipaa-phi.yaml"), []byte(overlay), 0o600); err != nil {
			t.Fatal(err)
		}
		reg, err := NewPackRegistry(dir)
		if err != nil {
			t.Fatalf("strengthening overlay rejected: %v", err)
		}
		p, _ := reg.Get("hipaa-phi")
		if p.Tier1Deterministic["EMAIL"].Action != ActionBlock {
			t.Fatalf("overlay EMAIL action = %s, want BLOCK", p.Tier1Deterministic["EMAIL"].Action)
		}
	})

	t.Run("non_regulated_overlay_unaffected", func(t *testing.T) {
		dir := t.TempDir()
		overlay := overlayFromBuiltin(t, "legal-nda", map[string]string{
			"EMAIL:            { action: REDACT_REVERSIBLE": "EMAIL:            { action: AUDIT_ONLY",
		})
		if err := os.WriteFile(filepath.Join(dir, "legal-nda.yaml"), []byte(overlay), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewPackRegistry(dir); err != nil {
			t.Fatalf("non-regulated overlay rejected: %v", err)
		}
	})
}
