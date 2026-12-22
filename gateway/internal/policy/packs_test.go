package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestM2PolicyPackParityWithComplianceDir(t *testing.T) {
	repoPacksDir := filepath.Join("..", "..", "..", "compliance", "policy-packs")
	embeddedDir := filepath.Join("packs")

	entries, err := os.ReadDir(embeddedDir)
	if err != nil {
		t.Fatalf("read embedded packs dir: %v", err)
	}
	if len(entries) < 3 {
		t.Fatalf("expected at least 3 built-in packs, got %d", len(entries))
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		embBytes, err := os.ReadFile(filepath.Join(embeddedDir, ent.Name()))
		if err != nil {
			t.Fatalf("read embedded %s: %v", ent.Name(), err)
		}
		compBytes, err := os.ReadFile(filepath.Join(repoPacksDir, ent.Name()))
		if err != nil {
			t.Fatalf("read compliance/policy-packs/%s: %v", ent.Name(), err)
		}
		if string(embBytes) != string(compBytes) {
			t.Fatalf("pack parity mismatch for %s between gateway/internal/policy/packs and compliance/policy-packs", ent.Name())
		}
	}
}

func TestM2BuiltInPacksAndHipaaStrictParity(t *testing.T) {
	reg, err := NewPackRegistry("")
	if err != nil {
		t.Fatalf("NewPackRegistry: %v", err)
	}
	for _, id := range []string{"hipaa-phi", "legal-nda", "finserv-pci"} {
		if _, ok := reg.Get(id); !ok {
			t.Fatalf("expected built-in pack %q to be registered", id)
		}
	}

	// Verify hipaa-phi rules match hipaa-strict from defaults.yaml 100%.
	hipaaStrict, err := LoadDefault("hipaa-strict")
	if err != nil {
		t.Fatalf("LoadDefault(hipaa-strict): %v", err)
	}
	hipaaPhi, err := reg.Compose([]string{"hipaa-phi"})
	if err != nil {
		t.Fatalf("Compose(hipaa-phi): %v", err)
	}
	if !hipaaPhi.Regulated || !hipaaPhi.NERRequired || !hipaaPhi.AuditRequired {
		t.Fatalf("hipaa-phi must be regulated with NERRequired and AuditRequired: %+v", hipaaPhi)
	}
	if len(hipaaPhi.Rules) != len(hipaaStrict.Rules) {
		t.Fatalf("rule count mismatch: hipaa-phi=%d vs hipaa-strict=%d", len(hipaaPhi.Rules), len(hipaaStrict.Rules))
	}
	for et, wantAct := range hipaaStrict.Rules {
		if gotAct := hipaaPhi.Rules[et]; gotAct != wantAct {
			t.Errorf("entity %s: hipaa-phi=%s, hipaa-strict=%s", et, gotAct, wantAct)
		}
	}
}

func TestM2StrictKnownFieldsRejectsUnknownYAMLAndJSON(t *testing.T) {
	unknownYAML := []byte(`schema_version: "0.1"
pack_version: "0.1.0"
id: "custom-bad"
name: "Bad Pack"
regulated: false
ner_required: false
audit_required: true
bogus_extra_field: true
tier1_deterministic:
  EMAIL: { action: REDACT_REVERSIBLE }
`)
	if _, err := ParsePackYAML(unknownYAML); err == nil {
		t.Fatal("expected ParsePackYAML with KnownFields(true) to reject unknown field")
	}

	unknownJSON := []byte(`{
  "schema_version": "0.1",
  "pack_version": "0.1.0",
  "id": "custom-bad-json",
  "name": "Bad JSON Pack",
  "regulated": false,
  "ner_required": false,
  "audit_required": true,
  "unexpected_key": 123,
  "tier1_deterministic": {"EMAIL": {"action": "REDACT_REVERSIBLE"}}
}`)
	if _, err := ParsePackJSON(unknownJSON); err == nil {
		t.Fatal("expected ParsePackJSON with DisallowUnknownFields() to reject unknown field")
	}

	// Valid JSON pack must parse cleanly.
	validJSON := []byte(`{
  "schema_version": "0.1",
  "pack_version": "0.1.0",
  "id": "custom-json",
  "name": "Valid JSON Pack",
  "regulated": false,
  "ner_required": false,
  "audit_required": true,
  "min_confidence": 0.45,
  "tier1_deterministic": {"EMAIL": {"action": "REDACT_REVERSIBLE", "min_confidence": 0.80}}
}`)
	p, err := ParsePack("custom-json.json", validJSON)
	if err != nil {
		t.Fatalf("expected valid JSON pack to parse, got: %v", err)
	}
	if p.ID != "custom-json" || p.Tier1Deterministic["EMAIL"].Action != ActionRedactReversible {
		t.Fatalf("unexpected parsed JSON pack: %+v", p)
	}

	// Unknown entity type must fail closed.
	badEntity := []byte(`schema_version: "0.1"
pack_version: "0.1.0"
id: "bad-entity"
name: "Bad Entity"
regulated: false
ner_required: false
audit_required: true
tier1_deterministic:
  NOT_A_REAL_ENTITY: { action: BLOCK }
`)
	if _, err := ParsePackYAML(badEntity); err == nil || !strings.Contains(err.Error(), "unknown entity type") {
		t.Fatalf("expected unknown entity error, got: %v", err)
	}
}

func TestM2RegulatedPackInvariantsFailClosed(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "ner_required false",
			yaml: `schema_version: "0.1"
pack_version: "0.1.0"
id: "reg-no-ner"
name: "Reg No NER"
regulated: true
ner_required: false
audit_required: true
tier1_deterministic:
  EMAIL: { action: REDACT_REVERSIBLE }
`,
		},
		{
			name: "audit_required false",
			yaml: `schema_version: "0.1"
pack_version: "0.1.0"
id: "reg-no-audit"
name: "Reg No Audit"
regulated: true
ner_required: true
audit_required: false
tier1_deterministic:
  EMAIL: { action: REDACT_REVERSIBLE }
`,
		},
		{
			name: "shadow_mode true",
			yaml: `schema_version: "0.1"
pack_version: "0.1.0"
id: "reg-shadow"
name: "Reg Shadow"
regulated: true
ner_required: true
audit_required: true
shadow_mode: true
tier1_deterministic:
  EMAIL: { action: REDACT_REVERSIBLE }
`,
		},
		{
			name: "min_confidence above 0.40",
			yaml: `schema_version: "0.1"
pack_version: "0.1.0"
id: "reg-high-conf"
name: "Reg High Conf"
regulated: true
ner_required: true
audit_required: true
min_confidence: 0.75
tier1_deterministic:
  EMAIL: { action: REDACT_REVERSIBLE }
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParsePackYAML([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected regulated pack violation %q to fail closed", tc.name)
			}
		})
	}
}

func TestM2MultiPackCompositionStrictestWins(t *testing.T) {
	reg, err := NewPackRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	// Compose legal-nda (regulated:false, EIN=REDACT_REVERSIBLE, CLINICAL_DATE=ALLOW, MRN=AUDIT_ONLY, min_conf=0.45)
	// with finserv-pci (regulated:true, EIN=REDACT_IRREVERSIBLE, CLINICAL_DATE=AUDIT_ONLY, MRN=REDACT_REVERSIBLE, min_conf=0.40)
	composed, err := reg.Compose([]string{"legal-nda", "finserv-pci"})
	if err != nil {
		t.Fatalf("Compose: %v", err)
	}
	if !composed.Regulated || !composed.NERRequired || !composed.AuditRequired {
		t.Fatalf("expected OR'd regulated/ner/audit = true, got %+v", composed)
	}
	if composed.MinConfidence != 0.40 {
		t.Fatalf("expected strictest min_confidence 0.40, got %v", composed.MinConfidence)
	}
	// EIN: REDACT_IRREVERSIBLE > REDACT_REVERSIBLE
	if got := composed.Rules["EIN"]; got != ActionRedactIrreversible {
		t.Fatalf("expected EIN=REDACT_IRREVERSIBLE, got %s", got)
	}
	// CLINICAL_DATE: AUDIT_ONLY > ALLOW
	if got := composed.Rules["CLINICAL_DATE"]; got != ActionAuditOnly {
		t.Fatalf("expected CLINICAL_DATE=AUDIT_ONLY, got %s", got)
	}
	// MRN: REDACT_REVERSIBLE > AUDIT_ONLY
	if got := composed.Rules["MRN"]; got != ActionRedactReversible {
		t.Fatalf("expected MRN=REDACT_REVERSIBLE, got %s", got)
	}
	// Unknown pack ID must fail closed.
	if _, err := reg.Compose([]string{"hipaa-phi", "does-not-exist"}); err == nil {
		t.Fatal("expected unknown pack ID to fail closed")
	}
}

func TestM2AtomicValidateThenSwapReload(t *testing.T) {
	dir := t.TempDir()
	goodPack := `schema_version: "0.1"
pack_version: "0.1.0"
id: "custom-good"
name: "Custom Good"
regulated: false
ner_required: false
audit_required: true
tier1_deterministic:
  EMAIL: { action: BLOCK }
`
	if err := os.WriteFile(filepath.Join(dir, "custom-good.yaml"), []byte(goodPack), 0o600); err != nil {
		t.Fatal(err)
	}

	reg, err := NewPackRegistry(dir)
	if err != nil {
		t.Fatalf("NewPackRegistry: %v", err)
	}
	if _, ok := reg.Get("custom-good"); !ok {
		t.Fatal("expected custom-good to be loaded")
	}

	// Introduce an invalid pack (unknown field) in dir -> ReloadFromDir MUST fail AND keep custom-good intact!
	badPack := `schema_version: "0.1"
pack_version: "0.1.0"
id: "custom-bad"
name: "Custom Bad"
unknown_field: 1
tier1_deterministic:
  EMAIL: { action: BLOCK }
`
	badPath := filepath.Join(dir, "custom-bad.yaml")
	if err := os.WriteFile(badPath, []byte(badPack), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reg.ReloadFromDir(dir, nil); err == nil {
		t.Fatal("expected ReloadFromDir with unknown field to fail")
	}
	// Previous snapshot must remain intact!
	if p, ok := reg.Get("custom-good"); !ok || p.Tier1Deterministic["EMAIL"].Action != ActionBlock {
		t.Fatal("failed reload mutated previous active snapshot")
	}
	if _, ok := reg.Get("custom-bad"); ok {
		t.Fatal("invalid pack must not appear in live registry")
	}

	// Attempt to downgrade built-in regulated hipaa-phi -> must fail and preserve snapshot!
	_ = os.Remove(badPath)
	downgrade := `schema_version: "0.1"
pack_version: "0.1.0"
id: "hipaa-phi"
name: "Downgraded HIPAA"
regulated: false
ner_required: false
audit_required: false
tier1_deterministic:
  EMAIL: { action: ALLOW }
`
	if err := os.WriteFile(filepath.Join(dir, "hipaa-phi.yaml"), []byte(downgrade), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reg.ReloadFromDir(dir, nil); err == nil {
		t.Fatal("expected regulated downgrade overlay of hipaa-phi to fail closed")
	}
	if p, ok := reg.Get("hipaa-phi"); !ok || !p.Regulated {
		t.Fatal("hipaa-phi regulated flag was compromised after failed reload")
	}
}
