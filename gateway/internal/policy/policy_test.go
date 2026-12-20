package policy

import (
	"testing"
)

func TestLoadDefaultProfiles(t *testing.T) {
	p, err := LoadDefault("")
	if err != nil {
		t.Fatalf("LoadDefault empty failed: %v", err)
	}
	if p.ProfileID != "hipaa-strict" {
		t.Fatalf("expected default profile hipaa-strict, got %s", p.ProfileID)
	}
	if a, ok := p.ActionFor("API_SECRET_TOKEN"); !ok || a != ActionBlock {
		t.Fatalf("expected BLOCK for API_SECRET_TOKEN, got %v %v", a, ok)
	}
	if a, ok := p.ActionFor("ICD10_CODE"); !ok || a != ActionAllow {
		t.Fatalf("expected ALLOW for ICD10_CODE, got %v %v", a, ok)
	}
	if a, ok := p.ActionFor("CPT_CODE"); !ok || a != ActionAllow {
		t.Fatalf("expected ALLOW for CPT_CODE, got %v %v", a, ok)
	}

	eg, err := LoadDefault("enterprise-general")
	if err != nil {
		t.Fatalf("LoadDefault enterprise-general failed: %v", err)
	}
	if eg.ProfileID != "enterprise-general" {
		t.Fatalf("unexpected profile %s", eg.ProfileID)
	}
}

func TestShadowProfileRequiresExplicitAck(t *testing.T) {
	t.Setenv("SHADOW_ACK_UNPROTECTED", "")
	if _, err := LoadDefault("shadow-onboarding"); err == nil {
		t.Fatal("expected shadow-onboarding to fail without SHADOW_ACK_UNPROTECTED=true")
	}
	t.Setenv("SHADOW_ACK_UNPROTECTED", "true")
	p, err := LoadDefault("shadow-onboarding")
	if err != nil {
		t.Fatalf("expected shadow-onboarding to load with ack, got %v", err)
	}
	if !p.ShadowMode {
		t.Fatal("expected ShadowMode=true")
	}
}

func TestParseFailsClosedOnUnknownEntityOrAction(t *testing.T) {
	badEntity := []byte("default_profile: p\nentity_tiers:\n  tier1_deterministic: [SSN]\nprofiles:\n  p:\n    tier1_deterministic:\n      FAKE_ENTITY: { action: BLOCK }\n")
	if _, err := Parse(badEntity, ""); err == nil {
		t.Fatal("expected error for unknown entity type")
	}
	badAction := []byte("default_profile: p\nentity_tiers:\n  tier1_deterministic: [SSN]\nprofiles:\n  p:\n    tier1_deterministic:\n      SSN: { action: MAGIC }\n")
	if _, err := Parse(badAction, ""); err == nil {
		t.Fatal("expected error for unknown action")
	}
	noDefault := []byte("entity_tiers:\n  tier1_deterministic: [SSN]\nprofiles: {}\n")
	if _, err := Parse(noDefault, ""); err == nil {
		t.Fatal("expected error for missing default_profile")
	}
}
