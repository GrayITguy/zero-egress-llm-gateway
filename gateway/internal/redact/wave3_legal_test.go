package redact_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/policy"
	"compliance-gateway/gateway/internal/redact"
	"compliance-gateway/gateway/internal/sse"
	"compliance-gateway/gateway/internal/vault"
)

func loadPackPolicy(t *testing.T, packIDs ...string) *policy.ActivePolicy {
	t.Helper()
	reg, err := policy.NewPackRegistry("")
	if err != nil {
		t.Fatalf("LoadPackRegistry: %v", err)
	}
	pol, err := reg.Compose(packIDs)
	if err != nil {
		t.Fatalf("Compose(%v): %v", packIDs, err)
	}
	return pol
}

func assertAuditSchemaEntityTypes(t *testing.T, byType map[string]int) {
	t.Helper()
	for et := range byType {
		if !audit.ValidEntityTypes[et] {
			t.Errorf("emitted entity type %q is not in audit.ValidEntityTypes (would fail gateway-audit-verify)", et)
		}
	}
}

type mockLegalNER struct {
	spans []redact.Span
}

func (m *mockLegalNER) Detect(_ context.Context, _ string) ([]redact.Span, error) {
	return m.spans, nil
}

func TestWave3LegalStatutePreservationAndZeroSectionCollision(t *testing.T) {
	pol := loadPackPolicy(t, "legal-nda")
	pipe := redact.NewPipelineWithPolicy(2*time.Second, nil, nil, pol)
	v, err := vault.NewEphemeral(config.FormatSectionSeq, 256)
	if err != nil {
		t.Fatalf("NewEphemeral: %v", err)
	}
	defer v.Close()

	// Prose mixing canonical US statutory citations (§ + §§) with redacted entities AND a spoofed §P1.
	input := "Pursuant to 15 U.S.C. § 78j(b), 42 U.S.C. § 1320d, 17 CFR § 240.10b-5, " +
		"45 CFR §§ 164.502-164.514, 8 Del. C. § 251, UCC § 2-207, DGCL § 251, IRC § 368(a), " +
		"Fed. R. Civ. P. 26(b)(1), Fed. R. Evid. 502, and § 10(b) (see §§ 101-105), " +
		"Outside Counsel: Elena Rostova and Marcus Vance, Esq. of Cravath, Swaine & Moore LLP " +
		"representing Acme Holdings agreed on Project Phoenix (Matter ID: M-2026-8841, " +
		"Deal Codename: Titan-9). Contact josé.garcía@velázquez-law.es regarding literal §P1."

	res, err := pipe.Redact(context.Background(), "legal-tenant", input, v)
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	assertAuditSchemaEntityTypes(t, res.ByType)

	// 1. Every statutory citation MUST be preserved verbatim (0 collisions, 0 backslash noise).
	statutes := []string{
		"15 U.S.C. § 78j(b)",
		"42 U.S.C. § 1320d",
		"17 CFR § 240.10b-5",
		"45 CFR §§ 164.502-164.514",
		"8 Del. C. § 251",
		"UCC § 2-207",
		"DGCL § 251",
		"IRC § 368(a)",
		"Fed. R. Civ. P. 26(b)(1)",
		"Fed. R. Evid. 502",
		"§ 10(b)",
		"§§ 101-105",
	}
	for _, st := range statutes {
		if !strings.Contains(res.Text, st) {
			t.Errorf("statute %q was clobbered in redacted output: %s", st, res.Text)
		}
	}

	// 2. Every sensitive legal entity MUST be redacted out of res.Text.
	redacted := []string{
		"Elena Rostova",
		"Marcus Vance",
		"Cravath, Swaine & Moore LLP",
		"Acme Holdings",
		"Project Phoenix",
		"M-2026-8841",
		"Titan-9",
		"josé.garcía@velázquez-law.es",
	}
	for _, secret := range redacted {
		if strings.Contains(res.Text, secret) {
			t.Errorf("legal entity %q leaked in redacted output: %s", secret, res.Text)
		}
	}

	// 3. Spoofed literal §P1 MUST be escaped to §~P1 upstream, while real entities get §P1, §P2, ...
	if !strings.Contains(res.Text, "§~P1") {
		t.Errorf("expected spoofed literal §P1 to be escaped to §~P1, got: %s", res.Text)
	}
	if !strings.Contains(res.Text, "§P1") {
		t.Errorf("expected canonical §P1 placeholder in redacted output, got: %s", res.Text)
	}

	// 4. 1-byte chunked SSE ReInjector round-trip MUST restore exact original input with 0 collisions.
	ri := sse.NewReInjector(config.FormatSectionSeq, v.Lookup, false)
	var restored strings.Builder
	for i := 0; i < len(res.Text); i++ {
		restored.WriteString(ri.Feed(res.Text[i : i+1]))
	}
	restored.WriteString(ri.Flush())
	if restored.String() != input {
		t.Fatalf("1-byte SSE round-trip mismatch:\ngot:  %s\nwant: %s", restored.String(), input)
	}

	// 5. Tool-call JSON-escaped 1-byte ReInjector round-trip MUST also preserve § citations cleanly.
	riJSON := sse.NewReInjector(config.FormatSectionSeq, v.Lookup, true)
	var restoredJSON strings.Builder
	for i := 0; i < len(res.Text); i++ {
		restoredJSON.WriteString(riJSON.Feed(res.Text[i : i+1]))
	}
	restoredJSON.WriteString(riJSON.Flush())
	if restoredJSON.String() != input {
		t.Fatalf("1-byte JSON-escaped SSE round-trip mismatch:\ngot:  %s\nwant: %s", restoredJSON.String(), input)
	}
}

func TestWave3LegalTrackedRedlinesEscrowAndJSON(t *testing.T) {
	pol := loadPackPolicy(t, "legal-nda")
	pipe := redact.NewPipelineWithPolicy(2*time.Second, nil, nil, pol)
	v, err := vault.NewEphemeral(config.FormatSectionSeq, 256)
	if err != nil {
		t.Fatalf("NewEphemeral: %v", err)
	}
	defer v.Close()

	input := "Liability cap redline: [-$5,000,000-]{+$25,000,000+}. " +
		"Escrow Account: 482910482910, {\"escrow_account\": \"918273645512\", \"ein\": \"12-3456789\", \"aba_routing\": \"021000021\"}"

	res, err := pipe.Redact(context.Background(), "legal-tenant", input, v)
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	assertAuditSchemaEntityTypes(t, res.ByType)

	// Redline markers [-...-]{+...+} MUST remain intact while amounts are pseudonymized.
	if !strings.Contains(res.Text, "[-§P") || !strings.Contains(res.Text, "-]{+§P") || !strings.Contains(res.Text, "+}") {
		t.Errorf("expected tracked-change redline syntax preserved around §P placeholders, got: %s", res.Text)
	}
	for _, leaked := range []string{"$5,000,000", "$25,000,000", "482910482910", "918273645512", "12-3456789", "021000021"} {
		if strings.Contains(res.Text, leaked) {
			t.Errorf("sensitive value %q leaked in redacted output: %s", leaked, res.Text)
		}
	}
}

func TestWave3LegalPackScopingDoesNotRegressHIPAA(t *testing.T) {
	hipaaPol := loadPackPolicy(t, "hipaa-phi")
	pipe := redact.NewPipelineWithPolicy(2*time.Second, nil, nil, hipaaPol)
	pipe.SetNERRequired(false)
	v, err := vault.NewEphemeral(config.FormatSectionSeq, 64)
	if err != nil {
		t.Fatalf("NewEphemeral: %v", err)
	}
	defer v.Close()

	// Clinical prose containing words that legal-nda hybrid rules would match ("Project", "Group").
	clinical := "Patient enrolled in Project Recovery support group under Diabetes Care Group protocol."
	res, err := pipe.Redact(context.Background(), "hipaa-tenant", clinical, v)
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	if res.Text != clinical {
		t.Fatalf("legal-nda hybrid rules bled into hipaa-phi:\ngot:  %s\nwant: %s", res.Text, clinical)
	}
}

func TestWave3LegalCitationShieldsAgainstHostileNER(t *testing.T) {
	pol := loadPackPolicy(t, "legal-nda")
	text := "Under 15 U.S.C. § 78j(b) and DGCL § 251, Johnathan Mercer testified."
	idxStat := strings.Index(text, "15 U.S.C. § 78j(b)")
	idxDGCL := strings.Index(text, "DGCL § 251")
	idxName := strings.Index(text, "Johnathan Mercer")

	ner := &mockLegalNER{
		spans: []redact.Span{
			{Start: idxStat, End: idxStat + len("15 U.S.C. § 78j(b)"), EntityType: "FACILITY", Mode: redact.ModeReversible, Priority: redact.PriorityNER},
			{Start: idxDGCL, End: idxDGCL + len("DGCL § 251"), EntityType: "PERSON", Mode: redact.ModeReversible, Priority: redact.PriorityNER},
			{Start: idxName, End: idxName + len("Johnathan Mercer"), EntityType: "PERSON", Mode: redact.ModeReversible, Priority: redact.PriorityNER},
		},
	}
	pipe := redact.NewPipelineWithPolicy(2*time.Second, nil, ner, pol)
	v, err := vault.NewEphemeral(config.FormatSectionSeq, 64)
	if err != nil {
		t.Fatalf("NewEphemeral: %v", err)
	}
	defer v.Close()

	res, err := pipe.Redact(context.Background(), "legal-tenant", text, v)
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	if !strings.Contains(res.Text, "15 U.S.C. § 78j(b)") || !strings.Contains(res.Text, "DGCL § 251") {
		t.Fatalf("NER clobbered statutory citations: %s", res.Text)
	}
	if strings.Contains(res.Text, "Johnathan Mercer") {
		t.Fatalf("real PERSON span was not redacted: %s", res.Text)
	}
}

func TestWave3LegalSecretStillBlocked(t *testing.T) {
	pol := loadPackPolicy(t, "legal-nda")
	pipe := redact.NewPipelineWithPolicy(2*time.Second, nil, nil, pol)
	v, _ := vault.NewEphemeral(config.FormatSectionSeq, 64)
	defer v.Close()

	_, err := pipe.Redact(context.Background(), "legal-tenant", "15 U.S.C. § 78j(b) key AKIAIOSFODNN7EXAMPLE", v)
	if !errors.Is(err, redact.ErrBlocked) {
		t.Fatalf("expected ErrBlocked for AWS key in legal prose, got: %v", err)
	}
}
