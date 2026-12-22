package redact

import (
	"context"
	"strings"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/vault"
)

func TestWeek2StreetAddressAndZIPCodeRecall(t *testing.T) {
	p := func() *Pipeline { p := NewPipeline(250*time.Millisecond, nil, nil); p.SetNERRequired(false); return p }()
	v, err := vault.NewEphemeral(config.FormatSectionSeq, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	input := strings.Join([]string{
		"Address: 8029 Pine Way, Columbus, OH 43286",
		"Clinic: 1733 Franklin Ln, Nashville, 37282",
		"Apt: 450 N Peachtree St. Apt 4B, Denver, CO 30308-1234",
		"Postal code: 94107",
		"Embedded JSON: {\"zip_code\": \"10001\"}",
		"Short post-addr: 221B Baker St, 90210",
	}, "\n")

	res, err := p.Redact(context.Background(), "default", input, v)
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}

	mustRedact := []string{
		"8029 Pine Way",
		"43286",
		"1733 Franklin Ln",
		"37282",
		"450 N Peachtree St. Apt 4B",
		"30308-1234",
		"94107",
		"10001",
		"221B Baker St",
		"90210",
	}
	for _, secret := range mustRedact {
		if strings.Contains(res.Text, secret) {
			t.Errorf("expected %q to be redacted, still present in:\n%s", secret, res.Text)
		}
	}

	if res.ByType["STREET_ADDRESS"] < 4 {
		t.Errorf("expected >= 4 STREET_ADDRESS detections, got %d (byType=%v)", res.ByType["STREET_ADDRESS"], res.ByType)
	}
	if res.ByType["ZIP_CODE"] < 6 {
		t.Errorf("expected >= 6 ZIP_CODE detections, got %d (byType=%v)", res.ByType["ZIP_CODE"], res.ByType)
	}
}

func TestWeek2IPv6RecallAndTimestampSafety(t *testing.T) {
	p := func() *Pipeline { p := NewPipeline(250*time.Millisecond, nil, nil); p.SetNERRequired(false); return p }()
	v, err := vault.NewEphemeral(config.FormatSectionSeq, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	input := "Clients: 2001:0db8:85a3::8a2e:0370:7334, fe80::1, ::1, [2001:db8::1]:443, ::ffff:192.0.2.1. " +
		"Safe timestamps: 12:34:56, 14:30:00, 09:15:22. Safe C++: std::vector, bare :: operator."

	res, err := p.Redact(context.Background(), "default", input, v)
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}

	for _, ip := range []string{
		"2001:0db8:85a3::8a2e:0370:7334",
		"fe80::1",
		"::1",
		"2001:db8::1",
		"::ffff:192.0.2.1",
	} {
		if strings.Contains(res.Text, ip) {
			t.Errorf("expected IPv6 %q to be redacted, still present in %q", ip, res.Text)
		}
	}
	if res.ByType["IPV6"] != 5 {
		t.Errorf("expected 5 IPV6 detections, got %d (byType=%v)", res.ByType["IPV6"], res.ByType)
	}

	// Timestamps and C++ scope operators MUST NOT trigger false positives.
	for _, safe := range []string{"12:34:56", "14:30:00", "09:15:22", "std::vector", "bare :: operator"} {
		if !strings.Contains(res.Text, safe) {
			t.Errorf("false positive: %q was unexpectedly modified in %q", safe, res.Text)
		}
	}
}

func TestWeek2DriversLicenseAndBankAccountRecall(t *testing.T) {
	p := func() *Pipeline { p := NewPipeline(250*time.Millisecond, nil, nil); p.SetNERRequired(false); return p }()
	v, err := vault.NewEphemeral(config.FormatSectionSeq, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	input := strings.Join([]string{
		"Driver's License: D1234567",
		"DL# AB9876543",
		"DLN: F123-456-78-901-0",
		"License Number: 87654321",
		"Bank account number: 001234567890",
		"Checking acct# 987654321",
		"Savings: 45678901",
		"ABA 021000021 / 112233445566",
	}, "\n")

	res, err := p.Redact(context.Background(), "default", input, v)
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}

	for _, secret := range []string{
		"D1234567",
		"AB9876543",
		"F123-456-78-901-0",
		"87654321",
		"001234567890",
		"987654321",
		"45678901",
		"021000021",
		"112233445566",
	} {
		if strings.Contains(res.Text, secret) {
			t.Errorf("expected %q to be irreversibly redacted, still present in:\n%s", secret, res.Text)
		}
	}

	if res.ByType["DRIVERS_LICENSE"] != 4 {
		t.Errorf("expected 4 DRIVERS_LICENSE detections, got %d (byType=%v)", res.ByType["DRIVERS_LICENSE"], res.ByType)
	}
	if res.ByType["BANK_ACCOUNT"] != 4 {
		t.Errorf("expected 4 BANK_ACCOUNT detections, got %d (byType=%v)", res.ByType["BANK_ACCOUNT"], res.ByType)
	}
	if res.ByType["BANK_ROUTING"] != 1 {
		t.Errorf("expected 1 BANK_ROUTING detection, got %d (byType=%v)", res.ByType["BANK_ROUTING"], res.ByType)
	}
	// DRIVERS_LICENSE and BANK_ACCOUNT are REDACT_IRREVERSIBLE -> MUST NOT enter reversible vault.
	if res.ReversibleCount != 0 {
		t.Errorf("expected 0 reversible entries for irreversible DL/bank account/routing, got %d", res.ReversibleCount)
	}
	if !strings.Contains(res.Text, "[[PII:DRIVERS_LICENSE_REDACTED]]") {
		t.Errorf("expected irreversible DRIVERS_LICENSE marker in %q", res.Text)
	}
	if !strings.Contains(res.Text, "[[PII:BANK_ACCOUNT_REDACTED]]") {
		t.Errorf("expected irreversible BANK_ACCOUNT marker in %q", res.Text)
	}
}

func TestWeek2ZeroFalsePositivesOnClinicalCodesAndStaticPrefixes(t *testing.T) {
	p := func() *Pipeline { p := NewPipeline(250*time.Millisecond, nil, nil); p.SetNERRequired(false); return p }()
	v, err := vault.NewEphemeral(config.FormatSectionSeq, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	// Static system/tool prompt prefix + ICD-10 + CPT + unlabelled IDs + ordinary numbers + timestamps.
	input := "You are a clinical coding assistant. Return JSON only. " +
		"Assess diagnoses ICD-10 E11.9, Z00.00, I10, J45.909, F32.9 and procedures " +
		"CPT 99213, 99214, 00100, 99285, 93000. " +
		"Batch count: 12500 items, reference D1234567, order 87654321, ticket #402 Main Stables, " +
		"logged at 14:30:00 and 08:05:59 with status HTTP/2 200."

	res, err := p.Redact(context.Background(), "default", input, v)
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	if res.TotalRedacted != 0 {
		t.Errorf("expected 0 false positives on clinical codes & static prefix, got %d (byType=%v)\noutput: %q",
			res.TotalRedacted, res.ByType, res.Text)
	}
	if res.Text != input {
		t.Errorf("input modified unexpectedly:\nwant: %q\ngot:  %q", input, res.Text)
	}
}

func TestCSAFollowupDriversLicenseFormats(t *testing.T) {
	p := func() *Pipeline { p := NewPipeline(250*time.Millisecond, nil, nil); p.SetNERRequired(false); return p }()
	v, err := vault.NewEphemeral(config.FormatSectionSeq, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	input := "DL# S123-4567-8901; Driver license no. A123456789012; driver's licence AB1234567890"
	res, err := p.Redact(context.Background(), "default", input, v)
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	for _, secret := range []string{"S123-4567-8901", "4567-8901", "A123456789012", "AB1234567890"} {
		if strings.Contains(res.Text, secret) {
			t.Errorf("expected DRIVERS_LICENSE %q to be redacted, got %q", secret, res.Text)
		}
	}
	if res.ByType["DRIVERS_LICENSE"] != 3 {
		t.Errorf("expected 3 DRIVERS_LICENSE detections, got %d (byType=%v) out=%q", res.ByType["DRIVERS_LICENSE"], res.ByType, res.Text)
	}
	if res.ReversibleCount != 0 {
		t.Errorf("DRIVERS_LICENSE must be REDACT_IRREVERSIBLE and never enter the reversible vault, got %d reversible", res.ReversibleCount)
	}
	if strings.Contains(res.Text, "§P") {
		t.Errorf("unexpected reversible placeholder in %q", res.Text)
	}
}

func TestCSAFollowupGroupedBankAccount(t *testing.T) {
	p := func() *Pipeline { p := NewPipeline(250*time.Millisecond, nil, nil); p.SetNERRequired(false); return p }()
	v, err := vault.NewEphemeral(config.FormatSectionSeq, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	input := "Account #: 1234-5678-9012\nchecking account 1234 5678 9012\nBank acct 0012-3456-7890-1234"
	res, err := p.Redact(context.Background(), "default", input, v)
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	for _, secret := range []string{"1234-5678-9012", "1234 5678 9012", "0012-3456-7890-1234", "5678"} {
		if strings.Contains(res.Text, secret) {
			t.Errorf("expected grouped BANK_ACCOUNT %q to be redacted, got %q", secret, res.Text)
		}
	}
	if res.ByType["BANK_ACCOUNT"] != 3 {
		t.Errorf("expected 3 BANK_ACCOUNT detections, got %d (byType=%v) out=%q", res.ByType["BANK_ACCOUNT"], res.ByType, res.Text)
	}
	if res.ReversibleCount != 0 {
		t.Errorf("BANK_ACCOUNT must be irreversible, got %d reversible", res.ReversibleCount)
	}

	// Out-of-range digit counts and non-account context must not be redacted as BANK_ACCOUNT.
	for _, safe := range []string{"Account #: 1234-5", "account status 12-34", "order 1234-5678-9012"} {
		r2, err := p.Redact(context.Background(), "default", safe, v)
		if err != nil {
			t.Fatal(err)
		}
		if r2.ByType["BANK_ACCOUNT"] != 0 {
			t.Errorf("unexpected BANK_ACCOUNT detection in %q -> %q (%v)", safe, r2.Text, r2.ByType)
		}
	}
}

func TestCSAFollowupLowercaseStreetAndPOBox(t *testing.T) {
	p := func() *Pipeline { p := NewPipeline(250*time.Millisecond, nil, nil); p.SetNERRequired(false); return p }()
	v, err := vault.NewEphemeral(config.FormatSectionSeq, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	input := "lives at 123 main street, mailing: PO Box 1234, alt P.O. Box 567 and p.o. box 89; unit 450 oak ave apt 2b"
	res, err := p.Redact(context.Background(), "default", input, v)
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	for _, secret := range []string{"123 main street", "PO Box 1234", "P.O. Box 567", "p.o. box 89", "450 oak ave apt 2b"} {
		if strings.Contains(res.Text, secret) {
			t.Errorf("expected STREET_ADDRESS %q to be redacted, got %q", secret, res.Text)
		}
	}
	if res.ByType["STREET_ADDRESS"] != 5 {
		t.Errorf("expected 5 STREET_ADDRESS detections, got %d (byType=%v) out=%q", res.ByType["STREET_ADDRESS"], res.ByType, res.Text)
	}
}

func TestCSAFollowupClinicalAndStaticPrefixFalsePositives(t *testing.T) {
	p := func() *Pipeline { p := NewPipeline(250*time.Millisecond, nil, nil); p.SetNERRequired(false); return p }()
	v, err := vault.NewEphemeral(config.FormatSectionSeq, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	for _, input := range []string{
		"You are a clinical coding assistant. Return JSON only. Diagnoses ICD-10 E11.9, Z00.00, I10, J45.909; procedures CPT 99213, 99214, 00100, 99285.",
		"system: respond with 2 main points and list 3 key steps; po box is not present, pobox 12 either; license agreement 2024 applies.",
		"Patient seen at 14:30:00; phone on file; CPT 99213 billed for E11.9.",
	} {
		res, err := p.Redact(context.Background(), "default", input, v)
		if err != nil {
			t.Fatal(err)
		}
		if res.Text != input || res.TotalRedacted != 0 {
			t.Errorf("false positive on %q -> %q (byType=%v)", input, res.Text, res.ByType)
		}
	}
}
