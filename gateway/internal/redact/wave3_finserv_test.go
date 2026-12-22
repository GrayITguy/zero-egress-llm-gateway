package redact_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/redact"
	"compliance-gateway/gateway/internal/vault"
)

func TestWave3FinServChecksums(t *testing.T) {
	// PAN: Luhn + BIN validation (including spaced, dashed, dotted, newline-split).
	validPANs := []string{
		"4532-0151-1283-0366",  // Visa 16
		"4532.0151.1283.0366",  // Visa dotted
		"4532 0151\n1283 0366", // Visa newline-split
		"5425-2334-3010-9903",  // Mastercard 51-55
		"2223-0000-4840-0011",  // Mastercard 2221-2720
		"3782-822463-10005",    // Amex 15
		"6011-1111-1111-1117",  // Discover
	}
	for _, p := range validPANs {
		if !redact.ValidPAN(p) {
			t.Errorf("ValidPAN(%q) = false, want true", p)
		}
	}
	invalidPANs := []string{
		"4532-0151-1283-0367", // bad Luhn
		"9876-5432-1098-7654", // invalid BIN prefix (tracking ID)
		"1234-5678-9012-3452", // invalid BIN prefix even if Luhn-valid
		"4532-0151-1283",      // too short (12 digits)
	}
	for _, p := range invalidPANs {
		if redact.ValidPAN(p) {
			t.Errorf("ValidPAN(%q) = true, want false", p)
		}
	}

	// IBAN mod-97
	if !redact.ValidIBAN("DE89370400440532013000") || !redact.ValidIBAN("GB82 WEST 1234 5698 7654 32") {
		t.Errorf("expected valid IBANs to pass")
	}
	if redact.ValidIBAN("DE89370400440532013001") {
		t.Errorf("expected bad mod-97 IBAN to fail")
	}

	// ABA Routing mod-10
	if !redact.ValidABARouting("021000021") || !redact.ValidABARouting("121000358") {
		t.Errorf("expected valid ABA routing numbers to pass")
	}
	if redact.ValidABARouting("021000022") || redact.ValidABARouting("421000021") {
		t.Errorf("expected invalid ABA routing numbers to fail")
	}

	// SWIFT/BIC ISO 9362
	if !redact.ValidSWIFTBIC("CHASUS33") || !redact.ValidSWIFTBIC("DEUTDEFF500") {
		t.Errorf("expected valid SWIFT/BIC codes to pass")
	}
	if redact.ValidSWIFTBIC("CHAS1233") || redact.ValidSWIFTBIC("CHASUS03") || redact.ValidSWIFTBIC("SHORT") {
		t.Errorf("expected invalid SWIFT/BIC codes to fail")
	}

	// CUSIP ANSI X9.6 mod-10
	for _, c := range []string{"037833100", "594918104", "46625H100"} {
		if !redact.ValidCUSIP(c) {
			t.Errorf("ValidCUSIP(%q) = false, want true", c)
		}
	}
	if redact.ValidCUSIP("037833101") || redact.ValidCUSIP("594918109") {
		t.Errorf("expected invalid CUSIP checksums to fail")
	}

	// ISIN ISO 6166 Luhn-alpha
	for _, isin := range []string{"US0378331005", "US5949181045", "GB0002634946"} {
		if !redact.ValidISIN(isin) {
			t.Errorf("ValidISIN(%q) = false, want true", isin)
		}
	}
	if redact.ValidISIN("US0378331006") || redact.ValidISIN("US5949181049") {
		t.Errorf("expected invalid ISIN checksums to fail")
	}
}

func TestWave3FinServPCIZeroVaultingAndFullDetection(t *testing.T) {
	pol := loadPackPolicy(t, "finserv-pci")
	pipe := redact.NewPipelineWithPolicy(2*time.Second, nil, nil, pol)
	pipe.SetNERRequired(false) // unit-testing Tier 1 deterministic + PCI vaulting rules
	v, err := vault.NewEphemeral(config.FormatSectionSeq, 256)
	if err != nil {
		t.Fatalf("NewEphemeral: %v", err)
	}
	defer v.Close()

	// Strict PCI-DSS zero-vaulting check: PAN (dashed/dotted/newline), CVV/CVC/security code, SSN
	// MUST all be irreversibly redacted with 0 bytes written to the reversible RAM vault.
	pciOnly := "Visa 4532-0151-1283-0366, dotted 5425.2334.3010.9903, " +
		"split 3782 822463\n10005, CVV: 847, CVC 1234, security code: 912, SSN 123-45-6789."
	pciRes, err := pipe.Redact(context.Background(), "fin-tenant", pciOnly, v)
	if err != nil {
		t.Fatalf("Redact(pciOnly): %v", err)
	}
	assertAuditSchemaEntityTypes(t, pciRes.ByType)

	if pciRes.ReversibleCount != 0 {
		t.Fatalf("PCI-DSS violation: ReversibleCount = %d, want 0 (output: %s)", pciRes.ReversibleCount, pciRes.Text)
	}
	if v.Len() != 0 {
		t.Fatalf("PCI-DSS violation: ephemeral vault has %d entries, want 0", v.Len())
	}
	for _, leaked := range []string{
		"4532-0151-1283-0366", "5425.2334.3010.9903", "3782 822463\n10005",
		"847", "1234", "912", "123-45-6789",
	} {
		if strings.Contains(pciRes.Text, leaked) {
			t.Errorf("PCI value %q leaked in output: %s", leaked, pciRes.Text)
		}
	}

	// Full FinServ positive detection: IBAN, ABA (prose + JSON), SWIFT/BIC (prose + JSON),
	// CUSIP, ISIN (context + standalone), EIN, plus non-Luhn tracking ID hard negative.
	finInput := "Wire IBAN DE89370400440532013000, SWIFT/BIC: CHASUS33, " +
		"{\"swift\": \"DEUTDEFF500\", \"aba_routing\": \"021000021\", \"cusip\": \"037833100\", \"isin\": \"US5949181045\"}, " +
		"CUSIP: 46625H100, standalone GB0002634946, EIN 12-3456789. " +
		"Non-Luhn tracking IDs: 4532-0151-1283-0367 and 9876-5432-1098-7654."
	finRes, err := pipe.Redact(context.Background(), "fin-tenant", finInput, v)
	if err != nil {
		t.Fatalf("Redact(finInput): %v", err)
	}
	assertAuditSchemaEntityTypes(t, finRes.ByType)

	for _, leaked := range []string{
		"DE89370400440532013000", "CHASUS33", "DEUTDEFF500", "021000021",
		"037833100", "US5949181045", "46625H100", "GB0002634946", "12-3456789",
	} {
		if strings.Contains(finRes.Text, leaked) {
			t.Errorf("FinServ entity %q leaked in output: %s", leaked, finRes.Text)
		}
	}
	// Non-Luhn / non-BIN 16-digit tracking IDs MUST NOT be false-positively redacted!
	for _, keep := range []string{"4532-0151-1283-0367", "9876-5432-1098-7654"} {
		if !strings.Contains(finRes.Text, keep) {
			t.Errorf("non-Luhn tracking ID %q was false-positively redacted: %s", keep, finRes.Text)
		}
	}
}

func TestWave3FinServHardNegativesAndShieldAbuseDefense(t *testing.T) {
	pol := loadPackPolicy(t, "finserv-pci")

	hardNegText := "Coverage update: $AAPL, NYSE: JPM, NASDAQ: MSFT trade at P/E 24.5x, " +
		"EBITDA expansion of +25 bps (down -12.5 bps YoY), EV/EBITDA 12.3x, ROE 18.2%, " +
		"per Form 10-K, Form 10-Q, 8-K, S-1, 13F, DEF 14A, and Schedule 13D for FY2026 and Q3 2026 " +
		"(market cap $2.4T, buyback $500M, FCF $1.2B)."

	// Hostile mock NER tries to clobber tickers, SEC forms, and ratios; FIN_ALLOW MUST shield all of them.
	hostileSpans := []redact.Span{}
	for _, tok := range []string{"$AAPL", "NYSE: JPM", "NASDAQ: MSFT", "Form 10-K", "DEF 14A", "EBITDA", "P/E 24.5x", "+25 bps"} {
		idx := strings.Index(hardNegText, tok)
		if idx >= 0 {
			hostileSpans = append(hostileSpans, redact.Span{
				Start: idx, End: idx + len(tok), EntityType: "FACILITY",
				Mode: redact.ModeReversible, Priority: redact.PriorityNER,
			})
		}
	}

	pipe := redact.NewPipelineWithPolicy(2*time.Second, nil, &mockLegalNER{spans: hostileSpans}, pol)
	pipe.SetNERRequired(false)
	v, err := vault.NewEphemeral(config.FormatSectionSeq, 256)
	if err != nil {
		t.Fatalf("NewEphemeral: %v", err)
	}
	defer v.Close()

	res, err := pipe.Redact(context.Background(), "fin-tenant", hardNegText, v)
	if err != nil {
		t.Fatalf("Redact(hardNegText): %v", err)
	}
	if res.Text != hardNegText {
		t.Fatalf("financial hard-negative preservation failed:\ngot:  %s\nwant: %s", res.Text, hardNegText)
	}
	if res.TotalRedacted != 0 {
		t.Fatalf("expected 0 redactions on pure financial hard-negatives, got %d", res.TotalRedacted)
	}

	// Shield-abuse defense: PAN/CVV/SSN at Priority 100 and SECRET at Priority 120 MUST beat FIN_ALLOW (92).
	abuse := "$AAPL 4532-0151-1283-0366 CVV 847 Form 10-K SSN 123-45-6789"
	v2, _ := vault.NewEphemeral(config.FormatSectionSeq, 64)
	defer v2.Close()
	pipeNoNER := redact.NewPipelineWithPolicy(2*time.Second, nil, nil, pol)
	pipeNoNER.SetNERRequired(false)
	abuseRes, err := pipeNoNER.Redact(context.Background(), "fin-tenant", abuse, v2)
	if err != nil {
		t.Fatalf("Redact(abuse): %v", err)
	}
	if !strings.Contains(abuseRes.Text, "$AAPL") || !strings.Contains(abuseRes.Text, "Form 10-K") {
		t.Errorf("expected $AAPL and Form 10-K preserved, got: %s", abuseRes.Text)
	}
	for _, leaked := range []string{"4532-0151-1283-0366", "847", "123-45-6789"} {
		if strings.Contains(abuseRes.Text, leaked) {
			t.Errorf("shield-abuse leaked %q in: %s", leaked, abuseRes.Text)
		}
	}
	if v2.Len() != 0 {
		t.Errorf("PCI-DSS violation on shield-abuse: vault has %d entries, want 0", v2.Len())
	}

	// API/wire secret MUST still BLOCK (Priority 120).
	_, err = pipeNoNER.Redact(context.Background(), "fin-tenant", "$AAPL sk_live_51N9x8K2mPqR7vW4yZ0abc123", v2)
	if !errors.Is(err, redact.ErrBlocked) {
		t.Fatalf("expected ErrBlocked for Stripe live secret alongside $AAPL, got: %v", err)
	}
}
