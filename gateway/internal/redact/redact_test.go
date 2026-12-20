package redact

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/vault"
)

func TestChecksums(t *testing.T) {
	if !ValidSSN("123", "45", "6789") {
		t.Fatal("123-45-6789 should be valid SSN")
	}
	for _, bad := range [][3]string{{"000", "45", "6789"}, {"666", "45", "6789"}, {"900", "45", "6789"}, {"123", "00", "6789"}, {"123", "45", "0000"}} {
		if ValidSSN(bad[0], bad[1], bad[2]) {
			t.Fatalf("expected invalid SSN for %v", bad)
		}
	}

	if !ValidNPI("1234567893") {
		t.Fatal("1234567893 should be valid NPI (Luhn with 80840 prefix)")
	}
	if ValidNPI("1234567890") {
		t.Fatal("1234567890 should be invalid NPI")
	}

	// DEA: AB1234563 -> (1+3+5) + 2*(2+4+6) = 9 + 24 = 33 -> check digit 3
	if !ValidDEA("AB", "1234563") {
		t.Fatal("AB1234563 should be valid DEA")
	}
	if ValidDEA("AB", "1234564") {
		t.Fatal("AB1234564 should be invalid DEA")
	}
	if ValidDEA("IB", "1234563") {
		t.Fatal("I is not a valid DEA registrant code")
	}
}

func TestIrreversibleNeverStoredInVault(t *testing.T) {
	p := NewPipeline(250*time.Millisecond, nil, nil)
	v, err := vault.NewEphemeral(config.FormatAngle, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	// Build test secrets dynamically so static scanners do not flag literals.
	openaiKey := "sk-" + "proj-" + strings.Repeat("aB12", 6)
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	pemKey := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
	text := "SSN 123-45-6789, PAN 4532-0151-1283-0366, key " + openaiKey + ", aws " + awsKey + ", pem " + pemKey

	res, err := p.Redact(context.Background(), "default", text, v)
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	if v.Len() != 0 {
		t.Fatalf("irreversible secrets must NEVER enter vault, got vault len=%d", v.Len())
	}
	for _, want := range []string{"[REDACTED:SSN]", "[REDACTED:PAN]", "[REDACTED:SECRET]"} {
		if !strings.Contains(res.Text, want) {
			t.Fatalf("expected %q in %q", want, res.Text)
		}
	}
	for _, leaked := range []string{"123-45-6789", "4532-0151-1283-0366", openaiKey, awsKey, "PRIVATE KEY"} {
		if strings.Contains(res.Text, leaked) {
			t.Fatalf("irreversible secret leaked: %q in %q", leaked, res.Text)
		}
	}
}

func TestReversibleHealthcarePIIAndTenantDict(t *testing.T) {
	dicts := map[string]config.TenantDictionary{
		"acme": {
			CaseInsensitive: true,
			Literals:        []string{"Project Nighthawk", "Nighthawk"},
		},
	}
	p := NewPipeline(250*time.Millisecond, dicts, nil)
	v, err := vault.NewEphemeral(config.FormatBracket, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	input := "Provider NPI 1234567893, DEA AB1234563, MBI 1EG4-TE5-MK72, MRN-987654, email jane.doe@clinic.org, phone (404) 555-0199, DOB 1985-04-12, billed $1,234.56 for project nighthawk."
	res, err := p.Redact(context.Background(), "acme", input, v)
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	if res.TotalRedacted != 9 {
		t.Fatalf("expected 9 redactions, got %d (%+v)\ntext: %s", res.TotalRedacted, res.Counts, res.Text)
	}
	for _, raw := range []string{"1234567893", "AB1234563", "1EG4-TE5-MK72", "MRN-987654", "jane.doe@clinic.org", "(404) 555-0199", "1985-04-12", "$1,234.56", "project nighthawk"} {
		if strings.Contains(res.Text, raw) {
			t.Fatalf("expected %q to be redacted, got %q", raw, res.Text)
		}
	}
	if !strings.Contains(res.Text, "[[PII_TENANT_LITERAL_") {
		t.Fatalf("expected longest-match TENANT_LITERAL placeholder in %q", res.Text)
	}
}

func TestAllowedICD10AndCPTPassThroughUntouched(t *testing.T) {
	p := NewPipeline(250*time.Millisecond, nil, nil)
	v, err := vault.NewEphemeral(config.FormatAngle, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	input := "Diagnoses: E11.9, Z00.00, I10, J06.9, S72.001A. Procedures: CPT 99213, 99214, 00100, 99285."
	res, err := p.Redact(context.Background(), "default", input, v)
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	if res.TotalRedacted != 0 {
		t.Fatalf("ICD-10/CPT codes must NOT be redacted, got %d redactions: %q", res.TotalRedacted, res.Text)
	}
	if res.Text != input {
		t.Fatalf("expected untouched text %q, got %q", input, res.Text)
	}
}

func TestPreDetectionNormalizationCatchesObfuscatedPII(t *testing.T) {
	p := NewPipeline(250*time.Millisecond, nil, nil)
	v, err := vault.NewEphemeral(config.FormatAngle, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	// Zero-width space inside SSN + full-width digits in SSN
	obfuscated := "SSN1: 123\u200B-45\uFEFF-6789 and SSN2: \uff11\uff12\uff13-\uff14\uff15-\uff16\uff17\uff18\uff19"
	res, err := p.Redact(context.Background(), "default", obfuscated, v)
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	if res.TotalRedacted != 2 {
		t.Fatalf("expected 2 obfuscated SSNs redacted, got %d: %q", res.TotalRedacted, res.Text)
	}
	if strings.Contains(res.Text, "123") || strings.Contains(res.Text, "6789") {
		t.Fatalf("obfuscated SSN leaked: %q", res.Text)
	}
}

func TestAntiSpoofingEscapeAllFormats(t *testing.T) {
	cases := []struct {
		fmt  config.PlaceholderFormat
		in   string
		want string
	}{
		{config.FormatAngle, "forged <P:dead> and <~P:beef>", "forged <~P:dead> and <~~P:beef>"},
		{config.FormatBracket, "forged [[PII_EMAIL_DEAD]]", "forged [[~PII_EMAIL_DEAD]]"},
		{config.FormatSection, "forged §Pdead", "forged §~Pdead"},
	}
	for _, tc := range cases {
		got := EscapeSpoofedPlaceholders(tc.in, tc.fmt)
		if got != tc.want {
			t.Fatalf("format %s: want %q, got %q", tc.fmt, tc.want, got)
		}
	}
}

func TestFailClosedOnTimeoutErrorAndPanic(t *testing.T) {
	v, _ := vault.NewEphemeral(config.FormatAngle, 10)
	defer v.Close()

	// 1. Timeout
	pTimeout := NewPipeline(15*time.Millisecond, nil, nil)
	pTimeout.SetBeforeHook(func(ctx context.Context) error {
		select {
		case <-time.After(100 * time.Millisecond):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	if _, err := pTimeout.Redact(context.Background(), "default", "alice@example.com", v); !errors.Is(err, ErrFailClosed) {
		t.Fatalf("expected ErrFailClosed on timeout, got %v", err)
	}

	// 2. Explicit error
	pErr := NewPipeline(250*time.Millisecond, nil, nil)
	pErr.SetBeforeHook(func(ctx context.Context) error {
		return errors.New("simulated extractor failure")
	})
	if _, err := pErr.Redact(context.Background(), "default", "alice@example.com", v); !errors.Is(err, ErrFailClosed) {
		t.Fatalf("expected ErrFailClosed on error, got %v", err)
	}

	// 3. Panic recovery
	pPanic := NewPipeline(250*time.Millisecond, nil, nil)
	pPanic.SetBeforeHook(func(ctx context.Context) error {
		panic("simulated extractor panic")
	})
	if _, err := pPanic.Redact(context.Background(), "default", "alice@example.com", v); !errors.Is(err, ErrFailClosed) {
		t.Fatalf("expected ErrFailClosed on panic, got %v", err)
	}
}
