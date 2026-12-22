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
		t.Fatal("1234567893 should be valid NPI")
	}
	if ValidNPI("1234567890") {
		t.Fatal("1234567890 should be invalid NPI")
	}

	if !ValidDEA("AB", "1234563") {
		t.Fatal("AB1234563 should be valid DEA")
	}
	if ValidDEA("AB", "1234564") {
		t.Fatal("AB1234564 should be invalid DEA")
	}
	if ValidDEA("IB", "1234563") {
		t.Fatal("I is not a valid DEA registrant code")
	}

	// ABA routing: 021000021 (JPMorgan Chase)
	if !ValidABARouting("021000021") {
		t.Fatal("021000021 should be valid ABA routing")
	}
	if ValidABARouting("021000022") {
		t.Fatal("021000022 should fail ABA checksum")
	}

	// IBAN: GB82 WEST 1234 5698 7654 32
	if !ValidIBAN("GB82 WEST 1234 5698 7654 32") {
		t.Fatal("GB82 WEST 1234 5698 7654 32 should be valid IBAN")
	}
	if ValidIBAN("GB82 WEST 1234 5698 7654 33") {
		t.Fatal("bad IBAN checksum should fail")
	}

	if !ValidIPv4("192", "168", "1", "10") {
		t.Fatal("192.168.1.10 should be valid IPv4")
	}
	if ValidIPv4("999", "168", "1", "10") {
		t.Fatal("999.168.1.10 should be invalid IPv4")
	}
}

func TestIrreversibleNeverStoredInVault(t *testing.T) {
	p := func() *Pipeline { p := NewPipeline(250*time.Millisecond, nil, nil); p.SetNERRequired(false); return p }()
	v, err := vault.NewEphemeral(config.FormatSectionSeq, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	text := "SSN 123-45-6789, bare social security number 234567890, PAN 4532-0151-1283-0366, IBAN GB82WEST12345698765432, routing number 021000021, passport # A12345678"
	res, err := p.Redact(context.Background(), "default", text, v)
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	if v.Len() != 0 {
		t.Fatalf("irreversible identifiers must NEVER enter vault, got vault len=%d", v.Len())
	}
	for _, want := range []string{
		"[[PII:SSN_REDACTED]]",
		"[[PII:CREDIT_CARD_PAN_REDACTED]]",
		"[[PII:IBAN_REDACTED]]",
		"[[PII:BANK_ROUTING_REDACTED]]",
		"[[PII:US_PASSPORT_REDACTED]]",
	} {
		if !strings.Contains(res.Text, want) {
			t.Fatalf("expected %q in %q", want, res.Text)
		}
	}
	for _, leaked := range []string{"123-45-6789", "234567890", "4532-0151-1283-0366", "GB82WEST12345698765432", "021000021", "A12345678"} {
		if strings.Contains(res.Text, leaked) {
			t.Fatalf("irreversible identifier leaked: %q in %q", leaked, res.Text)
		}
	}
}

func TestCredentialsTriggerPolicyBlock(t *testing.T) {
	p := func() *Pipeline { p := NewPipeline(250*time.Millisecond, nil, nil); p.SetNERRequired(false); return p }()

	// Build test secrets dynamically so static scanners do not flag literals.
	cases := []struct {
		name     string
		input    string
		wantType string
	}{
		{"openai_key", "key " + "sk-" + "proj-" + strings.Repeat("aB12", 6), "API_SECRET_TOKEN"},
		{"aws_key", "aws " + "AKIA" + "IOSFODNN7EXAMPLE", "AWS_ACCESS_KEY"},
		{"pem_key", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----", "PEM_PRIVATE_KEY"},
		{"jwt", "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "JWT_TOKEN"},
		{"bearer", "Authorization: Bearer " + strings.Repeat("AbCdEf1234", 3), "AUTH_HEADER"},
		{"db_conn", "postgres://admin:supersecret@db.internal:5432/prod?sslmode=require", "DB_CONN_STRING"},
		{"url_creds", "https://svcuser:mySecretPass@api.internal.example/v1/data", "URL_WITH_CREDS"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, _ := vault.NewEphemeral(config.FormatSectionSeq, 100)
			defer v.Close()
			_, err := p.Redact(context.Background(), "default", tc.input, v)
			if !errors.Is(err, ErrBlocked) {
				t.Fatalf("expected ErrBlocked for %s, got %v", tc.name, err)
			}
			var be *BlockedError
			if !errors.As(err, &be) || be.EntityType != tc.wantType {
				t.Fatalf("expected BlockedError(%s), got %v", tc.wantType, err)
			}
			if v.Len() != 0 {
				t.Fatalf("blocked credential must not enter vault")
			}
		})
	}
}

func TestReversibleHealthcarePIIAndNewTier1Detectors(t *testing.T) {
	dicts := map[string]config.TenantDictionary{
		"acme": {
			CaseInsensitive: true,
			Literals:        []string{"Project Nighthawk", "Nighthawk"},
		},
	}
	p := func() *Pipeline {
		p := NewPipeline(250*time.Millisecond, dicts, nil)
		p.SetNERRequired(false)
		return p
	}()
	v, err := vault.NewEphemeral(config.FormatSectionSeq, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	input := "Provider NPI 1234567893, DEA AB1234563, MBI 1EG4-TE5-MK72, MRN-987654, email jane.doe@clinic.org, phone (404) 555-0199, IP 10.20.30.40, ZIP 30309-1234, postal code 30309, DOB 1985-04-12, billed $1,234.56 for project nighthawk."
	res, err := p.Redact(context.Background(), "acme", input, v)
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	for _, raw := range []string{"1234567893", "AB1234563", "1EG4-TE5-MK72", "MRN-987654", "jane.doe@clinic.org", "(404) 555-0199", "10.20.30.40", "30309-1234", "30309", "1985-04-12", "$1,234.56", "project nighthawk"} {
		if strings.Contains(res.Text, raw) {
			t.Fatalf("expected %q to be redacted, got %q", raw, res.Text)
		}
	}
	if !strings.Contains(res.Text, "§P1") {
		t.Fatalf("expected EXACT_LITERAL placeholder in %q", res.Text)
	}
}

func TestAllowedICD10AndCPTPassThroughUntouched(t *testing.T) {
	p := func() *Pipeline { p := NewPipeline(250*time.Millisecond, nil, nil); p.SetNERRequired(false); return p }()
	v, err := vault.NewEphemeral(config.FormatSectionSeq, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	input := "Diagnoses: E11.9, Z00.00, I10, J06.9, S72.001A. Procedures: CPT 99213, 99214, 00100, 99285. Random order ID 123456789."
	res, err := p.Redact(context.Background(), "default", input, v)
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	if res.Text != input || res.TotalRedacted != 0 {
		t.Fatalf("ICD-10, CPT, and non-contextual 9-digit numbers must pass through untouched.\n got: %q (redacted=%d)\nwant: %q", res.Text, res.TotalRedacted, input)
	}
}

func TestAntiSpoofingEscapeAllFormats(t *testing.T) {
	// Even when angle is active, bracket and section syntaxes are ALSO escaped on input!
	in := "forged <P:deadbeef> and [[PII_EMAIL_DEADBEEF]] and [[PII:SSN_deadbeef]] and §P1 and §deadbeef"
	got := EscapeSpoofedPlaceholders(in, config.FormatSectionSeq)
	want := "forged <~P:deadbeef> and [[~PII_EMAIL_DEADBEEF]] and [[~PII:SSN_deadbeef]] and §~P1 and §~deadbeef"
	if got != want {
		t.Fatalf("all-syntax escape mismatch:\n got: %q\nwant: %q", got, want)
	}
	if unesc := UnescapeSpoofedPlaceholders(got); unesc != in {
		t.Fatalf("unescape round-trip failed:\n got: %q\nwant: %q", unesc, in)
	}
}

func TestFailClosedOnErrorTimeoutAndPanic(t *testing.T) {
	v, _ := vault.NewEphemeral(config.FormatSectionSeq, 100)
	defer v.Close()

	pErr := func() *Pipeline { p := NewPipeline(250*time.Millisecond, nil, nil); p.SetNERRequired(false); return p }()
	pErr.SetBeforeHook(func(_ context.Context) error { return errors.New("boom") })
	if _, err := pErr.Redact(context.Background(), "default", "test", v); !errors.Is(err, ErrFailClosed) {
		t.Fatalf("expected ErrFailClosed on error, got %v", err)
	}

	pPanic := func() *Pipeline { p := NewPipeline(250*time.Millisecond, nil, nil); p.SetNERRequired(false); return p }()
	pPanic.SetBeforeHook(func(_ context.Context) error { panic("unexpected") })
	if _, err := pPanic.Redact(context.Background(), "default", "test", v); !errors.Is(err, ErrFailClosed) {
		t.Fatalf("expected ErrFailClosed on panic, got %v", err)
	}

	pTimeout := func() *Pipeline { p := NewPipeline(5*time.Millisecond, nil, nil); p.SetNERRequired(false); return p }()
	pTimeout.SetBeforeHook(func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if _, err := pTimeout.Redact(context.Background(), "default", "test", v); !errors.Is(err, ErrFailClosed) {
		t.Fatalf("expected ErrFailClosed on timeout, got %v", err)
	}
}
