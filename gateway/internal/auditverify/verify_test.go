package auditverify

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/auditcanon"
)

func makeValidChain(t *testing.T, count int, hmacKey []byte) (string, []string) {
	t.Helper()
	var buf bytes.Buffer
	logger, err := audit.NewLogger(&buf, hmacKey, true)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	hashes := make([]string, 0, count)
	for i := 0; i < count; i++ {
		h, err := logger.Emit(audit.Entry{
			TenantID:          "tenant-a",
			ActorIDHash:       audit.SHA256Prefixed([]byte("key-1")),
			RequestID:         "req-0001",
			UpstreamProvider:  "openai",
			UpstreamModel:     "gpt-4o",
			PolicyID:          "hipaa-strict",
			PolicyVersionHash: audit.SHA256Prefixed([]byte("policy-v0.1")),
			ActionTaken:       audit.ActionRedactedAndForwarded,
			RedactionSummary: audit.RedactionSummary{
				TotalEntitiesDetected: 2,
				ByType:                map[string]int{"EMAIL": 1, "SSN": 1},
				ByTier:                audit.ByTier{Deterministic: 2},
				IrreversibleCount:     1,
				ReversibleCount:       1,
			},
			CompressionSummary: audit.CompressionSummary{Enabled: false},
			PayloadDigests:     audit.PayloadDigests{SanitizedPromptSHA256: audit.SHA256Prefixed([]byte("sanitized"))},
			LatencyMs:          audit.LatencyMs{Redact: 1.5, Upstream: 50.2, Total: 51.7},
			HTTPStatus:         200,
		})
		if err != nil {
			t.Fatalf("Emit %d: %v", i, err)
		}
		hashes = append(hashes, h)
	}
	return buf.String(), hashes
}

func TestWorkedExampleCanonicalization(t *testing.T) {
	raw := []byte("{\"hmac_sig\":\"hmac-sha256:0000000000000000000000000000000000000000000000000000000000000000\",\"entry_hash\":\"sha256:0000000000000000000000000000000000000000000000000000000000000000\",\"b\":1,\"a\":{\"z\":[1,2.50],\"y\":\"x<y\"}}")
	canon, _, err := auditcanon.Canonicalize(raw)
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	want := "{\"a\":{\"y\":\"x<y\",\"z\":[1,2.5]},\"b\":1}"
	if string(canon) != want {
		t.Fatalf("canonical mismatch:\n got: %s\nwant: %s", string(canon), want)
	}
}

func TestAcceptance1_Valid3LineChain(t *testing.T) {
	ndjson, hashes := makeValidChain(t, 3, nil)
	rep := Verify(strings.NewReader(ndjson), Options{Input: "-", StrictSchema: true, ExpectCount: -1}, nil)
	if rep.ExitCode != ExitPass || rep.EntriesVerified != 3 {
		t.Fatalf("expected PASS with 3 entries, got %+v", rep)
	}
	if rep.LastEntryHash != hashes[2] {
		t.Fatalf("last_entry_hash mismatch: got %s want %s", rep.LastEntryHash, hashes[2])
	}
}

func TestAcceptance2_ModifyFieldInLine2(t *testing.T) {
	ndjson, _ := makeValidChain(t, 3, nil)
	lines := strings.Split(strings.TrimSpace(ndjson), "\n")
	lines[1] = strings.Replace(lines[1], "\"total_entities_detected\":2", "\"total_entities_detected\":9", 1)
	tampered := strings.Join(lines, "\n") + "\n"
	rep := Verify(strings.NewReader(tampered), Options{Input: "-", StrictSchema: true, ExpectCount: -1}, nil)
	if rep.ExitCode != ExitTamperOrBreak || rep.Failure == nil || rep.Failure.Code != "ENTRY_HASH_MISMATCH" || rep.Failure.Line != 2 {
		t.Fatalf("expected ENTRY_HASH_MISMATCH at line 2, got %+v", rep)
	}
}

func TestAcceptance3_DeleteLine2(t *testing.T) {
	ndjson, _ := makeValidChain(t, 3, nil)
	lines := strings.Split(strings.TrimSpace(ndjson), "\n")
	tampered := lines[0] + "\n" + lines[2] + "\n"
	rep := Verify(strings.NewReader(tampered), Options{Input: "-", ExpectCount: -1}, nil)
	if rep.ExitCode != ExitTamperOrBreak || rep.Failure == nil || rep.Failure.Code != "CHAIN_BREAK" || rep.Failure.Line != 2 {
		t.Fatalf("expected CHAIN_BREAK at line 2, got %+v", rep)
	}
}

func TestAcceptance4_SwapLines2And3(t *testing.T) {
	ndjson, _ := makeValidChain(t, 3, nil)
	lines := strings.Split(strings.TrimSpace(ndjson), "\n")
	tampered := lines[0] + "\n" + lines[2] + "\n" + lines[1] + "\n"
	rep := Verify(strings.NewReader(tampered), Options{Input: "-", ExpectCount: -1}, nil)
	if rep.ExitCode != ExitTamperOrBreak {
		t.Fatalf("expected exit 1, got %+v", rep)
	}
}

func TestAcceptance5_ReserializeDifferentWhitespaceKeyOrder(t *testing.T) {
	ndjson, _ := makeValidChain(t, 3, nil)
	lines := strings.Split(strings.TrimSpace(ndjson), "\n")
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(lines[1]))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("decode: %v", err)
	}
	b, _ := json.Marshal(m)
	lines[1] = "  " + strings.ReplaceAll(string(b), ",", " , ") + "  "
	res := strings.Join(lines, "\n") + "\n"
	rep := Verify(strings.NewReader(res), Options{Input: "-", StrictSchema: true, ExpectCount: -1}, nil)
	if rep.ExitCode != ExitPass {
		t.Fatalf("expected PASS after re-serialization, got %+v", rep)
	}
}

func TestAcceptance6_StrictSchemaRejectsPromptField(t *testing.T) {
	ndjson, _ := makeValidChain(t, 1, nil)
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(strings.TrimSpace(ndjson)))
	dec.UseNumber()
	_ = dec.Decode(&m)
	m["prompt"] = "secret PHI"
	line, _, err := auditcanon.Seal(m, "GENESIS", nil)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	rep1 := Verify(bytes.NewReader(append(line, '\n')), Options{Input: "-", StrictSchema: false, ExpectCount: -1}, nil)
	if rep1.ExitCode != ExitPass {
		t.Fatalf("expected exit 0 without strict-schema, got %+v", rep1)
	}
	rep2 := Verify(bytes.NewReader(append(line, '\n')), Options{Input: "-", StrictSchema: true, ExpectCount: -1}, nil)
	if rep2.ExitCode != ExitSchemaOrParse || rep2.Failure == nil || rep2.Failure.Code != "SCHEMA_VIOLATION" || rep2.Failure.Field != "/prompt" {
		t.Fatalf("expected SCHEMA_VIOLATION on /prompt, got %+v", rep2)
	}
}

func TestAcceptance7_DuplicateKeyRejected(t *testing.T) {
	raw := "{\"a\":1,\"a\":2,\"prev_hash\":\"GENESIS\",\"entry_hash\":\"sha256:0000000000000000000000000000000000000000000000000000000000000000\"}\n"
	rep := Verify(strings.NewReader(raw), Options{Input: "-", ExpectCount: -1}, nil)
	if rep.ExitCode != ExitSchemaOrParse || rep.Failure == nil || rep.Failure.Code != "DUPLICATE_KEY" {
		t.Fatalf("expected DUPLICATE_KEY exit 2, got %+v", rep)
	}
}

func TestAcceptance8_HMACVerification(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	wrongKey := []byte("fedcba9876543210fedcba9876543210")
	ndjson, _ := makeValidChain(t, 2, key)

	repOK := Verify(strings.NewReader(ndjson), Options{Input: "-", StrictSchema: true, ExpectCount: -1}, key)
	if repOK.ExitCode != ExitPass || !repOK.HMACVerified {
		t.Fatalf("expected PASS with valid HMAC key, got %+v", repOK)
	}
	repBad := Verify(strings.NewReader(ndjson), Options{Input: "-", ExpectCount: -1}, wrongKey)
	if repBad.ExitCode != ExitTamperOrBreak || repBad.Failure == nil || repBad.Failure.Code != "HMAC_MISMATCH" {
		t.Fatalf("expected HMAC_MISMATCH, got %+v", repBad)
	}
	unsigned, _ := makeValidChain(t, 1, nil)
	repMiss := Verify(strings.NewReader(unsigned), Options{Input: "-", ExpectCount: -1}, key)
	if repMiss.ExitCode != ExitTamperOrBreak || repMiss.Failure == nil || repMiss.Failure.Code != "HMAC_MISSING" {
		t.Fatalf("expected HMAC_MISSING, got %+v", repMiss)
	}
	var out, errBuf bytes.Buffer
	code := Run([]string{"--input", "-", "--hmac-key-env", "UNSET_AUDIT_KEY_TEST_XYZ"}, strings.NewReader(ndjson), &out, &errBuf)
	if code != ExitCLIUsageOrIO {
		t.Fatalf("expected exit 3 on unset hmac env, got %d", code)
	}
}

func TestAcceptance9_RotatedSegmentGenesisHash(t *testing.T) {
	prevSegHash := audit.SHA256Prefixed([]byte("prev-segment-tail"))
	line, _, err := auditcanon.Seal(map[string]any{"msg": "seg2"}, prevSegHash, nil)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	data := string(line) + "\n"
	repOK := Verify(strings.NewReader(data), Options{Input: "-", GenesisHash: prevSegHash, ExpectCount: -1}, nil)
	if repOK.ExitCode != ExitPass {
		t.Fatalf("expected PASS with matching genesis-hash, got %+v", repOK)
	}
	repFail := Verify(strings.NewReader(data), Options{Input: "-", GenesisHash: "GENESIS", ExpectCount: -1}, nil)
	if repFail.ExitCode != ExitTamperOrBreak || repFail.Failure == nil || repFail.Failure.Code != "GENESIS_MISMATCH" {
		t.Fatalf("expected GENESIS_MISMATCH, got %+v", repFail)
	}
}

func TestAcceptance10_TailTruncationAnchor(t *testing.T) {
	ndjson, hashes := makeValidChain(t, 3, nil)
	lines := strings.Split(strings.TrimSpace(ndjson), "\n")
	truncated := strings.Join(lines[:2], "\n") + "\n"
	rep := Verify(strings.NewReader(truncated), Options{Input: "-", ExpectTail: hashes[2], ExpectCount: -1}, nil)
	if rep.ExitCode != ExitTamperOrBreak || rep.Failure == nil || rep.Failure.Code != "TAIL_MISMATCH" {
		t.Fatalf("expected TAIL_MISMATCH, got %+v", rep)
	}
}

func TestAcceptance11_HTMLEscapingAndNonASCII(t *testing.T) {
	line, _, err := auditcanon.Seal(map[string]any{"note": "a<b&c>d — café"}, "GENESIS", nil)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if strings.Contains(string(line), "\\u003c") {
		t.Fatalf("line must not HTML-escape '<': %s", string(line))
	}
	rep := Verify(bytes.NewReader(append(line, '\n')), Options{Input: "-", ExpectCount: -1}, nil)
	if rep.ExitCode != ExitPass {
		t.Fatalf("expected PASS for < and non-ASCII, got %+v", rep)
	}
}

func TestAcceptance12_EmptyAndMissingInput(t *testing.T) {
	rep := Verify(strings.NewReader(""), Options{Input: "-", ExpectCount: -1}, nil)
	if rep.ExitCode != ExitSchemaOrParse || rep.Failure == nil || rep.Failure.Code != "EMPTY_INPUT" {
		t.Fatalf("expected EMPTY_INPUT exit 2, got %+v", rep)
	}
	var out, errBuf bytes.Buffer
	code := Run([]string{}, strings.NewReader(""), &out, &errBuf)
	if code != ExitCLIUsageOrIO {
		t.Fatalf("expected exit 3 when --input missing, got %d", code)
	}
}
