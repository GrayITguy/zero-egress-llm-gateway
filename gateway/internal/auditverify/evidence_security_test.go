package auditverify

import (
	"archive/zip"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var sf3Key = []byte("sf3-evidence-hmac-key-at-least-32-bytes-xyz")

func sf3Digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// sf3ValidEntries returns a minimal, correctly signed evidence pack (record_count=0).
func sf3ValidEntries(t *testing.T) []struct {
	name string
	data []byte
} {
	t.Helper()
	slice := []byte("")
	policySnap := []byte("profile: hipaa-phi\n")
	report := []byte("{}\n")
	mf := map[string]any{
		"schema_version": "0.1",
		"record_count":   0,
		"files": map[string]string{
			"audit-slice.ndjson":       sf3Digest(slice),
			"policy-snapshot.yaml":     sf3Digest(policySnap),
			"verification-report.json": sf3Digest(report),
		},
	}
	mb, err := json.Marshal(mf)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, sf3Key)
	mac.Write(mb)
	sig := []byte(hex.EncodeToString(mac.Sum(nil)))
	return []struct {
		name string
		data []byte
	}{
		{"audit-slice.ndjson", slice},
		{"manifest.json", mb},
		{"manifest.sig", sig},
		{"policy-snapshot.yaml", policySnap},
		{"verification-report.json", report},
	}
}

func sf3WriteZip(t *testing.T, entries []struct {
	name string
	data []byte
}) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Deflate})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "pack.zip")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSF3EvidencePackRejectsUnexpectedDuplicateAndOversizedEntries(t *testing.T) {
	base := sf3ValidEntries(t)
	if rep := VerifyEvidencePack(sf3WriteZip(t, base), sf3Key); rep.ExitCode != ExitPass {
		t.Fatalf("baseline pack exit = %d (%s), want 0", rep.ExitCode, rep.FailureReason)
	}

	clone := func() []struct {
		name string
		data []byte
	} {
		return append([]struct {
			name string
			data []byte
		}(nil), base...)
	}

	t.Run("unexpected_entry", func(t *testing.T) {
		e := append(clone(), struct {
			name string
			data []byte
		}{"extra.txt", []byte("x")})
		rep := VerifyEvidencePack(sf3WriteZip(t, e), sf3Key)
		if rep.ExitCode != ExitSchemaOrParse || !strings.Contains(rep.FailureReason, "exactly 5 entries") {
			t.Fatalf("exit = %d reason = %q", rep.ExitCode, rep.FailureReason)
		}
	})

	t.Run("duplicate_entry_same_count", func(t *testing.T) {
		e := clone()
		e[3] = struct {
			name string
			data []byte
		}{"audit-slice.ndjson", []byte("")}
		rep := VerifyEvidencePack(sf3WriteZip(t, e), sf3Key)
		if rep.ExitCode != ExitSchemaOrParse || !strings.Contains(rep.FailureReason, "duplicate zip entry") {
			t.Fatalf("exit = %d reason = %q", rep.ExitCode, rep.FailureReason)
		}
	})

	t.Run("unexpected_entry_same_count", func(t *testing.T) {
		e := clone()
		e[3] = struct {
			name string
			data []byte
		}{"../evil.txt", []byte("x")}
		rep := VerifyEvidencePack(sf3WriteZip(t, e), sf3Key)
		if rep.ExitCode != ExitSchemaOrParse || !strings.Contains(rep.FailureReason, "unexpected zip entry") {
			t.Fatalf("exit = %d reason = %q", rep.ExitCode, rep.FailureReason)
		}
	})

	t.Run("total_decompressed_cap", func(t *testing.T) {
		e := clone()
		big := bytes.Repeat([]byte("A"), 30<<20)
		for i := range e {
			if e[i].name == "audit-slice.ndjson" || e[i].name == "policy-snapshot.yaml" || e[i].name == "verification-report.json" {
				e[i].data = big
			}
		}
		p := sf3WriteZip(t, e)
		if st, err := os.Stat(p); err != nil || st.Size() > 1<<20 {
			t.Fatalf("zip bomb fixture should be small on disk: %v", err)
		}
		rep := VerifyEvidencePack(p, sf3Key)
		if rep.ExitCode != ExitSchemaOrParse || !strings.Contains(rep.FailureReason, "total decompressed size cap") {
			t.Fatalf("exit = %d reason = %q", rep.ExitCode, rep.FailureReason)
		}
	})
}
