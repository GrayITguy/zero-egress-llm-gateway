package admin

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"testing"

	"compliance-gateway/gateway/internal/auditverify"
)

var reAdminReqID = regexp.MustCompile("^admin_[0-9a-f]{16}$")

// TestB1MultiPackAuditRecordsVerifyE2E composes hipaa-phi + finserv-pci, drives proxy traffic,
// performs admin key-mode and policy-swap mutations, exports an evidence pack, and requires the
// offline verifier to return ExitPass over audit records carrying "+" policy IDs and admin request IDs.
func TestB1MultiPackAuditRecordsVerifyE2E(t *testing.T) {
	srv, gw, auditPath, cleanup := setupAdminTestFixture(t)
	defer cleanup()

	cookie := loginCookie(t, srv)

	mutate := func(method, target, body string) *httptest.ResponseRecorder {
		req := adminReq(method, target, body, cookie)
		req.Header.Set("X-Gateway-Admin-CSRF", "1")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Compose 2 packs as the active policy.
	if rec := mutate(http.MethodPut, "/admin/api/v1/policies/active", "{\"packs\":[\"hipaa-phi\",\"finserv-pci\"]}"); rec.Code != http.StatusOK {
		t.Fatalf("compose swap status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := gw.ActivePolicy().ProfileID; got != "finserv-pci+hipaa-phi" {
		t.Fatalf("active profile = %q, want finserv-pci+hipaa-phi", got)
	}

	// Proxy request under the composed policy (legacy unauthenticated path uses active policy).
	preq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		bytes.NewBufferString("{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"Email me at user@example.com\"}]}"))
	preq.Header.Set("Content-Type", "application/json")
	preq.Header.Set("X-Gateway-Api-Key", "sec_legal_raw_secret_never_leak")
	prec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(prec, preq)
	if prec.Code != http.StatusOK {
		t.Fatalf("proxy status = %d: %s", prec.Code, prec.Body.String())
	}

	// Admin mutations emit audit records.
	if rec := mutate(http.MethodPut, "/admin/api/v1/keys/k_hipaa_1/mode", "{\"mode\":\"block\"}"); rec.Code != http.StatusOK {
		t.Fatalf("key mode status = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := mutate(http.MethodPut, "/admin/api/v1/policies/active", "{\"pack\":\"hipaa-phi\"}"); rec.Code != http.StatusOK {
		t.Fatalf("single swap status = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := mutate(http.MethodPut, "/admin/api/v1/policies/active", "{\"packs\":[\"finserv-pci\",\"hipaa-phi\"]}"); rec.Code != http.StatusOK {
		t.Fatalf("re-compose swap status = %d: %s", rec.Code, rec.Body.String())
	}

	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var sawComposed, adminRecords int
	seen := map[string]bool{}
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		var rec struct {
			RequestID string `json:"request_id"`
			PolicyID  string `json:"policy_id"`
			Model     string `json:"upstream_model"`
		}
		if err := json.Unmarshal(line, &rec); err != nil {
			t.Fatalf("bad audit line: %v", err)
		}
		if rec.PolicyID == "finserv-pci+hipaa-phi" {
			sawComposed++
		}
		if rec.Model == "admin-control-plane" {
			adminRecords++
			if !reAdminReqID.MatchString(rec.RequestID) {
				t.Fatalf("admin request_id %q is not admin_<16hex>", rec.RequestID)
			}
			if seen[rec.RequestID] {
				t.Fatalf("duplicate admin request_id %q", rec.RequestID)
			}
			seen[rec.RequestID] = true
		}
	}
	if sawComposed == 0 {
		t.Fatalf("no audit record preserved composed policy_id finserv-pci+hipaa-phi:\n%s", raw)
	}
	if adminRecords < 4 {
		t.Fatalf("expected >= 4 admin audit records, got %d:\n%s", adminRecords, raw)
	}

	// Evidence pack over the live audit log must verify offline.
	rec := mutate(http.MethodPost, "/admin/api/v1/evidence-pack", "{}")
	if rec.Code != http.StatusOK {
		t.Fatalf("evidence-pack status = %d: %s", rec.Code, rec.Body.String())
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatalf("evidence pack is not a zip: %v", err)
	}
	if len(zr.File) != 5 {
		t.Fatalf("evidence pack entries = %d, want 5", len(zr.File))
	}
	zipPath := t.TempDir() + "/evidence.zip"
	if err := os.WriteFile(zipPath, rec.Body.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := auditverify.VerifyEvidencePack(zipPath, []byte(testAuditKey))
	if rep.ExitCode != auditverify.ExitPass {
		t.Fatalf("VerifyEvidencePack exit = %d (%s), audit report: %+v", rep.ExitCode, rep.FailureReason, rep.AuditReport)
	}
	if rep.RecordsVerified < 5 {
		t.Fatalf("records verified = %d, want >= 5", rep.RecordsVerified)
	}

	// Direct full-log verification as well.
	nLines := int64(len(bytes.Split(bytes.TrimSpace(raw), []byte("\n"))))
	full := auditverify.Verify(bytes.NewReader(raw), auditverify.Options{Input: auditPath, StrictSchema: true, ExpectCount: nLines}, []byte(testAuditKey))
	if full.ExitCode != auditverify.ExitPass {
		t.Fatalf("full audit log verify exit = %d: %+v", full.ExitCode, full.Failure)
	}
	_ = io.Discard
}

func TestSF2ZeroEgressVerifiedRequiresLoopbackOnlyAdmin(t *testing.T) {
	for _, tc := range []struct {
		name       string
		insecureUp bool
		nonLoop    bool
		want       bool
	}{
		{"secure_loopback", false, false, true},
		{"insecure_upstream", true, false, false},
		{"admin_non_loopback_allowed", false, true, false},
		{"both", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _, cleanup := setupAdminTestFixture(t)
			defer cleanup()
			srv.cfg.AllowInsecureUpstreams = tc.insecureUp
			srv.cfg.Admin.AllowNonLoopback = tc.nonLoop
			cookie := loginCookie(t, srv)
			rec := serveAdmin(srv, http.MethodGet, "/admin/api/v1/summary?window=24h", cookie)
			if rec.Code != http.StatusOK {
				t.Fatalf("summary status = %d: %s", rec.Code, rec.Body.String())
			}
			var body struct {
				Health struct {
					ZeroEgressVerified bool `json:"zero_egress_verified"`
				} `json:"health"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.Health.ZeroEgressVerified != tc.want {
				t.Fatalf("zero_egress_verified = %v, want %v", body.Health.ZeroEgressVerified, tc.want)
			}
		})
	}
}
