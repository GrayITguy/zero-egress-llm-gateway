package admin

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// TestAdminUIAPIContract verifies that the live /admin/api/v1/* endpoints return
// the exact JSON field names and value shapes consumed by the embedded Admin Console SPA.
func TestAdminUIAPIContract(t *testing.T) {
	srv, _, _, cleanup := setupAdminTestFixture(t)
	defer cleanup()

	cookie := loginCookie(t, srv)
	if cookie.Name != SessionCookieName {
		t.Fatalf("session cookie name = %q, want %q", cookie.Name, SessionCookieName)
	}

	// 1. GET /admin/api/v1/summary
	rec := serveAdmin(srv, http.MethodGet, "/admin/api/v1/summary?window=24h", cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /summary status = %d: %s", rec.Code, rec.Body.String())
	}
	var summary map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &summary); err != nil {
		t.Fatalf("unmarshal /summary: %v", err)
	}
	for _, field := range []string{"window", "total_requests", "redacted_requests", "blocked_requests", "fail_closed_requests", "latency_ms", "entities_by_tier", "health"} {
		if _, ok := summary[field]; !ok {
			t.Fatalf("/summary missing expected field %q", field)
		}
	}

	// 2. GET /admin/api/v1/entities — SPA reads entities (B2)
	rec = serveAdmin(srv, http.MethodGet, "/admin/api/v1/entities?window=24h", cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /entities status = %d: %s", rec.Code, rec.Body.String())
	}
	var entities struct {
		Window   string           `json:"window"`
		Total    uint64           `json:"total"`
		Entities []map[string]any `json:"entities"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &entities); err != nil {
		t.Fatalf("unmarshal /entities: %v", err)
	}
	if entities.Entities == nil {
		t.Fatal("/entities must return a non-nil JSON array under 'entities'")
	}

	// 3. GET /admin/api/v1/policies — active_packs: []string, available_packs: []object (B1)
	rec = serveAdmin(srv, http.MethodGet, "/admin/api/v1/policies", cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /policies status = %d: %s", rec.Code, rec.Body.String())
	}
	var policies struct {
		ActivePacks    []string         `json:"active_packs"`
		AvailablePacks []map[string]any `json:"available_packs"`
		Precedence     string           `json:"precedence"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &policies); err != nil {
		t.Fatalf("unmarshal /policies: %v", err)
	}
	if len(policies.ActivePacks) == 0 {
		t.Fatal("/policies active_packs must be non-empty []string")
	}
	if len(policies.AvailablePacks) == 0 {
		t.Fatal("/policies available_packs must be non-empty []object")
	}
	for _, p := range policies.AvailablePacks {
		for _, field := range []string{"id", "name", "regulated", "ner_required", "version_hash"} {
			if _, ok := p[field]; !ok {
				t.Fatalf("/policies available_packs item missing field %q: %+v", field, p)
			}
		}
	}

	// 4. GET /admin/api/v1/keys — keys[].packs: []string (B3)
	rec = serveAdmin(srv, http.MethodGet, "/admin/api/v1/keys", cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /keys status = %d: %s", rec.Code, rec.Body.String())
	}
	var keysResp struct {
		Keys []struct {
			KeyID     string   `json:"key_id"`
			Label     string   `json:"label"`
			TenantID  string   `json:"tenant_id"`
			Packs     []string `json:"packs"`
			Regulated bool     `json:"regulated"`
			Mode      string   `json:"mode"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &keysResp); err != nil {
		t.Fatalf("unmarshal /keys: %v", err)
	}
	if keysResp.Keys == nil {
		t.Fatal("/keys must return a non-nil JSON array under 'keys'")
	}
	for _, k := range keysResp.Keys {
		if k.KeyID == "" || k.Mode == "" {
			t.Fatalf("/keys item missing key_id or mode: %+v", k)
		}
		if len(k.Packs) == 0 {
			t.Fatalf("/keys item %q has empty packs slice", k.KeyID)
		}
	}

	// 5. Verify embedded app.js handles live contract shapes (B1, B2, B3)
	rec = serveAdmin(srv, http.MethodGet, "/admin/app.js", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /admin/app.js status = %d", rec.Code)
	}
	appSrc := rec.Body.String()
	for _, needle := range []string{"packIdOf", "keyPacksLabel", "state.entities.entities"} {
		if !strings.Contains(appSrc, needle) {
			t.Fatalf("/admin/app.js missing expected contract handler %q", needle)
		}
	}
}
