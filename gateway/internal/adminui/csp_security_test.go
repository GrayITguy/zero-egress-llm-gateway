package adminui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSF5MixedCaseAPIPathsNeverServeSPA(t *testing.T) {
	h := NewHandler()
	for _, target := range []string{"/API", "/API/", "/API/v1/summary", "/Api/session", "/aPi/v1/keys"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s status = %d, want 404", target, rec.Code)
		}
		if strings.Contains(strings.ToLower(rec.Body.String()), "<!doctype html>") {
			t.Errorf("GET %s served SPA index.html", target)
		}
	}
}
