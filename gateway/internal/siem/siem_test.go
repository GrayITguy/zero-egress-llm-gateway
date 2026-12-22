package siem

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/config"
)

func TestValidateWebhookURL(t *testing.T) {
	if err := ValidateWebhookURL("https://siem.example.com/events", false); err != nil {
		t.Fatalf("expected https URL valid, got %v", err)
	}
	if err := ValidateWebhookURL("http://siem.example.com/events", false); err == nil {
		t.Fatalf("expected http non-loopback rejected")
	}
	if err := ValidateWebhookURL("http://127.0.0.1:9999/events", false); err == nil {
		t.Fatalf("expected http loopback rejected when allow_insecure_loopback=false")
	}
	if err := ValidateWebhookURL("http://127.0.0.1:9999/events", true); err != nil {
		t.Fatalf("expected http loopback allowed when allow_insecure_loopback=true, got %v", err)
	}
	if err := ValidateWebhookURL("http://siem.example.com/events", true); err == nil {
		t.Fatalf("expected http non-loopback rejected even when allow_insecure_loopback=true")
	}
}

func TestSIEMAlerterGenericAndSplunkHEC(t *testing.T) {
	t.Setenv("TEST_SIEM_TOK", "super-secret-siem-token")

	for _, format := range []string{"generic", "splunk_hec"} {
		t.Run(format, func(t *testing.T) {
			var mu sync.Mutex
			var gotAuth string
			var gotBody []byte
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				mu.Lock()
				gotAuth = r.Header.Get("Authorization")
				gotBody = b
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			a, err := New(config.SIEMConfig{
				Enabled:               true,
				WebhookURL:            srv.URL,
				Format:                format,
				TokenEnv:              "TEST_SIEM_TOK",
				QueueSize:             16,
				Timeout:               2 * time.Second,
				AllowInsecureLoopback: true,
			})
			if err != nil {
				t.Fatalf("New siem: %v", err)
			}

			a.Emit(Event{
				EventType:   "policy_block",
				RequestID:   "req-123",
				TenantID:    "t_clinic",
				KeyID:       "k_test1",
				PolicyID:    "hipaa-strict",
				Action:      "BLOCKED",
				EntityTypes: []string{"API_SECRET_TOKEN"},
				HTTPStatus:  422,
				Reason:      "blocked_entity_detected",
			})
			a.Close()

			if a.Delivered() != 1 || a.Failed() != 0 {
				t.Fatalf("expected delivered=1 failed=0, got delivered=%d failed=%d", a.Delivered(), a.Failed())
			}

			mu.Lock()
			auth := gotAuth
			body := gotBody
			mu.Unlock()

			if format == "splunk_hec" {
				if auth != "Splunk super-secret-siem-token" {
					t.Fatalf("expected Splunk auth header, got %q", auth)
				}
				var hec map[string]any
				if err := json.Unmarshal(body, &hec); err != nil {
					t.Fatalf("invalid HEC json: %v", err)
				}
				if hec["sourcetype"] != "zero-egress-llm-gateway" {
					t.Fatalf("unexpected sourcetype: %v", hec["sourcetype"])
				}
				if _, ok := hec["event"].(map[string]any); !ok {
					t.Fatalf("missing event object in HEC payload")
				}
			} else {
				if auth != "Bearer super-secret-siem-token" {
					t.Fatalf("expected Bearer auth header, got %q", auth)
				}
				var ev Event
				if err := json.Unmarshal(body, &ev); err != nil {
					t.Fatalf("invalid generic json: %v", err)
				}
				if ev.EventType != "policy_block" || ev.RequestID != "req-123" {
					t.Fatalf("unexpected generic event: %+v", ev)
				}
			}
		})
	}
}

func TestSIEMAlerterFailOpenNonBlockingQueueOnSlowOutage(t *testing.T) {
	unblock := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-unblock:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	a, err := New(config.SIEMConfig{
		Enabled:               true,
		WebhookURL:            srv.URL,
		Format:                "generic",
		QueueSize:             2,
		Timeout:               80 * time.Millisecond,
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("New siem: %v", err)
	}

	start := time.Now()
	for i := 0; i < 25; i++ {
		a.Emit(Event{EventType: "policy_block", RequestID: "req-burst", TenantID: "t1", PolicyID: "hipaa-strict", Action: "BLOCKED", HTTPStatus: 422})
	}
	elapsed := time.Since(start)
	if elapsed > 20*time.Millisecond {
		t.Fatalf("Emit blocked caller for %v; SIEM must be strictly non-blocking", elapsed)
	}
	if a.Dropped() == 0 {
		t.Fatalf("expected dropped > 0 on full bounded queue")
	}

	close(unblock)
	a.Close()
}
