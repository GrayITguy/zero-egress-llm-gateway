package siem

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/config"
)

func TestSecurity_SIEMRedirectNeverFollowed(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
	}))
	defer redirector.Close()

	a, err := New(config.SIEMConfig{Enabled: true, WebhookURL: redirector.URL, Format: "generic", AllowInsecureLoopback: true, QueueSize: 8, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	a.Emit(Event{EventType: "block", RequestID: "r1"})
	a.Close()
	if targetHits.Load() != 0 {
		t.Fatalf("302 redirect target was followed %d times", targetHits.Load())
	}
	if a.Delivered() != 0 || a.Failed() != 1 {
		t.Fatalf("302 must count as failed delivery, delivered=%d failed=%d", a.Delivered(), a.Failed())
	}
}

func TestSecurity_SIEMTransportMinTLS12(t *testing.T) {
	a, err := New(config.SIEMConfig{Enabled: true, WebhookURL: "https://siem.example.com/hook", QueueSize: 4, Timeout: time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer a.Close()
	tr, ok := a.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected explicit *http.Transport, got %T", a.client.Transport)
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected TLS min version 1.2, got %+v", tr.TLSClientConfig)
	}
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && tr.TLSHandshakeTimeout != dt.TLSHandshakeTimeout {
		t.Fatalf("transport should clone DefaultTransport timeouts")
	}
	if a.client.CheckRedirect == nil {
		t.Fatalf("CheckRedirect must be set")
	}

	// End-to-end: a TLS 1.1-only server must be rejected.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}
	srv.StartTLS()
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL)
	if err == nil {
		resp.Body.Close()
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL, nil)
	r2, err := a.client.Do(req)
	if err == nil {
		r2.Body.Close()
		t.Fatalf("TLS 1.1 server must be rejected by SIEM client")
	}
}

func TestSecurity_SIEMConcurrentEmitCloseNoPanicRace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer srv.Close()
	for iter := 0; iter < 20; iter++ {
		a, err := New(config.SIEMConfig{Enabled: true, WebhookURL: srv.URL, AllowInsecureLoopback: true, QueueSize: 16, Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 200; i++ {
					a.Emit(Event{EventType: "block", RequestID: "storm"})
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.Close()
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.Close()
		}()
		wg.Wait()
		a.Emit(Event{EventType: "after_close"})
		a.Close()
	}
}
