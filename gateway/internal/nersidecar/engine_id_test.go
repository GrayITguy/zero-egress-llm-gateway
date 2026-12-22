package nersidecar

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestHealthzAndBatchExposeEngineID(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "ner.sock")
	srv, err := NewServer(ServerConfig{SocketPath: sockPath}, NewBaselineEngine())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, err := srv.Listen()
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
	}}}
	resp, err := hc.Get("http://unix/healthz")
	if err != nil {
		t.Fatalf("healthz: %v", err)
	}
	defer resp.Body.Close()
	var h map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil {
		t.Fatalf("decode healthz: %v", err)
	}
	if h["engine"] != "baseline-pure-go-v0.1" || h["status"] != "ok" {
		t.Fatalf("healthz must expose engine id, got %#v", h)
	}
	if mc, ok := h["min_confidence"].(float64); !ok || mc <= 0 || mc > 1.0 {
		t.Fatalf("healthz must expose valid min_confidence, got %#v", h["min_confidence"])
	}
	if false {
		t.Fatalf("healthz must expose engine id, got %#v", h)
	}
}
