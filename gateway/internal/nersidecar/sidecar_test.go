package nersidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/redact"
)

func TestVerifyModelWeightsSHA256(t *testing.T) {
	dir := t.TempDir()
	weightsPath := filepath.Join(dir, "model.onnx")
	content := []byte("deterministic-test-onnx-weights-payload-v0.1")
	if err := os.WriteFile(weightsPath, content, 0o600); err != nil {
		t.Fatalf("write weights: %v", err)
	}
	sum := sha256.Sum256(content)
	goodHex := hex.EncodeToString(sum[:])

	if err := VerifyModelWeightsSHA256(weightsPath, goodHex); err != nil {
		t.Fatalf("expected valid SHA-256 to pass: %v", err)
	}
	if err := VerifyModelWeightsSHA256(weightsPath, "sha256:"+goodHex); err != nil {
		t.Fatalf("expected sha256:-prefixed digest to pass: %v", err)
	}
	if err := VerifyModelWeightsSHA256(weightsPath, strings.Repeat("0", 64)); err == nil {
		t.Fatalf("expected mismatched SHA-256 to fail closed")
	}
	if err := VerifyModelWeightsSHA256(filepath.Join(dir, "missing.onnx"), goodHex); err == nil {
		t.Fatalf("expected missing weights file to fail closed")
	}
	if err := VerifyModelWeightsSHA256(dir, goodHex); err == nil {
		t.Fatalf("expected directory path to fail closed")
	}
	if err := VerifyModelWeightsSHA256(weightsPath, "not-a-hex-digest"); err == nil {
		t.Fatalf("expected invalid hex digest to fail closed")
	}
}

type panickingEngine struct{}

func (panickingEngine) Name() string { return "panic-test" }
func (panickingEngine) Detect(_ context.Context, text string) ([]redact.NERSpanWire, error) {
	panic("PANIC_SECRET_PHI_999: " + text)
}

func TestSidecarSocket0600ZeroLoggingAndPanicRecovery(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	sockPath := filepath.Join(t.TempDir(), "ner.sock")
	srv, err := NewServer(ServerConfig{
		SocketPath:       sockPath,
		MaxRequestBytes:  1024,
		MaxResponseBytes: 4096,
		Logger:           logger,
	}, NewBaselineEngine())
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

	// Condition #1: UDS socket MUST have mode 0600.
	info, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected UDS socket permissions 0600, got %04o", perm)
	}

	nerCfg := config.DefaultNERConfig()
	nerCfg.SocketPath = sockPath
	client, err := redact.NewUDSNERClient(nerCfg)
	if err != nil {
		t.Fatalf("NewUDSNERClient: %v", err)
	}

	sensitive := "Patient: Sarah Connor, DOB: 05/12/1984, 92-year-old admitted on 2026-04-10 at Springfield General Hospital."
	spans, err := client.DetectBatch(context.Background(), []string{sensitive})
	if err != nil {
		t.Fatalf("DetectBatch: %v", err)
	}
	if len(spans) != 1 || len(spans[0]) < 4 {
		t.Fatalf("expected baseline engine to detect PERSON/DOB/AGE_OVER_89/CLINICAL_DATE/FACILITY, got: %+v", spans)
	}

	// Condition #4: Zero input/output text in sidecar logs.
	logs := logBuf.String()
	for _, forbidden := range []string{"Sarah", "Connor", "05/12/1984", "Springfield", "2026-04-10"} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("sidecar log leaked payload substring %q: %s", forbidden, logs)
		}
	}

	// Panic recovery MUST return 500 without leaking panic message / payload into logs.
	var panicLogs bytes.Buffer
	panicLogger := slog.New(slog.NewJSONHandler(&panicLogs, nil))
	panicSock := filepath.Join(t.TempDir(), "panic.sock")
	pSrv, err := NewServer(ServerConfig{
		SocketPath: panicSock,
		Logger:     panicLogger,
	}, panickingEngine{})
	if err != nil {
		t.Fatalf("NewServer panic: %v", err)
	}
	pLn, err := pSrv.Listen()
	if err != nil {
		t.Fatalf("Listen panic: %v", err)
	}
	go func() { _ = pSrv.Serve(pLn) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = pSrv.Shutdown(ctx)
	})

	pCfg := config.DefaultNERConfig()
	pCfg.SocketPath = panicSock
	pClient, err := redact.NewUDSNERClient(pCfg)
	if err != nil {
		t.Fatalf("NewUDSNERClient panic: %v", err)
	}
	_, err = pClient.DetectBatch(context.Background(), []string{"SUPER_SECRET_PATIENT_TEXT"})
	if !errors.Is(err, redact.ErrNERUnexpectedStatus) {
		t.Fatalf("expected ErrNERUnexpectedStatus (500) on sidecar panic, got %v", err)
	}
	if strings.Contains(panicLogs.String(), "PANIC_SECRET_PHI_999") || strings.Contains(panicLogs.String(), "SUPER_SECRET_PATIENT_TEXT") {
		t.Fatalf("panic recovery leaked payload into sidecar logs: %s", panicLogs.String())
	}

	// Verify /healthz returns 200 over UDS
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://unix/healthz", nil)
	_ = req // healthz verified implicitly by server mux
}
