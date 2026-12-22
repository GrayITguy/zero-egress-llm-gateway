package redact

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/vault"
)

func startMockUDSSidecar(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "ner.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		t.Fatalf("chmod unix socket: %v", err)
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 2 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return sockPath
}

func TestValidateNERSpansStrictUntrustedChecks(t *testing.T) {
	allowed := map[string]bool{
		"PERSON":   true,
		"FACILITY": true,
		"DOB":      true,
	}

	// Valid span + low-confidence span filtered out
	text := "Patient José Alvarez visited Oak Clinic on 01/02/1990"
	start := strings.Index(text, "José Alvarez")
	end := start + len("José Alvarez")
	got, err := ValidateNERSpans(text, []NERSpanWire{
		{Start: start, End: end, EntityType: "PERSON", Score: 0.91},
		{Start: 0, End: 7, EntityType: "PERSON", Score: 0.40}, // below 0.70 -> dropped
	}, allowed, 0.70, 512)
	if err != nil {
		t.Fatalf("valid spans failed: %v", err)
	}
	if len(got) != 1 || got[0].EntityType != "PERSON" || text[got[0].Start:got[0].End] != "José Alvarez" {
		t.Fatalf("unexpected validated spans: %+v", got)
	}

	cases := []struct {
		name    string
		text    string
		spans   []NERSpanWire
		maxSpan int
		wantErr error
	}{
		{
			name:    "negative_start",
			text:    "hello world",
			spans:   []NERSpanWire{{Start: -1, End: 3, EntityType: "PERSON", Score: 0.9}},
			wantErr: ErrNERInvalidSpanBounds,
		},
		{
			name:    "end_lte_start",
			text:    "hello world",
			spans:   []NERSpanWire{{Start: 5, End: 5, EntityType: "PERSON", Score: 0.9}},
			wantErr: ErrNERInvalidSpanBounds,
		},
		{
			name:    "end_past_len",
			text:    "hello",
			spans:   []NERSpanWire{{Start: 0, End: 99, EntityType: "PERSON", Score: 0.9}},
			wantErr: ErrNERInvalidSpanBounds,
		},
		{
			name: "utf8_split_start",
			text: "José Alvarez", // 'é' is 2 bytes at indices 3,4
			spans: []NERSpanWire{
				{Start: 4, End: 12, EntityType: "PERSON", Score: 0.9},
			},
			wantErr: ErrNERInvalidUTF8Boundary,
		},
		{
			name: "utf8_split_end",
			text: "José Alvarez", // 'é' is 2 bytes at indices 3,4
			spans: []NERSpanWire{
				{Start: 0, End: 4, EntityType: "PERSON", Score: 0.9},
			},
			wantErr: ErrNERInvalidUTF8Boundary,
		},
		{
			name:    "disallowed_entity_type",
			text:    "hello world",
			spans:   []NERSpanWire{{Start: 0, End: 5, EntityType: "EVIL_TYPE", Score: 0.95}},
			wantErr: ErrNERDisallowedEntityType,
		},
		{
			name:    "nan_score",
			text:    "hello world",
			spans:   []NERSpanWire{{Start: 0, End: 5, EntityType: "PERSON", Score: math.NaN()}},
			wantErr: ErrNERInvalidScore,
		},
		{
			name:    "inf_score",
			text:    "hello world",
			spans:   []NERSpanWire{{Start: 0, End: 5, EntityType: "PERSON", Score: math.Inf(1)}},
			wantErr: ErrNERInvalidScore,
		},
		{
			name:    "score_gt_1",
			text:    "hello world",
			spans:   []NERSpanWire{{Start: 0, End: 5, EntityType: "PERSON", Score: 1.5}},
			wantErr: ErrNERInvalidScore,
		},
		{
			name:    "overlaps_section_seq_placeholder",
			text:    "Email §P1 belongs to Jane",
			spans:   []NERSpanWire{{Start: 6, End: 10, EntityType: "PERSON", Score: 0.9}},
			wantErr: ErrNERSpanOverlapsPlaceholder,
		},
		{
			name:    "overlaps_section_hex_placeholder",
			text:    "Email §a1b2c3d4 belongs to Jane",
			spans:   []NERSpanWire{{Start: 6, End: 16, EntityType: "PERSON", Score: 0.9}},
			wantErr: ErrNERSpanOverlapsPlaceholder,
		},
		{
			name:    "overlaps_irreversible_marker",
			text:    "SSN [[PII:SSN_REDACTED]] ok",
			spans:   []NERSpanWire{{Start: 4, End: 24, EntityType: "PERSON", Score: 0.9}},
			wantErr: ErrNERSpanOverlapsPlaceholder,
		},
		{
			name:    "overlaps_spoof_escape",
			text:    "Injected §~P1 text",
			spans:   []NERSpanWire{{Start: 9, End: 14, EntityType: "PERSON", Score: 0.9}},
			wantErr: ErrNERSpanOverlapsPlaceholder,
		},
		{
			name:    "too_many_spans",
			text:    "a b c",
			spans:   []NERSpanWire{{Start: 0, End: 1, EntityType: "PERSON", Score: 0.9}, {Start: 2, End: 3, EntityType: "PERSON", Score: 0.9}},
			maxSpan: 1,
			wantErr: ErrNERTooManySpans,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			maxS := tc.maxSpan
			if maxS == 0 {
				maxS = 512
			}
			_, err := ValidateNERSpans(tc.text, tc.spans, allowed, 0.70, maxS)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error %v, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestUDSNERClientDeadlineAndByteCaps(t *testing.T) {
	// 1. Timeout enforcement (end-to-end deadline)
	slowSock := startMockUDSSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"results":[{"id":0,"spans":[]}]}`))
	})
	cfg := config.DefaultNERConfig()
	cfg.SocketPath = slowSock
	cfg.Timeout = 50 * time.Millisecond
	client, err := NewUDSNERClient(cfg)
	if err != nil {
		t.Fatalf("NewUDSNERClient: %v", err)
	}
	start := time.Now()
	_, err = client.DetectBatch(context.Background(), []string{"Patient Jane Doe"})
	if err == nil {
		t.Fatalf("expected deadline exceeded error")
	}
	if elapsed := time.Since(start); elapsed > 180*time.Millisecond {
		t.Fatalf("deadline took too long: %s", elapsed)
	}

	// 2. Oversized response rejected
	bigSock := startMockUDSSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("x", 2048)))
	})
	cfgBig := config.DefaultNERConfig()
	cfgBig.SocketPath = bigSock
	cfgBig.MaxResponseBytes = 512
	clientBig, err := NewUDSNERClient(cfgBig)
	if err != nil {
		t.Fatalf("NewUDSNERClient big: %v", err)
	}
	if _, err := clientBig.DetectBatch(context.Background(), []string{"hello"}); !errors.Is(err, ErrNERResponseTooLarge) {
		t.Fatalf("expected ErrNERResponseTooLarge, got %v", err)
	}

	// 3. Oversized request rejected before dialing
	cfgReq := config.DefaultNERConfig()
	cfgReq.SocketPath = bigSock
	cfgReq.MaxRequestBytes = 64
	clientReq, err := NewUDSNERClient(cfgReq)
	if err != nil {
		t.Fatalf("NewUDSNERClient req: %v", err)
	}
	if _, err := clientReq.DetectBatch(context.Background(), []string{strings.Repeat("a", 200)}); !errors.Is(err, ErrNERRequestTooLarge) {
		t.Fatalf("expected ErrNERRequestTooLarge, got %v", err)
	}
}

func TestPipelineSendsOnlyPostTier1ProseToSidecar(t *testing.T) {
	var calls atomic.Int32
	var receivedText string

	sock := startMockUDSSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req NERBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		receivedText = req.Segments[0].Text
		idx := strings.Index(receivedText, "Jane Doe")
		var spans []NERSpanWire
		if idx >= 0 {
			spans = append(spans, NERSpanWire{
				Start:      idx,
				End:        idx + len("Jane Doe"),
				EntityType: "PERSON",
				Score:      0.95,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(NERBatchResponse{
			Engine:      config.DefaultNERAllowedEngine,
			ModelSHA256:   config.DefaultNERExpectedModelSHA256,
			MinConfidence: func() *float64 { v := config.DefaultNERMinConfidence; return &v }(),
			Results:       []NERSegmentResult{{ID: 0, Spans: spans}},
		})
	})

	nerCfg := config.DefaultNERConfig()
	nerCfg.SocketPath = sock
	client, err := NewUDSNERClient(nerCfg)
	if err != nil {
		t.Fatalf("NewUDSNERClient: %v", err)
	}

	p := NewPipeline(250*time.Millisecond, nil, client)
	store, err := vault.NewEphemeral(config.FormatSectionSeq, 100)
	if err != nil {
		t.Fatalf("NewEphemeral: %v", err)
	}
	defer store.Close()

	// Case A: Tier 1 SSN and email MUST be redacted before sidecar ever sees text.
	res, err := p.Redact(context.Background(), "t1", "Patient: Jane Doe, SSN 123-45-6789, email jane@example.com", store)
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	if strings.Contains(receivedText, "123-45-6789") || strings.Contains(receivedText, "jane@example.com") {
		t.Fatalf("Tier 1 PII leaked across UDS boundary to sidecar: %q", receivedText)
	}
	if !strings.Contains(receivedText, "[[PII:SSN_REDACTED]]") || !strings.Contains(receivedText, "§P1") {
		t.Fatalf("expected post-Tier-1 placeholders in sidecar input, got: %q", receivedText)
	}
	if strings.Contains(res.Text, "Jane Doe") {
		t.Fatalf("expected Tier 2 NER to redact Jane Doe, got: %q", res.Text)
	}
	if res.TierNER != 1 {
		t.Fatalf("expected TierNER=1, got %d", res.TierNER)
	}

	// Case B: BLOCK credential MUST abort before sidecar is called.
	prevCalls := calls.Load()
	_, err = p.Redact(context.Background(), "t1", "Patient Jane Doe key sk-proj-abcdefghijklmnopqrstuvwxyz123456", store)
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected ErrBlocked, got %v", err)
	}
	if calls.Load() != prevCalls {
		t.Fatalf("sidecar must NEVER be called when Tier 1 BLOCK triggers")
	}
}
