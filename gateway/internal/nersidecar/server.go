package nersidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/ner"
	"compliance-gateway/gateway/internal/redact"
)

// ServerConfig configures the isolated Unix-domain-socket NER sidecar HTTP server.
type ServerConfig struct {
	SocketPath       string
	MaxRequestBytes  int64
	MaxResponseBytes int64
	Logger           *slog.Logger
}

// Server serves Tier 2 NER batch inference strictly over a local Unix Domain Socket
// with 0600 permissions, zero payload logging, zero disk retention, and panic recovery.
// ModelDigestReporter is optionally implemented by Engine implementations that
// report the verified SHA-256 hex digest of their loaded model weights.
type ModelDigestReporter interface {
	ModelSHA256() string
}

// MinConfidenceReporter is optionally implemented by Engine implementations that
// report the effective confidence threshold enforced during span decoding.
type MinConfidenceReporter interface {
	MinConfidence() float64
}

type Server struct {
	cfg     ServerConfig
	engine  Engine
	logger  *slog.Logger
	httpSrv *http.Server
	ln      net.Listener
}

// NewServer constructs a sidecar Server. Call Listen + Serve to bind the UDS.
func NewServer(cfg ServerConfig, engine Engine) (*Server, error) {
	if cfg.SocketPath == "" {
		return nil, errors.New("socket_path must not be empty")
	}
	if engine == nil {
		return nil, errors.New("engine must not be nil")
	}
	if cfg.MaxRequestBytes <= 0 {
		cfg.MaxRequestBytes = config.DefaultNERMaxRequestBytes
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = config.DefaultNERMaxResponseBytes
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}

	s := &Server{
		cfg:    cfg,
		engine: engine,
		logger: logger,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("POST /v1/ner/batch", s.handleBatch)

	s.httpSrv = &http.Server{
		Handler:           s.recoverMiddleware(mux),
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	return s, nil
}

// Listen binds the Unix Domain Socket and immediately restricts it to mode 0600
// so only the owning non-root UID (gateway container, UID 65532) can connect.
func (s *Server) Listen() (net.Listener, error) {
	if err := os.Remove(s.cfg.SocketPath); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	ln, err := net.Listen("unix", s.cfg.SocketPath)
	if err != nil {
		return nil, err
	}
	// Restrict socket permissions strictly to owner read/write (0600).
	if err := os.Chmod(s.cfg.SocketPath, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	s.ln = ln
	return ln, nil
}

// Serve accepts connections on the already-bound Unix socket listener.
func (s *Server) Serve(ln net.Listener) error {
	return s.httpSrv.Serve(ln)
}

// Shutdown gracefully closes the server and removes the socket file.
func (s *Server) Shutdown(ctx context.Context) error {
	err := s.httpSrv.Shutdown(ctx)
	_ = os.Remove(s.cfg.SocketPath)
	return err
}

// recoverMiddleware catches any panic without logging payload text or stack dumps.
func (s *Server) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				// Metadata-only log: NEVER log panic value or stack trace which could contain prose.
				s.logger.Error("ner_sidecar_panic_recovered",
					slog.Int("status", http.StatusInternalServerError),
				)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"internal_error"}`))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	resp := map[string]any{"status": "ok", "engine": s.engine.Name()}
	if rep, ok := s.engine.(ModelDigestReporter); ok && rep.ModelSHA256() != "" {
		resp["model_sha256"] = rep.ModelSHA256()
	}
	if rep, ok := s.engine.(MinConfidenceReporter); ok {
		resp["min_confidence"] = rep.MinConfidence()
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleBatch(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	raw, err := io.ReadAll(io.LimitReader(r.Body, s.cfg.MaxRequestBytes+1))
	defer clear(raw) // Zeroize request buffer in RAM on exit (zero retention).
	if err != nil {
		s.writeJSONError(w, http.StatusBadRequest, "read_error", 0, 0, start)
		return
	}
	if int64(len(raw)) > s.cfg.MaxRequestBytes {
		s.writeJSONError(w, http.StatusRequestEntityTooLarge, "request_too_large", 0, 0, start)
		return
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var req redact.NERBatchRequest
	if err := dec.Decode(&req); err != nil {
		s.writeJSONError(w, http.StatusBadRequest, "invalid_json", 0, 0, start)
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		s.writeJSONError(w, http.StatusBadRequest, "trailing_data", 0, 0, start)
		return
	}

	results := make([]redact.NERSegmentResult, len(req.Segments))
	totalSpans := 0
	for i, seg := range req.Segments {
		spans, detErr := s.engine.Detect(r.Context(), seg.Text)
		if detErr != nil {
			// CSA B1: oversized / unprocessable segments are rejected explicitly
			// (413 / 422) instead of being silently truncated. Any non-200 is a hard
			// NER failure for the gateway (fail closed under ner_required: true).
			switch {
			case errors.Is(detErr, ner.ErrNERSegmentTooLarge):
				s.writeJSONError(w, http.StatusRequestEntityTooLarge, "segment_too_large", len(req.Segments), totalSpans, start)
			case errors.Is(detErr, ner.ErrNERTokenWindowExceeded):
				s.writeJSONError(w, http.StatusUnprocessableEntity, "token_window_exceeded", len(req.Segments), totalSpans, start)
			default:
				s.writeJSONError(w, http.StatusInternalServerError, "inference_error", len(req.Segments), totalSpans, start)
			}
			return
		}
		if spans == nil {
			spans = []redact.NERSpanWire{}
		}
		totalSpans += len(spans)
		results[i] = redact.NERSegmentResult{
			ID:    seg.ID,
			Spans: spans,
		}
	}

	modelDigest := ""
	if rep, ok := s.engine.(ModelDigestReporter); ok {
		modelDigest = rep.ModelSHA256()
	}
	var minConfPtr *float64
	if rep, ok := s.engine.(MinConfidenceReporter); ok {
		v := rep.MinConfidence()
		minConfPtr = &v
	}
	respPayload, err := json.Marshal(redact.NERBatchResponse{
		Engine:        s.engine.Name(),
		ModelSHA256:   modelDigest,
		MinConfidence: minConfPtr,
		Results:       results,
	})
	if err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, "marshal_error", len(req.Segments), totalSpans, start)
		return
	}
	if int64(len(respPayload)) > s.cfg.MaxResponseBytes {
		s.writeJSONError(w, http.StatusInternalServerError, "response_too_large", len(req.Segments), totalSpans, start)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respPayload)

	// Metadata-only structured log: zero input/output text or matched substrings.
	s.logger.Info("ner_batch_completed",
		slog.Int("status", http.StatusOK),
		slog.Int("segments", len(req.Segments)),
		slog.Int("spans", totalSpans),
		slog.Float64("latency_ms", float64(time.Since(start).Microseconds())/1000.0),
	)
}

func (s *Server) writeJSONError(w http.ResponseWriter, status int, code string, segments, spans int, start time.Time) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":"` + code + `"}`))
	s.logger.Warn("ner_batch_rejected",
		slog.Int("status", status),
		slog.String("code", code),
		slog.Int("segments", segments),
		slog.Int("spans", spans),
		slog.Float64("latency_ms", float64(time.Since(start).Microseconds())/1000.0),
	)
}
