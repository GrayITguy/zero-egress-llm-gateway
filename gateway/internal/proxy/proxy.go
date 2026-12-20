package proxy

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/redact"
	"compliance-gateway/gateway/internal/vault"
)

const (
	HeaderSessionID     = "X-Gateway-Session-Id"
	HeaderTenantID      = "X-Gateway-Tenant-Id"
	HeaderRedactedCount = "X-Gateway-Redacted-Count"
	HeaderLatencyMs     = "X-Gateway-Latency-Ms"
)

var passthroughRequestHeaders = []string{
	"Authorization",
	"x-api-key",
	"anthropic-version",
	"anthropic-beta",
	"OpenAI-Organization",
	"OpenAI-Project",
	"Content-Type",
	"Accept",
}

type Gateway struct {
	cfg      *config.Config
	pipeline *redact.Pipeline
	sessions *vault.SessionManager
	metrics  *metrics.Registry
	logger   *slog.Logger
	client   *http.Client
}

func New(
	cfg *config.Config,
	pipeline *redact.Pipeline,
	sessions *vault.SessionManager,
	reg *metrics.Registry,
	logger *slog.Logger,
) *Gateway {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	return &Gateway{
		cfg:      cfg,
		pipeline: pipeline,
		sessions: sessions,
		metrics:  reg,
		logger:   logger,
		client: &http.Client{
			Timeout: cfg.UpstreamTimeout,
		},
	}
}

func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", g.handleHealthz)
	mux.HandleFunc("GET /metrics", g.metrics.Handler())
	mux.HandleFunc("POST /v1/chat/completions", g.handleProxy(ProviderOpenAIChat, g.cfg.OpenAIUpstreamURL, "/v1/chat/completions"))
	mux.HandleFunc("POST /v1/responses", g.handleProxy(ProviderOpenAIResponses, g.cfg.OpenAIUpstreamURL, "/v1/responses"))
	mux.HandleFunc("POST /v1/messages", g.handleProxy(ProviderAnthropic, g.cfg.AnthropicUpstreamURL, "/v1/messages"))
	return mux
}

func (g *Gateway) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{\"status\":\"ok\"}\n"))
}

func (g *Gateway) handleProxy(provider Provider, upstreamBase, path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		reqID := newRequestID()
		tenantID := strings.TrimSpace(r.Header.Get(HeaderTenantID))
		if tenantID == "" {
			tenantID = "default"
		}
		sessionID := strings.TrimSpace(r.Header.Get(HeaderSessionID))

		limitedBody := io.LimitReader(r.Body, g.cfg.MaxBodyBytes+1)
		rawBody, err := io.ReadAll(limitedBody)
		if err != nil {
			g.writeError(w, provider, reqID, path, http.StatusBadRequest, "invalid_request", "failed to read request body", start, 0, false, "")
			return
		}
		if int64(len(rawBody)) > g.cfg.MaxBodyBytes {
			g.writeError(w, provider, reqID, path, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds max_body_bytes", start, 0, false, "")
			return
		}

		var store vault.Store
		if sessionID != "" && g.sessions != nil {
			store, err = g.sessions.GetOrCreate(tenantID, sessionID)
		} else {
			store, err = vault.NewEphemeral(g.cfg.PlaceholderFormat, g.cfg.MaxEntriesPerSession)
		}
		if err != nil {
			g.metrics.IncFailClosed("vault_init_error")
			g.writeError(w, provider, reqID, path, http.StatusServiceUnavailable, "gateway_redaction_unavailable", "redaction failed closed", start, 0, false, "vault_init_error")
			return
		}
		defer store.Close()

		redactedBody, stats, err := redactJSONRequest(r.Context(), provider, tenantID, rawBody, g.pipeline, store)
		if err != nil {
			if errors.Is(err, redact.ErrFailClosed) {
				g.metrics.IncFailClosed("redaction_error")
				g.writeError(w, provider, reqID, path, http.StatusServiceUnavailable, "gateway_redaction_unavailable", "redaction failed closed", start, 0, false, "redaction_error")
				return
			}
			g.writeError(w, provider, reqID, path, http.StatusBadRequest, "invalid_request", "malformed JSON request", start, 0, false, "")
			return
		}

		for k, count := range stats.Counts {
			g.metrics.IncRedaction(k.EntityType, string(k.Mode), count)
		}

		upstreamURL := strings.TrimRight(upstreamBase, "/") + path
		upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upstreamURL, bytes.NewReader(redactedBody))
		if err != nil {
			g.writeError(w, provider, reqID, path, http.StatusBadGateway, "upstream_request_error", "failed to construct upstream request", start, stats.Total, false, "")
			return
		}
		for _, h := range passthroughRequestHeaders {
			if vals := r.Header.Values(h); len(vals) > 0 {
				for _, v := range vals {
					upReq.Header.Add(h, v)
				}
			}
		}
		if upReq.Header.Get("Content-Type") == "" {
			upReq.Header.Set("Content-Type", "application/json")
		}

		upResp, err := g.client.Do(upReq)
		if err != nil {
			g.writeError(w, provider, reqID, path, http.StatusBadGateway, "upstream_unavailable", "upstream request failed", start, stats.Total, false, "")
			return
		}
		defer upResp.Body.Close()

		contentType := upResp.Header.Get("Content-Type")
		isSSE := strings.Contains(strings.ToLower(contentType), "text/event-stream")

		copyResponseHeaders(w.Header(), upResp.Header)
		w.Header().Set(HeaderRedactedCount, strconv.Itoa(stats.Total))
		w.Header().Set(HeaderLatencyMs, strconv.FormatInt(time.Since(start).Milliseconds(), 10))

		if isSSE {
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("X-Accel-Buffering", "no")
			w.WriteHeader(upResp.StatusCode)

			g.metrics.IncActiveSSE()
			streamErr := streamSSE(r.Context(), provider, upResp.Body, w, store)
			g.metrics.DecActiveSSE()

			latency := time.Since(start)
			g.metrics.IncRequest(string(provider), upResp.StatusCode)
			g.metrics.ObserveLatency(latency)
			g.logger.Info("proxy_request",
				slog.String("request_id", reqID),
				slog.String("provider", string(provider)),
				slog.String("path", path),
				slog.Int("status", upResp.StatusCode),
				slog.Int64("latency_ms", latency.Milliseconds()),
				slog.Int("redacted_count", stats.Total),
				slog.Bool("stream", true),
				slog.Bool("stream_error", streamErr != nil),
			)
			return
		}

		respBody, err := io.ReadAll(io.LimitReader(upResp.Body, g.cfg.MaxBodyBytes))
		if err != nil {
			g.writeError(w, provider, reqID, path, http.StatusBadGateway, "upstream_read_error", "failed to read upstream response", start, stats.Total, false, "")
			return
		}

		finalBody := respBody
		if upResp.StatusCode >= 200 && upResp.StatusCode < 300 && strings.Contains(strings.ToLower(contentType), "application/json") {
			if restored, rErr := restoreJSONResponse(provider, respBody, store); rErr == nil {
				finalBody = restored
			}
		}

		w.Header().Del("Content-Length")
		w.Header().Set(HeaderLatencyMs, strconv.FormatInt(time.Since(start).Milliseconds(), 10))
		w.WriteHeader(upResp.StatusCode)
		_, _ = w.Write(finalBody)

		latency := time.Since(start)
		g.metrics.IncRequest(string(provider), upResp.StatusCode)
		g.metrics.ObserveLatency(latency)
		g.logger.Info("proxy_request",
			slog.String("request_id", reqID),
			slog.String("provider", string(provider)),
			slog.String("path", path),
			slog.Int("status", upResp.StatusCode),
			slog.Int64("latency_ms", latency.Milliseconds()),
			slog.Int("redacted_count", stats.Total),
			slog.Bool("stream", false),
		)
	}
}

func (g *Gateway) writeError(
	w http.ResponseWriter,
	provider Provider,
	reqID, path string,
	status int,
	errType, message string,
	start time.Time,
	redactedCount int,
	stream bool,
	failClosedReason string,
) {
	latency := time.Since(start)
	g.metrics.IncRequest(string(provider), status)
	g.metrics.ObserveLatency(latency)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(HeaderRedactedCount, strconv.Itoa(redactedCount))
	w.Header().Set(HeaderLatencyMs, strconv.FormatInt(latency.Milliseconds(), 10))
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "{\"error\":{\"type\":%q,\"message\":%q}}\n", errType, message)

	g.logger.Warn("proxy_request_error",
		slog.String("request_id", reqID),
		slog.String("provider", string(provider)),
		slog.String("path", path),
		slog.Int("status", status),
		slog.Int64("latency_ms", latency.Milliseconds()),
		slog.Int("redacted_count", redactedCount),
		slog.Bool("stream", stream),
		slog.String("fail_closed_reason", failClosedReason),
	)
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		lk := strings.ToLower(k)
		if lk == "content-length" || lk == "transfer-encoding" || lk == "connection" {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func newRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
