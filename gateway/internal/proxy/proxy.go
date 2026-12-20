package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/redact"
	"compliance-gateway/gateway/internal/vault"
)

const (
	HeaderSessionID     = "X-Gateway-Session-Id"
	HeaderTenantID      = "X-Gateway-Tenant-Id"
	HeaderGatewayAPIKey = "X-Gateway-Api-Key"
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

// allowedResponseHeaders is the strict allowlist of upstream response headers copied back to clients.
var allowedResponseHeaders = map[string]bool{
	"content-type":      true,
	"cache-control":     true,
	"x-request-id":      true,
	"openai-request-id": true,
	"request-id":        true,
	"retry-after":       true,
}

var allowedResponseHeaderPrefixes = []string{
	"anthropic-ratelimit-",
	"x-ratelimit-",
}

// blockedCIDRs are private, loopback, link-local/metadata, CGNAT, ULA, and unspecified IP ranges.
var blockedCIDRs = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// IsBlockedIP reports whether ip falls in a private, loopback, link-local/metadata, CGNAT, ULA, or unspecified range.
func IsBlockedIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() {
		return true
	}
	for _, pfx := range blockedCIDRs {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

type Gateway struct {
	cfg      *config.Config
	pipeline *redact.Pipeline
	sessions *vault.SessionManager
	metrics  *metrics.Registry
	logger   *slog.Logger
	audit    *audit.Logger
	client   *http.Client
}

func New(
	cfg *config.Config,
	pipeline *redact.Pipeline,
	sessions *vault.SessionManager,
	reg *metrics.Registry,
	logger *slog.Logger,
) *Gateway {
	return NewWithAudit(cfg, pipeline, sessions, reg, logger, nil)
}

func NewWithAudit(
	cfg *config.Config,
	pipeline *redact.Pipeline,
	sessions *vault.SessionManager,
	reg *metrics.Registry,
	logger *slog.Logger,
	auditLogger *audit.Logger,
) *Gateway {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if reg == nil {
		reg = metrics.New()
	}

	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		Proxy:                 nil, // Never silently follow ambient proxy env vars for SSRF safety
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
			}
			if !cfg.AllowInsecureUpstreams {
				if !cfg.IsAllowedUpstreamHost(host) {
					return nil, fmt.Errorf("ssrf blocked: upstream host %q not in allowlist", host)
				}
				ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
				if err != nil {
					return nil, fmt.Errorf("resolve upstream host %q: %w", host, err)
				}
				if len(ips) == 0 {
					return nil, fmt.Errorf("resolve upstream host %q: no addresses", host)
				}
				for _, ipAddr := range ips {
					if IsBlockedIP(ipAddr.IP) {
						return nil, fmt.Errorf("ssrf blocked: upstream host %q resolved to forbidden IP", host)
					}
				}
				// Dial the first verified IP directly to prevent DNS rebinding (TOCTOU).
				return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}

	client := &http.Client{
		Timeout:   cfg.UpstreamTimeout,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("upstream redirects are disabled")
		},
	}

	return &Gateway{
		cfg:      cfg,
		pipeline: pipeline,
		sessions: sessions,
		metrics:  reg,
		logger:   logger,
		audit:    auditLogger,
		client:   client,
	}
}

// SetAuditLogger attaches or replaces the tamper-evident audit logger.
func (g *Gateway) SetAuditLogger(al *audit.Logger) {
	g.audit = al
}

// Handler returns the public proxy HTTP handler (NO /metrics exposed here) wrapped with
// global panic recovery that fails closed with HTTP 503.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", g.handleHealthz)
	mux.HandleFunc("POST /v1/chat/completions", g.handleProxy(ProviderOpenAIChat, g.cfg.OpenAIUpstreamURL, "/v1/chat/completions"))
	mux.HandleFunc("POST /v1/responses", g.handleProxy(ProviderOpenAIResponses, g.cfg.OpenAIUpstreamURL, "/v1/responses"))
	mux.HandleFunc("POST /v1/messages", g.handleProxy(ProviderAnthropic, g.cfg.AnthropicUpstreamURL, "/v1/messages"))
	return g.recoverMiddleware(mux)
}

// AdminHandler returns the dedicated admin listener handler serving /metrics and /healthz,
// optionally protected by a Bearer token when AdminBearerToken is configured.
func (g *Gateway) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", g.handleHealthz)
	mux.HandleFunc("GET /metrics", g.requireAdminAuth(g.metrics.Handler()))
	return mux
}

func (g *Gateway) requireAdminAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if g.cfg.AdminBearerToken != "" {
			got := strings.TrimSpace(r.Header.Get("Authorization"))
			want := "Bearer " + g.cfg.AdminBearerToken
			if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte("{\"error\":{\"type\":\"unauthorized\",\"message\":\"admin authentication required\"}}\n"))
				return
			}
		}
		next(w, r)
	}
}

type statusTrackingWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (sw *statusTrackingWriter) WriteHeader(code int) {
	sw.wroteHeader = true
	sw.ResponseWriter.WriteHeader(code)
}

func (sw *statusTrackingWriter) Write(b []byte) (int, error) {
	sw.wroteHeader = true
	return sw.ResponseWriter.Write(b)
}

func (sw *statusTrackingWriter) Flush() {
	if f, ok := sw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (g *Gateway) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusTrackingWriter{ResponseWriter: w}
		defer func() {
			if rec := recover(); rec != nil {
				reqID := newRequestID()
				g.metrics.IncFailClosed("panic_recovered")
				g.logger.Error("gateway_panic_recovered",
					slog.String("request_id", reqID),
					slog.String("path", r.URL.Path),
				)
				_ = g.emitAudit(audit.Entry{
					TenantID:          "default",
					ActorIDHash:       actorHash(r),
					RequestID:         reqID,
					UpstreamProvider:  "custom",
					UpstreamModel:     "unknown",
					PolicyID:          g.policyID(),
					PolicyVersionHash: g.policyVersionHash(),
					ActionTaken:       audit.ActionFailedClosed,
					HTTPStatus:        http.StatusServiceUnavailable,
				})
				if !sw.wroteHeader {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = fmt.Fprintf(w, "{\"error\":{\"type\":\"gateway_redaction_unavailable\",\"message\":\"redaction failed closed\",\"request_id\":%q}}\n", reqID)
				}
			}
		}()
		next.ServeHTTP(sw, r)
	})
}

func (g *Gateway) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{\"status\":\"ok\"}\n"))
}

// resolveTenant derives the tenant ID strictly from authenticated credentials.
// Unauthenticated X-Gateway-Tenant-Id headers are NEVER trusted.
func (g *Gateway) resolveTenant(r *http.Request) (string, int, string) {
	claimedTenant := strings.TrimSpace(r.Header.Get(HeaderTenantID))

	if len(g.cfg.TenantAPIKeys) > 0 {
		apiKey := strings.TrimSpace(r.Header.Get(HeaderGatewayAPIKey))
		if apiKey == "" {
			return "", http.StatusUnauthorized, "missing gateway API key"
		}
		var authedTenant string
		for k, tenant := range g.cfg.TenantAPIKeys {
			if subtle.ConstantTimeCompare([]byte(apiKey), []byte(k)) == 1 {
				authedTenant = tenant
				break
			}
		}
		if authedTenant == "" {
			return "", http.StatusUnauthorized, "invalid gateway API key"
		}
		if claimedTenant != "" && claimedTenant != authedTenant {
			return "", http.StatusForbidden, "tenant header does not match authenticated principal"
		}
		return authedTenant, 0, ""
	}

	// No tenant auth configured: reject any caller-supplied X-Gateway-Tenant-Id to prevent spoofing.
	if claimedTenant != "" {
		return "", http.StatusForbidden, "unauthenticated X-Gateway-Tenant-Id header is not permitted"
	}
	return "default", 0, ""
}

func (g *Gateway) handleProxy(provider Provider, upstreamBase, path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		reqID := newRequestID()
		aHash := actorHash(r)

		tenantID, authErrCode, authErrMsg := g.resolveTenant(r)
		if authErrCode != 0 {
			g.writeError(w, provider, reqID, path, authErrCode, "unauthorized_tenant", authErrMsg, start, 0, false, "")
			return
		}

		// Runtime upstream URL scheme + host allowlist check.
		if err := g.cfg.ValidateUpstreamURL("upstream_url", upstreamBase); err != nil {
			g.metrics.IncFailClosed("upstream_policy_rejected")
			_ = g.emitAudit(audit.Entry{
				TenantID:          tenantID,
				ActorIDHash:       aHash,
				RequestID:         reqID,
				UpstreamProvider:  provider.AuditProvider(),
				UpstreamModel:     "unknown",
				PolicyID:          g.policyID(),
				PolicyVersionHash: g.policyVersionHash(),
				ActionTaken:       audit.ActionFailedClosed,
				LatencyMs:         audit.LatencyMs{Total: msSince(start)},
				HTTPStatus:        http.StatusServiceUnavailable,
			})
			g.writeError(w, provider, reqID, path, http.StatusServiceUnavailable, "upstream_not_allowed", "configured upstream violates egress policy", start, 0, false, "upstream_policy_rejected")
			return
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
			_ = g.emitAudit(audit.Entry{
				TenantID:          tenantID,
				ActorIDHash:       aHash,
				RequestID:         reqID,
				UpstreamProvider:  provider.AuditProvider(),
				UpstreamModel:     "unknown",
				PolicyID:          g.policyID(),
				PolicyVersionHash: g.policyVersionHash(),
				ActionTaken:       audit.ActionFailedClosed,
				LatencyMs:         audit.LatencyMs{Total: msSince(start)},
				HTTPStatus:        http.StatusServiceUnavailable,
			})
			g.writeError(w, provider, reqID, path, http.StatusServiceUnavailable, "gateway_redaction_unavailable", "redaction failed closed", start, 0, false, "vault_init_error")
			return
		}
		defer store.Close()

		redactStart := time.Now()
		redactedBody, stats, err := redactJSONRequest(r.Context(), provider, tenantID, rawBody, g.pipeline, store)
		redactMs := msSince(redactStart)
		if err != nil {
			var blockedErr *redact.BlockedError
			if errors.As(err, &blockedErr) {
				g.metrics.IncRedaction(blockedErr.EntityType, string(redact.ModeBlock), 1)
				_ = g.emitAudit(audit.Entry{
					TenantID:          tenantID,
					ActorIDHash:       aHash,
					RequestID:         reqID,
					UpstreamProvider:  provider.AuditProvider(),
					UpstreamModel:     stats.Model,
					PolicyID:          g.policyID(),
					PolicyVersionHash: g.policyVersionHash(),
					ActionTaken:       audit.ActionBlocked,
					RedactionSummary: audit.RedactionSummary{
						TotalEntitiesDetected: 1,
						ByType:                map[string]int{blockedErr.EntityType: 1},
						ByTier:                audit.ByTier{Deterministic: 1},
					},
					PayloadDigests: audit.PayloadDigests{SanitizedPromptSHA256: audit.SHA256Prefixed(nil)},
					LatencyMs:      audit.LatencyMs{Redact: redactMs, Total: msSince(start)},
					HTTPStatus:     http.StatusUnprocessableEntity,
				})
				g.writeBlockedError(w, provider, reqID, path, blockedErr.EntityType, start)
				return
			}
			if errors.Is(err, ErrInvalidRequest) {
				g.writeError(w, provider, reqID, path, http.StatusBadRequest, "invalid_request", "malformed JSON request", start, 0, false, "")
				return
			}
			g.metrics.IncFailClosed("redaction_error")
			_ = g.emitAudit(audit.Entry{
				TenantID:          tenantID,
				ActorIDHash:       aHash,
				RequestID:         reqID,
				UpstreamProvider:  provider.AuditProvider(),
				UpstreamModel:     stats.Model,
				PolicyID:          g.policyID(),
				PolicyVersionHash: g.policyVersionHash(),
				ActionTaken:       audit.ActionFailedClosed,
				LatencyMs:         audit.LatencyMs{Redact: redactMs, Total: msSince(start)},
				HTTPStatus:        http.StatusServiceUnavailable,
			})
			g.writeError(w, provider, reqID, path, http.StatusServiceUnavailable, "gateway_redaction_unavailable", "redaction failed closed", start, 0, false, "redaction_error")
			return
		}

		for k, count := range stats.Counts {
			g.metrics.IncRedaction(k.EntityType, string(k.Mode), count)
		}

		targetURL := strings.TrimRight(upstreamBase, "/") + path
		if parsed, err := url.Parse(targetURL); err != nil || parsed.Host == "" {
			g.metrics.IncFailClosed("upstream_url_invalid")
			g.writeError(w, provider, reqID, path, http.StatusServiceUnavailable, "upstream_invalid", "invalid upstream URL", start, stats.TotalRedacted, stats.Stream, "upstream_url_invalid")
			return
		}

		upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, targetURL, bytes.NewReader(redactedBody))
		if err != nil {
			g.writeError(w, provider, reqID, path, http.StatusBadGateway, "upstream_request_error", "failed to construct upstream request", start, stats.TotalRedacted, stats.Stream, "")
			return
		}
		for _, hdr := range passthroughRequestHeaders {
			if vals := r.Header.Values(hdr); len(vals) > 0 {
				for _, v := range vals {
					upReq.Header.Add(hdr, v)
				}
			}
		}
		if upReq.Header.Get("Content-Type") == "" {
			upReq.Header.Set("Content-Type", "application/json")
		}
		// Never ask upstream for compressed bodies so streaming/JSON rehydration stays lossless.
		upReq.Header.Set("Accept-Encoding", "identity")

		upStart := time.Now()
		upResp, err := g.client.Do(upReq)
		upMs := msSince(upStart)
		if err != nil {
			_ = g.emitAudit(audit.Entry{
				TenantID:          tenantID,
				ActorIDHash:       aHash,
				RequestID:         reqID,
				UpstreamProvider:  provider.AuditProvider(),
				UpstreamModel:     stats.Model,
				PolicyID:          g.policyID(),
				PolicyVersionHash: g.policyVersionHash(),
				ActionTaken:       audit.ActionFailedClosed,
				RedactionSummary:  buildRedactionSummary(stats, 0),
				PayloadDigests:    audit.PayloadDigests{SanitizedPromptSHA256: audit.SHA256Prefixed(redactedBody)},
				LatencyMs:         audit.LatencyMs{Redact: redactMs, Upstream: upMs, Total: msSince(start)},
				HTTPStatus:        http.StatusServiceUnavailable,
			})
			g.writeError(w, provider, reqID, path, http.StatusBadGateway, "upstream_error", "upstream request failed", start, stats.TotalRedacted, stats.Stream, "")
			return
		}
		defer upResp.Body.Close()

		copyAllowedResponseHeaders(w.Header(), upResp.Header)
		w.Header().Set(HeaderRedactedCount, strconv.Itoa(stats.TotalRedacted))
		w.Header().Set(HeaderLatencyMs, strconv.FormatInt(time.Since(start).Milliseconds(), 10))

		isSSE := strings.Contains(strings.ToLower(upResp.Header.Get("Content-Type")), "text/event-stream")
		rehydrateStart := time.Now()
		rehydratedCount := 0
		var streamErr error

		if isSSE {
			g.metrics.IncActiveSSE()
			defer g.metrics.DecActiveSSE()
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(upResp.StatusCode)
			rehydratedCount, streamErr = streamSSE(r.Context(), provider, upResp.Body, w, store, g.cfg.MaxSSELineBytes)
			if streamErr != nil {
				g.metrics.IncFailClosed("sse_stream_error")
			}
		} else {
			respBody, readErr := io.ReadAll(io.LimitReader(upResp.Body, g.cfg.MaxBodyBytes+1))
			if readErr != nil {
				g.writeError(w, provider, reqID, path, http.StatusBadGateway, "upstream_read_error", "failed to read upstream response", start, stats.TotalRedacted, false, "")
				return
			}
			var outBody []byte
			if strings.Contains(strings.ToLower(upResp.Header.Get("Content-Type")), "application/json") || len(respBody) > 0 && respBody[0] == '{' {
				restored, n, _ := rehydrateJSONResponse(respBody, store)
				outBody = restored
				rehydratedCount = n
			} else {
				outBody = respBody
			}
			w.Header().Del("Content-Length")
			w.WriteHeader(upResp.StatusCode)
			_, _ = w.Write(outBody)
		}
		rehydrateMs := msSince(rehydrateStart)

		actionTaken := audit.ActionAllowed
		if streamErr != nil {
			actionTaken = audit.ActionFailedClosed
		} else if stats.TotalRedacted > 0 {
			actionTaken = audit.ActionRedactedAndForwarded
		} else if stats.AuditOnlyCount > 0 {
			actionTaken = audit.ActionShadowLogged
		}

		statusForAudit := upResp.StatusCode
		if actionTaken == audit.ActionFailedClosed {
			statusForAudit = http.StatusServiceUnavailable
		}

		if err := g.emitAudit(audit.Entry{
			TenantID:          tenantID,
			ActorIDHash:       aHash,
			RequestID:         reqID,
			UpstreamProvider:  provider.AuditProvider(),
			UpstreamModel:     stats.Model,
			PolicyID:          g.policyID(),
			PolicyVersionHash: g.policyVersionHash(),
			ActionTaken:       actionTaken,
			RedactionSummary:  buildRedactionSummary(stats, rehydratedCount),
			PayloadDigests:    audit.PayloadDigests{SanitizedPromptSHA256: audit.SHA256Prefixed(redactedBody)},
			LatencyMs: audit.LatencyMs{
				Redact:    redactMs,
				Upstream:  upMs,
				Rehydrate: rehydrateMs,
				Total:     msSince(start),
			},
			HTTPStatus: statusForAudit,
		}); err != nil {
			g.logger.Error("audit_emit_failed", slog.String("request_id", reqID))
		}

		g.metrics.IncRequest(string(provider), upResp.StatusCode)
		g.metrics.ObserveLatency(time.Since(start))
		g.logger.Info("proxy_request_completed",
			slog.String("request_id", reqID),
			slog.String("provider", string(provider)),
			slog.String("path", path),
			slog.Int("status", upResp.StatusCode),
			slog.Int("redacted_count", stats.TotalRedacted),
			slog.Bool("stream", isSSE),
			slog.Int64("latency_ms", time.Since(start).Milliseconds()),
		)
	}
}

func copyAllowedResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		lk := strings.ToLower(k)
		allowed := allowedResponseHeaders[lk]
		if !allowed {
			for _, pfx := range allowedResponseHeaderPrefixes {
				if strings.HasPrefix(lk, pfx) {
					allowed = true
					break
				}
			}
		}
		if !allowed {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func buildRedactionSummary(stats redactStats, rehydrated int) audit.RedactionSummary {
	total := stats.TotalRedacted + stats.AuditOnlyCount
	return audit.RedactionSummary{
		TotalEntitiesDetected: total,
		ByType:                stats.ByType,
		ByTier: audit.ByTier{
			Deterministic: stats.TierDeterministic,
			NER:           stats.TierNER,
			ExactLiteral:  stats.TierExactLiteral,
		},
		IrreversibleCount:         stats.IrreversibleCount,
		ReversibleCount:           stats.ReversibleCount,
		RehydratedInResponseCount: rehydrated,
	}
}

func (g *Gateway) writeBlockedError(w http.ResponseWriter, provider Provider, reqID, path, entityType string, start time.Time) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(HeaderLatencyMs, strconv.FormatInt(time.Since(start).Milliseconds(), 10))
	w.WriteHeader(http.StatusUnprocessableEntity)
	body, _ := json.Marshal(map[string]any{
		"error": map[string]any{
			"type":        "policy_blocked",
			"entity_type": entityType,
			"message":     "request blocked by redaction policy",
			"request_id":  reqID,
		},
	})
	_, _ = w.Write(append(body, '\n'))
	g.metrics.IncRequest(string(provider), http.StatusUnprocessableEntity)
	g.metrics.ObserveLatency(time.Since(start))
	g.logger.Warn("proxy_request_blocked",
		slog.String("request_id", reqID),
		slog.String("provider", string(provider)),
		slog.String("path", path),
		slog.String("entity_type", entityType),
	)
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
	failReason string,
) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(HeaderRedactedCount, strconv.Itoa(redactedCount))
	w.Header().Set(HeaderLatencyMs, strconv.FormatInt(time.Since(start).Milliseconds(), 10))
	w.WriteHeader(status)
	body, _ := json.Marshal(map[string]any{
		"error": map[string]any{
			"type":       errType,
			"message":    message,
			"request_id": reqID,
		},
	})
	_, _ = w.Write(append(body, '\n'))
	g.metrics.IncRequest(string(provider), status)
	g.metrics.ObserveLatency(time.Since(start))
	g.logger.Warn("proxy_request_rejected",
		slog.String("request_id", reqID),
		slog.String("provider", string(provider)),
		slog.String("path", path),
		slog.Int("status", status),
		slog.String("error_type", errType),
		slog.String("fail_reason", failReason),
		slog.Bool("stream", stream),
	)
}

func (g *Gateway) emitAudit(e audit.Entry) error {
	if g.audit == nil {
		return nil
	}
	returnErr := error(nil)
	if _, err := g.audit.Emit(e); err != nil {
		returnErr = err
	}
	return returnErr
}

func (g *Gateway) policyID() string {
	if g.pipeline != nil && g.pipeline.Policy() != nil {
		return g.pipeline.Policy().ProfileID
	}
	return "hipaa-strict"
}

func (g *Gateway) policyVersionHash() string {
	if g.pipeline != nil && g.pipeline.Policy() != nil {
		return g.pipeline.Policy().VersionHash
	}
	return audit.SHA256Prefixed(nil)
}

func actorHash(r *http.Request) string {
	if k := strings.TrimSpace(r.Header.Get(HeaderGatewayAPIKey)); k != "" {
		return audit.SHA256Prefixed([]byte(k))
	}
	if a := strings.TrimSpace(r.Header.Get("Authorization")); a != "" {
		return audit.SHA256Prefixed([]byte(a))
	}
	if a := strings.TrimSpace(r.Header.Get("x-api-key")); a != "" {
		return audit.SHA256Prefixed([]byte(a))
	}
	return audit.SHA256Prefixed([]byte("anonymous"))
}

func msSince(t time.Time) float64 {
	return float64(time.Since(t).Microseconds()) / 1000.0
}

func newRequestID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "req_" + hex.EncodeToString(b[:])
}
