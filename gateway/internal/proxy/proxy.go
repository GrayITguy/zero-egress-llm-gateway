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
	"sync/atomic"
	"time"

	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/policy"
	"compliance-gateway/gateway/internal/redact"
	"compliance-gateway/gateway/internal/siem"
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
	"x-goog-api-key",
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
	cfg          *config.Config
	pipeline     *redact.Pipeline
	activePolicy atomic.Pointer[policy.ActivePolicy]
	sessions     *vault.SessionManager
	vaultLimiter *vault.InFlightLimiter
	packRegistry *policy.PackRegistry
	budget       *BudgetTracker
	siem         *siem.Alerter
	keyManager   *KeyManager
	metrics      *metrics.Registry
	telemetry    *metrics.TelemetryRings
	logger       *slog.Logger
	audit        *audit.Logger
	client       *http.Client
	sysMatcher   *staticSystemMatcher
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

	// Explicit config may only tighten NER enforcement; it never downgrades a policy
	// profile whose ner_required is true (startup validation rejects that case outright).
	if pipeline != nil {
		if cfg.NER.Required != nil && (*cfg.NER.Required || !pipeline.NERRequired()) {
			pipeline.SetNERRequired(*cfg.NER.Required)
		}
		pipeline.SetNERVerification(cfg.NER.AllowedEngines, cfg.NER.ExpectedModelSHA256)
		profileID := cfg.PolicyProfile
		pipeline.SetNERDegradedHook(func(reason, engine string) {
			if reg != nil {
				reg.IncNERDegraded(reason)
			}
			if logger != nil {
				logger.Warn("ner_response_dropped",
					slog.String("reason", reason),
					slog.String("engine", engine),
					slog.String("policy_profile", profileID),
				)
			}
		})
	}
	vLimiter := vault.NewInFlightLimiter(cfg.Vault.MaxInFlightVaults, cfg.Vault.MaxInFlightBytes)
	packReg, _ := policy.NewPackRegistry(cfg.PolicyPacksDir)
	var basePol *policy.ActivePolicy
	if pipeline != nil {
		basePol = pipeline.Policy()
	}
	km, _ := NewKeyManager(cfg, basePol, packReg)

	gw := &Gateway{
		cfg:          cfg,
		pipeline:     pipeline,
		sessions:     sessions,
		vaultLimiter: vLimiter,
		packRegistry: packReg,
		keyManager:   km,
		metrics:      reg,
		telemetry:    metrics.NewTelemetryRings(),
		logger:       logger,
		audit:        auditLogger,
		budget:       NewBudgetTracker(cfg.APIKeys),
		client:       client,
		sysMatcher:   newStaticSystemMatcher(cfg.NER.StaticSystemPrefixes, cfg.NER.StaticSystemSHA256s),
	}
	if basePol != nil {
		gw.activePolicy.Store(basePol)
	}
	return gw
}

// Telemetry returns the gateway's bounded in-memory telemetry rings.
func (g *Gateway) Telemetry() *metrics.TelemetryRings {
	return g.telemetry
}

// ActivePolicy returns the gateway's current default ActivePolicy (atomically loaded).
func (g *Gateway) ActivePolicy() *policy.ActivePolicy {
	if g == nil {
		return nil
	}
	if pol := g.activePolicy.Load(); pol != nil {
		return pol
	}
	if g.pipeline != nil {
		return g.pipeline.Policy()
	}
	return nil
}

// SwapActivePolicy atomically replaces the gateway's default ActivePolicy.
func (g *Gateway) SwapActivePolicy(pol *policy.ActivePolicy) {
	if g == nil || pol == nil {
		return
	}
	g.activePolicy.Store(pol)
}

// SetPackRegistry attaches a validated policy PackRegistry to the gateway.
func (g *Gateway) SetPackRegistry(pr *policy.PackRegistry) {
	g.packRegistry = pr
}

// PackRegistry returns the gateway's active PackRegistry.
func (g *Gateway) PackRegistry() *policy.PackRegistry {
	return g.packRegistry
}

// SetKeyManager attaches a validated KeyManager to the gateway.
func (g *Gateway) SetKeyManager(km *KeyManager) {
	g.keyManager = km
	if km != nil && g.budget != nil {
		km.SetBudgetTracker(g.budget)
	}
}

// Pipeline returns the gateway's base redaction pipeline (used by Admin dry-run).
func (g *Gateway) Pipeline() *redact.Pipeline {
	if g == nil {
		return nil
	}
	return g.pipeline
}

// SetBudgetTracker replaces the gateway's per-key BudgetTracker.
func (g *Gateway) SetBudgetTracker(bt *BudgetTracker) {
	g.budget = bt
	if g.keyManager != nil {
		g.keyManager.SetBudgetTracker(bt)
	}
}

// BudgetTracker returns the gateway's active per-key BudgetTracker.
func (g *Gateway) BudgetTracker() *BudgetTracker {
	if g == nil {
		return nil
	}
	return g.budget
}

// SetSIEMAlerter attaches a metadata-only, fail-open SIEM webhook alerter.
func (g *Gateway) SetSIEMAlerter(a *siem.Alerter) {
	g.siem = a
}

// SIEMAlerter returns the gateway's configured SIEM alerter (nil when disabled).
func (g *Gateway) SIEMAlerter() *siem.Alerter {
	if g == nil {
		return nil
	}
	return g.siem
}

// KeyManager returns the gateway's active KeyManager.
func (g *Gateway) KeyManager() *KeyManager {
	return g.keyManager
}

// VaultLimiter returns the gateway's global in-flight ephemeral vault limiter.
func (g *Gateway) VaultLimiter() *vault.InFlightLimiter {
	return g.vaultLimiter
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
	mux.HandleFunc("POST /v1beta/models/{modelAction}", g.handleGemini)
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

func (sw *statusTrackingWriter) Unwrap() http.ResponseWriter { return sw.ResponseWriter }

// auditGateWriter buffers the entire client response until the audit record has been
// durably written, so that when audit_required=true no un-audited response is ever
// delivered. Streaming (SSE) responses switch to pass-through via startStreaming after
// a pre-flight audit record has been written.
type auditGateWriter struct {
	http.ResponseWriter
	status      int
	buf         bytes.Buffer
	streaming   bool
	wroteHeader bool
}

func (a *auditGateWriter) WriteHeader(code int) {
	if a.streaming {
		if !a.wroteHeader {
			a.wroteHeader = true
			a.ResponseWriter.WriteHeader(code)
		}
		return
	}
	if a.status == 0 {
		a.status = code
	}
}

func (a *auditGateWriter) Write(b []byte) (int, error) {
	if a.streaming {
		if !a.wroteHeader {
			a.wroteHeader = true
			a.ResponseWriter.WriteHeader(http.StatusOK)
		}
		return a.ResponseWriter.Write(b)
	}
	return a.buf.Write(b)
}

func (a *auditGateWriter) Flush() {
	if a.streaming {
		if f, ok := a.ResponseWriter.(http.Flusher); ok {
			f.Flush()
		}
	}
}

func (a *auditGateWriter) Unwrap() http.ResponseWriter { return a.ResponseWriter }

// commit writes the buffered non-streaming response to the client.
func (a *auditGateWriter) commit() {
	if a.streaming {
		return
	}
	status := a.status
	if status == 0 {
		status = http.StatusOK
	}
	a.ResponseWriter.WriteHeader(status)
	_, _ = a.ResponseWriter.Write(a.buf.Bytes())
	a.streaming = true // mark delivered
}

// failClosed discards any buffered response and sends HTTP 503 audit-unavailable.
func (a *auditGateWriter) failClosed(reqID string) {
	if a.streaming {
		// Headers/body already on the wire: abort the stream immediately.
		panic(http.ErrAbortHandler)
	}
	h := a.ResponseWriter.Header()
	for k := range h {
		h.Del(k)
	}
	h.Set("Content-Type", "application/json")
	a.ResponseWriter.WriteHeader(http.StatusServiceUnavailable)
	_, _ = fmt.Fprintf(a.ResponseWriter, "{\"error\":{\"type\":\"gateway_audit_unavailable\",\"message\":\"audit log write failed closed\",\"request_id\":%q}}\n", reqID)
	a.streaming = true
}

func (a *auditGateWriter) startStreaming() {
	a.streaming = true
}

func (g *Gateway) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gate := &auditGateWriter{ResponseWriter: w}
		if g.audit == nil || !g.audit.Required() {
			gate.streaming = true // passthrough when audit is not required
		}
		auditFailed := false
		gateCtx := context.WithValue(r.Context(), auditGateKey{}, &auditGateState{gate: gate, failed: &auditFailed})
		r = r.WithContext(gateCtx)
		sw := &statusTrackingWriter{ResponseWriter: gate}
		defer func() {
			if rec := recover(); rec != nil {
				panic(rec)
			}
			if gate.streaming && gate.wroteHeader && auditFailed {
				return
			}
			if !gate.streaming {
				if auditFailed {
					gate.failClosed("")
				} else {
					gate.commit()
				}
			}
		}()
		defer func() {
			if rec := recover(); rec != nil {
				reqID := newRequestID()
				g.metrics.IncFailClosed("panic_recovered")
				g.logger.Error("gateway_panic_recovered",
					slog.String("request_id", reqID),
					slog.String("path", r.URL.Path),
				)
				if err := g.emitAudit(audit.Entry{
					TenantID:          "default",
					ActorIDHash:       actorHash(r),
					RequestID:         reqID,
					UpstreamProvider:  "custom",
					UpstreamModel:     "unknown",
					PolicyID:          g.policyID(),
					PolicyVersionHash: g.policyVersionHash(),
					ActionTaken:       audit.ActionFailedClosed,
					HTTPStatus:        http.StatusServiceUnavailable,
				}); err != nil && g.audit.Required() {
					markAuditFailure(r.Context())
				}
				if !sw.wroteHeader {
					sw.Header().Set("Content-Type", "application/json")
					sw.WriteHeader(http.StatusServiceUnavailable)
					_, _ = fmt.Fprintf(sw, "{\"error\":{\"type\":\"gateway_redaction_unavailable\",\"message\":\"redaction failed closed\",\"request_id\":%q}}\n", reqID)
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

func (g *Gateway) resolvePrincipal(r *http.Request) (KeyRecord, *policy.ActivePolicy, int, string) {
	claimedTenant := strings.TrimSpace(r.Header.Get(HeaderTenantID))
	apiKey := strings.TrimSpace(r.Header.Get(HeaderGatewayAPIKey))
	if g.keyManager != nil && g.keyManager.HasKeys() {
		return g.keyManager.Authenticate(apiKey, claimedTenant)
	}
	tenantID, code, msg := g.resolveTenant(r)
	if code != 0 {
		return KeyRecord{}, nil, code, msg
	}
	return KeyRecord{TenantID: tenantID, Mode: config.KeyModeRedact}, nil, 0, ""
}

func (g *Gateway) handleProxy(provider Provider, upstreamBase, path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		g.executeProxy(provider, upstreamBase, path, "", false, w, r)
	}
}

func (g *Gateway) executeProxy(provider Provider, upstreamBase, path, forcedModel string, forceStream bool, w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		reqID := newRequestID()
		aHash := actorHash(r)

		principal, keyPolicy, authErrCode, authErrMsg := g.resolvePrincipal(r)
		if authErrCode != 0 {
			g.writeError(w, provider, reqID, path, authErrCode, "unauthorized_tenant", authErrMsg, start, 0, false, "")
			return
		}
		tenantID := principal.TenantID
		reqPipeline := g.pipeline
		if keyPolicy != nil && g.pipeline != nil {
			reqPipeline = g.pipeline.WithPolicy(keyPolicy)
		} else if curPol := g.ActivePolicy(); curPol != nil && g.pipeline != nil && curPol != g.pipeline.Policy() {
			reqPipeline = g.pipeline.WithPolicy(curPol)
		}
		// WithPolicy re-derives ner_required from the policy alone; re-apply the operator's
		// GATEWAY_NER_REQUIRED / ner.required floor so it can only ever make enforcement stricter.
		if reqPipeline != nil && reqPipeline != g.pipeline && reqPipeline.Policy() != nil {
			pol := reqPipeline.Policy()
			reqPipeline.SetNERRequired(g.cfg.EffectiveNERRequired(pol.NERRequired || pol.Regulated))
		}
		reqPolicyID := g.policyID()
		reqPolicyHash := g.policyVersionHash()
		if reqPipeline != nil && reqPipeline.Policy() != nil {
			reqPolicyID = reqPipeline.Policy().ProfileID
			reqPolicyHash = reqPipeline.Policy().VersionHash
		}

		// Runtime upstream URL scheme + host allowlist check.
		if err := g.cfg.ValidateUpstreamURL("upstream_url", upstreamBase); err != nil {
			g.metrics.IncFailClosed("upstream_policy_rejected")
			if err := g.emitAudit(audit.Entry{
				TenantID:          tenantID,
				ActorIDHash:       aHash,
				RequestID:         reqID,
				UpstreamProvider:  provider.AuditProvider(),
				UpstreamModel:     "unknown",
				PolicyID:          reqPolicyID,
				PolicyVersionHash: reqPolicyHash,
				ActionTaken:       audit.ActionFailedClosed,
				LatencyMs:         audit.LatencyMs{Total: msSince(start)},
				HTTPStatus:        http.StatusServiceUnavailable,
			}); err != nil && g.audit.Required() {
				markAuditFailure(r.Context())
			}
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
		if sessionID != "" {
			hasAuth := g.cfg.HasAuthKeys() || (g.keyManager != nil && g.keyManager.HasKeys())
			if !g.cfg.IsSessionMode() || g.sessions == nil || !hasAuth {
				g.writeError(w, provider, reqID, path, http.StatusForbidden, "session_mode_disabled", "session mode is not enabled or tenant authentication is not configured", start, 0, false, "")
				return
			}
			store, err = g.sessions.GetOrCreate(tenantID, sessionID)
		} else {
			store, err = vault.NewPerRequestVault(
				r.Context(),
				g.cfg.PlaceholderFormat,
				g.cfg.Vault.MaxPerRequestEntries,
				g.cfg.Vault.MaxPerRequestBytes,
				g.cfg.PerRequestVaultTTL,
				g.vaultLimiter,
			)
		}
		if err != nil {
			g.metrics.IncFailClosed("vault_init_error")
			if err := g.emitAudit(audit.Entry{
				TenantID:          tenantID,
				ActorIDHash:       aHash,
				RequestID:         reqID,
				UpstreamProvider:  provider.AuditProvider(),
				UpstreamModel:     "unknown",
				PolicyID:          reqPolicyID,
				PolicyVersionHash: reqPolicyHash,
				ActionTaken:       audit.ActionFailedClosed,
				LatencyMs:         audit.LatencyMs{Total: msSince(start)},
				HTTPStatus:        http.StatusServiceUnavailable,
			}); err != nil && g.audit.Required() {
				markAuditFailure(r.Context())
			}
			g.recordTelemetry(principal, provider, "unknown", reqPolicyID, audit.ActionFailedClosed, msSince(start), 0, nil, int64(len(rawBody))/4, 0, 0)
			g.writeError(w, provider, reqID, path, http.StatusServiceUnavailable, "gateway_redaction_unavailable", "redaction failed closed", start, 0, false, "vault_init_error")
			return
		}
		defer store.Close()

		redactStart := time.Now()
		redactedBody, stats, err := redactJSONRequest(r.Context(), provider, tenantID, rawBody, reqPipeline, store, g.sysMatcher)
		redactMs := msSince(redactStart)
		if err != nil {
			var blockedErr *redact.BlockedError
			if errors.As(err, &blockedErr) {
				g.metrics.IncRedaction(blockedErr.EntityType, string(redact.ModeBlock), 1)
				g.siem.Emit(siem.Event{
					EventType:   "policy_block",
					RequestID:   reqID,
					TenantID:    tenantID,
					KeyID:       principal.KeyID,
					PolicyID:    reqPolicyID,
					Action:      audit.ActionBlocked,
					EntityTypes: []string{blockedErr.EntityType},
					HTTPStatus:  http.StatusUnprocessableEntity,
					Reason:      "blocked_entity_detected",
				})
				if err := g.emitAudit(audit.Entry{
					TenantID:          tenantID,
					ActorIDHash:       aHash,
					RequestID:         reqID,
					UpstreamProvider:  provider.AuditProvider(),
					UpstreamModel:     stats.Model,
					PolicyID:          reqPolicyID,
					PolicyVersionHash: reqPolicyHash,
					ActionTaken:       audit.ActionBlocked,
					RedactionSummary: audit.RedactionSummary{
						TotalEntitiesDetected: 1,
						ByType:                map[string]int{blockedErr.EntityType: 1},
						ByTier:                audit.ByTier{Deterministic: 1},
					},
					PayloadDigests: audit.PayloadDigests{SanitizedPromptSHA256: audit.SHA256Prefixed(nil)},
					LatencyMs:      audit.LatencyMs{Redact: redactMs, Total: msSince(start)},
					HTTPStatus:     http.StatusUnprocessableEntity,
				}); err != nil && g.audit.Required() {
					markAuditFailure(r.Context())
				}
				g.recordTelemetry(principal, provider, stats.Model, reqPolicyID, audit.ActionBlocked, msSince(start), 0, []metrics.EntityObservation{{
					EntityType: blockedErr.EntityType,
					Tier:       entityTierLabel(blockedErr.EntityType),
					Action:     string(redact.ModeBlock),
					Count:      1,
				}}, int64(len(rawBody))/4, 0, 0)
				g.writeBlockedError(w, provider, reqID, path, blockedErr.EntityType, start)
				return
			}
			if errors.Is(err, ErrInvalidRequest) {
				g.writeError(w, provider, reqID, path, http.StatusBadRequest, "invalid_request", "malformed JSON request", start, 0, false, "")
				return
			}
			g.metrics.IncFailClosed("redaction_error")
			if err := g.emitAudit(audit.Entry{
				TenantID:          tenantID,
				ActorIDHash:       aHash,
				RequestID:         reqID,
				UpstreamProvider:  provider.AuditProvider(),
				UpstreamModel:     stats.Model,
				PolicyID:          reqPolicyID,
				PolicyVersionHash: reqPolicyHash,
				ActionTaken:       audit.ActionFailedClosed,
				LatencyMs:         audit.LatencyMs{Redact: redactMs, Total: msSince(start)},
				HTTPStatus:        http.StatusServiceUnavailable,
			}); err != nil && g.audit.Required() {
				markAuditFailure(r.Context())
			}
			g.recordTelemetry(principal, provider, stats.Model, reqPolicyID, audit.ActionFailedClosed, msSince(start), 0, nil, int64(len(rawBody))/4, 0, 0)
			g.writeError(w, provider, reqID, path, http.StatusServiceUnavailable, "gateway_redaction_unavailable", "redaction failed closed", start, 0, false, "redaction_error")
			return
		}

		if forcedModel != "" {
			stats.Model = safeModelForAudit(forcedModel)
		}
		if forceStream {
			stats.Stream = true
		}

		for k, count := range stats.Counts {
			g.metrics.IncRedaction(k.EntityType, string(k.Mode), count)
		}

		// Per-key daily/monthly USD & token spend cap enforcement (HTTP 429, 0 upstream calls).
		if g.budget != nil && principal.KeyID != "" {
			estPromptTok := int64(len(rawBody)) / 4
			if exceeded, reason := g.budget.CheckPreFlight(principal.KeyID, estPromptTok, stats.Model); exceeded {
				g.siem.Emit(siem.Event{
					EventType:  "budget_exceeded",
					RequestID:  reqID,
					TenantID:   tenantID,
					KeyID:      principal.KeyID,
					PolicyID:   reqPolicyID,
					Action:     audit.ActionBlocked,
					HTTPStatus: http.StatusTooManyRequests,
					Reason:     reason,
				})
				if err := g.emitAudit(audit.Entry{
					TenantID:          tenantID,
					ActorIDHash:       aHash,
					RequestID:         reqID,
					UpstreamProvider:  provider.AuditProvider(),
					UpstreamModel:     stats.Model,
					PolicyID:          reqPolicyID,
					PolicyVersionHash: reqPolicyHash,
					ActionTaken:       audit.ActionBlocked,
					RedactionSummary:  buildRedactionSummary(stats, 0),
					PayloadDigests:    audit.PayloadDigests{SanitizedPromptSHA256: audit.SHA256Prefixed(nil)},
					LatencyMs:         audit.LatencyMs{Redact: redactMs, Total: msSince(start)},
					HTTPStatus:        http.StatusTooManyRequests,
				}); err != nil && g.audit.Required() {
					markAuditFailure(r.Context())
				}
				g.recordTelemetry(principal, provider, stats.Model, reqPolicyID, audit.ActionBlocked, msSince(start), 0, buildEntityObservations(stats), estPromptTok, 0, 0)
				g.writeError(w, provider, reqID, path, http.StatusTooManyRequests, "budget_exceeded", "API key spend cap exceeded", start, stats.TotalRedacted, stats.Stream, "")
				return
			}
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
		// #nosec G704 -- upstream URL is validated against HTTPS-only host allowlist, private IP denylist, and disabled redirects.
		upResp, err := g.client.Do(upReq)
		upMs := msSince(upStart)
		if err != nil {
			if err := g.emitAudit(audit.Entry{
				TenantID:          tenantID,
				ActorIDHash:       aHash,
				RequestID:         reqID,
				UpstreamProvider:  provider.AuditProvider(),
				UpstreamModel:     stats.Model,
				PolicyID:          reqPolicyID,
				PolicyVersionHash: reqPolicyHash,
				ActionTaken:       audit.ActionFailedClosed,
				RedactionSummary:  buildRedactionSummary(stats, 0),
				PayloadDigests:    audit.PayloadDigests{SanitizedPromptSHA256: audit.SHA256Prefixed(redactedBody)},
				LatencyMs:         audit.LatencyMs{Redact: redactMs, Upstream: upMs, Total: msSince(start)},
				HTTPStatus:        http.StatusServiceUnavailable,
			}); err != nil && g.audit.Required() {
				markAuditFailure(r.Context())
			}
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
		var promptTokens, completionTokens int64
		promptTokens = int64(len(rawBody)) / 4

		if isSSE {
			g.metrics.IncActiveSSE()
			defer g.metrics.DecActiveSSE()
			// Pre-flight audit BEFORE any stream bytes/headers reach the client, so an
			// unaudited stream is never started when audit_required=true.
			preAction := audit.ActionAllowed
			if stats.TotalRedacted > 0 {
				preAction = audit.ActionRedactedAndForwarded
			} else if stats.AuditOnlyCount > 0 {
				preAction = audit.ActionShadowLogged
			}
			if err := g.emitAudit(audit.Entry{
				TenantID:          tenantID,
				ActorIDHash:       aHash,
				RequestID:         reqID,
				UpstreamProvider:  provider.AuditProvider(),
				UpstreamModel:     stats.Model,
				PolicyID:          reqPolicyID,
				PolicyVersionHash: reqPolicyHash,
				ActionTaken:       preAction,
				RedactionSummary:  buildRedactionSummary(stats, 0),
				PayloadDigests:    audit.PayloadDigests{SanitizedPromptSHA256: audit.SHA256Prefixed(redactedBody)},
				LatencyMs:         audit.LatencyMs{Redact: redactMs, Upstream: upMs, Total: msSince(start)},
				HTTPStatus:        upResp.StatusCode,
			}); err != nil {
				g.logger.Error("audit_emit_failed", slog.String("request_id", reqID))
				if g.audit.Required() {
					g.metrics.IncFailClosed("audit_write_failed")
					g.writeError(w, provider, reqID, path, http.StatusServiceUnavailable, "gateway_audit_unavailable", "audit log write failed closed", start, 0, true, "audit_write_failed")
					return
				}
			}
			if gate := auditGateFrom(r.Context()); gate != nil {
				gate.startStreaming()
			}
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
				if pt, ct, ok := ExtractUpstreamUsage(provider, respBody); ok {
					promptTokens = pt
					completionTokens = ct
				}
				restored, n, _ := rehydrateJSONResponse(respBody, store)
				outBody = restored
				rehydratedCount = n
			} else {
				outBody = respBody
			}
			w.Header().Del("Content-Length")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(upResp.StatusCode)
			// #nosec G705 -- JSON API proxy response with X-Content-Type-Options: nosniff (not HTML).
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

		if err := g.emitCompletionAudit(isSSE, audit.Entry{
			TenantID:          tenantID,
			ActorIDHash:       aHash,
			RequestID:         reqID,
			UpstreamProvider:  provider.AuditProvider(),
			UpstreamModel:     stats.Model,
			PolicyID:          reqPolicyID,
			PolicyVersionHash: reqPolicyHash,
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
			if g.audit.Required() {
				markAuditFailure(r.Context())
				if isSSE {
					g.metrics.IncFailClosed("audit_write_failed")
				}
			}
		}

		tokensSaved := int64(len(rawBody)-len(redactedBody)) / 4
		if tokensSaved < 0 {
			tokensSaved = 0
		}
		if actionTaken == audit.ActionShadowLogged && stats.AuditOnlyCount > 0 {
			tokensSaved = int64(stats.AuditOnlyCount) * 3
		}
		if g.budget != nil && principal.KeyID != "" {
			g.budget.RecordUsage(principal.KeyID, promptTokens, completionTokens, stats.Model)
		}
		g.recordTelemetry(principal, provider, stats.Model, reqPolicyID, actionTaken, msSince(start), rehydratedCount, buildEntityObservations(stats), promptTokens, completionTokens, tokensSaved)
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

type auditGateKey struct{}

type auditGateState struct {
	gate   *auditGateWriter
	failed *bool
}

// emitCompletionAudit writes the post-response record for non-streaming responses.
// SSE streams are audited pre-flight (before headers are sent).
func (g *Gateway) emitCompletionAudit(isSSE bool, e audit.Entry) error {
	if isSSE {
		return nil
	}
	return g.emitAudit(e)
}

func (g *Gateway) emitAudit(e audit.Entry) error {
	if g.audit == nil {
		return nil
	}
	_, err := g.audit.Emit(e)
	return err
}

// auditFailedRequired marks the request so the buffered response is replaced by 503.
func markAuditFailure(ctx context.Context) {
	if st, ok := ctx.Value(auditGateKey{}).(*auditGateState); ok {
		*st.failed = true
	}
}

func auditGateFrom(ctx context.Context) *auditGateWriter {
	if st, ok := ctx.Value(auditGateKey{}).(*auditGateState); ok {
		return st.gate
	}
	return nil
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
	if a := strings.TrimSpace(r.Header.Get("x-goog-api-key")); a != "" {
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

func entityTierLabel(entityType string) string {
	switch entityType {
	case "PERSON", "DOB", "AGE_OVER_89", "CLINICAL_DATE", "FACILITY":
		return "tier2"
	default:
		return "tier1"
	}
}

func buildEntityObservations(stats redactStats) []metrics.EntityObservation {
	if len(stats.Counts) == 0 {
		return nil
	}
	out := make([]metrics.EntityObservation, 0, len(stats.Counts))
	for k, c := range stats.Counts {
		if c <= 0 {
			continue
		}
		out = append(out, metrics.EntityObservation{
			EntityType: k.EntityType,
			Tier:       entityTierLabel(k.EntityType),
			Action:     string(k.Mode),
			Count:      c,
		})
	}
	return out
}

func (g *Gateway) recordTelemetry(
	principal KeyRecord,
	provider Provider,
	model, policyID, actionTaken string,
	latencyMs float64,
	rehydrated int,
	entities []metrics.EntityObservation,
	promptTokens, completionTokens, tokensSaved int64,
) {
	if g == nil || g.telemetry == nil {
		return
	}
	pack := policyID
	if len(principal.Packs) > 0 {
		pack = strings.Join(principal.Packs, "+")
	}
	g.telemetry.Record(metrics.TelemetryEvent{
		Timestamp:         time.Now().UTC(),
		Provider:          provider.AuditProvider(),
		Model:             audit.SanitizeModel(model),
		KeyID:             principal.KeyID,
		KeyLabel:          principal.Label,
		TenantID:          principal.TenantID,
		Pack:              pack,
		Mode:              string(principal.Mode),
		ActionTaken:       actionTaken,
		LatencyMs:         latencyMs,
		RehydratedTokens:  rehydrated,
		Entities:          entities,
		PromptTokens:      promptTokens,
		CompletionTokens:  completionTokens,
		TokensSaved:       tokensSaved,
		EstimatedUSDSaved: metrics.EstimateUSDSaved(model, tokensSaved),
	})
}

func extractUsageTokens(respBody []byte) (int64, int64, bool) {
	var parsed struct {
		Usage *struct {
			PromptTokens     int64 `json:"prompt_tokens"`
			CompletionTokens int64 `json:"completion_tokens"`
			InputTokens      int64 `json:"input_tokens"`
			OutputTokens     int64 `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil || parsed.Usage == nil {
		return 0, 0, false
	}
	pt := parsed.Usage.PromptTokens
	if pt == 0 {
		pt = parsed.Usage.InputTokens
	}
	ct := parsed.Usage.CompletionTokens
	if ct == 0 {
		ct = parsed.Usage.OutputTokens
	}
	if pt == 0 && ct == 0 {
		return 0, 0, false
	}
	return pt, ct, true
}
