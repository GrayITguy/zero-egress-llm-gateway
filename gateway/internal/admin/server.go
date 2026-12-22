package admin

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"compliance-gateway/gateway/internal/adminui"
	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/auditverify"
	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/policy"
	"compliance-gateway/gateway/internal/proxy"
	"compliance-gateway/gateway/internal/siem"
)

// Deps supplies all runtime dependencies for the dedicated Admin Console listener (:8081).
type Deps struct {
	Config       *config.Config
	Gateway      *proxy.Gateway
	AuditLogger  *audit.Logger
	AuditHMACKey []byte
	AdminToken   []byte
	Logger       *slog.Logger
	TLSEnabled   bool
	ImageDigest  string
	CosignOK     bool
}

// Server serves the dedicated Admin Console API (/admin/api/*) and embedded SPA (/admin/*).
// It is NEVER mounted on proxy (:8080) or Prometheus (:9090).
type Server struct {
	cfg          *config.Config
	gw           *proxy.Gateway
	audit        *audit.Logger
	auditHMACKey []byte
	adminToken   []byte
	sessions     *SessionStore
	logger       *slog.Logger
	tlsEnabled   bool
	imageDigest  string
	cosignOK     bool
	mux          *http.ServeMux
}

// NewServer constructs a fail-closed Admin Console server.
func NewServer(deps Deps) (*Server, error) {
	if len(deps.AdminToken) < config.MinAdminTokenBytes {
		return nil, fmt.Errorf("admin token must be at least %d bytes", config.MinAdminTokenBytes)
	}
	if deps.Config == nil || deps.Gateway == nil {
		return nil, errors.New("admin server requires non-nil Config and Gateway")
	}
	logger := deps.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}

	tokCopy := make([]byte, len(deps.AdminToken))
	copy(tokCopy, deps.AdminToken)

	var hmacCopy []byte
	if len(deps.AuditHMACKey) > 0 {
		hmacCopy = make([]byte, len(deps.AuditHMACKey))
		copy(hmacCopy, deps.AuditHMACKey)
	}

	s := &Server{
		cfg:          deps.Config,
		gw:           deps.Gateway,
		audit:        deps.AuditLogger,
		auditHMACKey: hmacCopy,
		adminToken:   tokCopy,
		sessions:     NewSessionStore(deps.Config.Admin.SessionIdleTTL, deps.Config.Admin.SessionMaxTTL),
		logger:       logger,
		tlsEnabled:   deps.TLSEnabled,
		imageDigest:  strings.TrimSpace(deps.ImageDigest),
		cosignOK:     deps.CosignOK,
		mux:          http.NewServeMux(),
	}

	s.registerRoutes()
	return s, nil
}

// Close zeroes all in-memory admin sessions, the admin token copy, and the HMAC key copy.
func (s *Server) Close() {
	if s == nil {
		return
	}
	if s.sessions != nil {
		s.sessions.Close()
	}
	clear(s.adminToken)
	clear(s.auditHMACKey)
}

// Sessions returns the RAM-only SessionStore (used by tests to inspect/advance clock).
func (s *Server) Sessions() *SessionStore {
	return s.sessions
}

// Handler returns the dedicated :8081 HTTP handler with strict security headers on every response.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		adminui.ApplySecurityHeaders(w.Header())
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	// Session auth routes
	s.mux.HandleFunc("POST /admin/api/login", s.requireMutationGuards(s.handleLogin))
	s.mux.HandleFunc("POST /admin/api/logout", s.requireMutationGuards(s.handleLogout))
	s.mux.HandleFunc("GET /admin/api/session", s.handleSession)

	// Frozen /admin/api/v1/* read routes
	s.mux.HandleFunc("GET /admin/api/v1/summary", s.requireSession(s.handleSummary))
	s.mux.HandleFunc("GET /admin/api/v1/entities", s.requireSession(s.handleEntities))
	s.mux.HandleFunc("GET /admin/api/v1/usage", s.requireSession(s.handleUsage))
	s.mux.HandleFunc("GET /admin/api/v1/keys", s.requireSession(s.handleListKeys))
	s.mux.HandleFunc("GET /admin/api/v1/policies", s.requireSession(s.handleGetPolicies))
	s.mux.HandleFunc("GET /admin/api/v1/shadow-roi", s.requireSession(s.handleShadowROI))
	s.mux.HandleFunc("GET /admin/api/v1/audit", s.requireSession(s.handleListAudit))

	// Frozen /admin/api/v1/* mutating / action routes (strict CSRF + Origin + Content-Type + Auth)
	s.mux.HandleFunc("PUT /admin/api/v1/keys/{key_id}/mode", s.requireMutationGuards(s.requireSession(s.handleSetKeyMode)))
	s.mux.HandleFunc("PUT /admin/api/v1/policies/active", s.requireMutationGuards(s.requireSession(s.handleSetActivePolicies)))
	s.mux.HandleFunc("POST /admin/api/v1/evidence-pack", s.requireMutationGuards(s.requireSession(s.handleEvidencePack)))
	s.mux.HandleFunc("POST /admin/api/v1/dry-run", s.requireMutationGuards(s.requireSession(s.handleDryRun)))

	// Embedded Admin Console SPA (adminui). Registered AFTER every /admin/api/*
	// route above so API handlers are never swallowed by the static mount.
	// adminui.NewHandler() serves paths relative to dist/, so strip the /admin prefix.
	// GET /admin -> 308 /admin/ keeps relative ./styles.css and ./app.js resolving under /admin/.
	s.mux.Handle("/admin/", http.StripPrefix("/admin", adminui.NewHandler()))
	s.mux.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) {
		// Fixed same-origin target (never derived from the request) -> no open redirect.
		http.Redirect(w, r, "/admin/", http.StatusPermanentRedirect)
	})
}

// requireMutationGuards enforces strict CSRF / Origin / Content-Type gates on ALL
// mutating endpoints (POST/PUT/PATCH/DELETE).
func (s *Server) requireMutationGuards(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
		if ct != "application/json" && !strings.HasPrefix(ct, "application/json;") {
			writeAdminError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
			return
		}

		origin := strings.TrimSpace(r.Header.Get("Origin"))
		scheme := "http"
		if s.tlsEnabled || r.TLS != nil {
			scheme = "https"
		}
		expectedOrigin := scheme + "://" + r.Host
		if origin == "" || origin != expectedOrigin {
			writeAdminError(w, http.StatusForbidden, "origin_mismatch", "missing or mismatched Origin header")
			return
		}

		secFetchSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
		csrfHeader := strings.TrimSpace(r.Header.Get("X-Gateway-Admin-CSRF"))
		if secFetchSite != "same-origin" && csrfHeader != "1" {
			writeAdminError(w, http.StatusForbidden, "csrf_check_failed", "Sec-Fetch-Site: same-origin or X-Gateway-Admin-CSRF: 1 required")
			return
		}

		next(w, r)
	}
}

func (s *Server) requireSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(SessionCookieName)
		if err != nil || cookie == nil || strings.TrimSpace(cookie.Value) == "" {
			writeAdminError(w, http.StatusUnauthorized, "unauthorized", "admin session required")
			return
		}
		if _, ok := s.sessions.Validate(cookie.Value); !ok {
			writeAdminError(w, http.StatusUnauthorized, "unauthorized", "admin session expired or invalid")
			return
		}
		next(w, r)
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid JSON login body")
		return
	}
	if len(body.Token) == 0 || subtle.ConstantTimeCompare([]byte(body.Token), s.adminToken) != 1 {
		writeAdminError(w, http.StatusUnauthorized, "invalid_credentials", "invalid admin token")
		return
	}

	sid, exp, err := s.sessions.Create()
	if err != nil {
		writeAdminError(w, http.StatusServiceUnavailable, "session_error", "failed to create session")
		return
	}

	// #nosec G124 -- HttpOnly + SameSite=Strict always set; Secure=true whenever TLS enabled; non-TLS strictly loopback-only.
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    sid,
		Path:     "/admin",
		HttpOnly: true,
		Secure:   s.tlsEnabled || r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
		Expires:  exp,
	})
	writeAdminJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"expires_at":    exp.Format(time.RFC3339),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(SessionCookieName); err == nil && cookie != nil {
		s.sessions.Revoke(cookie.Value)
	}
	// #nosec G124 -- HttpOnly + SameSite=Strict always set; Secure=true whenever TLS enabled; non-TLS strictly loopback-only.
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/admin",
		HttpOnly: true,
		Secure:   s.tlsEnabled || r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(SessionCookieName)
	if err != nil || cookie == nil || strings.TrimSpace(cookie.Value) == "" {
		writeAdminError(w, http.StatusUnauthorized, "unauthorized", "not authenticated")
		return
	}
	exp, ok := s.sessions.Validate(cookie.Value)
	if !ok {
		writeAdminError(w, http.StatusUnauthorized, "unauthorized", "session expired or invalid")
		return
	}
	writeAdminJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"expires_at":    exp.Format(time.RFC3339),
	})
}

type healthSnapshot struct {
	UptimeSeconds      int64  `json:"uptime_seconds"`
	ZeroEgressVerified bool   `json:"zero_egress_verified"`
	VaultMode          string `json:"vault_mode"`
	ImageDigest        string `json:"image_digest"`
	CosignVerified     bool   `json:"cosign_verified"`
	AuditVerifyStatus  string `json:"audit_verify_status"`
	AuditChainHead     string `json:"audit_chain_head"`
}

type summaryResponse struct {
	metrics.SummarySnapshot
	Health healthSnapshot `json:"health"`
}

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	window := r.URL.Query().Get("window")
	snap := s.gw.Telemetry().Summary(window)

	verifyStatus, chainHead := s.liveAuditStatus()
	resp := summaryResponse{
		SummarySnapshot: snap,
		Health: healthSnapshot{
			UptimeSeconds:      s.gw.Telemetry().UptimeSeconds(),
			ZeroEgressVerified: !s.cfg.AllowInsecureUpstreams && !s.cfg.Admin.AllowNonLoopback,
			VaultMode:          "ram-only",
			ImageDigest:        s.imageDigest,
			CosignVerified:     s.cosignOK,
			AuditVerifyStatus:  verifyStatus,
			AuditChainHead:     chainHead,
		},
	}
	writeAdminJSON(w, http.StatusOK, resp)
}

func (s *Server) liveAuditStatus() (status string, chainHead string) {
	path := strings.TrimSpace(s.cfg.AuditLogPath)
	if path == "" || path == "-" {
		return "EMPTY", "GENESIS"
	}
	// #nosec G304 -- operator-configured audit_log_path.
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		if os.IsNotExist(err) {
			return "EMPTY", "GENESIS"
		}
		return "FAIL", ""
	}
	defer f.Close()

	info, statErr := f.Stat()
	if statErr == nil && info.Size() == 0 {
		return "EMPTY", "GENESIS"
	}

	rep := auditverify.Verify(f, auditverify.Options{
		Input:        path,
		GenesisHash:  "GENESIS",
		StrictSchema: true,
		ExpectCount:  -1,
	}, s.auditHMACKey)
	// EMPTY only when the verifier reports a genuinely empty input; a tampered or
	// unparsable first line (EntriesVerified == 0) is a verification FAILURE.
	if rep.EntriesVerified == 0 && rep.Failure != nil && rep.Failure.Code == "EMPTY_INPUT" {
		return "EMPTY", "GENESIS"
	}
	if rep.ExitCode == auditverify.ExitPass {
		head := rep.LastEntryHash
		if head == "" {
			head = "GENESIS"
		}
		return "PASS", head
	}
	return "FAIL", rep.LastEntryHash
}

func (s *Server) handleEntities(w http.ResponseWriter, r *http.Request) {
	window := r.URL.Query().Get("window")
	writeAdminJSON(w, http.StatusOK, s.gw.Telemetry().Entities(window))
}

func (s *Server) handleUsage(w http.ResponseWriter, r *http.Request) {
	window := r.URL.Query().Get("window")
	writeAdminJSON(w, http.StatusOK, s.gw.Telemetry().Usage(window))
}

func (s *Server) handleListKeys(w http.ResponseWriter, r *http.Request) {
	keys := []proxy.KeyRecord{}
	if km := s.gw.KeyManager(); km != nil {
		if list := km.ListKeys(); list != nil {
			keys = list
		}
	}
	writeAdminJSON(w, http.StatusOK, map[string]any{
		"keys": keys,
	})
}

func (s *Server) handleSetKeyMode(w http.ResponseWriter, r *http.Request) {
	keyID := strings.TrimSpace(r.PathValue("key_id"))
	if keyID == "" {
		writeAdminError(w, http.StatusBadRequest, "invalid_key_id", "key_id is required")
		return
	}
	var body struct {
		Mode config.KeyMode `json:"mode"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid JSON mode payload")
		return
	}
	if !config.ValidKeyMode(body.Mode) {
		writeAdminError(w, http.StatusBadRequest, "invalid_mode", "mode must be redact, block, or shadow-audit")
		return
	}
	km := s.gw.KeyManager()
	if km == nil {
		writeAdminError(w, http.StatusServiceUnavailable, "key_manager_unavailable", "key manager unavailable")
		return
	}

	updated, err := km.SetKeyMode(keyID, body.Mode)
	if err != nil {
		if strings.Contains(err.Error(), "unknown key_id") {
			writeAdminError(w, http.StatusNotFound, "key_not_found", err.Error())
			return
		}
		if strings.Contains(err.Error(), "regulated") {
			s.gw.SIEMAlerter().Emit(siem.Event{
				EventType:  "regulated_downgrade_attempt",
				RequestID:  newAdminRequestID(),
				TenantID:   "admin",
				KeyID:      keyID,
				PolicyID:   "admin",
				Action:     audit.ActionBlocked,
				HTTPStatus: http.StatusConflict,
				Reason:     "regulated_downgrade_forbidden",
			})
			writeAdminError(w, http.StatusConflict, "regulated_downgrade_forbidden", err.Error())
			return
		}
		writeAdminError(w, http.StatusBadRequest, "mode_update_failed", err.Error())
		return
	}

	s.emitAdminAudit(updated.TenantID, newAdminRequestID(), http.StatusOK)
	writeAdminJSON(w, http.StatusOK, updated)
}

type packSummary struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Brand         string `json:"brand,omitempty"`
	Description   string `json:"description,omitempty"`
	Regulated     bool   `json:"regulated"`
	NERRequired   bool   `json:"ner_required"`
	AuditRequired bool   `json:"audit_required"`
	VersionHash   string `json:"version_hash"`
}

func (s *Server) handleGetPolicies(w http.ResponseWriter, r *http.Request) {
	activeIDs := []string{}
	activePol := s.gw.ActivePolicy()
	if activePol != nil {
		if len(activePol.PackIDs) > 0 {
			activeIDs = append(activeIDs, activePol.PackIDs...)
		} else if activePol.ProfileID != "" {
			activeIDs = append(activeIDs, activePol.ProfileID)
		}
	}

	avail := []packSummary{}
	if pr := s.gw.PackRegistry(); pr != nil {
		for _, p := range pr.List() {
			avail = append(avail, packSummary{
				ID:            p.ID,
				Name:          p.Name,
				Brand:         p.Brand,
				Description:   p.Description,
				Regulated:     p.Regulated,
				NERRequired:   p.NERRequired,
				AuditRequired: p.AuditRequired,
				VersionHash:   p.VersionHash,
			})
		}
	}

	writeAdminJSON(w, http.StatusOK, map[string]any{
		"active_packs":    activeIDs,
		"available_packs": avail,
		"precedence":      "BLOCK > REDACT > SHADOW > ALLOW",
	})
}

func (s *Server) handleSetActivePolicies(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Pack  string   `json:"pack"`
		Packs []string `json:"packs"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 8192))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid JSON policy payload")
		return
	}

	reqPacks := body.Packs
	if len(reqPacks) == 0 && strings.TrimSpace(body.Pack) != "" {
		reqPacks = []string{strings.TrimSpace(body.Pack)}
	}
	if len(reqPacks) == 0 {
		writeAdminError(w, http.StatusBadRequest, "invalid_packs", "must provide pack or packs")
		return
	}

	pr := s.gw.PackRegistry()
	if pr == nil {
		writeAdminError(w, http.StatusServiceUnavailable, "pack_registry_unavailable", "policy pack registry unavailable")
		return
	}

	nextPol, err := pr.Compose(reqPacks)
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_pack", err.Error())
		return
	}

	// Regulated non-downgrade lock: if current active policy is regulated, refuse switching to a non-regulated pack set.
	if cur := s.gw.ActivePolicy(); cur != nil && cur.Regulated && !nextPol.Regulated {
		s.gw.SIEMAlerter().Emit(siem.Event{
			EventType:  "regulated_downgrade_attempt",
			RequestID:  newAdminRequestID(),
			TenantID:   "admin",
			PolicyID:   cur.ProfileID,
			Action:     audit.ActionBlocked,
			HTTPStatus: http.StatusConflict,
			Reason:     "regulated_downgrade_forbidden",
		})
		writeAdminError(w, http.StatusConflict, "regulated_downgrade_forbidden", "cannot downgrade active regulated policy to non-regulated pack set at runtime")
		return
	}

	if err := s.cfg.ValidateRegulatedLocks(nextPol.ProfileID, nextPol.Regulated, nextPol.NERRequired, nextPol.AuditRequired); err != nil {
		writeAdminError(w, http.StatusConflict, "regulated_lock_violation", err.Error())
		return
	}

	s.gw.SwapActivePolicy(nextPol)
	s.emitAdminAudit("admin", newAdminRequestID(), http.StatusOK)

	writeAdminJSON(w, http.StatusOK, map[string]any{
		"active_packs":        nextPol.PackIDs,
		"policy_id":           nextPol.ProfileID,
		"policy_version_hash": nextPol.VersionHash,
		"regulated":           nextPol.Regulated,
		"ner_required":        nextPol.NERRequired,
		"precedence":          "BLOCK > REDACT > SHADOW > ALLOW",
	})
}

func (s *Server) handleShadowROI(w http.ResponseWriter, r *http.Request) {
	window := r.URL.Query().Get("window")
	writeAdminJSON(w, http.StatusOK, s.gw.Telemetry().ShadowROI(window))
}

func (s *Server) handleEvidencePack(w http.ResponseWriter, r *http.Request) {
	var body struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "failed to read request body")
		return
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil {
			writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid JSON evidence-pack window")
			return
		}
	}

	now := time.Now().UTC()
	to := now
	from := now.Add(-24 * time.Hour)
	if strings.TrimSpace(body.To) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(body.To))
		if err != nil {
			writeAdminError(w, http.StatusBadRequest, "invalid_to", "to must be RFC3339")
			return
		}
		to = parsed.UTC()
	}
	if strings.TrimSpace(body.From) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(body.From))
		if err != nil {
			writeAdminError(w, http.StatusBadRequest, "invalid_from", "from must be RFC3339")
			return
		}
		from = parsed.UTC()
	}

	var activePacks []*policy.PolicyPack
	activePol := s.gw.ActivePolicy()
	if pr := s.gw.PackRegistry(); pr != nil && activePol != nil {
		for _, id := range activePol.PackIDs {
			if p, ok := pr.Get(id); ok {
				activePacks = append(activePacks, p)
			}
		}
	}

	zipBytes, err := BuildEvidencePack(EvidenceOptions{
		From:         from,
		To:           to,
		GeneratedAt:  now,
		AuditLogPath: s.cfg.AuditLogPath,
		HMACKey:      s.auditHMACKey,
		Config:       s.cfg,
		ActivePolicy: activePol,
		ActivePacks:  activePacks,
		MaxRecords:   s.cfg.Admin.EvidencePackMaxRecords,
		MaxBytes:     s.cfg.Admin.EvidencePackMaxBytes,
	})
	if err != nil {
		writeAdminError(w, http.StatusServiceUnavailable, "evidence_pack_failed", err.Error())
		return
	}

	filename := fmt.Sprintf("evidence-pack-%s.zip", now.Format("20060102T150405Z"))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(zipBytes)
}

// newAdminRequestID returns a schema-valid, unique admin audit request_id: "admin_" + 16 lowercase hex
// (crypto/rand). It never embeds operator- or key-supplied identifiers.
func newAdminRequestID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure is unrecoverable; fail closed rather than emit a predictable ID.
		panic("admin: crypto/rand unavailable: " + err.Error())
	}
	return "admin_" + hex.EncodeToString(b[:])
}

func (s *Server) emitAdminAudit(tenantID, reqID string, httpStatus int) {
	if s.audit == nil {
		return
	}
	polID := s.cfg.PolicyProfile
	polHash := policy.DefaultPolicySHA256()
	if p := s.gw.ActivePolicy(); p != nil {
		polID = p.ProfileID
		polHash = p.VersionHash
	}
	actorSum := sha256.Sum256([]byte("admin-console"))
	if _, err := s.audit.Emit(audit.Entry{
		TenantID:          tenantID,
		ActorIDHash:       "sha256:" + hex.EncodeToString(actorSum[:]),
		RequestID:         reqID,
		UpstreamProvider:  "custom",
		UpstreamModel:     "admin-control-plane",
		PolicyID:          polID,
		PolicyVersionHash: polHash,
		ActionTaken:       audit.ActionAllowed,
		PayloadDigests:    audit.PayloadDigests{SanitizedPromptSHA256: audit.SHA256Prefixed([]byte(reqID))},
		HTTPStatus:        httpStatus,
	}); err != nil {
		s.logger.Error("admin_audit_emit_failed", slog.String("request_id", reqID))
	}
}

// BuildTLSConfig builds a hardened TLS 1.2+/1.3 server config with optional mTLS client CA verification.
func BuildTLSConfig(tlsCfg config.AdminTLSConfig) (*tls.Config, error) {
	if strings.TrimSpace(tlsCfg.CertFile) == "" && strings.TrimSpace(tlsCfg.KeyFile) == "" {
		return nil, nil
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if caFile := strings.TrimSpace(tlsCfg.ClientCAFile); caFile != "" {
		// #nosec G304 -- operator-configured mTLS client CA file.
		pemBytes, err := os.ReadFile(filepath.Clean(caFile))
		if err != nil {
			return nil, fmt.Errorf("read admin.tls.client_ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("admin.tls.client_ca_file contains no valid PEM certificates")
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}

func writeAdminJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeAdminError(w http.ResponseWriter, status int, errType, message string) {
	writeAdminJSON(w, status, map[string]any{
		"error": map[string]any{
			"type":    errType,
			"message": message,
		},
	})
}
