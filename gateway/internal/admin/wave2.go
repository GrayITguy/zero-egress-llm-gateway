package admin

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/auditverify"
	"compliance-gateway/gateway/internal/policy"
	"compliance-gateway/gateway/internal/proxy"
	"compliance-gateway/gateway/internal/redact"
	"compliance-gateway/gateway/internal/vault"
)

type dryRunRequest struct {
	Pack  string `json:"pack"`
	Input string `json:"input"`
}

type dryRunClinicalCode struct {
	Category string `json:"category"`
	Code     string `json:"code"`
}

type dryRunEphemeralEntry struct {
	Placeholder  string `json:"placeholder"`
	EntityType   string `json:"entity_type"`
	Tier         string `json:"tier"`
	Action       string `json:"action"`
	PreviewValue string `json:"preview_value"`
}

type dryRunEntitySummary struct {
	EntityType string `json:"entity_type"`
	Tier       string `json:"tier"`
	Action     string `json:"action"`
	Count      int    `json:"count"`
}

type dryRunMetrics struct {
	TotalEntities           int            `json:"total_entities"`
	EntitiesByType          map[string]int `json:"entities_by_type"`
	ClinicalCodesPreserved  int            `json:"clinical_codes_preserved"`
	EstimatedTokensSaved    int            `json:"estimated_tokens_saved"`
	EstimatedUSDSavedPer10k float64        `json:"estimated_usd_saved_per_10k"`
	LatencyMs               float64        `json:"latency_ms"`
}

type dryRunResponse struct {
	Pack                   string                 `json:"pack"`
	PolicyID               string                 `json:"policy_id"`
	Blocked                bool                   `json:"blocked"`
	BlockedEntity          string                 `json:"blocked_entity,omitempty"`
	RedactedText           string                 `json:"redacted_text"`
	PreservedClinicalCodes []dryRunClinicalCode   `json:"preserved_clinical_codes"`
	UpstreamLLMResponse    string                 `json:"upstream_llm_response"`
	RehydratedResponse     string                 `json:"rehydrated_response"`
	EphemeralMap           []dryRunEphemeralEntry `json:"ephemeral_map"`
	Entities               []dryRunEntitySummary  `json:"entities"`
	Metrics                dryRunMetrics          `json:"metrics"`
}

var (
	reDryICD10  = regexp.MustCompile("\\b[A-TV-Z]\\d[0-9A-Z]\\.[0-9A-Z]{1,4}\\b")
	reDryCPT    = regexp.MustCompile("(?i)\\b(?:CPT|HCPCS|procedure\\s+code)[\\s:#-]*(\\d{5})\\b")
	reDryLOINC  = regexp.MustCompile("(?i)\\bLOINC[\\s:=\"'#/-]+(\\d{1,5}-\\d)\\b")
	reDryNDC    = regexp.MustCompile("(?i)\\bNDC[\\s:=\"'#/-]+(\\d{4,5}-\\d{3,4}-\\d{1,2})\\b")
	reDryRxNorm = regexp.MustCompile("(?i)\\bRxNorm[\\s:=\"'#/-]+(\\d{5,7})\\b")
)

func extractDryRunClinicalCodes(text string) []dryRunClinicalCode {
	seen := make(map[string]bool)
	out := make([]dryRunClinicalCode, 0)
	add := func(cat, code string) {
		k := cat + ":" + code
		if !seen[k] {
			seen[k] = true
			out = append(out, dryRunClinicalCode{Category: cat, Code: code})
		}
	}
	for _, m := range reDryICD10.FindAllString(text, -1) {
		add("ICD-10", m)
	}
	for _, m := range reDryCPT.FindAllStringSubmatch(text, -1) {
		if len(m) >= 2 {
			add("CPT", m[1])
		}
	}
	for _, m := range reDryLOINC.FindAllStringSubmatch(text, -1) {
		if len(m) >= 2 {
			add("LOINC", m[1])
		}
	}
	for _, m := range reDryNDC.FindAllStringSubmatch(text, -1) {
		if len(m) >= 2 {
			add("NDC", m[1])
		}
	}
	for _, m := range reDryRxNorm.FindAllStringSubmatch(text, -1) {
		if len(m) >= 2 {
			add("RxNorm", m[1])
		}
	}
	return out
}

// handleDryRun implements POST /admin/api/v1/dry-run (ADMIN_API_CONTRACT.md Section 2.9).
// Operates strictly in RAM, enforces 256 KiB payload ceiling, makes 0 upstream calls,
// persists 0 PHI/vault values to disk or audit logs, and zeroes the ephemeral vault on return.
func (s *Server) handleDryRun(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	maxReqBytes := int64(redact.MaxRedactionPayloadBytes + 16384)
	var req dryRunRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxReqBytes+1))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "invalid JSON dry-run payload")
		return
	}
	if strings.TrimSpace(req.Input) == "" {
		writeAdminError(w, http.StatusBadRequest, "invalid_request", "input must not be empty")
		return
	}
	if len(req.Input) > redact.MaxRedactionPayloadBytes {
		writeAdminError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "dry-run input exceeds 256 KiB ceiling")
		return
	}

	basePipe := s.gw.Pipeline()
	if basePipe == nil {
		writeAdminError(w, http.StatusServiceUnavailable, "pipeline_unavailable", "redaction pipeline unavailable")
		return
	}

	var dryPol *policy.ActivePolicy
	packName := strings.TrimSpace(req.Pack)
	if packName != "" {
		if pr := s.gw.PackRegistry(); pr != nil {
			if composed, err := pr.Compose([]string{packName}); err == nil {
				dryPol = composed
			}
		}
		if dryPol == nil {
			loaded, err := policy.LoadDefault(packName)
			if err != nil {
				writeAdminError(w, http.StatusBadRequest, "invalid_pack", fmt.Sprintf("unknown pack %q", packName))
				return
			}
			dryPol = loaded
		}
	} else {
		dryPol = s.gw.ActivePolicy()
		if dryPol != nil {
			if len(dryPol.PackIDs) > 0 {
				packName = dryPol.PackIDs[0]
			} else {
				packName = dryPol.ProfileID
			}
		}
	}

	runPipe := basePipe
	if dryPol != nil {
		runPipe = basePipe.WithPolicy(dryPol)
	}
	// WithPolicy re-derives ner_required from the policy alone; re-apply the operator's
	// GATEWAY_NER_REQUIRED / ner.required floor so dry-run fails closed exactly like live traffic.
	if runPipe != nil && dryPol != nil {
		runPipe.SetNERRequired(s.cfg.EffectiveNERRequired(dryPol.NERRequired || dryPol.Regulated))
	}
	policyID := packName
	if dryPol != nil && dryPol.ProfileID != "" {
		policyID = dryPol.ProfileID
	}

	maxEntries := s.cfg.Vault.MaxPerRequestEntries
	if maxEntries <= 0 {
		maxEntries = 1024
	}
	store, err := vault.NewEphemeral(s.cfg.PlaceholderFormat, maxEntries)
	if err != nil {
		writeAdminError(w, http.StatusServiceUnavailable, "vault_init_error", "failed to initialize ephemeral dry-run vault")
		return
	}
	defer store.Close()

	var res redact.Result
	// Use the full pipeline whenever Tier 2 is present OR required, so a missing/down
	// sidecar with ner_required fails closed (503) exactly like live proxy traffic.
	if runPipe.HasNER() || runPipe.NERRequired() {
		res, err = runPipe.Redact(r.Context(), "dry-run", req.Input, store)
	} else {
		res, err = runPipe.RedactTier1(r.Context(), "dry-run", req.Input, store, false)
	}

	latencyMs := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		var blockedErr *redact.BlockedError
		if errors.As(err, &blockedErr) {
			writeAdminJSON(w, http.StatusOK, dryRunResponse{
				Pack:                   packName,
				PolicyID:               policyID,
				Blocked:                true,
				BlockedEntity:          blockedErr.EntityType,
				RedactedText:           "[[BLOCKED: " + blockedErr.EntityType + "]]",
				PreservedClinicalCodes: []dryRunClinicalCode{},
				UpstreamLLMResponse:    "",
				RehydratedResponse:     "",
				EphemeralMap:           []dryRunEphemeralEntry{},
				Entities: []dryRunEntitySummary{{
					EntityType: blockedErr.EntityType,
					Tier:       "deterministic",
					Action:     string(redact.ModeBlock),
					Count:      1,
				}},
				Metrics: dryRunMetrics{
					TotalEntities:  1,
					EntitiesByType: map[string]int{blockedErr.EntityType: 1},
					LatencyMs:      latencyMs,
				},
			})
			return
		}
		writeAdminError(w, http.StatusServiceUnavailable, "dry_run_failed_closed", "redaction failed closed")
		return
	}

	clinicalCodes := extractDryRunClinicalCodes(res.Text)

	// Build deterministic metadata-only entity summaries & ephemeral map (zero raw PHI echoed).
	var entities []dryRunEntitySummary
	var ephMap []dryRunEphemeralEntry
	seqIdx := 1

	countKeys := make([]redact.CountKey, 0, len(res.Counts))
	for ck := range res.Counts {
		countKeys = append(countKeys, ck)
	}
	sort.Slice(countKeys, func(i, j int) bool {
		if countKeys[i].EntityType != countKeys[j].EntityType {
			return countKeys[i].EntityType < countKeys[j].EntityType
		}
		return countKeys[i].Mode < countKeys[j].Mode
	})

	for _, ck := range countKeys {
		cnt := res.Counts[ck]
		tier := "deterministic"
		if ck.EntityType == "PERSON" || ck.EntityType == "FACILITY" {
			tier = "tier2"
		}
		entities = append(entities, dryRunEntitySummary{
			EntityType: ck.EntityType,
			Tier:       tier,
			Action:     string(ck.Mode),
			Count:      cnt,
		})
		if ck.Mode == redact.ModeReversible {
			for k := 0; k < cnt; k++ {
				ephMap = append(ephMap, dryRunEphemeralEntry{
					Placeholder:  fmt.Sprintf("§P%d", seqIdx),
					EntityType:   ck.EntityType,
					Tier:         tier,
					Action:       string(ck.Mode),
					PreviewValue: "[ephemeral-ram-zeroed]",
				})
				seqIdx++
			}
		}
	}
	if entities == nil {
		entities = []dryRunEntitySummary{}
	}
	if ephMap == nil {
		ephMap = []dryRunEphemeralEntry{}
	}

	tokensSaved := (len(req.Input) - len(res.Text)) / 4
	if tokensSaved < 0 {
		tokensSaved = 0
	}
	usdSaved10k := float64(tokensSaved) * 0.03

	byType := res.ByType
	if byType == nil {
		byType = map[string]int{}
	}

	writeAdminJSON(w, http.StatusOK, dryRunResponse{
		Pack:                   packName,
		PolicyID:               policyID,
		Blocked:                false,
		RedactedText:           res.Text,
		PreservedClinicalCodes: clinicalCodes,
		UpstreamLLMResponse:    "Dry-run completed locally (0 upstream calls): " + res.Text,
		RehydratedResponse:     "Dry-run completed locally (ephemeral RAM vault zeroed on return).",
		EphemeralMap:           ephMap,
		Entities:               entities,
		Metrics: dryRunMetrics{
			TotalEntities:           res.TotalRedacted + res.AuditOnlyCount,
			EntitiesByType:          byType,
			ClinicalCodesPreserved:  len(clinicalCodes),
			EstimatedTokensSaved:    tokensSaved,
			EstimatedUSDSavedPer10k: usdSaved10k,
			LatencyMs:               latencyMs,
		},
	})
}

type auditInspectorItem struct {
	Seq          int64          `json:"seq"`
	Timestamp    string         `json:"timestamp"`
	TenantID     string         `json:"tenant_id"`
	KeyID        string         `json:"key_id"`
	KeyLabel     string         `json:"key_label"`
	EntityCounts map[string]int `json:"entity_counts"`
	Action       string         `json:"action"`
	PrevHash     string         `json:"prev_hash"`
	EntryHash    string         `json:"entry_hash"`
	HMACStatus   string         `json:"hmac_status"`
}

type auditInspectorResponse struct {
	AuditVerifyStatus string               `json:"audit_verify_status"`
	AuditChainHead    string               `json:"audit_chain_head"`
	Total             int                  `json:"total"`
	Items             []auditInspectorItem `json:"items"`
}

func normalizeAuditAction(a string) string {
	switch strings.ToUpper(strings.TrimSpace(a)) {
	case audit.ActionRedactedAndForwarded:
		return "REDACT"
	case audit.ActionBlocked:
		return "BLOCK"
	case audit.ActionShadowLogged:
		return "SHADOW"
	case audit.ActionFailedClosed:
		return "FAIL_CLOSED"
	default:
		return "ALLOW"
	}
}

// auditWireEntry mirrors the metadata-only NDJSON wire keys of audit-log-schema.json v0.1.
// Only allowlisted metadata fields are decoded; no prompt, completion, or detected value exists in the log.
type auditWireEntry struct {
	TimestampUTC     string `json:"timestamp_utc"`
	TenantID         string `json:"tenant_id"`
	ActorIDHash      string `json:"actor_id_hash"`
	ActionTaken      string `json:"action_taken"`
	RedactionSummary struct {
		ByType map[string]int `json:"by_type"`
	} `json:"redaction_summary"`
	PrevHash  string `json:"prev_hash"`
	EntryHash string `json:"entry_hash"`
	HMACSig   string `json:"hmac_sig"`
}

// handleListAudit implements GET /admin/api/v1/audit?limit=100&action=...&tenant=...&q=...
// matching ADMIN_API_CONTRACT.md Section 2.10. Strictly metadata-only (zero PHI).
func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil {
			writeAdminError(w, http.StatusBadRequest, "invalid_limit", "limit must be an integer between 1 and 500")
			return
		}
		limit = parsed
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 500 {
		limit = 500
	}

	actionFilter := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("action")))
	tenantFilter := strings.TrimSpace(r.URL.Query().Get("tenant"))
	queryFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))

	var actorIndex map[string]proxy.KeyRecord
	tenantKeys := map[string][]proxy.KeyRecord{}
	if km := s.gw.KeyManager(); km != nil {
		actorIndex = km.ActorIndex()
		for _, k := range km.ListKeys() {
			tenantKeys[k.TenantID] = append(tenantKeys[k.TenantID], k)
		}
	}

	resp := auditInspectorResponse{
		AuditVerifyStatus: "EMPTY",
		AuditChainHead:    "GENESIS",
		Total:             0,
		Items:             []auditInspectorItem{},
	}

	logPath := strings.TrimSpace(s.cfg.AuditLogPath)
	if logPath == "" {
		writeAdminJSON(w, http.StatusOK, resp)
		return
	}
	logPath = filepath.Clean(logPath)
	// #nosec G304 -- logPath is the operator-configured audit log path owned by Server config.
	f, err := os.Open(logPath)
	if err != nil {
		if os.IsNotExist(err) {
			writeAdminJSON(w, http.StatusOK, resp)
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "audit_read_error", "failed to read audit log")
		return
	}
	defer f.Close()
	info, statErr := f.Stat()
	if statErr != nil {
		writeAdminError(w, http.StatusInternalServerError, "audit_read_error", "failed to stat audit log")
		return
	}
	if info.Size() == 0 {
		writeAdminJSON(w, http.StatusOK, resp)
		return
	}

	// Stream the log into the verifier (bounded memory) instead of buffering the whole file.
	rep := auditverify.Verify(f, auditverify.Options{
		Input:        logPath,
		GenesisHash:  "GENESIS",
		StrictSchema: true,
		ExpectCount:  -1,
	}, s.auditHMACKey)
	hmacStatus := "UNKEYED"
	switch {
	case rep.EntriesVerified == 0 && rep.Failure != nil && rep.Failure.Code == "EMPTY_INPUT":
		resp.AuditVerifyStatus = "EMPTY"
	case rep.ExitCode == auditverify.ExitPass:
		resp.AuditVerifyStatus = "PASS"
		head := rep.LastEntryHash
		if head == "" {
			head = "GENESIS"
		}
		resp.AuditChainHead = head
		if len(s.auditHMACKey) > 0 && rep.HMACVerified {
			hmacStatus = "VERIFIED"
		}
	default:
		resp.AuditVerifyStatus = "FAIL"
		resp.AuditChainHead = rep.LastEntryHash
		if len(s.auditHMACKey) > 0 {
			hmacStatus = "FAIL"
		}
	}

	// Parse NDJSON lines in order (seq = 1-based line number), keep matching metadata-only
	// items, then return newest-first bounded by limit.
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		writeAdminError(w, http.StatusInternalServerError, "audit_read_error", "failed to rewind audit log")
		return
	}
	// Fixed-size ring of the newest <= limit matching items: memory is O(limit) (<= 500),
	// independent of audit log size. Lines are read with a bounded 1 MiB scanner buffer.
	ring := make([]auditInspectorItem, limit)
	ringNext, ringCount, totalMatched := 0, 0, 0
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), auditverify.DefaultMaxLineBytes)
	var seq int64
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		seq++
		var ev auditWireEntry
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		normAction := normalizeAuditAction(ev.ActionTaken)
		if actionFilter != "" && normAction != actionFilter {
			continue
		}
		if tenantFilter != "" && ev.TenantID != tenantFilter {
			continue
		}
		entityCounts := ev.RedactionSummary.ByType
		if entityCounts == nil {
			entityCounts = map[string]int{}
		}
		keyID, keyLabel := "", ""
		if k, ok := actorIndex[ev.ActorIDHash]; ok && ev.ActorIDHash != "" {
			keyID, keyLabel = k.KeyID, k.Label
		} else if tk := tenantKeys[ev.TenantID]; len(tk) == 1 {
			// actor_id_hash did not match a gateway key (e.g. upstream-provider auth);
			// attribute to the tenant's sole configured key for display only.
			keyID, keyLabel = tk[0].KeyID, tk[0].Label
		}
		item := auditInspectorItem{
			Seq:          seq,
			Timestamp:    ev.TimestampUTC,
			TenantID:     ev.TenantID,
			KeyID:        keyID,
			KeyLabel:     keyLabel,
			EntityCounts: entityCounts,
			Action:       normAction,
			PrevHash:     ev.PrevHash,
			EntryHash:    ev.EntryHash,
			HMACStatus:   hmacStatus,
		}
		if queryFilter != "" {
			hit := strings.Contains(strings.ToLower(item.TenantID), queryFilter) ||
				strings.Contains(strings.ToLower(item.KeyID), queryFilter) ||
				strings.Contains(strings.ToLower(item.KeyLabel), queryFilter) ||
				strings.Contains(strings.ToLower(item.Action), queryFilter) ||
				strings.Contains(strings.ToLower(item.EntryHash), queryFilter) ||
				strings.Contains(strings.ToLower(item.PrevHash), queryFilter) ||
				strings.Contains(strconv.FormatInt(item.Seq, 10), queryFilter)
			if !hit {
				continue
			}
		}
		ring[ringNext] = item
		ringNext = (ringNext + 1) % limit
		if ringCount < limit {
			ringCount++
		}
		totalMatched++
	}
	if err := scanner.Err(); err != nil {
		writeAdminError(w, http.StatusInternalServerError, "audit_read_error", "failed to scan audit log")
		return
	}

	resp.Total = totalMatched
	// Emit newest-first from the ring.
	items := make([]auditInspectorItem, 0, ringCount)
	for i := 1; i <= ringCount; i++ {
		items = append(items, ring[(ringNext-i+limit)%limit])
	}
	resp.Items = items
	writeAdminJSON(w, http.StatusOK, resp)
}
