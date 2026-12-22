package admin

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"compliance-gateway/gateway/internal/auditcanon"
	"compliance-gateway/gateway/internal/auditverify"
	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/ner"
	"compliance-gateway/gateway/internal/policy"
)

// fixedZipTime ensures 100% deterministic ZIP archive bytes for identical inputs.
var fixedZipTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// EvidenceOptions configures deterministic Auditor Evidence Pack generation.
type EvidenceOptions struct {
	From         time.Time
	To           time.Time
	GeneratedAt  time.Time
	AuditLogPath string
	AuditReader  io.Reader // optional override for testing
	HMACKey      []byte
	Config       *config.Config
	ActivePolicy *policy.ActivePolicy
	ActivePacks  []*policy.PolicyPack
	MaxRecords   int
	MaxBytes     int64
}

type sanitizedConfigSnapshot struct {
	SchemaVersion      string               `yaml:"schema_version"`
	ListenAddr         string               `yaml:"listen_addr"`
	PolicyProfile      string               `yaml:"policy_profile"`
	ActivePolicyID     string               `yaml:"active_policy_id"`
	ActivePolicyHash   string               `yaml:"active_policy_version_hash"`
	ActivePackIDs      []string             `yaml:"active_pack_ids"`
	Regulated          bool                 `yaml:"regulated"`
	NERRequired        bool                 `yaml:"ner_required"`
	AuditRequired      bool                 `yaml:"audit_required"`
	VaultLifecycle     string               `yaml:"vault_lifecycle"`
	PlaceholderFormat  string               `yaml:"placeholder_format"`
	PerRequestVaultTTL string               `yaml:"per_request_vault_ttl"`
	AllowedUpstreams   []string             `yaml:"allowed_upstream_hosts"`
	NERAllowedEngines  []string             `yaml:"ner_allowed_engines"`
	NERExpectedModel   string               `yaml:"ner_expected_model_sha256"`
	NERMinConfidence   float64              `yaml:"ner_min_confidence"`
	ActivePacks        []*policy.PolicyPack `yaml:"active_packs,omitempty"`
}

// BuildEvidencePack constructs a deterministic, bounded, HMAC-signed Auditor Evidence Pack (.zip)
// containing zero PHI and zero secrets:
//  1. audit-slice.ndjson
//  2. manifest.json (RFC 8785 JCS canonical)
//  3. manifest.sig (lowercase hex HMAC-SHA256 of manifest.json)
//  4. policy-snapshot.yaml (all secrets/tokens/keys stripped)
//  5. verification-report.json (live auditverify.Verify report over audit-slice.ndjson)
func BuildEvidencePack(opts EvidenceOptions) ([]byte, error) {
	if len(opts.HMACKey) < 32 {
		return nil, errors.New("evidence pack signing requires AUDIT_SIGNING_KEY (>= 32 bytes)")
	}
	if opts.MaxRecords <= 0 {
		opts.MaxRecords = config.DefaultEvidencePackMaxRecords
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = config.DefaultEvidencePackMaxBytes
	}
	genAt := opts.GeneratedAt.UTC()
	if genAt.IsZero() {
		genAt = time.Now().UTC()
	}
	to := opts.To.UTC()
	if to.IsZero() {
		to = genAt
	}
	from := opts.From.UTC()
	if from.IsZero() {
		from = to.Add(-24 * time.Hour)
	}
	if from.After(to) {
		return nil, errors.New("evidence pack window invalid: from must be <= to")
	}

	// 1. Extract bounded audit slice within [from, to].
	sliceBytes, seqStart, seqEnd, recordCount, firstPrevHash, firstEntryHash, lastEntryHash, err := extractAuditSlice(opts, from, to)
	if err != nil {
		return nil, err
	}

	// 2. Run real internal auditverify over audit-slice.ndjson.
	var verifyRep auditverify.Report
	if recordCount > 0 {
		vOpts := auditverify.Options{
			Input:        "audit-slice.ndjson",
			GenesisHash:  firstPrevHash,
			StrictSchema: true,
			ExpectCount:  -1,
		}
		verifyRep = auditverify.Verify(bytes.NewReader(sliceBytes), vOpts, opts.HMACKey)
	} else {
		verifyRep = auditverify.Report{
			Tool:            auditverify.ToolName,
			Version:         auditverify.ToolVersion,
			Input:           "audit-slice.ndjson",
			Result:          "EMPTY",
			ExitCode:        0,
			EntriesVerified: 0,
			GenesisPrevHash: "GENESIS",
			HMACVerified:    true,
			StrictSchema:    true,
			Warnings:        []auditverify.Warning{},
		}
	}
	verifyBytes, err := json.MarshalIndent(verifyRep, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal verification-report.json: %w", err)
	}
	verifyBytes = append(verifyBytes, '\n')

	// 3. Build sanitized policy-snapshot.yaml (ZERO secrets, ZERO API keys, ZERO admin tokens).
	policySnapBytes, err := buildSanitizedPolicySnapshot(opts.Config, opts.ActivePolicy, opts.ActivePacks)
	if err != nil {
		return nil, err
	}

	// 4. Build RFC 8785 JCS canonical manifest.json.
	modelSHA := config.DefaultNERExpectedModelSHA256
	if opts.Config != nil && strings.TrimSpace(opts.Config.NER.ExpectedModelSHA256) != "" {
		modelSHA = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(opts.Config.NER.ExpectedModelSHA256)), "sha256:")
	}
	manifestMap := map[string]any{
		"schema_version":       "1.0",
		"generated_at":         genAt.Format(time.RFC3339),
		"window_from":          from.Format(time.RFC3339),
		"window_to":            to.Format(time.RFC3339),
		"seq_start":            seqStart,
		"seq_end":              seqEnd,
		"record_count":         recordCount,
		"genesis_prev_hash":    firstPrevHash,
		"first_entry_hash":     firstEntryHash,
		"last_entry_hash":      lastEntryHash,
		"defaults_yaml_sha256": policy.DefaultPolicySHA256(),
		"pinned_artifacts": map[string]any{
			"onnx_model_sha256": "sha256:" + modelSHA,
			"tokenizer_sha256":  "sha256:" + ner.DefaultGLiNERTokenizerSHA256,
		},
		"files": map[string]any{
			"audit-slice.ndjson":       sha256Prefixed(sliceBytes),
			"policy-snapshot.yaml":     sha256Prefixed(policySnapBytes),
			"verification-report.json": sha256Prefixed(verifyBytes),
		},
	}
	manifestBytes, err := auditcanon.CanonicalizeMap(manifestMap)
	if err != nil {
		return nil, fmt.Errorf("canonicalize manifest.json: %w", err)
	}

	// 5. Compute HMAC-SHA256 signature over exact canonical manifest.json bytes.
	mac := hmac.New(sha256.New, opts.HMACKey)
	mac.Write(manifestBytes)
	sigHex := hex.EncodeToString(mac.Sum(nil))
	sigBytes := []byte(sigHex + "\n")

	// 6. Write deterministic sorted ZIP archive with fixed DOS timestamp.
	entries := []struct {
		name string
		data []byte
	}{
		{name: "audit-slice.ndjson", data: sliceBytes},
		{name: "manifest.json", data: manifestBytes},
		{name: "manifest.sig", data: sigBytes},
		{name: "policy-snapshot.yaml", data: policySnapBytes},
		{name: "verification-report.json", data: verifyBytes},
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })

	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	for _, ent := range entries {
		hdr := &zip.FileHeader{
			Name:     ent.name,
			Method:   zip.Deflate,
			Modified: fixedZipTime,
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			_ = zw.Close()
			return nil, fmt.Errorf("zip create %s: %w", ent.name, err)
		}
		if _, err := w.Write(ent.data); err != nil {
			_ = zw.Close()
			return nil, fmt.Errorf("zip write %s: %w", ent.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("zip close: %w", err)
	}
	return zipBuf.Bytes(), nil
}

func extractAuditSlice(
	opts EvidenceOptions,
	from, to time.Time,
) (sliceBytes []byte, seqStart, seqEnd, count int, firstPrev, firstEntry, lastEntry string, err error) {
	firstPrev = "GENESIS"

	var r io.Reader
	if opts.AuditReader != nil {
		r = opts.AuditReader
	} else if path := strings.TrimSpace(opts.AuditLogPath); path != "" && path != "-" {
		// #nosec G304 -- operator-configured audit_log_path.
		f, openErr := os.Open(filepath.Clean(path))
		if openErr != nil {
			if os.IsNotExist(openErr) {
				return nil, 0, 0, 0, "GENESIS", "", "", nil
			}
			return nil, 0, 0, 0, "", "", "", fmt.Errorf("open audit log: %w", openErr)
		}
		defer f.Close()
		r = f
	} else {
		return nil, 0, 0, 0, "GENESIS", "", "", nil
	}

	br := bufio.NewReaderSize(r, 64*1024)
	var out bytes.Buffer
	lineSeq := 0
	for {
		line, readErr := br.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := bytes.TrimRight(line, "\r\n")
			if len(trimmed) > 0 {
				lineSeq++
				var meta struct {
					TimestampUTC string `json:"timestamp_utc"`
					PrevHash     string `json:"prev_hash"`
					EntryHash    string `json:"entry_hash"`
				}
				if jsonErr := json.Unmarshal(trimmed, &meta); jsonErr == nil {
					ts, parseErr := time.Parse(time.RFC3339Nano, meta.TimestampUTC)
					if parseErr == nil && !ts.Before(from) && !ts.After(to) {
						if count >= opts.MaxRecords {
							break
						}
						if int64(out.Len()+len(trimmed)+1) > opts.MaxBytes {
							break
						}
						if count == 0 {
							seqStart = lineSeq
							if meta.PrevHash != "" {
								firstPrev = meta.PrevHash
							}
							firstEntry = meta.EntryHash
						}
						seqEnd = lineSeq
						lastEntry = meta.EntryHash
						out.Write(trimmed)
						out.WriteByte('\n')
						count++
					}
				}
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, 0, 0, 0, "", "", "", fmt.Errorf("read audit log: %w", readErr)
		}
	}
	return out.Bytes(), seqStart, seqEnd, count, firstPrev, firstEntry, lastEntry, nil
}

func buildSanitizedPolicySnapshot(cfg *config.Config, activePol *policy.ActivePolicy, activePacks []*policy.PolicyPack) ([]byte, error) {
	snap := sanitizedConfigSnapshot{
		SchemaVersion: "1.0",
		ActivePacks:   activePacks,
	}
	if cfg != nil {
		snap.ListenAddr = cfg.ListenAddr
		snap.PolicyProfile = cfg.PolicyProfile
		snap.AuditRequired = cfg.AuditRequired
		snap.VaultLifecycle = string(cfg.VaultLifecycle)
		snap.PlaceholderFormat = string(cfg.PlaceholderFormat)
		snap.PerRequestVaultTTL = cfg.PerRequestVaultTTL.String()
		snap.AllowedUpstreams = append([]string(nil), cfg.AllowedUpstreamHosts...)
		snap.NERAllowedEngines = append([]string(nil), cfg.NER.AllowedEngines...)
		snap.NERExpectedModel = cfg.NER.ExpectedModelSHA256
		snap.NERMinConfidence = cfg.NER.MinConfidence
	}
	if activePol != nil {
		snap.ActivePolicyID = activePol.ProfileID
		snap.ActivePolicyHash = activePol.VersionHash
		snap.ActivePackIDs = append([]string(nil), activePol.PackIDs...)
		snap.Regulated = activePol.Regulated
		snap.NERRequired = activePol.NERRequired
	}
	b, err := yaml.Marshal(&snap)
	if err != nil {
		return nil, fmt.Errorf("marshal policy-snapshot.yaml: %w", err)
	}
	return b, nil
}

func sha256Prefixed(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
