package auditverify

import (
	"archive/zip"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxEvidenceZipFileBytes  = 64 << 20 // 64 MiB per-entry safety cap against zip bombs
	maxEvidenceZipTotalBytes = 64 << 20 // 64 MiB hard cap on total decompressed bytes across all entries
)

// evidencePackEntries is the exact set of files a signed evidence pack contains.
var evidencePackEntries = map[string]bool{
	"manifest.json":            true,
	"manifest.sig":             true,
	"audit-slice.ndjson":       true,
	"verification-report.json": true,
	"policy-snapshot.yaml":     true,
}

// EvidenceReport is the structured offline verification result for --evidence-pack.
type EvidenceReport struct {
	Tool            string  `json:"tool"`
	Version         string  `json:"version"`
	EvidencePack    string  `json:"evidence_pack"`
	Status          string  `json:"status"`
	ExitCode        int     `json:"exit_code"`
	SignatureValid  bool    `json:"signature_valid"`
	FilesVerified   int     `json:"files_verified"`
	RecordsVerified int64   `json:"records_verified"`
	SeqStart        int     `json:"seq_start"`
	SeqEnd          int     `json:"seq_end"`
	FirstEntryHash  string  `json:"first_entry_hash,omitempty"`
	LastEntryHash   string  `json:"last_entry_hash,omitempty"`
	AuditReport     *Report `json:"audit_report,omitempty"`
	FailureReason   string  `json:"failure_reason,omitempty"`
}

type evidenceManifest struct {
	SchemaVersion   string            `json:"schema_version"`
	GeneratedAt     string            `json:"generated_at"`
	WindowFrom      string            `json:"window_from"`
	WindowTo        string            `json:"window_to"`
	SeqStart        int               `json:"seq_start"`
	SeqEnd          int               `json:"seq_end"`
	RecordCount     int64             `json:"record_count"`
	GenesisPrevHash string            `json:"genesis_prev_hash"`
	FirstEntryHash  string            `json:"first_entry_hash"`
	LastEntryHash   string            `json:"last_entry_hash"`
	Files           map[string]string `json:"files"`
}

// VerifyEvidencePack performs offline cryptographic verification of a signed Auditor Evidence Pack (.zip):
//  1. Verifies manifest.sig == HMAC-SHA256(hmacKey, manifest.json) in constant time.
//  2. Verifies SHA-256 of audit-slice.ndjson, verification-report.json, and policy-snapshot.yaml against manifest.json.
//  3. Runs auditverify.Verify over audit-slice.ndjson and confirms record_count, seq_start..seq_end, and last_entry_hash.
func VerifyEvidencePack(zipPath string, hmacKey []byte) EvidenceReport {
	rep := EvidenceReport{
		Tool:         ToolName,
		Version:      ToolVersion,
		EvidencePack: zipPath,
		Status:       "FAIL",
		ExitCode:     ExitTamperOrBreak,
	}
	if len(hmacKey) < MinHMACKeyBytes {
		rep.ExitCode = ExitCLIUsageOrIO
		rep.FailureReason = fmt.Sprintf("HMAC signing key must be at least %d bytes", MinHMACKeyBytes)
		return rep
	}

	zr, err := zip.OpenReader(filepath.Clean(zipPath))
	if err != nil {
		rep.ExitCode = ExitCLIUsageOrIO
		rep.FailureReason = fmt.Sprintf("open zip: %v", err)
		return rep
	}
	defer zr.Close()

	if len(zr.File) != len(evidencePackEntries) {
		rep.ExitCode = ExitSchemaOrParse
		rep.FailureReason = fmt.Sprintf("evidence pack must contain exactly %d entries, found %d", len(evidencePackEntries), len(zr.File))
		return rep
	}

	files := make(map[string][]byte, len(zr.File))
	var totalBytes int64
	for _, zf := range zr.File {
		if !evidencePackEntries[zf.Name] {
			rep.ExitCode = ExitSchemaOrParse
			rep.FailureReason = fmt.Sprintf("unexpected zip entry %q", zf.Name)
			return rep
		}
		if _, dup := files[zf.Name]; dup {
			rep.ExitCode = ExitSchemaOrParse
			rep.FailureReason = fmt.Sprintf("duplicate zip entry %q", zf.Name)
			return rep
		}
		rc, err := zf.Open()
		if err != nil {
			rep.ExitCode = ExitSchemaOrParse
			rep.FailureReason = fmt.Sprintf("open zip entry %q: %v", zf.Name, err)
			return rep
		}
		remaining := maxEvidenceZipTotalBytes - totalBytes
		readLimit := int64(maxEvidenceZipFileBytes)
		if remaining < readLimit {
			readLimit = remaining
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, readLimit+1))
		_ = rc.Close()
		if readErr != nil {
			rep.ExitCode = ExitSchemaOrParse
			rep.FailureReason = fmt.Sprintf("read zip entry %q: %v", zf.Name, readErr)
			return rep
		}
		if int64(len(data)) > readLimit {
			rep.ExitCode = ExitSchemaOrParse
			if remaining < maxEvidenceZipFileBytes {
				rep.FailureReason = fmt.Sprintf("evidence pack exceeds %d byte total decompressed size cap", maxEvidenceZipTotalBytes)
			} else {
				rep.FailureReason = fmt.Sprintf("zip entry %q exceeds max allowed size", zf.Name)
			}
			return rep
		}
		totalBytes += int64(len(data))
		files[zf.Name] = data
	}

	required := []string{"manifest.json", "manifest.sig", "audit-slice.ndjson", "verification-report.json", "policy-snapshot.yaml"}
	for _, name := range required {
		if _, ok := files[name]; !ok {
			rep.ExitCode = ExitSchemaOrParse
			rep.FailureReason = fmt.Sprintf("missing required evidence pack entry %q", name)
			return rep
		}
	}

	// 1. Verify HMAC-SHA256 signature of exact manifest.json bytes in constant time.
	manifestBytes := files["manifest.json"]
	gotSigHex := strings.ToLower(strings.TrimSpace(string(files["manifest.sig"])))
	gotSig, err := hex.DecodeString(gotSigHex)
	if err != nil || len(gotSig) != sha256.Size {
		rep.FailureReason = "manifest.sig is not a valid 64-char hex HMAC-SHA256"
		return rep
	}
	mac := hmac.New(sha256.New, hmacKey)
	mac.Write(manifestBytes)
	expectedSig := mac.Sum(nil)
	if subtle.ConstantTimeCompare(gotSig, expectedSig) != 1 {
		rep.FailureReason = "manifest.sig HMAC-SHA256 mismatch (manifest tampered or wrong key)"
		return rep
	}
	rep.SignatureValid = true

	// 2. Parse manifest.json and verify SHA-256 of every non-manifest artifact.
	var mf evidenceManifest
	if err := json.Unmarshal(manifestBytes, &mf); err != nil {
		rep.ExitCode = ExitSchemaOrParse
		rep.FailureReason = fmt.Sprintf("parse manifest.json: %v", err)
		return rep
	}
	artifactNames := []string{"audit-slice.ndjson", "verification-report.json", "policy-snapshot.yaml"}
	for _, name := range artifactNames {
		wantDigest, ok := mf.Files[name]
		if !ok {
			rep.ExitCode = ExitSchemaOrParse
			rep.FailureReason = fmt.Sprintf("manifest.json missing file digest for %q", name)
			return rep
		}
		sum := sha256.Sum256(files[name])
		gotDigest := "sha256:" + hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(gotDigest), []byte(strings.ToLower(strings.TrimSpace(wantDigest)))) != 1 {
			rep.FailureReason = fmt.Sprintf("SHA-256 mismatch for %q: manifest=%s actual=%s", name, wantDigest, gotDigest)
			return rep
		}
		rep.FilesVerified++
	}

	// 3. Verify seq_start..seq_end & record_count consistency and audit chain integrity.
	rep.SeqStart = mf.SeqStart
	rep.SeqEnd = mf.SeqEnd
	rep.FirstEntryHash = mf.FirstEntryHash
	rep.LastEntryHash = mf.LastEntryHash

	sliceBytes := files["audit-slice.ndjson"]
	if mf.RecordCount == 0 {
		if len(bytes.TrimSpace(sliceBytes)) != 0 {
			rep.FailureReason = "manifest claims record_count=0 but audit-slice.ndjson is non-empty"
			return rep
		}
		rep.Status = "PASS"
		rep.ExitCode = ExitPass
		return rep
	}

	if mf.SeqStart <= 0 || mf.SeqEnd < mf.SeqStart || int64(mf.SeqEnd-mf.SeqStart+1) < mf.RecordCount {
		rep.FailureReason = fmt.Sprintf("invalid manifest sequence bounds seq_start=%d seq_end=%d record_count=%d", mf.SeqStart, mf.SeqEnd, mf.RecordCount)
		return rep
	}

	genesis := mf.GenesisPrevHash
	if genesis == "" {
		genesis = "GENESIS"
	}
	auditRep := Verify(bytes.NewReader(sliceBytes), Options{
		Input:        "audit-slice.ndjson",
		GenesisHash:  genesis,
		StrictSchema: true,
		ExpectCount:  mf.RecordCount,
		ExpectTail:   mf.LastEntryHash,
	}, hmacKey)
	rep.AuditReport = &auditRep
	rep.RecordsVerified = auditRep.EntriesVerified

	if auditRep.ExitCode != ExitPass {
		rep.ExitCode = auditRep.ExitCode
		if auditRep.Failure != nil {
			rep.FailureReason = fmt.Sprintf("audit chain verification failed: %s (line %d)", auditRep.Failure.Code, auditRep.Failure.Line)
		} else {
			rep.FailureReason = "audit chain verification failed"
		}
		return rep
	}

	rep.Status = "PASS"
	rep.ExitCode = ExitPass
	return rep
}

// WriteEvidenceReport formats an EvidenceReport in text or json format.
func WriteEvidenceReport(w io.Writer, rep EvidenceReport, format string) error {
	if format == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	if rep.ExitCode == ExitPass {
		_, err := fmt.Fprintf(w,
			"%s v%s (evidence-pack)\nPack:             %s\nSignature valid:  %v\nFiles verified:   %d\nRecords verified: %d (seq %d..%d)\nLast entry_hash:  %s\nResult:           PASS (exit 0)\n",
			rep.Tool, rep.Version, rep.EvidencePack, rep.SignatureValid, rep.FilesVerified, rep.RecordsVerified, rep.SeqStart, rep.SeqEnd, rep.LastEntryHash,
		)
		return err
	}
	_, err := fmt.Fprintf(w,
		"%s v%s (evidence-pack)\nPack:             %s\nSignature valid:  %v\nFailure:          %s\nResult:           FAIL (exit %d)\n",
		rep.Tool, rep.Version, rep.EvidencePack, rep.SignatureValid, rep.FailureReason, rep.ExitCode,
	)
	return err
}

func loadKeyFromFile(path string) ([]byte, error) {
	// #nosec G304 -- operator-supplied CLI --key-file path.
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	return bytes.TrimRight(raw, "\r\n"), nil
}
