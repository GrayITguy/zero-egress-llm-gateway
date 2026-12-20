package nersidecar

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// VerifyModelWeightsSHA256 verifies the ONNX weights/model file at modelPath against
// expectedHex using streaming SHA-256 and constant-time digest comparison.
// It MUST succeed before the sidecar creates or binds its Unix Domain Socket.
func VerifyModelWeightsSHA256(modelPath, expectedHex string) error {
	cleanPath := filepath.Clean(strings.TrimSpace(modelPath))
	if cleanPath == "" || cleanPath == "." {
		return errors.New("model_path must not be empty")
	}

	normExpected := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(expectedHex)), "sha256:")
	if len(normExpected) != 64 {
		return errors.New("model_sha256 must be a 64-character hex SHA-256 digest")
	}
	expectedBytes, err := hex.DecodeString(normExpected)
	if err != nil {
		return fmt.Errorf("invalid model_sha256 hex: %w", err)
	}

	// #nosec G304 -- operator-configured startup model weights path verified by SHA-256.
	f, err := os.Open(cleanPath)
	if err != nil {
		return fmt.Errorf("open model weights: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat model weights: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("model_path must point to a regular file")
	}

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("hash model weights: %w", err)
	}
	actual := h.Sum(nil)

	if subtle.ConstantTimeCompare(actual, expectedBytes) != 1 {
		return errors.New("model weights SHA-256 digest mismatch")
	}
	return nil
}
