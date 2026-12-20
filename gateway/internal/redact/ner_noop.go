//go:build !onnx

package redact

// NewOptionalNER returns nil in the default pure-Go zero-CGO build.
func NewOptionalNER(_ string) (NERDetector, error) {
	return nil, nil
}
