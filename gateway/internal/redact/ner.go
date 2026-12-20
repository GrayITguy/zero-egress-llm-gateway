package redact

import "context"

// NERDetector is the isolated extension interface for future optional ML/ONNX NER.
// Default builds compile with CGO_ENABLED=0 and a zero-dependency no-op implementation.
type NERDetector interface {
	Detect(ctx context.Context, text string) ([]Span, error)
}
