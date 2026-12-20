//go:build onnx

package redact

import (
	"context"
	"errors"
)

// onnxNERStub is the build-tag-isolated extension point for future ONNX NER integration.
type onnxNERStub struct{}

func (onnxNERStub) Detect(_ context.Context, _ string) ([]Span, error) {
	return nil, errors.New("onnx NER runtime not configured")
}

// NewOptionalNER initializes the optional ONNX NER detector when built with -tags onnx.
func NewOptionalNER(_ string) (NERDetector, error) {
	return onnxNERStub{}, nil
}
