//go:build !onnx || !cgo

package ner

import (
	"context"
	"errors"

	"compliance-gateway/gateway/internal/redact"
)

// GLiNERConfig configures the ONNX Runtime GLiNER-small-v2.1 INT8 engine.
type GLiNERConfig struct {
	ModelPath       string
	ModelSHA256     string
	TokenizerPath   string
	TokenizerSHA256 string
	Threshold       float64
	IntraOpThreads  int
	InterOpThreads  int
}

// GLiNEREngine stub for default pure-Go builds (CGO_ENABLED=0).
type GLiNEREngine struct{}

// NewGLiNEREngine returns an error when ONNX Runtime is not linked.
func NewGLiNEREngine(_ GLiNERConfig) (*GLiNEREngine, error) {
	return nil, errors.New("onnxruntime not linked (build with -tags onnx and CGO_ENABLED=1)")
}

func (e *GLiNEREngine) Name() string        { return EngineIDGLiNERSmallINT8 }
func (e *GLiNEREngine) ModelSHA256() string { return "" }
func (e *GLiNEREngine) Close()              {}
func (e *GLiNEREngine) Detect(_ context.Context, _ string) ([]redact.NERSpanWire, error) {
	return nil, errors.New("onnxruntime not linked")
}
