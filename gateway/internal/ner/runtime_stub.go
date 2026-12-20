//go:build !onnx || !cgo

// Package ner: default pure-Go stub (no ONNX Runtime linked).
package ner

import "errors"

// RuntimeLinked reports whether this binary was built with the ONNX Runtime C API.
const RuntimeLinked = false

// RuntimeVersion reports that ONNX Runtime is not linked into this build.
func RuntimeVersion() (string, error) {
	return "", errors.New("onnxruntime not linked (build with -tags onnx and CGO_ENABLED=1)")
}
