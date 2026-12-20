//go:build onnx && cgo

// Package ner holds the Tier 2 NER ONNX Runtime binding used ONLY by the
// isolated ner-sidecar binary. PR #6 Phase 1 is a container/linkage spike:
// it proves the pinned Microsoft ONNX Runtime C API loads and executes inside
// the FROM scratch sidecar image. Model inference lands in Phase 2.
//
// The core gateway never imports this package, and default builds
// (CGO_ENABLED=0, no "onnx" tag) compile only the stub in runtime_stub.go.
package ner

/*
#cgo CFLAGS: -I/opt/onnxruntime/include
#cgo LDFLAGS: -L/opt/onnxruntime/lib -lonnxruntime
#include <onnxruntime_c_api.h>

static const char* cag_ort_version(void) {
	const OrtApiBase* base = OrtGetApiBase();
	if (base == NULL || base->GetVersionString == NULL) {
		return NULL;
	}
	return base->GetVersionString();
}
*/
import "C"

import "errors"

// RuntimeLinked reports whether this binary was built with the ONNX Runtime C API.
const RuntimeLinked = true

// RuntimeVersion returns the version string reported by the loaded
// libonnxruntime.so via OrtGetApiBase()->GetVersionString().
func RuntimeVersion() (string, error) {
	v := C.cag_ort_version()
	if v == nil {
		return "", errors.New("onnxruntime OrtGetApiBase returned no version")
	}
	return C.GoString(v), nil
}
