//go:build onnx && cgo

package ner

/*
#cgo CFLAGS: -I/opt/onnxruntime/include
#cgo LDFLAGS: -L/opt/onnxruntime/lib -lonnxruntime
#include <onnxruntime_c_api.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

typedef struct {
	const OrtApi* api;
	OrtEnv* env;
	OrtSessionOptions* opts;
	OrtSession* session;
	OrtMemoryInfo* mem_info;
} cag_ort_handle;

static char* cag_dup_status(const OrtApi* api, OrtStatus* st) {
	if (st == NULL) return NULL;
	const char* msg = api->GetErrorMessage(st);
	char* out = strdup(msg ? msg : "unknown onnxruntime error");
	api->ReleaseStatus(st);
	return out;
}

static char* cag_ort_create(const char* model_path, int intra_threads, int inter_threads, cag_ort_handle** out_handle) {
	const OrtApiBase* base = OrtGetApiBase();
	if (base == NULL || base->GetApi == NULL) {
		return strdup("OrtGetApiBase returned NULL");
	}
	const OrtApi* api = base->GetApi(ORT_API_VERSION);
	if (api == NULL) {
		return strdup("OrtApi for ORT_API_VERSION is NULL");
	}

	cag_ort_handle* h = (cag_ort_handle*)calloc(1, sizeof(cag_ort_handle));
	if (h == NULL) {
		return strdup("calloc cag_ort_handle failed");
	}
	h->api = api;

	OrtStatus* st = api->CreateEnv(ORT_LOGGING_LEVEL_ERROR, "cag-ner-sidecar", &h->env);
	if (st != NULL) {
		char* err = cag_dup_status(api, st);
		free(h);
		return err;
	}

	st = api->CreateSessionOptions(&h->opts);
	if (st != NULL) {
		char* err = cag_dup_status(api, st);
		api->ReleaseEnv(h->env);
		free(h);
		return err;
	}

	if (intra_threads > 0) {
		st = api->SetIntraOpNumThreads(h->opts, intra_threads);
		if (st != NULL) { api->ReleaseStatus(st); }
	}
	if (inter_threads > 0) {
		st = api->SetInterOpNumThreads(h->opts, inter_threads);
		if (st != NULL) { api->ReleaseStatus(st); }
	}
	st = api->SetSessionGraphOptimizationLevel(h->opts, ORT_ENABLE_ALL);
	if (st != NULL) { api->ReleaseStatus(st); }

	st = api->CreateSession(h->env, model_path, h->opts, &h->session);
	if (st != NULL) {
		char* err = cag_dup_status(api, st);
		api->ReleaseSessionOptions(h->opts);
		api->ReleaseEnv(h->env);
		free(h);
		return err;
	}

	st = api->CreateCpuMemoryInfo(OrtArenaAllocator, OrtMemTypeDefault, &h->mem_info);
	if (st != NULL) {
		char* err = cag_dup_status(api, st);
		api->ReleaseSession(h->session);
		api->ReleaseSessionOptions(h->opts);
		api->ReleaseEnv(h->env);
		free(h);
		return err;
	}

	*out_handle = h;
	return NULL;
}

static void cag_ort_destroy(cag_ort_handle* h) {
	if (h == NULL) return;
	if (h->mem_info != NULL) h->api->ReleaseMemoryInfo(h->mem_info);
	if (h->session != NULL) h->api->ReleaseSession(h->session);
	if (h->opts != NULL) h->api->ReleaseSessionOptions(h->opts);
	if (h->env != NULL) h->api->ReleaseEnv(h->env);
	free(h);
}

static char* cag_ort_run_gliner(
	cag_ort_handle* h,
	const int64_t* input_ids,
	const int64_t* attention_mask,
	const int64_t* words_mask,
	int64_t seq_len,
	const int64_t* text_lengths,
	const int64_t* span_idx,
	const bool* span_mask,
	int64_t num_spans,
	float** out_logits,
	int64_t out_dims[4]
) {
	const OrtApi* api = h->api;
	OrtValue* inputs[6] = {NULL, NULL, NULL, NULL, NULL, NULL};
	OrtValue* output = NULL;
	char* err = NULL;

	const int64_t seq_shape[2] = {1, seq_len};
	const int64_t len_shape[2] = {1, 1};
	const int64_t sidx_shape[3] = {1, num_spans, 2};
	const int64_t smask_shape[2] = {1, num_spans};

	OrtStatus* st = api->CreateTensorWithDataAsOrtValue(
		h->mem_info, (void*)input_ids, (size_t)seq_len * sizeof(int64_t),
		seq_shape, 2, ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64, &inputs[0]);
	if (st != NULL) { err = cag_dup_status(api, st); goto cleanup; }

	st = api->CreateTensorWithDataAsOrtValue(
		h->mem_info, (void*)attention_mask, (size_t)seq_len * sizeof(int64_t),
		seq_shape, 2, ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64, &inputs[1]);
	if (st != NULL) { err = cag_dup_status(api, st); goto cleanup; }

	st = api->CreateTensorWithDataAsOrtValue(
		h->mem_info, (void*)words_mask, (size_t)seq_len * sizeof(int64_t),
		seq_shape, 2, ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64, &inputs[2]);
	if (st != NULL) { err = cag_dup_status(api, st); goto cleanup; }

	st = api->CreateTensorWithDataAsOrtValue(
		h->mem_info, (void*)text_lengths, sizeof(int64_t),
		len_shape, 2, ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64, &inputs[3]);
	if (st != NULL) { err = cag_dup_status(api, st); goto cleanup; }

	st = api->CreateTensorWithDataAsOrtValue(
		h->mem_info, (void*)span_idx, (size_t)(num_spans * 2) * sizeof(int64_t),
		sidx_shape, 3, ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64, &inputs[4]);
	if (st != NULL) { err = cag_dup_status(api, st); goto cleanup; }

	st = api->CreateTensorWithDataAsOrtValue(
		h->mem_info, (void*)span_mask, (size_t)num_spans * sizeof(bool),
		smask_shape, 2, ONNX_TENSOR_ELEMENT_DATA_TYPE_BOOL, &inputs[5]);
	if (st != NULL) { err = cag_dup_status(api, st); goto cleanup; }

	{
		const char* input_names[6] = {
			"input_ids", "attention_mask", "words_mask",
			"text_lengths", "span_idx", "span_mask"
		};
		const char* output_names[1] = {"logits"};
		st = api->Run(h->session, NULL, input_names, (const OrtValue* const*)inputs, 6, output_names, 1, &output);
		if (st != NULL) { err = cag_dup_status(api, st); goto cleanup; }
	}

	{
		OrtTensorTypeAndShapeInfo* info = NULL;
		st = api->GetTensorTypeAndShape(output, &info);
		if (st != NULL) { err = cag_dup_status(api, st); goto cleanup; }

		size_t ndims = 0;
		st = api->GetDimensionsCount(info, &ndims);
		if (st != NULL || ndims != 4) {
			api->ReleaseTensorTypeAndShapeInfo(info);
			err = st != NULL ? cag_dup_status(api, st) : strdup("unexpected logits tensor rank (expected 4)");
			goto cleanup;
		}
		st = api->GetDimensions(info, out_dims, 4);
		api->ReleaseTensorTypeAndShapeInfo(info);
		if (st != NULL) { err = cag_dup_status(api, st); goto cleanup; }

		int64_t total = out_dims[0] * out_dims[1] * out_dims[2] * out_dims[3];
		if (total <= 0) {
			err = strdup("empty logits tensor");
			goto cleanup;
		}
		float* data_ptr = NULL;
		st = api->GetTensorMutableData(output, (void**)&data_ptr);
		if (st != NULL) { err = cag_dup_status(api, st); goto cleanup; }

		float* copy_buf = (float*)malloc((size_t)total * sizeof(float));
		if (copy_buf == NULL) {
			err = strdup("malloc logits buffer failed");
			goto cleanup;
		}
		memcpy(copy_buf, data_ptr, (size_t)total * sizeof(float));
		*out_logits = copy_buf;
	}

cleanup:
	for (int i = 0; i < 6; i++) {
		if (inputs[i] != NULL) api->ReleaseValue(inputs[i]);
	}
	if (output != NULL) api->ReleaseValue(output);
	return err;
}
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"unsafe"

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

// GLiNEREngine executes real INT8 ONNX inference for GLiNER-small-v2.1 using
// the pinned Microsoft ONNX Runtime C API v1.32.0.
type GLiNEREngine struct {
	mu          sync.RWMutex
	handle      *C.cag_ort_handle
	tokenizer   *DebertaTokenizer
	modelSHA256 string
	threshold   float64

	promptSubtokens int
}

// NewGLiNEREngine verifies both model_int8.onnx and tokenizer.json SHA-256 digests,
// loads the pure-Go DeBERTa-v2 Unigram tokenizer, and initializes the ONNX Runtime session.
func NewGLiNEREngine(cfg GLiNERConfig) (*GLiNEREngine, error) {
	verifiedModelHex, err := VerifyFileSHA256(cfg.ModelPath, cfg.ModelSHA256)
	if err != nil {
		return nil, fmt.Errorf("verify model weights: %w", err)
	}
	if _, err := VerifyFileSHA256(cfg.TokenizerPath, cfg.TokenizerSHA256); err != nil {
		return nil, fmt.Errorf("verify tokenizer: %w", err)
	}
	tok, err := LoadDebertaTokenizer(cfg.TokenizerPath)
	if err != nil {
		return nil, fmt.Errorf("load tokenizer: %w", err)
	}

	threshold := cfg.Threshold
	if threshold <= 0 || threshold > 1 {
		threshold = GLiNERDefaultConf
	}
	intra := cfg.IntraOpThreads
	if intra <= 0 {
		intra = runtime.NumCPU()
		if intra > 4 {
			intra = 4
		}
		if intra < 1 {
			intra = 1
		}
	}
	inter := cfg.InterOpThreads
	if inter <= 0 {
		inter = 1
	}

	cPath := C.CString(cfg.ModelPath)
	defer C.free(unsafe.Pointer(cPath))

	var handle *C.cag_ort_handle
	if cErr := C.cag_ort_create(cPath, C.int(intra), C.int(inter), &handle); cErr != nil {
		defer C.free(unsafe.Pointer(cErr))
		return nil, fmt.Errorf("onnxruntime create session: %s", C.GoString(cErr))
	}

	promptIDs, _, _ := tok.TokenizeGLiNER(GLiNERPromptWords, nil)
	return &GLiNEREngine{
		handle:          handle,
		tokenizer:       tok,
		modelSHA256:     verifiedModelHex,
		threshold:       threshold,
		promptSubtokens: len(promptIDs),
	}, nil
}

// wordSubtokens returns the subtoken count of one GLiNER word.
func (e *GLiNEREngine) wordSubtokens(word string) int {
	return len(e.tokenizer.EncodeWord(word))
}

// Name returns the exact verified ML engine identifier.
func (e *GLiNEREngine) Name() string {
	return EngineIDGLiNERSmallINT8
}

// ModelSHA256 returns the verified 64-character lowercase hex SHA-256 of model_int8.onnx.
func (e *GLiNEREngine) ModelSHA256() string {
	return e.modelSHA256
}

// MinConfidence returns the effective confidence threshold applied during span decoding.
func (e *GLiNEREngine) MinConfidence() float64 {
	return e.threshold
}

// Close releases the underlying ONNX Runtime session and environment.
func (e *GLiNEREngine) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.handle != nil {
		C.cag_ort_destroy(e.handle)
		e.handle = nil
	}
}

func (e *GLiNEREngine) runChunk(ctx context.Context, chunkText string) ([]RawSpan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	words := SplitWords(chunkText)
	if len(words) == 0 {
		return nil, nil
	}
	// Fail closed instead of silently truncating: PlanGLiNERChunks guarantees these
	// limits, and this is a defense-in-depth check.
	if len(words) > GLiNERMaxWords {
		return nil, fmt.Errorf("%w: chunk_words=%d max=%d", ErrNERSegmentTooLarge, len(words), GLiNERMaxWords)
	}
	wordTexts := make([]string, len(words))
	for i, w := range words {
		wordTexts[i] = w.Text
	}

	inputIDs, attentionMask, wordsMask := e.tokenizer.TokenizeGLiNER(GLiNERPromptWords, wordTexts)
	if len(inputIDs) > DeBERTaMaxSubtokens {
		return nil, fmt.Errorf("%w: chunk_subtokens=%d max=%d", ErrNERTokenWindowExceeded, len(inputIDs), DeBERTaMaxSubtokens)
	}
	if len(inputIDs) == 0 {
		return nil, nil
	}
	numWords := len(words)
	spanIdx, spanMask := BuildSpanTensors(numWords, GLiNERMaxWidth)
	textLengths := []int64{int64(numWords)}
	numSpans := numWords * GLiNERMaxWidth

	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.handle == nil {
		return nil, errors.New("onnxruntime engine is closed")
	}

	var outPtr *C.float
	var outDims [4]C.int64_t

	cErr := C.cag_ort_run_gliner(
		e.handle,
		(*C.int64_t)(unsafe.Pointer(&inputIDs[0])),
		(*C.int64_t)(unsafe.Pointer(&attentionMask[0])),
		(*C.int64_t)(unsafe.Pointer(&wordsMask[0])),
		C.int64_t(len(inputIDs)),
		(*C.int64_t)(unsafe.Pointer(&textLengths[0])),
		(*C.int64_t)(unsafe.Pointer(&spanIdx[0])),
		(*C.bool)(unsafe.Pointer(&spanMask[0])),
		C.int64_t(numSpans),
		&outPtr,
		&outDims[0],
	)
	if cErr != nil {
		defer C.free(unsafe.Pointer(cErr))
		return nil, fmt.Errorf("onnxruntime run: %s", C.GoString(cErr))
	}
	defer C.free(unsafe.Pointer(outPtr))

	L := int(outDims[1])
	K := int(outDims[2])
	Cdim := int(outDims[3])
	total := int(outDims[0]) * L * K * Cdim
	logits := unsafe.Slice((*float32)(unsafe.Pointer(outPtr)), total)

	return DecodeGLiNERLogits(logits, L, K, Cdim, GLiNERLabels, words, e.threshold), nil
}

// Detect runs chunked GLiNER INT8 ONNX inference and postprocessing on text.
func (e *GLiNEREngine) Detect(ctx context.Context, text string) ([]redact.NERSpanWire, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if text == "" {
		return nil, nil
	}

	// CSA B1: never silently truncate. The full segment is split into overlapping
	// chunks that each fit the 384-word / 512-subtoken window; segments that cannot
	// be processed safely return an error (sidecar -> HTTP 413/422 -> gateway fail closed).
	scanText := text
	chunks, err := PlanGLiNERChunks(text, e.promptSubtokens, e.wordSubtokens)
	if err != nil {
		return nil, err
	}
	if len(chunks) == 0 {
		return nil, nil
	}

	var allRaw []RawSpan
	lastIdx := len(chunks) - 1
	for idx, ch := range chunks {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		chunkSpans, err := e.runChunk(ctx, ch.Text)
		if err != nil {
			return nil, err
		}
		for _, sp := range chunkSpans {
			sp.StartEdge = idx > 0 && strings.TrimSpace(ch.Text[:sp.Start]) == ""
			sp.EndEdge = idx < lastIdx && strings.TrimSpace(ch.Text[sp.End:]) == ""
			sp.Start += ch.ByteStart
			sp.End += ch.ByteStart
			allRaw = append(allRaw, sp)
		}
	}

	if len(chunks) > 1 {
		allRaw = DeduplicateChunkSpans(allRaw)
	}
	return PostprocessSpans(scanText, allRaw), nil
}
