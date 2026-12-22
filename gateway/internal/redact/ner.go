package redact

import "context"

// NERDetector is the isolated extension interface for optional/regulated Tier 2 NER.
// Default builds compile with CGO_ENABLED=0 and pure Go (UDS sidecar or no-op).
type NERDetector interface {
	Detect(ctx context.Context, text string) ([]Span, error)
}

// BatchNERDetector batches all eligible post-Tier-1 prose segments from a single
// gateway request into one RPC to the isolated Tier 2 NER sidecar.
type BatchNERDetector interface {
	DetectBatch(ctx context.Context, texts []string) ([][]Span, error)
}
