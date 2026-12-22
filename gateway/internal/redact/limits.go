package redact

import (
	"errors"
	"fmt"
	"unicode"
)

const (
	// MaxRedactionPayloadBytes is the hard fail-closed payload ceiling (256 KiB)
	// per GO_PARSING_SPEC_V02.md Section 4.4 / Section 6.3.
	MaxRedactionPayloadBytes = 256 << 10

	// MaxUnspacedTokenChars is the fail-closed ceiling for a single unspaced token
	// (prevents DeBERTa 512-subtoken window overflow DoS).
	MaxUnspacedTokenChars = 1200

	// MaxSubtokensPerWord is the DeBERTa-v2 positional window ceiling.
	MaxSubtokensPerWord = 512

	// NERChunkWords and NERChunkOverlapWords match GO_PARSING_SPEC_V02.md Section 5.
	NERChunkWords        = 240
	NERChunkOverlapWords = 32

	// MaxNERChunks is the hard fail-closed ceiling on estimated NER chunks per segment/request.
	MaxNERChunks = 96
)

var (
	ErrPayloadTooLarge      = errors.New("payload exceeds 256 KiB fail-closed ceiling")
	ErrUnspacedTokenTooLong = errors.New("unspaced token exceeds 512-subtoken / 1200-char fail-closed ceiling")
	ErrChunkLimitExceeded   = errors.New("estimated NER chunks exceed 96-chunk fail-closed ceiling")
)

// ValidatePayloadSize enforces the 256 KiB fail-closed request payload cap.
func ValidatePayloadSize(n int) error {
	if n > MaxRedactionPayloadBytes {
		return fmt.Errorf("%w: %w (%d > %d)", ErrFailClosed, ErrPayloadTooLarge, n, MaxRedactionPayloadBytes)
	}
	return nil
}

// ValidateTextLimits enforces all three P0 fail-closed ceilings on a text segment:
//   - Byte length <= 256 KiB
//   - No single unspaced token >= 1,200 chars (512-subtoken window guard)
//   - Estimated NER chunks <= 96 (at 240 words/chunk, 32-word overlap)
func ValidateTextLimits(text string) error {
	if len(text) > MaxRedactionPayloadBytes {
		return fmt.Errorf("%w: %w (%d > %d)", ErrFailClosed, ErrPayloadTooLarge, len(text), MaxRedactionPayloadBytes)
	}
	if text == "" {
		return nil
	}

	words := 0
	inWord := false
	wordRunes := 0
	for _, r := range text {
		if unicode.IsSpace(r) {
			inWord = false
			wordRunes = 0
			continue
		}
		if !inWord {
			inWord = true
			words++
		}
		wordRunes++
		if wordRunes >= MaxUnspacedTokenChars {
			return fmt.Errorf("%w: %w (token_chars>=%d)", ErrFailClosed, ErrUnspacedTokenTooLong, MaxUnspacedTokenChars)
		}
	}

	if chunks := EstimateNERChunks(words); chunks > MaxNERChunks {
		return fmt.Errorf("%w: %w (%d > %d)", ErrFailClosed, ErrChunkLimitExceeded, chunks, MaxNERChunks)
	}
	return nil
}

// EstimateNERChunks computes the estimated chunk count for wordCount words using
// max_words_per_chunk=240 and chunk_word_overlap=32.
func EstimateNERChunks(wordCount int) int {
	if wordCount <= 0 {
		return 0
	}
	if wordCount <= NERChunkWords {
		return 1
	}
	step := NERChunkWords - NERChunkOverlapWords
	return 1 + (wordCount-NERChunkWords+step-1)/step
}
