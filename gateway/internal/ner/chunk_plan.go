package ner

import (
	"errors"
	"fmt"
	"unicode/utf8"
)

const (
	// DeBERTaMaxSubtokens is the DeBERTa-v2 positional window (512 subtokens,
	// including [CLS], the GLiNER prompt, and [SEP]).
	DeBERTaMaxSubtokens = 512

	// GLiNERMaxSegmentBytes is the hard per-segment ceiling. It matches the
	// sidecar's default 256 KiB request ceiling; larger segments are rejected.
	GLiNERMaxSegmentBytes = 256 << 10

	// GLiNERMaxChunksPerSegment bounds inference work per segment. A segment
	// needing more chunks is rejected, never truncated.
	GLiNERMaxChunksPerSegment = 96

	// glinerSubchunkWordOverlap is the word overlap between subtoken-driven
	// sub-chunks (must exceed GLiNERMaxWidth so boundary-spanning entities fit).
	glinerSubchunkWordOverlap = 24
)

var (
	// ErrNERSegmentTooLarge is returned when a segment exceeds the byte ceiling
	// or the maximum chunk count. The sidecar maps it to HTTP 413.
	ErrNERSegmentTooLarge = errors.New("ner segment exceeds safe size or chunk-count ceiling")

	// ErrNERTokenWindowExceeded is returned when a single unspaced word (plus the
	// GLiNER prompt) cannot fit inside DeBERTa's 512-subtoken window. The sidecar
	// maps it to HTTP 422.
	ErrNERTokenWindowExceeded = errors.New("ner word exceeds deberta 512-subtoken window")
)

// PlanGLiNERChunks splits the FULL segment into overlapping, word-aligned chunks
// that each fit inside both GLiNERMaxWords (384) and DeBERTaMaxSubtokens (512,
// prompt included). Nothing is ever dropped: the returned chunks cover every
// word of text, and consecutive chunks overlap so entities spanning a boundary
// appear intact in at least one chunk. subtokens(word) returns the number of
// subtokens the tokenizer produces for that word.
//
// Errors: ErrNERSegmentTooLarge or ErrNERTokenWindowExceeded (fail closed).
func PlanGLiNERChunks(text string, promptSubtokens int, subtokens func(word string) int) ([]TextChunk, error) {
	if text == "" {
		return nil, nil
	}
	if len(text) > GLiNERMaxSegmentBytes {
		return nil, fmt.Errorf("%w: segment_bytes=%d max=%d", ErrNERSegmentTooLarge, len(text), GLiNERMaxSegmentBytes)
	}
	words := SplitWords(text)
	if len(words) == 0 {
		return nil, nil
	}
	budget := DeBERTaMaxSubtokens - promptSubtokens
	if budget <= 0 {
		return nil, fmt.Errorf("%w: prompt_subtokens=%d", ErrNERTokenWindowExceeded, promptSubtokens)
	}
	cost := make([]int, len(words))
	for i, w := range words {
		c := subtokens(w.Text)
		if c < 1 {
			c = 1
		}
		if c > budget {
			return nil, fmt.Errorf("%w: word_index=%d word_subtokens=%d budget=%d", ErrNERTokenWindowExceeded, i, c, budget)
		}
		cost[i] = c
	}

	var chunks []TextChunk
	n := len(words)
	start := 0
	for start < n {
		end := start
		used := 0
		runes := 0
		prevEnd := words[start].ByteStart
		for end < n && end-start < GLiNERMaxWords {
			if used+cost[end] > budget {
				break
			}
			// Prefer the char-window size used by ML Eval, but never stop before
			// making progress; word/subtoken limits above are hard.
			gap := utf8.RuneCountInString(text[prevEnd:words[end].ByteEnd])
			if end > start && runes+gap > GLiNERChunkSize {
				break
			}
			runes += gap
			used += cost[end]
			prevEnd = words[end].ByteEnd
			end++
		}
		if end == start { // single word always fits (checked above)
			end = start + 1
		}
		bStart := words[start].ByteStart
		if len(chunks) == 0 {
			bStart = 0
		}
		bEnd := words[end-1].ByteEnd
		chunks = append(chunks, TextChunk{Text: text[bStart:bEnd], ByteStart: bStart, ByteEnd: bEnd})
		if len(chunks) > GLiNERMaxChunksPerSegment {
			return nil, fmt.Errorf("%w: chunks>%d", ErrNERSegmentTooLarge, GLiNERMaxChunksPerSegment)
		}
		if end >= n {
			break
		}
		// Overlap: back up by ~GLiNERChunkOvlap runes, at least glinerSubchunkWordOverlap
		// words when possible, but always advance.
		next := end
		back := 0
		for next > start+1 && (end-next < glinerSubchunkWordOverlap || back < GLiNERChunkOvlap) {
			next--
			back += utf8.RuneCountInString(text[words[next].ByteStart:words[next].ByteEnd]) + 1
		}
		// Never let the overlap consume more than half of this chunk, so progress
		// stays proportional to chunk size (bounded chunk count).
		if minNext := start + (end-start+1)/2; next < minNext {
			next = minNext
		}
		if next <= start {
			next = start + 1
		}
		start = next
	}
	// Extend the final chunk to the end of the text so trailing punctuation is kept.
	if len(chunks) > 0 {
		last := &chunks[len(chunks)-1]
		last.ByteEnd = len(text)
		last.Text = text[last.ByteStart:last.ByteEnd]
	}
	return chunks, nil
}
