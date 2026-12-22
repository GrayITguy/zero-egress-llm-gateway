package ner

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func runeCounter(w string) int { return utf8.RuneCountInString(w) }

func filler(n int) string {
	unit := "The visit note records stable vitals and routine follow up care today. "
	var b strings.Builder
	for b.Len() < n {
		b.WriteString(unit)
	}
	return b.String()[:n]
}

// Every word of the segment must be covered by some chunk, chunks must be ordered,
// consecutive chunks must overlap, and offsets must be exact byte offsets.
func assertFullCoverage(t *testing.T, text string, chunks []TextChunk) {
	t.Helper()
	if len(chunks) == 0 {
		t.Fatalf("no chunks for non-empty text")
	}
	for i, ch := range chunks {
		if ch.Text != text[ch.ByteStart:ch.ByteEnd] {
			t.Fatalf("chunk %d text/offset mismatch", i)
		}
		if i > 0 && ch.ByteStart > chunks[i-1].ByteEnd {
			t.Fatalf("gap between chunk %d and %d: [%d,%d) then starts %d", i-1, i, chunks[i-1].ByteStart, chunks[i-1].ByteEnd, ch.ByteStart)
		}
		if i > 0 && ch.ByteStart >= chunks[i-1].ByteEnd {
			t.Fatalf("chunks %d/%d do not overlap", i-1, i)
		}
	}
	if chunks[0].ByteStart != 0 || chunks[len(chunks)-1].ByteEnd != len(text) {
		t.Fatalf("chunks do not span full text: first=%d last=%d len=%d", chunks[0].ByteStart, chunks[len(chunks)-1].ByteEnd, len(text))
	}
	for _, w := range SplitWords(text) {
		covered := false
		for _, ch := range chunks {
			if w.ByteStart >= ch.ByteStart && w.ByteEnd <= ch.ByteEnd {
				covered = true
				break
			}
		}
		if !covered {
			t.Fatalf("word at [%d,%d) not fully inside any chunk", w.ByteStart, w.ByteEnd)
		}
	}
}

func TestPlanGLiNERChunksCoversBeyond6000And20000(t *testing.T) {
	for _, target := range []int{6500, 20000} {
		text := filler(target) + " Patient Margaret Thompson was admitted. " + filler(1500)
		chunks, err := PlanGLiNERChunks(text, 12, runeCounter)
		if err != nil {
			t.Fatalf("target %d: %v", target, err)
		}
		if len(chunks) < 2 {
			t.Fatalf("target %d: expected multiple chunks, got %d", target, len(chunks))
		}
		assertFullCoverage(t, text, chunks)
		pos := strings.Index(text, "Margaret Thompson")
		found := false
		for _, ch := range chunks {
			if pos >= ch.ByteStart && pos+len("Margaret Thompson") <= ch.ByteEnd {
				found = true
			}
		}
		if !found {
			t.Fatalf("target %d: PHI not fully contained in any chunk", target)
		}
	}
}

func TestPlanGLiNERChunksBoundarySpanningEntityIntact(t *testing.T) {
	// Sweep the entity across every position around the first chunk boundary.
	base := filler(9000)
	for off := 600; off < 900; off += 3 {
		text := base[:off] + "Jonathan Rutherford-Smythe " + base[off+27:]
		chunks, err := PlanGLiNERChunks(text, 12, runeCounter)
		if err != nil {
			t.Fatalf("off %d: %v", off, err)
		}
		assertFullCoverage(t, text, chunks)
	}
}

func TestPlanGLiNERChunksDenseWordsRespectTokenWindow(t *testing.T) {
	// Dense punctuation: many short words per char -> word cap binds before char size.
	text := strings.Repeat("a,b;c:d|", 3000)
	chunks, err := PlanGLiNERChunks(text, 12, runeCounter)
	if err != nil {
		t.Fatalf("%v (words=%d)", err, len(SplitWords(text)))
	}
	assertFullCoverage(t, text, chunks)
	for i, ch := range chunks {
		if n := len(SplitWords(ch.Text)); n > GLiNERMaxWords {
			t.Fatalf("chunk %d has %d words > %d", i, n, GLiNERMaxWords)
		}
	}
	// Subtoken-heavy words: budget binds.
	heavy := func(w string) int { return 40 }
	text2 := filler(2500)
	chunks, err = PlanGLiNERChunks(text2, 12, heavy)
	if err != nil {
		t.Fatal(err)
	}
	assertFullCoverage(t, text2, chunks)
	for i, ch := range chunks {
		sum := 12
		for _, w := range SplitWords(ch.Text) {
			sum += heavy(w.Text)
		}
		if sum > DeBERTaMaxSubtokens {
			t.Fatalf("chunk %d subtokens %d > %d", i, sum, DeBERTaMaxSubtokens)
		}
	}
}

func TestPlanGLiNERChunksFailClosedCeilings(t *testing.T) {
	// Single adversarial unspaced word exceeding the 512-subtoken window -> 422 class.
	giant := strings.Repeat("x", 700)
	if _, err := PlanGLiNERChunks("Patient "+giant+" seen.", 12, runeCounter); !errors.Is(err, ErrNERTokenWindowExceeded) {
		t.Fatalf("expected ErrNERTokenWindowExceeded, got %v", err)
	}
	// Segment byte ceiling -> 413 class.
	if _, err := PlanGLiNERChunks(filler(GLiNERMaxSegmentBytes+10), 12, runeCounter); !errors.Is(err, ErrNERSegmentTooLarge) {
		t.Fatalf("expected ErrNERSegmentTooLarge for byte ceiling, got %v", err)
	}
	// Chunk-count ceiling -> 413 class (subtoken-heavy words force many small chunks).
	heavy := func(w string) int { return 60 }
	if _, err := PlanGLiNERChunks(filler(200000), 12, heavy); !errors.Is(err, ErrNERSegmentTooLarge) {
		t.Fatalf("expected ErrNERSegmentTooLarge for chunk ceiling, got %v", err)
	}
}

func TestPlanGLiNERChunksRealTokenizer(t *testing.T) {
	path := os.Getenv("NER_TEST_TOKENIZER_PATH")
	if path == "" {
		// Default to the tokenizer checked into the repository, relative to this package.
		path = filepath.Join("..", "..", "..", "eval", "models", "gliner_small-v2.1-onnx", "tokenizer.json")
	}
	tok, err := LoadDebertaTokenizer(path)
	if err != nil {
		t.Skipf("tokenizer unavailable: %v", err)
	}
	promptIDs, _, _ := tok.TokenizeGLiNER(GLiNERPromptWords, nil)
	counter := func(w string) int { return len(tok.EncodeWord(w)) }
	text := filler(6500) + " Margaret Thompson " + filler(13500) + " Robert Chen " + filler(2000)
	chunks, err := PlanGLiNERChunks(text, len(promptIDs), counter)
	if err != nil {
		t.Fatal(err)
	}
	assertFullCoverage(t, text, chunks)
	for i, ch := range chunks {
		var ws []string
		for _, w := range SplitWords(ch.Text) {
			ws = append(ws, w.Text)
		}
		ids, _, _ := tok.TokenizeGLiNER(GLiNERPromptWords, ws)
		if len(ids) > DeBERTaMaxSubtokens || len(ws) > GLiNERMaxWords {
			t.Fatalf("chunk %d exceeds window: subtokens=%d words=%d", i, len(ids), len(ws))
		}
	}
}
