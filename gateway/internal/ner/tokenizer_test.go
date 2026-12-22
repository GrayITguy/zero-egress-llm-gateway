package ner

import (
	"bufio"
	"encoding/json"
	"os"
	"testing"
)

func TestSplitWordsAndChunkerAndStoplist(t *testing.T) {
	words := SplitWords("Dr. O'Connor-Smith visited St. Mary's Hospital.")
	if len(words) == 0 {
		t.Fatal("expected non-empty words")
	}
	if words[0].Text != "Dr" || words[0].ByteStart != 0 || words[0].ByteEnd != 2 {
		t.Fatalf("unexpected first word: %+v", words[0])
	}

	// Chunker: short text stays 1 chunk
	short := "Patient John Doe admitted to Mercy Hospital."
	chunks := ChunkText(short, GLiNERChunkSize, GLiNERChunkOvlap)
	if len(chunks) != 1 || chunks[0].Text != short || chunks[0].ByteStart != 0 || chunks[0].ByteEnd != len(short) {
		t.Fatalf("unexpected short chunks: %+v", chunks)
	}

	// Stoplist & honorific strip & organization->FACILITY mapping
	sample := "Dr. Jane Smith at Acme Corp (MRN: 12345)"
	raw := []RawSpan{
		{Start: 0, End: 14, Label: "person", Score: 0.91},        // "Dr. Jane Smith" -> "Jane Smith"
		{Start: 18, End: 27, Label: "organization", Score: 0.85}, // "Acme Corp" -> FACILITY
		{Start: 29, End: 32, Label: "organization", Score: 0.80}, // "MRN" -> stoplisted
	}
	post := PostprocessSpans(sample, raw)
	if len(post) != 2 {
		t.Fatalf("expected 2 spans after stoplist, got %d: %+v", len(post), post)
	}
	if sample[post[0].Start:post[0].End] != "Jane Smith" || post[0].EntityType != "PERSON" {
		t.Fatalf("unexpected person span: %q (%s)", sample[post[0].Start:post[0].End], post[0].EntityType)
	}
	if sample[post[1].Start:post[1].End] != "Acme Corp" || post[1].EntityType != "FACILITY" {
		t.Fatalf("unexpected org->FACILITY span: %q (%s)", sample[post[1].Start:post[1].End], post[1].EntityType)
	}
}

func TestBuildSpanTensorsAndDecodeLogits(t *testing.T) {
	spanIdx, spanMask := BuildSpanTensors(3, 2)
	// Expected: (0,0)=true, (0,1)=true, (1,1)=true, (1,2)=true, (2,2)=true, (2,3)=false
	wantMask := []bool{true, true, true, true, true, false}
	if len(spanMask) != len(wantMask) || len(spanIdx) != 12 {
		t.Fatalf("unexpected span tensor lengths: idx=%d mask=%d", len(spanIdx), len(spanMask))
	}
	for i, w := range wantMask {
		if spanMask[i] != w {
			t.Fatalf("spanMask[%d]=%v want %v", i, spanMask[i], w)
		}
	}

	words := SplitWords("John Doe visited")
	// Shape [L=3, K=2, C=3] -> 18 floats; set (s=0, k=1, c=0 "person") logit = +2.0 (sigmoid ~0.88)
	logits := make([]float32, 3*2*3)
	for i := range logits {
		logits[i] = -5.0
	}
	logits[(0*2+1)*3+0] = 2.0
	decoded := DecodeGLiNERLogits(logits, 3, 2, 3, GLiNERLabels, words, 0.40)
	if len(decoded) != 1 || decoded[0].Label != "person" || decoded[0].Start != 0 || decoded[0].End != 8 {
		t.Fatalf("unexpected decoded spans: %+v", decoded)
	}
}

func TestTokenizerParityOptionalGolden(t *testing.T) {
	goldenPath := os.Getenv("CAG_PARITY_GOLDEN")
	tokPath := os.Getenv("CAG_PARITY_TOKENIZER")
	if goldenPath == "" || tokPath == "" {
		t.Skip("set CAG_PARITY_GOLDEN and CAG_PARITY_TOKENIZER to run full corpus parity check")
	}
	tok, err := LoadDebertaTokenizer(tokPath)
	if err != nil {
		t.Fatalf("load tokenizer: %v", err)
	}
	f, err := os.Open(goldenPath)
	if err != nil {
		t.Fatalf("open golden: %v", err)
	}
	defer f.Close()

	type sample struct {
		I     int      `json:"i"`
		Text  string   `json:"text"`
		Words []string `json:"words"`
		IDs   []int64  `json:"ids"`
		WMask []int64  `json:"wmask"`
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	total, wordMis, idMis, maskMis := 0, 0, 0, 0
	for sc.Scan() {
		var s sample
		if err := json.Unmarshal(sc.Bytes(), &s); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		total++
		wt := SplitWords(s.Text)
		if len(wt) > GLiNERMaxWords {
			wt = wt[:GLiNERMaxWords]
		}
		goWords := make([]string, len(wt))
		for i, w := range wt {
			goWords[i] = w.Text
		}
		if len(goWords) != len(s.Words) {
			wordMis++
			if wordMis <= 5 {
				t.Logf("WORD LEN MISMATCH sample %d: go=%d py=%d text=%q", s.I, len(goWords), len(s.Words), s.Text)
			}
		} else {
			for i := range goWords {
				if goWords[i] != s.Words[i] {
					wordMis++
					if wordMis <= 5 {
						t.Logf("WORD MISMATCH sample %d idx %d: go=%q py=%q", s.I, i, goWords[i], s.Words[i])
					}
					break
				}
			}
		}
		ids, _, wmask := tok.TokenizeGLiNER(GLiNERPromptWords, s.Words)
		if len(ids) != len(s.IDs) {
			idMis++
			if idMis <= 5 {
				t.Logf("ID LEN MISMATCH sample %d: go=%d py=%d text=%q\n  go=%v\n  py=%v", s.I, len(ids), len(s.IDs), s.Text, ids, s.IDs)
			}
		} else {
			for i := range ids {
				if ids[i] != s.IDs[i] {
					idMis++
					if idMis <= 5 {
						t.Logf("ID MISMATCH sample %d pos %d: go=%d py=%d text=%q", s.I, i, ids[i], s.IDs[i], s.Text)
					}
					break
				}
			}
		}
		if len(wmask) != len(s.WMask) {
			maskMis++
		} else {
			for i := range wmask {
				if wmask[i] != s.WMask[i] {
					maskMis++
					if maskMis <= 5 {
						t.Logf("WMASK MISMATCH sample %d pos %d: go=%d py=%d", s.I, i, wmask[i], s.WMask[i])
					}
					break
				}
			}
		}
	}
	t.Logf("PARITY SUMMARY: total=%d wordMis=%d idMis=%d maskMis=%d", total, wordMis, idMis, maskMis)
	if wordMis > 0 || idMis > 0 || maskMis > 0 {
		t.Fatalf("parity failed: wordMis=%d idMis=%d maskMis=%d", wordMis, idMis, maskMis)
	}
}
