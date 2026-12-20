package ner

import (
	"math"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"compliance-gateway/gateway/internal/redact"
)

const (
	// EngineIDGLiNERSmallINT8 is the exact verified ML engine identifier for the
	// pinned GLiNER-small-v2.1 ONNX INT8 runtime.
	EngineIDGLiNERSmallINT8 = "onnx-gliner-small-v2.1-int8"

	GLiNERMaxWords    = 384
	GLiNERMaxWidth    = 12
	GLiNERChunkSize   = 750
	GLiNERChunkOvlap  = 60
	GLiNERMaxChars    = 6000
	GLiNERDefaultConf = 0.40
)

// GLiNERLabels is the exact scoped 3-label prompt set validated by ML Eval.
var GLiNERLabels = []string{"person", "hospital", "organization"}

// GLiNERPromptWords is the pre-built prompt token sequence prepended to every chunk.
var GLiNERPromptWords = []string{
	"<<ENT>>", "person",
	"<<ENT>>", "hospital",
	"<<ENT>>", "organization",
	"<<SEP>>",
}

// glinerLabelMap maps GLiNER labels to canonical gateway Tier 2 EntityTypes.
// Per CTO decision #1, "organization" maps to canonical "FACILITY" (compatible with
// hipaa-strict's closed Tier 2 allowlist).
var glinerLabelMap = map[string]string{
	"person":       "PERSON",
	"hospital":     "FACILITY",
	"organization": "FACILITY",
}

// reProtectedToken matches gateway Tier-1 placeholders (§P<seq>, §<hex>, [[PII:...]], <P:...)
// so GLiNER never emits a span overlapping an already-redacted placeholder token.
var reProtectedToken = regexp.MustCompile("(?:§~*P[0-9a-fA-F]+|§~*[0-9a-fA-F]{4,}|\\[\\[~*PII:[^\\]]*\\]\\]|\\[\\[~*PII_[A-Z0-9_]*|<~*P:)")

var rePersonHonorific = regexp.MustCompile("^(?:Dr|Mr|Mrs|Ms|Patient)\\.?\\s+")

// genericStoplist is ML Eval's exact 71-term domain-generic stoplist of non-identifying
// identifier labels, role nouns, and clinical dosing abbreviations.
var genericStoplist = map[string]bool{
	// identifier & form field labels (31)
	"mrn": true, "ssn": true, "dob": true, "ein": true, "npi": true, "dea": true,
	"mbi": true, "aba": true, "cpt": true, "icd": true, "icd-10": true, "icd10": true,
	"zip": true, "email": true, "phone": true, "address": true, "fax": true, "dos": true,
	"id": true, "member id": true, "account": true, "routing": true, "callback": true,
	"intake": true, "claim": true, "claims": true, "payer": true, "insurance": true,
	"notes": true, "summary": true, "task": true,
	// generic role nouns (23)
	"patient": true, "user": true, "assistant": true, "system": true, "reviewer": true,
	"provider": true, "attending": true, "subscriber": true, "applicant": true,
	"beneficiary": true, "client": true, "doctor": true, "nurse": true,
	"physician": true, "clinician": true, "rn": true, "md": true, "do": true,
	"np": true, "pa": true, "underwriter": true, "counsel": true, "opposing counsel": true,
	// clinical dosing & route abbreviations (17)
	"po": true, "bid": true, "tid": true, "qid": true, "prn": true, "sc": true,
	"iv": true, "im": true, "mg": true, "mcg": true, "ml": true, "po tid": true,
	"po bid": true, "po daily": true, "mcg po": true, "mg po": true, "sc nightly": true,
}

// WordToken is a single word split from text with exact UTF-8 byte offsets.
type WordToken struct {
	Text      string
	ByteStart int
	ByteEnd   int
}

func isWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsNumber(r) || r == '_'
}

// SplitWords matches GLiNER's WhitespaceTokenSplitter regex: \w+(?:[-_]\w+)*|\S
// using Unicode word characters and returning exact UTF-8 byte offsets.
func SplitWords(text string) []WordToken {
	if text == "" {
		return nil
	}
	var out []WordToken
	i := 0
	n := len(text)
	for i < n {
		r, sz := utf8.DecodeRuneInString(text[i:])
		if unicode.IsSpace(r) {
			i += sz
			continue
		}
		start := i
		if isWordRune(r) {
			i += sz
			for i < n {
				nr, nsz := utf8.DecodeRuneInString(text[i:])
				if isWordRune(nr) {
					i += nsz
					continue
				}
				if nr == '-' || nr == '_' {
					if i+nsz < n {
						nnr, _ := utf8.DecodeRuneInString(text[i+nsz:])
						if isWordRune(nnr) {
							i += nsz
							continue
						}
					}
				}
				break
			}
		} else {
			i += sz
		}
		out = append(out, WordToken{
			Text:      text[start:i],
			ByteStart: start,
			ByteEnd:   i,
		})
	}
	return out
}

// TextChunk is a character-chunked slice of text with exact UTF-8 byte offsets.
type TextChunk struct {
	Text      string
	ByteStart int
	ByteEnd   int
}

// TruncateRunes returns the prefix of s containing at most maxRunes Unicode code points.
func TruncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || len(s) <= maxRunes {
		return s
	}
	count := 0
	for idx := range s {
		if count == maxRunes {
			return s[:idx]
		}
		count++
	}
	return s
}

// ChunkText implements Presidio's CharacterBasedTextChunker (chunk_size=750,
// chunk_overlap=60, boundary_chars={' ', '\n'}) operating on Unicode code points
// and returning exact UTF-8 byte offsets.
func ChunkText(text string, chunkSize, chunkOverlap int) []TextChunk {
	if text == "" {
		return nil
	}
	if chunkSize <= 0 {
		chunkSize = GLiNERChunkSize
	}
	if chunkOverlap < 0 || chunkOverlap >= chunkSize {
		chunkOverlap = GLiNERChunkOvlap
	}

	runeOffsets := make([]int, 0, len(text)+1)
	runes := make([]rune, 0, len(text))
	for byteIdx, r := range text {
		runeOffsets = append(runeOffsets, byteIdx)
		runes = append(runes, r)
	}
	runeOffsets = append(runeOffsets, len(text))
	numRunes := len(runes)

	if numRunes <= chunkSize {
		return []TextChunk{{Text: text, ByteStart: 0, ByteEnd: len(text)}}
	}

	isBoundary := func(r rune) bool {
		return r == ' ' || r == '\n'
	}

	var chunks []TextChunk
	start := 0
	for start < numRunes {
		end := start + chunkSize
		if end > numRunes {
			end = numRunes
		}
		for end < numRunes && !isBoundary(runes[end]) {
			end++
		}
		bStart := runeOffsets[start]
		bEnd := runeOffsets[end]
		chunks = append(chunks, TextChunk{
			Text:      text[bStart:bEnd],
			ByteStart: bStart,
			ByteEnd:   bEnd,
		})
		if end >= numRunes {
			break
		}
		start = end - chunkOverlap
		if start < 0 {
			start = 0
		}
		for start < end && !isBoundary(runes[start]) {
			start++
		}
	}
	return chunks
}

// RawSpan is an internal decoded entity span before final postprocessing/dedup.
type RawSpan struct {
	Start     int
	End       int
	Label     string
	Score     float64
	StartEdge bool
	EndEdge   bool
}

// DeduplicateChunkSpans implements Presidio BaseTextChunker.deduplicate_overlapping_entities
// (overlap_threshold=0.5, same label, highest score wins unless cut at an inner chunk edge
// and strictly contained by a non-edge span).
func DeduplicateChunkSpans(spans []RawSpan) []RawSpan {
	if len(spans) <= 1 {
		return spans
	}
	order := make([]int, len(spans))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		return spans[order[a]].Score > spans[order[b]].Score
	})

	isDup := func(a, b RawSpan) bool {
		if a.Label != b.Label {
			return false
		}
		ovStart := a.Start
		if b.Start > ovStart {
			ovStart = b.Start
		}
		ovEnd := a.End
		if b.End < ovEnd {
			ovEnd = b.End
		}
		if ovStart >= ovEnd {
			return false
		}
		aLen := a.End - a.Start
		bLen := b.End - b.Start
		if aLen <= 0 || bLen <= 0 {
			return false
		}
		minLen := aLen
		if bLen < minLen {
			minLen = bLen
		}
		return float64(ovEnd-ovStart)/float64(minLen) > 0.5
	}

	completesCut := func(pred, kept RawSpan) bool {
		if pred.Start > kept.Start || pred.End < kept.End {
			return false
		}
		extStart := kept.StartEdge && !pred.StartEdge && pred.Start < kept.Start
		extEnd := kept.EndEdge && !pred.EndEdge && pred.End > kept.End
		return extStart || extEnd
	}

	unique := make([]RawSpan, 0, len(spans))
	for _, idx := range order {
		pred := spans[idx]
		var dups []int
		for ui, kept := range unique {
			if isDup(pred, kept) {
				dups = append(dups, ui)
			}
		}
		if len(dups) == 0 {
			unique = append(unique, pred)
		} else if len(dups) == 1 && completesCut(pred, unique[dups[0]]) {
			unique[dups[0]] = pred
		}
	}

	sort.SliceStable(unique, func(i, j int) bool {
		if unique[i].Start != unique[j].Start {
			return unique[i].Start < unique[j].Start
		}
		return unique[i].End < unique[j].End
	})
	return unique
}

// BuildSpanTensors generates GLiNER's span_idx ([numWords*maxWidth, 2]) and
// span_mask ([numWords*maxWidth]) in start-major, shorter-first order.
func BuildSpanTensors(numWords, maxWidth int) (spanIdx []int64, spanMask []bool) {
	numSpans := numWords * maxWidth
	spanIdx = make([]int64, numSpans*2)
	spanMask = make([]bool, numSpans)
	pos := 0
	for s := 0; s < numWords; s++ {
		for w := 0; w < maxWidth; w++ {
			e := s + w
			spanIdx[pos*2] = int64(s)
			spanIdx[pos*2+1] = int64(e)
			spanMask[pos] = e < numWords
			pos++
		}
	}
	return spanIdx, spanMask
}

type wordSpan struct {
	Start int
	End   int
	Label string
	Score float64
}

func isNestedWordSpan(a, b wordSpan) bool {
	return (a.Start <= b.Start && b.End <= a.End) || (b.Start <= a.Start && a.End <= b.End)
}

func hasOverlappingNested(a, b wordSpan, multiLabel bool) bool {
	if a.Start == b.Start && a.End == b.End {
		return !multiLabel
	}
	disjoint := a.Start > b.End || b.Start > a.End
	return !(disjoint || isNestedWordSpan(a, b))
}

// DecodeGLiNERLogits decodes a single-example logits buffer of shape [L, K, C]
// using sigmoid, threshold filtering (> threshold), flat_ner=false, multi_label=true,
// greedy overlap resolution by score descending, and maps word indices to UTF-8 byte offsets.
func DecodeGLiNERLogits(
	logits []float32,
	numWords, maxWidth, numClasses int,
	labels []string,
	words []WordToken,
	threshold float64,
) []RawSpan {
	if numWords == 0 || maxWidth == 0 || numClasses == 0 || len(words) == 0 {
		return nil
	}
	if len(logits) < numWords*maxWidth*numClasses {
		return nil
	}

	var candidates []wordSpan
	for s := 0; s < numWords; s++ {
		for k := 0; k < maxWidth; k++ {
			endWord := s + k
			if endWord >= numWords || endWord >= len(words) {
				continue
			}
			base := (s*maxWidth + k) * numClasses
			for c := 0; c < numClasses && c < len(labels); c++ {
				prob := 1.0 / (1.0 + math.Exp(-float64(logits[base+c])))
				if prob > threshold {
					candidates = append(candidates, wordSpan{
						Start: s,
						End:   endWord,
						Label: labels[c],
						Score: prob,
					})
				}
			}
		}
	}
	if len(candidates) == 0 {
		return nil
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].Score > candidates[j].Score
	})
	selected := make([]wordSpan, 0, len(candidates))
	for _, cand := range candidates {
		overlap := false
		for _, ex := range selected {
			if hasOverlappingNested(cand, ex, true) {
				overlap = true
				break
			}
		}
		if !overlap {
			selected = append(selected, cand)
		}
	}
	sort.SliceStable(selected, func(i, j int) bool {
		if selected[i].Start != selected[j].Start {
			return selected[i].Start < selected[j].Start
		}
		return selected[i].End < selected[j].End
	})

	out := make([]RawSpan, 0, len(selected))
	for _, sp := range selected {
		bStart := words[sp.Start].ByteStart
		bEnd := words[sp.End].ByteEnd
		if bEnd > bStart {
			out = append(out, RawSpan{
				Start: bStart,
				End:   bEnd,
				Label: sp.Label,
				Score: sp.Score,
			})
		}
	}
	return out
}

func trimSpanBytes(text string, s, e int) (int, int) {
	for s < e {
		r, sz := utf8.DecodeRuneInString(text[s:e])
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '"' || r == '\'' || r == '(' || r == '[' {
			s += sz
		} else {
			break
		}
	}
	for e > s {
		r, sz := utf8.DecodeLastRuneInString(text[s:e])
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '"' || r == '\'' || r == '.' || r == ',' || r == ';' || r == ':' || r == ')' || r == ']' {
			e -= sz
		} else {
			break
		}
	}
	return s, e
}

func isStoplisted(spanText string) bool {
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(spanText)))
	if len(fields) == 0 {
		return true
	}
	norm := strings.Join(fields, " ")
	if utf8.RuneCountInString(norm) <= 1 {
		return true
	}
	return genericStoplist[norm]
}

// PostprocessSpans applies ML Eval's exact label map (person->PERSON, hospital->FACILITY,
// organization->FACILITY), honorific stripping on PERSON, boundary punctuation trimming,
// and 71-term generic stoplist filtering.
func PostprocessSpans(text string, raw []RawSpan) []redact.NERSpanWire {
	if len(raw) == 0 {
		return nil
	}
	protected := reProtectedToken.FindAllStringIndex(text, -1)
	out := make([]redact.NERSpanWire, 0, len(raw))
	for _, sp := range raw {
		et, ok := glinerLabelMap[sp.Label]
		if !ok {
			continue
		}
		s, e := sp.Start, sp.End
		if s < 0 || e <= s || e > len(text) {
			continue
		}
		// Never emit spans overlapping an existing Tier-1 placeholder or spoof-escape token.
		// If a placeholder sits at the leading or trailing edge, trim it off; if interior, drop.
		dropProtected := false
		for _, pr := range protected {
			if s < pr[1] && e > pr[0] {
				if pr[0] <= s && pr[1] < e {
					s = pr[1]
				} else if pr[0] > s && pr[1] >= e {
					e = pr[0]
				} else {
					dropProtected = true
					break
				}
			}
		}
		if dropProtected || s >= e {
			continue
		}
		if et == "PERSON" {
			if loc := rePersonHonorific.FindStringIndex(text[s:e]); loc != nil && loc[0] == 0 {
				s += loc[1]
			}
		}
		s, e = trimSpanBytes(text, s, e)
		if e <= s {
			continue
		}
		if isStoplisted(text[s:e]) {
			continue
		}
		out = append(out, redact.NERSpanWire{
			Start:      s,
			End:        e,
			EntityType: et,
			Score:      sp.Score,
		})
	}
	return out
}
