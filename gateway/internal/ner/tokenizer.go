package ner

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	// DefaultGLiNERModelSHA256 is the pinned SHA-256 of onnx-community/gliner_small-v2.1 onnx/model_int8.onnx.
	DefaultGLiNERModelSHA256 = "c76c90920547fd937aaf505e7f2de5ec73168bf1c25abbb55a298104cb061400"
	// DefaultGLiNERTokenizerSHA256 is the pinned SHA-256 of onnx-community/gliner_small-v2.1 tokenizer.json.
	DefaultGLiNERTokenizerSHA256 = "677203884d026e721115cf0daccf70ec4239545a13d6619e3e66d7151e0c9ce3" // gitleaks:allow (public pinned SHA-256 digest of tokenizer.json, not a secret)

	unigramUnkPenalty = 10.0
	metaspaceRune     = "▁"
)

var reMultiSpace = regexp.MustCompile(" {2,}")

// VerifyFileSHA256 verifies a regular file against an expected 64-char hex SHA-256
// digest using streaming SHA-256 and constant-time comparison.
func VerifyFileSHA256(filePath, expectedHex string) (string, error) {
	cleanPath := filepath.Clean(strings.TrimSpace(filePath))
	if cleanPath == "" || cleanPath == "." {
		return "", errors.New("file path must not be empty")
	}
	normExpected := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(expectedHex)), "sha256:")
	if len(normExpected) != 64 {
		return "", errors.New("expected sha256 must be a 64-character hex digest")
	}
	expectedBytes, err := hex.DecodeString(normExpected)
	if err != nil {
		return "", fmt.Errorf("invalid expected sha256 hex: %w", err)
	}

	// #nosec G304 -- operator-configured startup artifact path verified by SHA-256.
	f, err := os.Open(cleanPath)
	if err != nil {
		return "", fmt.Errorf("open artifact: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("stat artifact: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("artifact path must point to a regular file")
	}

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash artifact: %w", err)
	}
	actual := h.Sum(nil)
	if subtle.ConstantTimeCompare(actual, expectedBytes) != 1 {
		return "", errors.New("artifact SHA-256 digest mismatch")
	}
	return normExpected, nil
}

// SentencePieceTrie implements the SentencePiece Precompiled charsmap normalizer
// using the standard Darts-clone double-array trie binary layout.
type SentencePieceTrie struct {
	units      []uint32
	normalized []byte
}

func parsePrecompiledCharsmap(b64 string) (*SentencePieceTrie, error) {
	if b64 == "" {
		return nil, nil
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("decode precompiled_charsmap base64: %w", err)
	}
	if len(raw) < 4 {
		return nil, errors.New("precompiled_charsmap too short")
	}
	trieSize := int(binary.LittleEndian.Uint32(raw[:4]))
	if trieSize < 0 || trieSize%4 != 0 || 4+trieSize > len(raw) {
		return nil, fmt.Errorf("invalid precompiled_charsmap trie size %d (total %d)", trieSize, len(raw))
	}
	numUnits := trieSize / 4
	units := make([]uint32, numUnits)
	for i := 0; i < numUnits; i++ {
		units[i] = binary.LittleEndian.Uint32(raw[4+i*4 : 4+(i+1)*4])
	}
	norm := make([]byte, len(raw)-(4+trieSize))
	copy(norm, raw[4+trieSize:])
	return &SentencePieceTrie{
		units:      units,
		normalized: norm,
	}, nil
}

func (t *SentencePieceTrie) commonPrefixSearch(key []byte) (bestLen int, bestVal int, found bool) {
	if t == nil || len(t.units) == 0 || len(key) == 0 {
		return 0, 0, false
	}
	nodePos := uint32(0)
	unit := t.units[nodePos]
	nodePos ^= (unit >> 10) << ((unit & (1 << 9)) >> 6)

	for i := 0; i < len(key); i++ {
		c := uint32(key[i])
		nodePos ^= c
		if int(nodePos) >= len(t.units) {
			break
		}
		unit = t.units[nodePos]
		if (unit & ((1 << 31) | 0xff)) != c {
			break
		}
		nodePos ^= (unit >> 10) << ((unit & (1 << 9)) >> 6)
		if (unit & (1 << 8)) != 0 {
			if int(nodePos) < len(t.units) {
				leafVal := int(t.units[nodePos] & ((1 << 31) - 1))
				bestLen = i + 1
				bestVal = leafVal
				found = true
			}
		}
	}
	return bestLen, bestVal, found
}

func (t *SentencePieceTrie) lookupNormalized(offset int) string {
	if offset < 0 || offset >= len(t.normalized) {
		return ""
	}
	end := offset
	for end < len(t.normalized) && t.normalized[end] != 0 {
		end++
	}
	return string(t.normalized[offset:end])
}

// Normalize applies SentencePiece precompiled charsmap replacement (longest-prefix match).
func (t *SentencePieceTrie) Normalize(s string) string {
	if t == nil || s == "" {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	bytes := []byte(s)
	for i := 0; i < len(bytes); {
		mLen, mVal, ok := t.commonPrefixSearch(bytes[i:])
		if ok && mLen > 0 {
			b.WriteString(t.lookupNormalized(mVal))
			i += mLen
		} else {
			_, rSize := utf8.DecodeRune(bytes[i:])
			if rSize <= 0 {
				rSize = 1
			}
			b.Write(bytes[i : i+rSize])
			i += rSize
		}
	}
	return b.String()
}

type unigramNode struct {
	children map[byte]*unigramNode
	tokenID  int32
	score    float64
	hasToken bool
}

// DebertaTokenizer is a pure-Go HuggingFace DeBERTa-v2 SentencePiece Unigram tokenizer
// loaded directly from tokenizer.json with zero external dependencies.
type DebertaTokenizer struct {
	clsID       int64
	sepID       int64
	padID       int64
	unkID       int64
	entID       int64
	glinerSepID int64
	addedTokens map[string]int64
	trie        *SentencePieceTrie
	vocabTrie   *unigramNode
	unkScore    float64
	maxPieceLen int
}

type hfTokenizerJSON struct {
	AddedTokens []struct {
		ID         int64  `json:"id"`
		Content    string `json:"content"`
		Special    bool   `json:"special"`
		Normalized bool   `json:"normalized"`
	} `json:"added_tokens"`
	Normalizer struct {
		Type        string `json:"type"`
		Normalizers []struct {
			Type                string `json:"type"`
			PrecompiledCharsmap string `json:"precompiled_charsmap"`
		} `json:"normalizers"`
	} `json:"normalizer"`
	Model struct {
		Type         string              `json:"type"`
		UnkID        int64               `json:"unk_id"`
		ByteFallback bool                `json:"byte_fallback"`
		Vocab        [][]json.RawMessage `json:"vocab"`
	} `json:"model"`
}

// LoadDebertaTokenizer loads and validates a HuggingFace DeBERTa-v2 Unigram tokenizer.json.
func LoadDebertaTokenizer(path string) (*DebertaTokenizer, error) {
	// #nosec G304 -- operator-configured startup tokenizer path verified by SHA-256.
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("read tokenizer.json: %w", err)
	}
	return ParseDebertaTokenizer(raw)
}

// ParseDebertaTokenizer parses a HuggingFace DeBERTa-v2 Unigram tokenizer.json from bytes.
func ParseDebertaTokenizer(raw []byte) (*DebertaTokenizer, error) {
	var hf hfTokenizerJSON
	if err := json.Unmarshal(raw, &hf); err != nil {
		return nil, fmt.Errorf("parse tokenizer.json: %w", err)
	}
	if hf.Model.Type != "Unigram" {
		return nil, fmt.Errorf("unsupported tokenizer model type %q (expected Unigram)", hf.Model.Type)
	}
	if len(hf.Model.Vocab) == 0 {
		return nil, errors.New("tokenizer.json has empty vocab")
	}

	var precompiledB64 string
	for _, n := range hf.Normalizer.Normalizers {
		if n.Type == "Precompiled" && n.PrecompiledCharsmap != "" {
			precompiledB64 = n.PrecompiledCharsmap
			break
		}
	}
	spTrie, err := parsePrecompiledCharsmap(precompiledB64)
	if err != nil {
		return nil, err
	}

	root := &unigramNode{}
	minScore := math.Inf(1)
	maxPieceLen := 0

	for idx, entry := range hf.Model.Vocab {
		if len(entry) != 2 {
			return nil, fmt.Errorf("invalid vocab entry at index %d", idx)
		}
		var piece string
		var score float64
		if err := json.Unmarshal(entry[0], &piece); err != nil {
			return nil, fmt.Errorf("invalid vocab piece at index %d: %w", idx, err)
		}
		if err := json.Unmarshal(entry[1], &score); err != nil {
			return nil, fmt.Errorf("invalid vocab score at index %d: %w", idx, err)
		}
		if piece == "" {
			continue
		}
		if score < minScore {
			minScore = score
		}
		if len(piece) > maxPieceLen {
			maxPieceLen = len(piece)
		}
		cur := root
		for i := 0; i < len(piece); i++ {
			b := piece[i]
			if cur.children == nil {
				cur.children = make(map[byte]*unigramNode, 2)
			}
			nxt := cur.children[b]
			if nxt == nil {
				nxt = &unigramNode{}
				cur.children[b] = nxt
			}
			cur = nxt
		}
		if !cur.hasToken {
			cur.tokenID = int32(idx)
			cur.score = score
			cur.hasToken = true
		}
	}

	added := make(map[string]int64, len(hf.AddedTokens))
	tok := &DebertaTokenizer{
		clsID:       1,
		sepID:       2,
		padID:       0,
		unkID:       hf.Model.UnkID,
		entID:       128002,
		glinerSepID: 128003,
		addedTokens: added,
		trie:        spTrie,
		vocabTrie:   root,
		unkScore:    minScore - unigramUnkPenalty,
		maxPieceLen: maxPieceLen,
	}

	for _, at := range hf.AddedTokens {
		added[at.Content] = at.ID
		switch at.Content {
		case "[CLS]":
			tok.clsID = at.ID
		case "[SEP]":
			tok.sepID = at.ID
		case "[PAD]":
			tok.padID = at.ID
		case "[UNK]":
			tok.unkID = at.ID
		case "<<ENT>>":
			tok.entID = at.ID
		case "<<SEP>>":
			tok.glinerSepID = at.ID
		}
	}

	return tok, nil
}

func (t *DebertaTokenizer) normalizeWord(word string) string {
	s := strings.TrimSpace(word)
	if s == "" {
		return ""
	}
	if t.trie != nil {
		s = t.trie.Normalize(s)
	}
	s = reMultiSpace.ReplaceAllString(s, " ")
	return s
}

func (t *DebertaTokenizer) encodeUnigram(s string) []int64 {
	n := len(s)
	if n == 0 {
		return nil
	}

	type dpNode struct {
		score   float64
		prevPos int
		tokenID int64
		isUnk   bool
		reached bool
	}
	best := make([]dpNode, n+1)
	for i := 1; i <= n; i++ {
		best[i].score = math.Inf(-1)
	}
	best[0] = dpNode{score: 0, prevPos: -1, reached: true}

	for pos := 0; pos < n; pos++ {
		if !best[pos].reached {
			continue
		}
		baseScore := best[pos].score

		cur := t.vocabTrie
		matchedAnySingleRune := false
		_, firstRuneSize := utf8.DecodeRuneInString(s[pos:])
		if firstRuneSize <= 0 {
			firstRuneSize = 1
		}

		for end := pos + 1; end <= n; end++ {
			if cur.children == nil {
				break
			}
			nxt := cur.children[s[end-1]]
			if nxt == nil {
				break
			}
			cur = nxt
			if cur.hasToken {
				candScore := baseScore + cur.score
				if !best[end].reached || candScore > best[end].score {
					best[end] = dpNode{
						score:   candScore,
						prevPos: pos,
						tokenID: int64(cur.tokenID),
						isUnk:   false,
						reached: true,
					}
				}
				if end == pos+firstRuneSize {
					matchedAnySingleRune = true
				}
			}
		}

		if !matchedAnySingleRune {
			end := pos + firstRuneSize
			candScore := baseScore + t.unkScore
			if !best[end].reached || candScore > best[end].score {
				best[end] = dpNode{
					score:   candScore,
					prevPos: pos,
					tokenID: t.unkID,
					isUnk:   true,
					reached: true,
				}
			}
		}
	}

	var revIDs []int64
	var revUnk []bool
	for pos := n; pos > 0; {
		nd := best[pos]
		if !nd.reached || nd.prevPos < 0 {
			revIDs = append(revIDs, t.unkID)
			revUnk = append(revUnk, true)
			break
		}
		revIDs = append(revIDs, nd.tokenID)
		revUnk = append(revUnk, nd.isUnk)
		pos = nd.prevPos
	}

	out := make([]int64, 0, len(revIDs))
	prevWasUnk := false
	for i := len(revIDs) - 1; i >= 0; i-- {
		if revUnk[i] {
			if prevWasUnk {
				continue
			}
			prevWasUnk = true
			out = append(out, t.unkID)
		} else {
			prevWasUnk = false
			out = append(out, revIDs[i])
		}
	}
	return out
}

// EncodeWord tokenizes a single word in is_split_into_words=True mode.
func (t *DebertaTokenizer) EncodeWord(word string) []int64 {
	if id, ok := t.addedTokens[word]; ok {
		return []int64{id}
	}
	norm := t.normalizeWord(word)
	if norm == "" {
		return nil
	}
	if id, ok := t.addedTokens[norm]; ok {
		return []int64{id}
	}
	pre := strings.ReplaceAll(norm, " ", metaspaceRune)
	if !strings.HasPrefix(pre, metaspaceRune) {
		pre = metaspaceRune + pre
	}
	return t.encodeUnigram(pre)
}

// TokenizeGLiNER builds input_ids, attention_mask, and words_mask for a single
// GLiNER example with prompt words prepended before text words.
func (t *DebertaTokenizer) TokenizeGLiNER(promptWords, textWords []string) (inputIDs, attentionMask, wordsMask []int64) {
	est := len(promptWords) + len(textWords)*2 + 4
	inputIDs = make([]int64, 0, est)
	wordsMask = make([]int64, 0, est)

	inputIDs = append(inputIDs, t.clsID)
	wordsMask = append(wordsMask, 0)

	for _, pw := range promptWords {
		ids := t.EncodeWord(pw)
		for _, id := range ids {
			inputIDs = append(inputIDs, id)
			wordsMask = append(wordsMask, 0)
		}
	}

	for wi, tw := range textWords {
		ids := t.EncodeWord(tw)
		for si, id := range ids {
			inputIDs = append(inputIDs, id)
			if si == 0 {
				wordsMask = append(wordsMask, int64(wi+1))
			} else {
				wordsMask = append(wordsMask, 0)
			}
		}
	}

	inputIDs = append(inputIDs, t.sepID)
	wordsMask = append(wordsMask, 0)

	attentionMask = make([]int64, len(inputIDs))
	for i := range attentionMask {
		attentionMask[i] = 1
	}
	return inputIDs, attentionMask, wordsMask
}
