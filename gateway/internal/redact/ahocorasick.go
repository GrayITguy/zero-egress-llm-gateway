package redact

import (
	"unicode"
	"unicode/utf8"
)

type acNode struct {
	children map[rune]int
	fail     int
	outputs  []int // lengths in runes of matched patterns ending here
}

// ACMatch represents a byte-offset match from the Aho-Corasick automaton.
type ACMatch struct {
	Start int
	End   int
}

// AhoCorasick is a linear-time, dependency-free multi-pattern literal matcher.
type AhoCorasick struct {
	nodes           []acNode
	caseInsensitive bool
}

// NewAhoCorasick compiles a set of exact-literal patterns into an Aho-Corasick automaton.
func NewAhoCorasick(patterns []string, caseInsensitive bool) *AhoCorasick {
	ac := &AhoCorasick{
		nodes:           []acNode{{children: make(map[rune]int)}},
		caseInsensitive: caseInsensitive,
	}

	for _, pat := range patterns {
		if pat == "" {
			continue
		}
		state := 0
		runeLen := 0
		for _, r := range pat {
			if caseInsensitive {
				r = unicode.ToLower(r)
			}
			next, ok := ac.nodes[state].children[r]
			if !ok {
				next = len(ac.nodes)
				ac.nodes = append(ac.nodes, acNode{children: make(map[rune]int)})
				ac.nodes[state].children[r] = next
			}
			state = next
			runeLen++
		}
		ac.nodes[state].outputs = append(ac.nodes[state].outputs, runeLen)
	}

	// Build failure links via BFS.
	queue := make([]int, 0, len(ac.nodes))
	for _, next := range ac.nodes[0].children {
		ac.nodes[next].fail = 0
		queue = append(queue, next)
	}
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		for r, next := range ac.nodes[curr].children {
			queue = append(queue, next)
			f := ac.nodes[curr].fail
			for f != 0 {
				if _, ok := ac.nodes[f].children[r]; ok {
					break
				}
				f = ac.nodes[f].fail
			}
			if target, ok := ac.nodes[f].children[r]; ok {
				ac.nodes[next].fail = target
			} else {
				ac.nodes[next].fail = 0
			}
			if len(ac.nodes[ac.nodes[next].fail].outputs) > 0 {
				ac.nodes[next].outputs = append(ac.nodes[next].outputs, ac.nodes[ac.nodes[next].fail].outputs...)
			}
		}
	}
	return ac
}

// FindAll returns all literal matches with exact UTF-8 byte offsets in text.
func (ac *AhoCorasick) FindAll(text string) []ACMatch {
	if ac == nil || len(ac.nodes) <= 1 || text == "" {
		return nil
	}

	// Track byte offset of each rune start so rune-length matches map cleanly to exact byte spans.
	runeStarts := make([]int, 0, len(text))
	var matches []ACMatch
	state := 0

	for byteIdx := 0; byteIdx < len(text); {
		r, size := utf8.DecodeRuneInString(text[byteIdx:])
		runeStarts = append(runeStarts, byteIdx)
		endByte := byteIdx + size
		byteIdx = endByte

		lookup := r
		if ac.caseInsensitive {
			lookup = unicode.ToLower(r)
		}
		for state != 0 {
			if _, ok := ac.nodes[state].children[lookup]; ok {
				break
			}
			state = ac.nodes[state].fail
		}
		if next, ok := ac.nodes[state].children[lookup]; ok {
			state = next
		}
		if len(ac.nodes[state].outputs) > 0 {
			runeCount := len(runeStarts)
			for _, patRuneLen := range ac.nodes[state].outputs {
				startRuneIdx := runeCount - patRuneLen
				if startRuneIdx >= 0 {
					matches = append(matches, ACMatch{
						Start: runeStarts[startRuneIdx],
						End:   endByte,
					})
				}
			}
		}
	}
	return matches
}
