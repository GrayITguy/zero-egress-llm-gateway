package sse

import (
	"fmt"
	"strings"
)

// EscapeJSONStringContent escapes raw bytes so they can be safely spliced inside
// an existing JSON string literal (e.g. OpenAI tool_calls.function.arguments or
// Anthropic content_block_delta.delta.partial_json).
func EscapeJSONStringContent(b []byte) string {
	var out strings.Builder
	out.Grow(len(b) + 8)
	for _, c := range b {
		switch c {
		case '"':
			out.WriteString("\\\"")
		case '\\':
			out.WriteString("\\\\")
		case '\b':
			out.WriteString("\\b")
		case '\f':
			out.WriteString("\\f")
		case '\n':
			out.WriteString("\\n")
		case '\r':
			out.WriteString("\\r")
		case '\t':
			out.WriteString("\\t")
		default:
			if c < 0x20 {
				fmt.Fprintf(&out, "\\u%04x", c)
			} else {
				out.WriteByte(c)
			}
		}
	}
	return out.String()
}
