package vault

import (
	"fmt"
	"strings"
)

// FormatSeqPlaceholder renders a per-request sequential section placeholder (§P1, §P2, ...).
func FormatSeqPlaceholder(seq uint64) string {
	return fmt.Sprintf("§P%d", seq)
}

// FormatHexPlaceholder renders a session-mode 32-bit random HMAC section placeholder (§a7f3c910).
func FormatHexPlaceholder(hex8 string) string {
	return fmt.Sprintf("§%s", strings.ToLower(hex8))
}
