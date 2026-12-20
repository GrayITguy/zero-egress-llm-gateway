package vault

import (
	"fmt"
	"strings"

	"compliance-gateway/gateway/internal/config"
)

// FormatPlaceholder renders a deterministic 32-bit (8-hex) reversible placeholder token
// for the configured pluggable placeholder format.
func FormatPlaceholder(format config.PlaceholderFormat, entityType string, hex8 string) string {
	switch format {
	case config.FormatBracket:
		et := sanitizeEntityType(entityType)
		return fmt.Sprintf("[[PII_%s_%s]]", et, strings.ToUpper(hex8))
	case config.FormatSection:
		return fmt.Sprintf("§P%s", strings.ToLower(hex8))
	case config.FormatAngle:
		fallthrough
	default:
		return fmt.Sprintf("<P:%s>", strings.ToLower(hex8))
	}
}

func sanitizeEntityType(et string) string {
	var b strings.Builder
	for i := 0; i < len(et); i++ {
		c := et[i]
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' {
			b.WriteByte(c)
		} else if c >= 'a' && c <= 'z' {
			b.WriteByte(c - ('a' - 'A'))
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "LITERAL"
	}
	return b.String()
}
