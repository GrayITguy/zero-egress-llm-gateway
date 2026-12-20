package redact

import (
	"regexp"

	"compliance-gateway/gateway/internal/config"
)

var (
	reSpoofAngle   = regexp.MustCompile("<(~*)P:")
	reSpoofBracket = regexp.MustCompile("\\[\\[(~*)PII_")
	reSpoofSection = regexp.MustCompile("§(~*)P")
)

// EscapeSpoofedPlaceholders escapes any inbound literal text resembling the active
// placeholder delimiter syntax before extraction runs, preventing an attacker from
// forging a placeholder token to exfiltrate another value from the vault.
// The escape prefix (~) is JSON-safe and is reversibly unescaped on outbound streaming/JSON restoration.
func EscapeSpoofedPlaceholders(s string, format config.PlaceholderFormat) string {
	switch format {
	case config.FormatBracket:
		return reSpoofBracket.ReplaceAllString(s, "[[~$"+"{1}PII_")
	case config.FormatSection:
		return reSpoofSection.ReplaceAllString(s, "§~$"+"{1}P")
	case config.FormatAngle:
		fallthrough
	default:
		return reSpoofAngle.ReplaceAllString(s, "<~$"+"{1}P:")
	}
}
