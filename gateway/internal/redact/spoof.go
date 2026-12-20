package redact

import (
	"regexp"

	"compliance-gateway/gateway/internal/config"
)

var (
	reSpoofAngle   = regexp.MustCompile("<(~*)P:")
	reSpoofBracket = regexp.MustCompile("\\[\\[(~*)PII([_:])")
	reSpoofSection = regexp.MustCompile("§(~*)P")

	reUnescapeAngle   = regexp.MustCompile("<~(~*)P:")
	reUnescapeBracket = regexp.MustCompile("\\[\\[~(~*)PII([_:])")
	reUnescapeSection = regexp.MustCompile("§~(~*)P")
)

// EscapeSpoofedPlaceholders escapes inbound literal text resembling ALL supported
// placeholder delimiter syntaxes (angle, bracket, section) regardless of which format
// is currently active, preventing multi-format spoofing or format-switch exfiltration.
// The escape prefix (~) is JSON-safe and reversibly unescaped on outbound restoration.
func EscapeSpoofedPlaceholders(s string, _ config.PlaceholderFormat) string {
	s = reSpoofAngle.ReplaceAllString(s, "<~" + "$" + "{1}P:")
	s = reSpoofBracket.ReplaceAllString(s, "[[~" + "$" + "{1}PII" + "$" + "{2}")
	s = reSpoofSection.ReplaceAllString(s, "§~" + "$" + "{1}P")
	return s
}

// UnescapeSpoofedPlaceholders removes one level of anti-spoofing escaping across all syntaxes.
func UnescapeSpoofedPlaceholders(s string) string {
	s = reUnescapeAngle.ReplaceAllString(s, "<" + "$" + "{1}P:")
	s = reUnescapeBracket.ReplaceAllString(s, "[[" + "$" + "{1}PII" + "$" + "{2}")
	s = reUnescapeSection.ReplaceAllString(s, "§" + "$" + "{1}P")
	return s
}
