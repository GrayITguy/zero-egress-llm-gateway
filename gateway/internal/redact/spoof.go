package redact

import (
	"regexp"

	"compliance-gateway/gateway/internal/config"
)

var (
	reSpoofAngle   = regexp.MustCompile("<(~*)P:")
	reSpoofBracket = regexp.MustCompile("\\[\\[(~*)PII([_:])")
	reSpoofSection = regexp.MustCompile("§(~*)P")
	// Bare section + hex (compact anti-oracle form, e.g. an escaped "§a1b2c3d4").
	// Legal prose like "§ 164.514" has whitespace after § and is never matched.
	reSpoofSectionHex = regexp.MustCompile("§(~*[0-9a-fA-F]{4})")

	reUnescapeAngle      = regexp.MustCompile("<~(~*)P:")
	reUnescapeBracket    = regexp.MustCompile("\\[\\[~(~*)PII([_:])")
	reUnescapeSection    = regexp.MustCompile("§~(~*)P")
	reUnescapeSectionHex = regexp.MustCompile("§~(~*[0-9a-fA-F]{4})")
)

// EscapeSpoofedPlaceholders escapes inbound literal text resembling ALL supported
// placeholder delimiter syntaxes (angle, bracket, section, bare section+hex) regardless
// of which format is currently active, preventing multi-format spoofing or
// format-switch exfiltration. The escape prefix (~) is JSON-safe and reversibly
// unescaped on outbound restoration.
func EscapeSpoofedPlaceholders(s string, _ config.PlaceholderFormat) string {
	s = reSpoofAngle.ReplaceAllString(s, "<~${1}P:")
	s = reSpoofBracket.ReplaceAllString(s, "[[~${1}PII${2}")
	s = reSpoofSection.ReplaceAllString(s, "§~${1}P")
	s = reSpoofSectionHex.ReplaceAllString(s, "§~${1}")
	return s
}

// UnescapeSpoofedPlaceholders removes one level of anti-spoofing escaping across all syntaxes.
func UnescapeSpoofedPlaceholders(s string) string {
	s = reUnescapeAngle.ReplaceAllString(s, "<${1}P:")
	s = reUnescapeBracket.ReplaceAllString(s, "[[${1}PII${2}")
	s = reUnescapeSection.ReplaceAllString(s, "§${1}P")
	s = reUnescapeSectionHex.ReplaceAllString(s, "§${1}")
	return s
}
