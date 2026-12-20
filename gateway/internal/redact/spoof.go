package redact

import (
	"regexp"

	"compliance-gateway/gateway/internal/config"
)

// All 5 inbound anti-spoofing patterns required by CSA Gate 1.9 / 4.12:
//   1. §P[0-9a-fA-F]+   (e.g. §P1 -> §~P1; retired §P<hex> like §Pa1b2c3d4 -> §~Pa1b2c3d4)
//   2. §[0-9a-fA-F]{4,} (e.g. §a7f3c910 -> §~a7f3c910)
//   3. <P:              (e.g. <P:a7f3c910> -> <~P:a7f3c910>)
//   4. [[PII:           (e.g. [[PII:EMAIL:a1b2]] -> [[~PII:EMAIL:a1b2]])
//   5. [[PII_           (e.g. [[PII_EMAIL_A1B2]] -> [[~PII_EMAIL_A1B2]])
// Legal prose like "§ 164.514" has whitespace after § and is never matched.
var (
	reSpoofSectionSeq = regexp.MustCompile("§(~*)P([0-9a-fA-F]+)")
	reSpoofSectionHex = regexp.MustCompile("§(~*)([0-9a-fA-F]{4,})")
	reSpoofAngle      = regexp.MustCompile("<(~*)P:")
	reSpoofBracket    = regexp.MustCompile("\\[\\[(~*)PII([_:])")

	reUnescapeSectionSeq = regexp.MustCompile("§~(~*)P([0-9a-fA-F]+)")
	reUnescapeSectionHex = regexp.MustCompile("§~(~*)([0-9a-fA-F]{4,})")
	reUnescapeAngle      = regexp.MustCompile("<~(~*)P:")
	reUnescapeBracket    = regexp.MustCompile("\\[\\[~(~*)PII([_:])")
)

// EscapeSpoofedPlaceholders escapes inbound literal text resembling ALL 5 placeholder
// syntaxes regardless of which format is currently active, preventing caller-injected
// placeholders from colliding with real vault tokens or triggering rehydration on egress.
// The escape prefix (~) is JSON-safe and reversibly unescaped on outbound restoration.
func EscapeSpoofedPlaceholders(s string, _ config.PlaceholderFormat) string {
	s = reSpoofSectionSeq.ReplaceAllString(s, "§~${1}P${2}")
	s = reSpoofSectionHex.ReplaceAllString(s, "§~${1}${2}")
	s = reSpoofAngle.ReplaceAllString(s, "<~${1}P:")
	s = reSpoofBracket.ReplaceAllString(s, "[[~${1}PII${2}")
	return s
}

// UnescapeSpoofedPlaceholders removes one level of anti-spoofing escaping across all 5 syntaxes.
func UnescapeSpoofedPlaceholders(s string) string {
	s = reUnescapeSectionSeq.ReplaceAllString(s, "§${1}P${2}")
	s = reUnescapeSectionHex.ReplaceAllString(s, "§${1}${2}")
	s = reUnescapeAngle.ReplaceAllString(s, "<${1}P:")
	s = reUnescapeBracket.ReplaceAllString(s, "[[${1}PII${2}")
	return s
}
