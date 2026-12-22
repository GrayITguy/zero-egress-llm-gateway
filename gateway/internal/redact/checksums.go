package redact

import (
	"strconv"
	"strings"
)

// ValidSSN enforces SSA structural validity rules:
// area != 000, area != 666, area < 900; group != 00; serial != 0000.
func ValidSSN(area, group, serial string) bool {
	if len(area) != 3 || len(group) != 2 || len(serial) != 4 {
		return false
	}
	if area == "000" || area == "666" || area[0] == '9' {
		return false
	}
	if group == "00" || serial == "0000" {
		return false
	}
	return isAllDigits(area) && isAllDigits(group) && isAllDigits(serial)
}

// ValidLuhn checks a pure-digit string against the Luhn mod-10 checksum.
func ValidLuhn(digits string) bool {
	if len(digits) < 2 {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		c := digits[i]
		if c < '0' || c > '9' {
			return false
		}
		d := int(c - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

// ValidPANBIN checks whether a pure-digit card number matches a major ISO/IEC 7812
// payment-card BIN prefix and expected length (Visa, Mastercard, Amex, Discover, JCB,
// Diners Club, UnionPay). Prevents non-card 16-digit tracking IDs from triggering PAN FPs.
func ValidPANBIN(digits string) bool {
	n := len(digits)
	if n < 13 || n > 19 {
		return false
	}
	// Visa: starts with 4 (13, 16, or 19 digits)
	if digits[0] == '4' {
		return n == 13 || n == 16 || n == 19
	}
	if n < 2 {
		return false
	}
	p2 := digits[:2]
	// Amex: 34 or 37 (15 digits)
	if (p2 == "34" || p2 == "37") && n == 15 {
		return true
	}
	// Mastercard: 51-55 or 2221-2720 (16 digits)
	if n == 16 {
		if p2 >= "51" && p2 <= "55" {
			return true
		}
		if len(digits) >= 4 {
			p4 := digits[:4]
			if p4 >= "2221" && p4 <= "2720" {
				return true
			}
		}
	}
	// Discover: 6011, 65, 644-649, 622126-622925 (16-19 digits)
	if n >= 16 && n <= 19 {
		if p2 == "65" || (len(digits) >= 4 && digits[:4] == "6011") {
			return true
		}
		if len(digits) >= 3 && digits[:3] >= "644" && digits[:3] <= "649" {
			return true
		}
		if len(digits) >= 6 && digits[:6] >= "622126" && digits[:6] <= "622925" {
			return true
		}
	}
	// JCB: 3528-3589 (16-19 digits)
	if n >= 16 && n <= 19 && len(digits) >= 4 && digits[:4] >= "3528" && digits[:4] <= "3589" {
		return true
	}
	// Diners Club: 300-305, 36, 38, 39 (14-19 digits)
	if n >= 14 && n <= 19 {
		if p2 == "36" || p2 == "38" || p2 == "39" {
			return true
		}
		if len(digits) >= 3 && digits[:3] >= "300" && digits[:3] <= "305" {
			return true
		}
	}
	// UnionPay: 62 (16-19 digits)
	if n >= 16 && n <= 19 && p2 == "62" {
		return true
	}
	return false
}

// ValidPAN strips spaces, dashes, dots, tabs, and newlines, then validates length 13..19,
// payment-card BIN prefix, and Luhn mod-10 checksum.
func ValidPAN(raw string) bool {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= '0' && c <= '9' {
			b.WriteByte(c)
		} else if c != ' ' && c != '-' && c != '.' && c != '\n' && c != '\r' && c != '\t' {
			return false
		}
	}
	digits := b.String()
	if !ValidPANBIN(digits) {
		return false
	}
	return ValidLuhn(digits)
}

// ValidNPI validates a 10-digit healthcare NPI starting with 1 or 2 via Luhn with "80840" prefix.
func ValidNPI(digits string) bool {
	if len(digits) != 10 {
		return false
	}
	if digits[0] != '1' && digits[0] != '2' {
		return false
	}
	if !isAllDigits(digits) {
		return false
	}
	return ValidLuhn("80840" + digits)
}

// ValidDEA validates a 9-character DEA number:
// 1st letter in [ABCDEFGHJKLMPRSTUX], 2nd letter in [A-Z9], 7 digits passing DEA checksum.
func ValidDEA(prefix, digits string) bool {
	if len(prefix) != 2 || len(digits) != 7 || !isAllDigits(digits) {
		return false
	}
	if !strings.ContainsRune("ABCDEFGHJKLMPRSTUX", rune(prefix[0])) {
		return false
	}
	second := prefix[1]
	if !((second >= 'A' && second <= 'Z') || second == '9') {
		return false
	}
	d1 := int(digits[0] - '0')
	d2 := int(digits[1] - '0')
	d3 := int(digits[2] - '0')
	d4 := int(digits[3] - '0')
	d5 := int(digits[4] - '0')
	d6 := int(digits[5] - '0')
	d7 := int(digits[6] - '0')
	check := ((d1 + d3 + d5) + 2*(d2+d4+d6)) % 10
	return check == d7
}

// ValidABARouting validates a 9-digit US ABA routing number using the standard checksum:
// (3*(d1+d4+d7) + 7*(d2+d5+d8) + (d3+d6+d9)) % 10 == 0 and valid Federal Reserve routing symbol.
func ValidABARouting(digits string) bool {
	if len(digits) != 9 || !isAllDigits(digits) {
		return false
	}
	// Valid ABA routing numbers begin with Federal Reserve routing symbols 0-3 or 6-8
	// (excluding 4, 5, 9). Combined with context-gating and the ABA mod-10 checksum below.
	switch digits[0] {
	case '0', '1', '2', '3', '6', '7', '8':
	default:
		return false
	}
	d := make([]int, 9)
	for i := 0; i < 9; i++ {
		d[i] = int(digits[i] - '0')
	}
	sum := 3*(d[0]+d[3]+d[6]) + 7*(d[1]+d[4]+d[7]) + (d[2] + d[5] + d[8])
	return sum != 0 && sum%10 == 0
}

// ValidIBAN validates ISO 13616 IBAN structure and streaming mod-97-10 checksum (no big.Int).
func ValidIBAN(raw string) bool {
	clean := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(raw, " ", ""), "-", ""))
	if len(clean) < 15 || len(clean) > 34 {
		return false
	}
	if clean[0] < 'A' || clean[0] > 'Z' || clean[1] < 'A' || clean[1] > 'Z' {
		return false
	}
	if clean[2] < '0' || clean[2] > '9' || clean[3] < '0' || clean[3] > '9' {
		return false
	}
	// Rearrange: move first 4 chars to the end
	rearranged := clean[4:] + clean[:4]
	rem := 0
	for i := 0; i < len(rearranged); i++ {
		c := rearranged[i]
		if c >= '0' && c <= '9' {
			rem = (rem*10 + int(c-'0')) % 97
		} else if c >= 'A' && c <= 'Z' {
			val := int(c-'A') + 10
			rem = (rem*10 + val/10) % 97
			rem = (rem*10 + val%10) % 97
		} else {
			return false
		}
	}
	return rem == 1
}

// ValidSWIFTBIC validates an ISO 9362 8- or 11-character SWIFT/BIC code:
// 4 uppercase ASCII letters (bank) + 2 uppercase ASCII letters (country) +
// 2 alphanumeric (location) + optional 3 alphanumeric (branch).
func ValidSWIFTBIC(raw string) bool {
	s := strings.TrimSpace(raw)
	if len(s) != 8 && len(s) != 11 {
		return false
	}
	for i := 0; i < 6; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	for i := 6; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	// ISO 9362: location code (positions 6..7) must not start with '0' or '1'.
	if s[6] == '0' || s[6] == '1' {
		return false
	}
	return true
}

// ValidCUSIP validates a 9-character North American CUSIP identifier using the
// standard ANSI X9.6 mod-10 check digit algorithm.
func ValidCUSIP(raw string) bool {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if len(s) != 9 {
		return false
	}
	if s[8] < '0' || s[8] > '9' {
		return false
	}
	sum := 0
	for i := 0; i < 8; i++ {
		c := s[i]
		var v int
		switch {
		case c >= '0' && c <= '9':
			v = int(c - '0')
		case c >= 'A' && c <= 'Z':
			v = int(c-'A') + 10
		case c == '*':
			v = 36
		case c == '@':
			v = 37
		case c == '#':
			v = 38
		default:
			return false
		}
		if i%2 == 1 {
			v *= 2
		}
		sum += v/10 + v%10
	}
	check := (10 - (sum % 10)) % 10
	return check == int(s[8]-'0')
}

// ValidISIN validates a 12-character ISO 6166 ISIN identifier using Luhn-alpha mod-10:
// 2 uppercase ISO country letters + 9 alphanumeric NSIN + 1 numeric check digit.
func ValidISIN(raw string) bool {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if len(s) != 12 {
		return false
	}
	if s[0] < 'A' || s[0] > 'Z' || s[1] < 'A' || s[1] > 'Z' {
		return false
	}
	if s[11] < '0' || s[11] > '9' {
		return false
	}
	var digits strings.Builder
	digits.Grow(24)
	for i := 0; i < 12; i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digits.WriteByte(c)
		case c >= 'A' && c <= 'Z':
			v := int(c-'A') + 10
			digits.WriteByte(byte('0' + v/10))
			digits.WriteByte(byte('0' + v%10))
		default:
			return false
		}
	}
	return ValidLuhn(digits.String())
}

// ValidIPv4 checks that four decimal octet strings are each in 0..255 without invalid leading zeros.
func ValidIPv4(a, b, c, d string) bool {
	for _, oct := range []string{a, b, c, d} {
		if len(oct) == 0 || (len(oct) > 1 && oct[0] == '0') {
			return false
		}
		v, err := strconv.Atoi(oct)
		if err != nil || v < 0 || v > 255 {
			return false
		}
	}
	return true
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}
