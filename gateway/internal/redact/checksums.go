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

// ValidPAN strips spaces/dashes and validates length 13..19 + Luhn checksum.
func ValidPAN(raw string) bool {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= '0' && c <= '9' {
			b.WriteByte(c)
		} else if c != ' ' && c != '-' {
			return false
		}
	}
	digits := b.String()
	if len(digits) < 13 || len(digits) > 19 {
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
	prefix, err := strconv.Atoi(digits[:2])
	if err != nil {
		return false
	}
	// Valid ABA prefixes: 00-12, 21-32, 61-72, 80
	validPrefix := (prefix >= 0 && prefix <= 12) ||
		(prefix >= 21 && prefix <= 32) ||
		(prefix >= 61 && prefix <= 72) ||
		prefix == 80
	if !validPrefix {
		return false
	}
	d := make([]int, 9)
	for i := 0; i < 9; i++ {
		d[i] = int(digits[i] - '0')
	}
	sum := 3*(d[0]+d[3]+d[6]) + 7*(d[1]+d[4]+d[7]) + (d[2] + d[5] + d[8])
	return sum != 0 && sum%10 == 0
}

// ValidIBAN validates ISO 13616 IBAN structure and mod-97-10 checksum.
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
