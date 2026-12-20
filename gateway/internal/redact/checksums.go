package redact

import "strings"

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

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}
