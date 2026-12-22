package redact

import (
	"regexp"
)

// Financial Services / PCI-DSS Pack (finserv-pci) deterministic rules & financial
// hard-negative ALLOW rules implementing GO_PARSING_SPEC_FINSERV.md.

var (
	// Financial hard-negative ALLOW patterns (Priority 92 — beats NER and lower Tier 1,
	// while beaten by PAN/CVV/SSN/SECRET at Priority 100-120 so shield abuse fails).
	finAllowPatterns = []*regexp.Regexp{
		// SEC filing forms & schedules
		regexp.MustCompile("\\b(?:Form\\s+(?:10-K|10-Q|8-K|S-1|13F|20-F|6-K)|10-K|10-Q|8-K|S-1|13F|DEF\\s+14A|Schedule\\s+13[DG])\\b"),
		// Basis points (e.g. +25 bps, -12.5 bps, 150 bps)
		regexp.MustCompile("(?i)(?:^|[^\\w])([+-]?\\d+(?:\\.\\d+)?\\s*bps)\\b"),
		// Fiscal periods (e.g. FY2026, FY 26, Q3 2026, 1H26, 2H25)
		regexp.MustCompile("\\b(?:FY\\s?\\d{2,4}|Q[1-4]\\s+\\d{4}|[12]H\\d{2})\\b"),
		// Stock tickers: $AAPL, NYSE: JPM, NASDAQ: MSFT
		regexp.MustCompile("\\$[A-Z]{1,5}\\b"),
		regexp.MustCompile("\\b(?:NYSE|NASDAQ|AMEX|LSE|TSX|CBOE):\\s*[A-Z]{1,5}(?:\\.[A-Z])?\\b"),
		// Financial ratios & multiples (e.g. P/E 24.5x, EV/EBITDA, EBITDA, ROE 18.2%)
		regexp.MustCompile("\\b(?:EV/EBITDA|EV/Sales|P/E|P/B|P/S|D/E|ROE|ROA|ROIC|EBITDA|EBIT|EPS|CAGR|WACC|IRR|NPV|DSCR)(?:\\s+(?:of\\s+)?[+-]?\\d+(?:\\.\\d+)?(?:x|%|bps)?)?\\b"),
		// Abbreviated public market figures (e.g. $2.4T, $500M, $1.2B)
		regexp.MustCompile("(?:\\$|€|£)\\d+(?:\\.\\d+)?[BMKT]\\b"),
	}

	// Spaced / dashed / dotted / newline-split PANs (16-digit 4x4 or 15-digit Amex 4-6-5).
	rePANSplit = regexp.MustCompile("(?:^|[^0-9])((?:\\d{4}[-\\s.\\n]){3}\\d{4}|\\d{4}[-\\s.\\n]\\d{6}[-\\s.\\n]\\d{5})(?:$|[^0-9])")

	// CVV / CVC / CID / CVV2 / security code (context-guarded 3-4 digits, strictly irreversible).
	reCVV = regexp.MustCompile("(?i)\\b(?:CVV2?|CVC2?|CID|security\\s+code)[\\s:=#\"'\\-]+(\\d{3,4})\\b")

	// Unspaced IBAN up to ISO 13616 max 34 chars (supplements space-grouped reIBANCand).
	reIBANCompact = regexp.MustCompile("\\b([A-Z]{2}\\d{2}[A-Z0-9]{11,30})\\b")

	// SWIFT / BIC (context-guarded, including JSON "swift").
	reSWIFTBIC = regexp.MustCompile("(?i)(?:\\b(?:SWIFT(?:/BIC)?|BIC)[\\s:=#\"'\\-]+|\"swift(?:_bic)?\"\\s*:\\s*\")([A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\\b")

	// JSON-labeled ABA routing number (supplements prose reABARouting).
	reABARoutingJSON = regexp.MustCompile("(?i)\"(?:aba_routing|routing_number|aba)\"\\s*:\\s*\"(\\d{9})\"")

	// CUSIP (9-char, context-guarded + ANSI X9.6 mod-10 checksum validated).
	reCUSIP = regexp.MustCompile("(?i)(?:\\bCUSIP[\\s:=#\"'\\-]+|\"cusip\"\\s*:\\s*\")([0-9A-Z]{8}\\d)\\b")

	// ISIN (12-char, ISO 6166 Luhn-alpha checksum validated: context-guarded everywhere,
	// plus standalone in finserv-pci pack when NSIN contains >= 4 digits).
	reISINContext    = regexp.MustCompile("(?i)(?:\\bISIN[\\s:=#\"'\\-]+|\"isin\"\\s*:\\s*\")([A-Z]{2}[A-Z0-9]{9}\\d)\\b")
	reISINStandalone = regexp.MustCompile("\\b([A-Z]{2}[A-Z0-9]{9}\\d)\\b")
)

// extractFinServAllowSpans emits Priority 92 ALLOW spans for financial hard-negatives
// (stock tickers, ratios, bps, fiscal periods, SEC form numbers, abbreviated market caps)
// so they are never false-positively redacted by lower-priority rules or Tier 2 NER.
func extractFinServAllowSpans(text string) []Span {
	var spans []Span
	for idx, re := range finAllowPatterns {
		if idx == 1 {
			// bps pattern captures the numeric+bps value in group 1 so leading punctuation isn't included.
			for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
				if len(m) >= 4 && m[2] >= 0 {
					spans = append(spans, Span{
						Start: m[2], End: m[3], EntityType: "FIN_ALLOW",
						Mode: ModeAllow, Priority: PriorityClinicalAllow, Tier: "deterministic",
					})
				}
			}
			continue
		}
		for _, loc := range re.FindAllStringIndex(text, -1) {
			spans = append(spans, Span{
				Start: loc[0], End: loc[1], EntityType: "FIN_ALLOW",
				Mode: ModeAllow, Priority: PriorityClinicalAllow, Tier: "deterministic",
			})
		}
	}
	return spans
}

// extractFinServDeterministicSpans extracts checksum-verified and context-guarded PCI/FinServ
// identifiers. PAN and CVV are strictly ModeIrreversible with ForceIrreversible=true so
// 0 bytes are ever written to the reversible RAM vault.
func extractFinServDeterministicSpans(text string, finservPackActive bool) []Span {
	var spans []Span

	// Spaced, dashed, dotted, or newline-split PANs (Luhn + BIN validated; strictly irreversible).
	for _, m := range rePANSplit.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] >= 0 {
			if ValidPAN(text[m[2]:m[3]]) {
				spans = append(spans, Span{
					Start: m[2], End: m[3], EntityType: "CREDIT_CARD_PAN",
					Mode: ModeIrreversible, Priority: PriorityIrreversible,
					Tier: "deterministic", ForceIrreversible: true,
				})
			}
		}
	}

	// CVV / CVC / CID / security code (context-guarded 3-4 digits; strictly irreversible, 0 bytes vaulted).
	for _, m := range reCVV.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] >= 0 {
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "CREDIT_CARD_PAN",
				Mode: ModeIrreversible, Priority: PriorityIrreversible,
				Tier: "deterministic", ForceIrreversible: true,
			})
		}
	}

	// Unspaced IBAN (ISO 13616 mod-97 validated).
	for _, m := range reIBANCompact.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] >= 0 && ValidIBAN(text[m[2]:m[3]]) {
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "IBAN",
				Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic",
			})
		}
	}

	// SWIFT / BIC (context-guarded + ISO 9362 validated).
	for _, m := range reSWIFTBIC.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] >= 0 {
			cand := text[m[2]:m[3]]
			if ValidSWIFTBIC(cand) {
				spans = append(spans, Span{
					Start: m[2], End: m[3], EntityType: "BANK_ROUTING",
					Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic",
				})
			}
		}
	}

	// JSON-labeled ABA routing number (ABA mod-10 validated).
	for _, m := range reABARoutingJSON.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] >= 0 && ValidABARouting(text[m[2]:m[3]]) {
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "BANK_ROUTING",
				Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic",
			})
		}
	}

	// CUSIP (context-guarded + ANSI X9.6 mod-10 checksum validated).
	for _, m := range reCUSIP.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] >= 0 && ValidCUSIP(text[m[2]:m[3]]) {
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "EXACT_LITERAL",
				Mode: ModeReversible, Priority: PriorityHealthcare, Tier: "deterministic",
			})
		}
	}

	// ISIN (context-guarded everywhere + ISO 6166 Luhn-alpha checksum validated).
	for _, m := range reISINContext.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] >= 0 && ValidISIN(text[m[2]:m[3]]) {
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "EXACT_LITERAL",
				Mode: ModeReversible, Priority: PriorityHealthcare, Tier: "deterministic",
			})
		}
	}

	// Standalone ISIN when finserv-pci pack is active (requires >= 4 digits in NSIN + Luhn-alpha).
	if finservPackActive {
		for _, m := range reISINStandalone.FindAllStringSubmatchIndex(text, -1) {
			if len(m) >= 4 && m[2] >= 0 {
				cand := text[m[2]:m[3]]
				digitCount := 0
				for i := 2; i < 11; i++ {
					if cand[i] >= '0' && cand[i] <= '9' {
						digitCount++
					}
				}
				if digitCount >= 4 && ValidISIN(cand) {
					spans = append(spans, Span{
						Start: m[2], End: m[3], EntityType: "EXACT_LITERAL",
						Mode: ModeReversible, Priority: PriorityHealthcare, Tier: "deterministic",
					})
				}
			}
		}
	}

	return spans
}
