package redact

import (
	"regexp"
	"strings"
)

// Legal / NDA Pack (legal-nda) deterministic & hybrid rules
// implementing GO_PARSING_SPEC_LEGAL.md.

var (
	// Legal statutory & regulatory citation ALLOW patterns (Priority 92 — beats NER and lower Tier 1).
	// Legal § citations always have whitespace or another § after § (e.g. "§ 78j(b)", "§§ 101-105")
	// and never collide with canonical §P<seq> or §<8hex> placeholders.
	legalAllowPatterns = []*regexp.Regexp{
		regexp.MustCompile("\\b\\d+\\s+U\\.S\\.C\\.\\s*§+\\s*[0-9A-Za-z-]+(?:\\([0-9A-Za-z]+\\))*"),
		regexp.MustCompile("\\b\\d+\\s+CFR\\s*§+\\s*[0-9A-Za-z.-]+(?:\\([0-9A-Za-z]+\\))*"),
		regexp.MustCompile("\\b\\d+\\s+Del\\.\\s*C\\.\\s*§+\\s*[0-9A-Za-z-]+(?:\\([0-9A-Za-z]+\\))*"),
		regexp.MustCompile("\\bUCC\\s*§+\\s*[0-9A-Za-z-]+(?:\\([0-9A-Za-z]+\\))*"),
		regexp.MustCompile("\\bDGCL\\s*§+\\s*[0-9A-Za-z-]+(?:\\([0-9A-Za-z]+\\))*"),
		regexp.MustCompile("\\bIRC\\s*§+\\s*[0-9A-Za-z-]+(?:\\([0-9A-Za-z]+\\))*"),
		regexp.MustCompile("\\bFed\\.\\s*R\\.\\s*(?:Civ\\.|Crim\\.|App\\.|Bankr\\.)?\\s*(?:P\\.|Evid\\.)\\s*[0-9A-Za-z.-]+(?:\\([0-9A-Za-z]+\\))*"),
		regexp.MustCompile("§+\\s+\\d+[0-9A-Za-z.-]*(?:\\([0-9A-Za-z]+\\))*"),
	}

	// Unicode Email (RE2): catches accented counsel emails like josé.garcía@velázquez-law.es.
	reUnicodeEmail = regexp.MustCompile("(?i)(?:^|[^\\p{L}0-9._%+-])([\\p{L}0-9._%+-]+@[\\p{L}0-9.-]+\\.[\\p{L}]{2,})(?:$|[^\\p{L}0-9.-])")

	// Escrow & JSON bank accounts (8-14 digits).
	reEscrowJSONAccount = regexp.MustCompile("(?i)(?:\\bEscrow\\s+Account[\\s:#-]+|\"(?:escrow_account|account)\"\\s*:\\s*\")(\\d{8,14})\\b")

	// JSON-labeled EIN (supplements bare reEIN).
	reEINJSON = regexp.MustCompile("(?i)(?:\\bEIN[\\s:#-]+|\"ein\"\\s*:\\s*\")(\\d{2}-\\d{7})\\b")

	// Legal hybrid context rules (strictly scoped to legal-nda pack so HIPAA clinical prose is unaffected).
	reLegalCounselLabeled = regexp.MustCompile("(?i)\\b(?:Signatory|Outside\\s+Counsel|Opposing\\s+Counsel|Lead\\s+Counsel|General\\s+Counsel|Counterparty(?:\\s+Counsel)?)\\s*[:=]\\s*([A-Z][a-zA-Z'\\-]+(?:\\s+[A-Z]\\.?)?(?:\\s+[A-Z][a-zA-Z'\\-]+){1,3})")
	reLegalEsquire        = regexp.MustCompile("\\b([A-Z][a-zA-Z'\\-]+(?:\\s+[A-Z]\\.?)?(?:\\s+[A-Z][a-zA-Z'\\-]+){1,2}),\\s*Esq\\.")
	reLegalOrgSuffix      = regexp.MustCompile("\\b([A-Z][A-Za-z0-9&'\\-]*(?:(?:,\\s*|\\s+(?:&|and|of)\\s+|\\s+)[A-Z][A-Za-z0-9&'\\-]*){0,5}(?:,\\s*|\\s+)(?:L\\.L\\.P\\.|LLP|P\\.L\\.L\\.C\\.|PLLC|P\\.C\\.|PC|L\\.L\\.C\\.|LLC|Inc\\.|Corp\\.|Corporation|Co\\.|Holdings|Group))(?:\\b|$)")
	reLegalMatterID       = regexp.MustCompile("(?i)\\b(?:Matter(?:\\s+(?:ID|No\\.?|Num(?:ber)?|#))?|Docket(?:\\s+(?:No\\.?|#))?|File\\s+(?:No\\.?|#))\\s*[:=#-]+\\s*([A-Z0-9][A-Z0-9._/-]{3,24})\\b")
	reLegalDealCodename   = regexp.MustCompile("\\b((?:Project|Operation)\\s+[A-Z][A-Za-z0-9\\-]{2,24})\\b")
	reLegalDealLabeled    = regexp.MustCompile("(?i)\\b(?:Deal\\s+Code(?:name)?|Codename|Project\\s+Code)\\s*[:=#-]+\\s*([A-Z][A-Za-z0-9\\-]{2,32})\\b")
)

// extractLegalAllowSpans emits Priority 92 ALLOW spans for US statutory and court-rule
// citations so they are preserved verbatim and never clobbered by lower-priority rules or NER.
func extractLegalAllowSpans(text string) []Span {
	var spans []Span
	for _, re := range legalAllowPatterns {
		for _, loc := range re.FindAllStringIndex(text, -1) {
			spans = append(spans, Span{
				Start: loc[0], End: loc[1], EntityType: "LEGAL_CITATION",
				Mode: ModeAllow, Priority: PriorityClinicalAllow, Tier: "deterministic",
			})
		}
	}
	return spans
}

// extractLegalDeterministicSpans runs zero-FP deterministic legal identifiers (Unicode email,
// escrow/JSON account numbers, and JSON-labeled EINs).
func extractLegalDeterministicSpans(text string) []Span {
	var spans []Span

	// Unicode emails (e.g. accented counsel emails like josé.garcía@velázquez-law.es).
	for _, m := range reUnicodeEmail.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] >= 0 {
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "EMAIL",
				Mode: ModeReversible, Priority: PriorityGeneralPII, Tier: "deterministic",
			})
		}
	}

	// Escrow & JSON bank accounts.
	for _, m := range reEscrowJSONAccount.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] >= 0 {
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "BANK_ACCOUNT",
				Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic",
			})
		}
	}

	// EIN (explicitly labeled or JSON "ein").
	for _, m := range reEINJSON.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] >= 0 {
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "EIN",
				Mode: ModeReversible, Priority: PriorityHealthcare, Tier: "deterministic",
			})
		}
	}

	return spans
}

// extractLegalHybridSpans runs legal/NDA/M&A context rules (signatory/counsel names, Esq.,
// law-firm & corporate suffixes, matter IDs, deal codenames). Scoped strictly to legal-nda.
func extractLegalHybridSpans(text string) []Span {
	var spans []Span

	for _, m := range reLegalCounselLabeled.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] >= 0 {
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "PERSON",
				Mode: ModeReversible, Priority: PriorityGeneralPII, Tier: "deterministic",
			})
		}
	}

	for _, m := range reLegalEsquire.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] >= 0 {
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "PERSON",
				Mode: ModeReversible, Priority: PriorityGeneralPII, Tier: "deterministic",
			})
		}
	}

	for _, m := range reLegalOrgSuffix.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] >= 0 {
			val := strings.TrimSpace(text[m[2]:m[3]])
			// Require at least 2 words (entity name + suffix) so bare suffixes never match.
			if len(strings.Fields(val)) < 2 {
				continue
			}
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "FACILITY",
				Mode: ModeReversible, Priority: PriorityGeneralPII, Tier: "deterministic",
			})
		}
	}

	for _, m := range reLegalMatterID.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] >= 0 {
			val := text[m[2]:m[3]]
			if !strings.ContainsAny(val, "0123456789") {
				continue
			}
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "EXACT_LITERAL",
				Mode: ModeReversible, Priority: PriorityHealthcare, Tier: "deterministic",
			})
		}
	}

	for _, reDeal := range []*regexp.Regexp{reLegalDealCodename, reLegalDealLabeled} {
		for _, m := range reDeal.FindAllStringSubmatchIndex(text, -1) {
			if len(m) >= 4 && m[2] >= 0 {
				spans = append(spans, Span{
					Start: m[2], End: m[3], EntityType: "EXACT_LITERAL",
					Mode: ModeReversible, Priority: PriorityHealthcare, Tier: "deterministic",
				})
			}
		}
	}

	return spans
}
