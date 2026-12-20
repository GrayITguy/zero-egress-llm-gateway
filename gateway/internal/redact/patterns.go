package redact

import "regexp"

// Mode specifies whether a match is irreversibly destroyed or reversibly vaulted.
type Mode string

const (
	ModeIrreversible Mode = "REDACT_IRREVERSIBLE"
	ModeReversible   Mode = "REDACT_REVERSIBLE"
)

const (
	PriorityIrreversible = 100
	PriorityTenantDict   = 80
	PriorityHealthcare   = 60
	PriorityGeneralPII   = 40
	PriorityNER          = 30
)

// Span is a candidate redaction match in byte offsets over the normalized text.
type Span struct {
	Start      int
	End        int
	EntityType string
	Mode       Mode
	Priority   int
}

var (
	// REDACT_IRREVERSIBLE patterns
	rePEMKey      = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reAnthropic   = regexp.MustCompile(`\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b`)
	reOpenAI      = regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b`)
	reAWSKey      = regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`)
	reGoogleKey   = regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)
	reGitHubKey   = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b`)
	reSlackKey    = regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)
	reSSNSep      = regexp.MustCompile(`\b(\d{3})[-\s](\d{2})[-\s](\d{4})\b`)
	reSSNLabeled  = regexp.MustCompile(`(?i)\bSSN[\s:#-]*(\d{3})(\d{2})(\d{4})\b`)
	rePANCand     = regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`)

	// REDACT_REVERSIBLE healthcare/checksummed patterns
	reNPI = regexp.MustCompile(`\b([12]\d{9})\b`)
	reDEA = regexp.MustCompile(`\b([ABCDEFGHJKLMPRSTUX][A-Z9])(\d{7})\b`)
	reMBI = regexp.MustCompile(`\b[1-9][AC-HJKMNPQRT-Y][0-9AC-HJKMNPQRT-Y][0-9]-?[AC-HJKMNPQRT-Y][0-9AC-HJKMNPQRT-Y][0-9]-?[AC-HJKMNPQRT-Y][AC-HJKMNPQRT-Y][0-9][0-9]\b`)
	reMRN = regexp.MustCompile(`(?i)\bMRN[\s:#-]*[A-Z0-9][A-Z0-9-]{4,14}\b`)

	// REDACT_REVERSIBLE general PII & exact literals
	reEmail     = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	rePhoneE164 = regexp.MustCompile(`(?:^|[\s(\[\{:,"'])(\+[1-9]\d{7,14})\b`)
	rePhoneUS   = regexp.MustCompile(`(?:^|[\s:,;"'\[]|\b)((?:\+?1[-.\s])?(?:\(\d{3}\)[-.\s]?\d{3}[-.\s]\d{4}|\d{3}[-.\s]\d{3}[-.\s]\d{4}))\b`)
	reDateISO   = regexp.MustCompile(`\b(?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])\b`)
	reDateUS    = regexp.MustCompile(`\b(?:0?[1-9]|1[0-2])/(?:0?[1-9]|[12]\d|3[01])/(?:19|20)\d{2}\b`)
	reDateMonth = regexp.MustCompile(`\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?\s+(?:0?[1-9]|[12]\d|3[01])(?:st|nd|rd|th)?,?\s+(?:19|20)\d{2}\b`)
	reAmtSym    = regexp.MustCompile(`(?:\$|€|£)(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d{2})?\b`)
	reAmtCode   = regexp.MustCompile(`\b(?:USD|EUR|GBP|CAD|AUD)\s+(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d{2})?\b`)
)

func extractIrreversible(text string) []Span {
	var spans []Span

	addAll := func(re *regexp.Regexp, entityType string) {
		for _, loc := range re.FindAllStringIndex(text, -1) {
			spans = append(spans, Span{
				Start:      loc[0],
				End:        loc[1],
				EntityType: entityType,
				Mode:       ModeIrreversible,
				Priority:   PriorityIrreversible,
			})
		}
	}

	addAll(rePEMKey, "SECRET")
	addAll(reAnthropic, "SECRET")
	addAll(reOpenAI, "SECRET")
	addAll(reAWSKey, "SECRET")
	addAll(reGoogleKey, "SECRET")
	addAll(reGitHubKey, "SECRET")
	addAll(reSlackKey, "SECRET")

	for _, m := range reSSNSep.FindAllStringSubmatchIndex(text, -1) {
		area := text[m[2]:m[3]]
		group := text[m[4]:m[5]]
		serial := text[m[6]:m[7]]
		if ValidSSN(area, group, serial) {
			spans = append(spans, Span{
				Start:      m[0],
				End:        m[1],
				EntityType: "SSN",
				Mode:       ModeIrreversible,
				Priority:   PriorityIrreversible,
			})
		}
	}
	for _, m := range reSSNLabeled.FindAllStringSubmatchIndex(text, -1) {
		area := text[m[2]:m[3]]
		group := text[m[4]:m[5]]
		serial := text[m[6]:m[7]]
		if ValidSSN(area, group, serial) {
			spans = append(spans, Span{
				Start:      m[0],
				End:        m[1],
				EntityType: "SSN",
				Mode:       ModeIrreversible,
				Priority:   PriorityIrreversible,
			})
		}
	}

	for _, loc := range rePANCand.FindAllStringIndex(text, -1) {
		cand := text[loc[0]:loc[1]]
		if ValidPAN(cand) {
			spans = append(spans, Span{
				Start:      loc[0],
				End:        loc[1],
				EntityType: "PAN",
				Mode:       ModeIrreversible,
				Priority:   PriorityIrreversible,
			})
		}
	}

	return spans
}

func extractReversible(text string, tenantAC *AhoCorasick) []Span {
	var spans []Span

	if tenantAC != nil {
		for _, m := range tenantAC.FindAll(text) {
			spans = append(spans, Span{
				Start:      m.Start,
				End:        m.End,
				EntityType: "TENANT_LITERAL",
				Mode:       ModeReversible,
				Priority:   PriorityTenantDict,
			})
		}
	}

	for _, m := range reNPI.FindAllStringSubmatchIndex(text, -1) {
		digits := text[m[2]:m[3]]
		if ValidNPI(digits) {
			spans = append(spans, Span{
				Start:      m[2],
				End:        m[3],
				EntityType: "NPI",
				Mode:       ModeReversible,
				Priority:   PriorityHealthcare,
			})
		}
	}

	for _, m := range reDEA.FindAllStringSubmatchIndex(text, -1) {
		prefix := text[m[2]:m[3]]
		digits := text[m[4]:m[5]]
		if ValidDEA(prefix, digits) {
			spans = append(spans, Span{
				Start:      m[0],
				End:        m[1],
				EntityType: "DEA",
				Mode:       ModeReversible,
				Priority:   PriorityHealthcare,
			})
		}
	}

	for _, loc := range reMBI.FindAllStringIndex(text, -1) {
		spans = append(spans, Span{
			Start:      loc[0],
			End:        loc[1],
			EntityType: "MBI",
			Mode:       ModeReversible,
			Priority:   PriorityHealthcare,
		})
	}

	for _, loc := range reMRN.FindAllStringIndex(text, -1) {
		spans = append(spans, Span{
			Start:      loc[0],
			End:        loc[1],
			EntityType: "MRN",
			Mode:       ModeReversible,
			Priority:   PriorityHealthcare,
		})
	}

	addGeneral := func(re *regexp.Regexp, entityType string, group int) {
		if group == 0 {
			for _, loc := range re.FindAllStringIndex(text, -1) {
				spans = append(spans, Span{
					Start:      loc[0],
					End:        loc[1],
					EntityType: entityType,
					Mode:       ModeReversible,
					Priority:   PriorityGeneralPII,
				})
			}
			return
		}
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			idx := group * 2
			if len(m) >= idx+2 && m[idx] >= 0 {
				spans = append(spans, Span{
					Start:      m[idx],
					End:        m[idx+1],
					EntityType: entityType,
					Mode:       ModeReversible,
					Priority:   PriorityGeneralPII,
				})
			}
		}
	}

	addGeneral(reEmail, "EMAIL", 0)
	addGeneral(rePhoneE164, "PHONE", 1)
	addGeneral(rePhoneUS, "PHONE", 1)
	addGeneral(reDateISO, "DATE", 0)
	addGeneral(reDateUS, "DATE", 0)
	addGeneral(reDateMonth, "DATE", 0)
	addGeneral(reAmtSym, "AMOUNT", 0)
	addGeneral(reAmtCode, "AMOUNT", 0)

	return spans
}
