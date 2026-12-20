package redact

import (
	"regexp"
	"strings"
)

// Mode specifies the enforcement action applied to a matched span.
type Mode string

const (
	ModeBlock        Mode = "BLOCK"
	ModeIrreversible Mode = "REDACT_IRREVERSIBLE"
	ModeReversible   Mode = "REDACT_REVERSIBLE"
	ModeAllow        Mode = "ALLOW"
	ModeAuditOnly    Mode = "AUDIT_ONLY"
)

const (
	PriorityBlock        = 120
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
	Tier       string // "deterministic" | "exact_literal" | "ner"
}

var (
	// Credentials & secrets (policy action: BLOCK in all profiles)
	rePEMKey      = regexp.MustCompile("-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
	reAnthropic   = regexp.MustCompile("\\bsk-ant-(?:api\\d{2}-)?[A-Za-z0-9_-]{20,}\\b")
	reOpenAI      = regexp.MustCompile("\\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\\b")
	reAWSKey      = regexp.MustCompile("\\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\\b")
	reGoogleKey   = regexp.MustCompile("\\bAIza[0-9A-Za-z\\-_]{35}\\b")
	reGitHubKey   = regexp.MustCompile("\\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\\b")
	reSlackKey    = regexp.MustCompile("\\bxox[baprs]-[0-9A-Za-z-]{10,}\\b")
	reJWT         = regexp.MustCompile("\\beyJ[A-Za-z0-9_-]{4,}\\.eyJ[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]*(?:\\b|$)")
	reBearer      = regexp.MustCompile("(?i)\\bBearer\\s+[A-Za-z0-9._~+/=-]{20,}")
	reDBConn      = regexp.MustCompile("(?i)\\b(?:postgres|postgresql|mysql|mongodb(?:\\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver)://[^\\s'\"<>]+")
	reURLCreds    = regexp.MustCompile("(?i)\\bhttps?://[^:\\s/@'\"]+:[^@\\s'\"]+@[^\\s'\"<>]+")

	// Government & financial identifiers (policy action: REDACT_IRREVERSIBLE)
	reSSNSep      = regexp.MustCompile("\\b(\\d{3})[-\\s](\\d{2})[-\\s](\\d{4})\\b")
	reSSNBareCtx  = regexp.MustCompile("(?i)\\b(?:ssn|social\\s+security(?:\\s+(?:number|no\\.?|num|#))?)\\b[^0-9\\n]{0,20}(\\d{3})(\\d{2})(\\d{4})\\b")
	rePANCand     = regexp.MustCompile("\\b\\d(?:[ -]?\\d){12,18}\\b")
	reIBANCand    = regexp.MustCompile("\\b[A-Z]{2}\\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\\b")
	reABARouting  = regexp.MustCompile("(?i)\\b(?:routing|aba|rtn)(?:\\s+(?:number|no\\.?|num|#))?[\\s:#-]*(\\d{9})\\b")
	reUSPassport  = regexp.MustCompile("(?i)\\bpassport(?:\\s+(?:number|no\\.?|num|#))?[\\s:#-]*([A-Z0-9]{6,12})\\b")

	// Healthcare & checksummed identifiers (policy action: REDACT_REVERSIBLE)
	reNPI = regexp.MustCompile("\\b([12]\\d{9})\\b")
	reDEA = regexp.MustCompile("\\b([ABCDEFGHJKLMPRSTUX][A-Z9])(\\d{7})\\b")
	reMBI = regexp.MustCompile("\\b[1-9][AC-HJKMNPQRT-Y][0-9AC-HJKMNPQRT-Y][0-9]-?[AC-HJKMNPQRT-Y][0-9AC-HJKMNPQRT-Y][0-9]-?[AC-HJKMNPQRT-Y][AC-HJKMNPQRT-Y][0-9][0-9]\\b")
	reMRN = regexp.MustCompile("(?i)\\bMRN[\\s:#-]*[A-Z0-9][A-Z0-9-]{4,14}\\b")

	// General PII & network/location identifiers
	reEmail     = regexp.MustCompile("\\b[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}\\b")
	rePhoneE164 = regexp.MustCompile("(?:^|[\\s(\\[\\{:,\"'])(\\+[1-9]\\d{7,14})\\b")
	rePhoneUS   = regexp.MustCompile("(?:^|[\\s:,;\"'\\[]|\\b)((?:\\+?1[-.\\s])?(?:\\(\\d{3}\\)[-.\\s]?\\d{3}[-.\\s]\\d{4}|\\d{3}[-.\\s]\\d{3}[-.\\s]\\d{4}))\\b")
	reIPv4      = regexp.MustCompile("\\b(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\b")
	reZIPPlus4  = regexp.MustCompile("\\b(\\d{5}-\\d{4})\\b")
	reZIPLabel  = regexp.MustCompile("(?i)\\b(?:zip(?:\\s+code)?|postal(?:\\s+code)?)[\\s:#-]*(\\d{5}(?:-\\d{4})?)\\b")
	reDateISO   = regexp.MustCompile("\\b(?:19|20)\\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\\d|3[01])\\b")
	reDateUS    = regexp.MustCompile("\\b(?:0?[1-9]|1[0-2])/(?:0?[1-9]|[12]\\d|3[01])/(?:19|20)\\d{2}\\b")
	reDateMonth = regexp.MustCompile("\\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\\.?\\s+(?:0?[1-9]|[12]\\d|3[01])(?:st|nd|rd|th)?,?\\s+(?:19|20)\\d{2}\\b")
	reAmtSym    = regexp.MustCompile("(?:\\$|€|£)(?:\\d{1,3}(?:,\\d{3})+|\\d+)(?:\\.\\d{2})?\\b")
	reAmtCode   = regexp.MustCompile("\\b(?:USD|EUR|GBP|CAD|AUD)\\s+(?:\\d{1,3}(?:,\\d{3})+|\\d+)(?:\\.\\d{2})?\\b")
)

func extractIrreversible(text string) []Span {
	var spans []Span

	addAll := func(re *regexp.Regexp, entityType string, mode Mode, prio int) {
		for _, loc := range re.FindAllStringIndex(text, -1) {
			spans = append(spans, Span{
				Start:      loc[0],
				End:        loc[1],
				EntityType: entityType,
				Mode:       mode,
				Priority:   prio,
				Tier:       "deterministic",
			})
		}
	}

	// Credentials / secrets (default BLOCK per redaction-policy-defaults.yaml)
	addAll(rePEMKey, "PEM_PRIVATE_KEY", ModeBlock, PriorityBlock)
	addAll(reAWSKey, "AWS_ACCESS_KEY", ModeBlock, PriorityBlock)
	addAll(reAnthropic, "API_SECRET_TOKEN", ModeBlock, PriorityBlock)
	addAll(reOpenAI, "API_SECRET_TOKEN", ModeBlock, PriorityBlock)
	addAll(reGoogleKey, "API_SECRET_TOKEN", ModeBlock, PriorityBlock)
	addAll(reGitHubKey, "API_SECRET_TOKEN", ModeBlock, PriorityBlock)
	addAll(reSlackKey, "API_SECRET_TOKEN", ModeBlock, PriorityBlock)
	addAll(reJWT, "JWT_TOKEN", ModeBlock, PriorityBlock)
	addAll(reBearer, "AUTH_HEADER", ModeBlock, PriorityBlock)
	addAll(reDBConn, "DB_CONN_STRING", ModeBlock, PriorityBlock)
	addAll(reURLCreds, "URL_WITH_CREDS", ModeBlock, PriorityBlock)

	// SSN (separated and contextual bare 9-digit)
	for _, m := range reSSNSep.FindAllStringSubmatchIndex(text, -1) {
		if ValidSSN(text[m[2]:m[3]], text[m[4]:m[5]], text[m[6]:m[7]]) {
			spans = append(spans, Span{
				Start: m[0], End: m[1], EntityType: "SSN",
				Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic",
			})
		}
	}
	for _, m := range reSSNBareCtx.FindAllStringSubmatchIndex(text, -1) {
		if ValidSSN(text[m[2]:m[3]], text[m[4]:m[5]], text[m[6]:m[7]]) {
			spans = append(spans, Span{
				Start: m[2], End: m[7], EntityType: "SSN",
				Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic",
			})
		}
	}

	// Credit card PAN (Luhn validated)
	for _, loc := range rePANCand.FindAllStringIndex(text, -1) {
		if ValidPAN(text[loc[0]:loc[1]]) {
			spans = append(spans, Span{
				Start: loc[0], End: loc[1], EntityType: "CREDIT_CARD_PAN",
				Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic",
			})
		}
	}

	// IBAN (ISO 13616 + mod-97 validated)
	for _, loc := range reIBANCand.FindAllStringIndex(text, -1) {
		if ValidIBAN(text[loc[0]:loc[1]]) {
			spans = append(spans, Span{
				Start: loc[0], End: loc[1], EntityType: "IBAN",
				Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic",
			})
		}
	}

	// US ABA Routing number (contextual + ABA checksum validated)
	for _, m := range reABARouting.FindAllStringSubmatchIndex(text, -1) {
		digits := text[m[2]:m[3]]
		if ValidABARouting(digits) {
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "BANK_ROUTING",
				Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic",
			})
		}
	}

	// US Passport (contextual + requires at least 1 digit to avoid matching plain words)
	for _, m := range reUSPassport.FindAllStringSubmatchIndex(text, -1) {
		cand := text[m[2]:m[3]]
		if strings.ContainsAny(cand, "0123456789") {
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "US_PASSPORT",
				Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic",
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
				Start: m.Start, End: m.End, EntityType: "EXACT_LITERAL",
				Mode: ModeReversible, Priority: PriorityTenantDict, Tier: "exact_literal",
			})
		}
	}

	for _, m := range reNPI.FindAllStringSubmatchIndex(text, -1) {
		if ValidNPI(text[m[2]:m[3]]) {
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "NPI",
				Mode: ModeReversible, Priority: PriorityHealthcare, Tier: "deterministic",
			})
		}
	}

	for _, m := range reDEA.FindAllStringSubmatchIndex(text, -1) {
		if ValidDEA(text[m[2]:m[3]], text[m[4]:m[5]]) {
			spans = append(spans, Span{
				Start: m[0], End: m[1], EntityType: "DEA",
				Mode: ModeReversible, Priority: PriorityHealthcare, Tier: "deterministic",
			})
		}
	}

	for _, loc := range reMBI.FindAllStringIndex(text, -1) {
		spans = append(spans, Span{
			Start: loc[0], End: loc[1], EntityType: "MBI",
			Mode: ModeReversible, Priority: PriorityHealthcare, Tier: "deterministic",
		})
	}

	for _, loc := range reMRN.FindAllStringIndex(text, -1) {
		spans = append(spans, Span{
			Start: loc[0], End: loc[1], EntityType: "MRN",
			Mode: ModeReversible, Priority: PriorityHealthcare, Tier: "deterministic",
		})
	}

	addGeneral := func(re *regexp.Regexp, entityType string, group int) {
		if group == 0 {
			for _, loc := range re.FindAllStringIndex(text, -1) {
				spans = append(spans, Span{
					Start: loc[0], End: loc[1], EntityType: entityType,
					Mode: ModeReversible, Priority: PriorityGeneralPII, Tier: "deterministic",
				})
			}
			return
		}
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			idx := group * 2
			if len(m) >= idx+2 && m[idx] >= 0 {
				spans = append(spans, Span{
					Start: m[idx], End: m[idx+1], EntityType: entityType,
					Mode: ModeReversible, Priority: PriorityGeneralPII, Tier: "deterministic",
				})
			}
		}
	}

	addGeneral(reEmail, "EMAIL", 0)
	addGeneral(rePhoneE164, "PHONE", 1)
	addGeneral(rePhoneUS, "PHONE", 1)

	for _, m := range reIPv4.FindAllStringSubmatchIndex(text, -1) {
		if ValidIPv4(text[m[2]:m[3]], text[m[4]:m[5]], text[m[6]:m[7]], text[m[8]:m[9]]) {
			spans = append(spans, Span{
				Start: m[0], End: m[1], EntityType: "IPV4",
				Mode: ModeReversible, Priority: PriorityGeneralPII, Tier: "deterministic",
			})
		}
	}

	addGeneral(reZIPPlus4, "ZIP_CODE", 1)
	addGeneral(reZIPLabel, "ZIP_CODE", 1)
	addGeneral(reDateISO, "CLINICAL_DATE", 0)
	addGeneral(reDateUS, "CLINICAL_DATE", 0)
	addGeneral(reDateMonth, "CLINICAL_DATE", 0)
	addGeneral(reAmtSym, "EXACT_LITERAL", 0)
	addGeneral(reAmtCode, "EXACT_LITERAL", 0)

	return spans
}
