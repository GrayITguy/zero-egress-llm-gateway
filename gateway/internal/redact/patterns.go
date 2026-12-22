package redact

import (
	"encoding/base64"
	"net/netip"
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
	PriorityBlock          = 120
	PriorityIrreversible   = 100
	PriorityExplicitZIPMRN = 95
	PriorityStructured     = 93
	PriorityClinicalAllow  = 92
	PriorityTenantDict     = 80
	PriorityHealthcare     = 60
	PriorityAddress        = 45
	PriorityGeneralPII     = 40
	PriorityNER            = 30
)

// Span is a candidate redaction match in byte offsets over the normalized text.
type Span struct {
	Start             int
	End               int
	EntityType        string
	Mode              Mode
	Priority          int
	Tier              string // "deterministic" | "exact_literal" | "ner"
	ForceIrreversible bool
}

const (
	// USPS standard street suffixes (generalizable US street-address grammar, ported from eval Tier 1).
	streetSuffixExpr = "(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Boulevard|Ln|Lane|Dr|Drive|Way|Ct|Court|" +
		"Pkwy|Parkway|Ter|Terrace|Pl|Place|Cir|Circle|Trl|Trail|Hwy|Highway|Sq|Square|" +
		"Loop|Pass|Path|Pike|Run|Walk|Xing|Crossing)(?:\\.|\\b)"
	streetPreDirExpr = "(?:(?:N|S|E|W|NE|NW|SE|SW|North|South|East|West)\\.?\\s+)?"
	streetWordExpr   = "(?:[A-Za-z][a-zA-Z'\\-]{1,20}|\\d{1,3}(?:st|nd|rd|th))"
	streetUnitExpr   = "(?:,?\\s+(?:Apt|Apartment|Ste|Suite|Unit|Bldg|Building|Fl|Floor|Rm|Room|#)\\.?\\s*[A-Za-z0-9\\-]{1,8})?"

	// All 50 US states + DC + PR for context-guarded State + ZIP detection.
	usStateExpr = "(?:AL|AK|AZ|AR|CA|CO|CT|DE|DC|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|" +
		"MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|PR|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY)"
)

var (
	// Credentials & secrets (policy action: BLOCK in all profiles)
	rePEMKey    = regexp.MustCompile("-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
	reAnthropic = regexp.MustCompile("\\bsk-ant-(?:api\\d{2}-)?[A-Za-z0-9_-]{20,}\\b")
	reOpenAI    = regexp.MustCompile("\\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\\b")
	reStripeKey = regexp.MustCompile("\\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\\b")
	reB64Blob   = regexp.MustCompile("[A-Za-z0-9+/_-]{16,}(?:\\r?\\n[A-Za-z0-9+/_-]{4,})*={0,2}")
	reB64DOB    = regexp.MustCompile("(?i)\\b(?:dob|date\\s+of\\s+birth|birth\\s*date)\\s*[:=#-]?\\s*(?:(?:19|20)\\d{2}[-/](?:0?[1-9]|1[0-2])[-/](?:0?[1-9]|[12]\\d|3[01])|(?:0?[1-9]|1[0-2])[-/](?:0?[1-9]|[12]\\d|3[01])[-/](?:19|20)\\d{2})\\b")
	reAWSKey    = regexp.MustCompile("\\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\\b")
	reGoogleKey = regexp.MustCompile("\\bAIza[0-9A-Za-z\\-_]{35}\\b")
	reGitHubKey = regexp.MustCompile("\\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\\b")
	reSlackKey  = regexp.MustCompile("\\bxox[baprs]-[0-9A-Za-z-]{10,}\\b")
	reJWT       = regexp.MustCompile("\\beyJ[A-Za-z0-9_-]{4,}\\.eyJ[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]*(?:\\b|$)")
	reBearer    = regexp.MustCompile("(?i)\\bBearer\\s+[A-Za-z0-9._~+/=-]{20,}")
	reDBConn    = regexp.MustCompile("(?i)\\b(?:postgres|postgresql|mysql|mongodb(?:\\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver)://[^\\s'\"<>]+")
	reURLCreds  = regexp.MustCompile("(?i)\\bhttps?://[^:\\s/@'\"]+:[^@\\s'\"]+@[^\\s'\"<>]+")

	// Government & financial identifiers (policy action: REDACT_IRREVERSIBLE)
	reSSNSep         = regexp.MustCompile("\\b(\\d{3})[-\\s](\\d{2})[-\\s](\\d{4})\\b")
	reSSNObfuscated  = regexp.MustCompile("(?:^|[^0-9])(\\d[ \\t]*\\d[ \\t]*\\d)[ \\t]*(?:[-./\\n]|\\s/\\s)[ \\t]*(\\d[ \\t]*\\d)[ \\t]*(?:[-./\\n]|\\s/\\s)[ \\t]*(\\d[ \\t]*\\d[ \\t]*\\d[ \\t]*\\d)(?:$|[^0-9])")
	reSSNBareCtx     = regexp.MustCompile("(?i)\\b(?:ssn|social\\s+security(?:\\s+(?:number|no\\.?|num|#))?)\\b[^0-9\\n]{0,20}(\\d{3})(\\d{2})(\\d{4})\\b")
	rePANCand        = regexp.MustCompile("\\b\\d(?:[ -]?\\d){12,18}\\b")
	reIBANCand       = regexp.MustCompile("\\b[A-Z]{2}\\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\\b")
	reABARouting     = regexp.MustCompile("(?i)\\b(?:routing|aba|rtn)(?:\\s+(?:number|no\\.?|num|#))?[\\s:#-]*(\\d{9})\\b")
	rePostABAAcct    = regexp.MustCompile("^[\\s,/|;-]+(\\d{6,17})\\b")
	reBankAccount    = regexp.MustCompile("(?i)\\b(?:(?:bank|checking|savings)\\s+(?:acct|account|a/c)\\.?|(?:bank|checking|savings)|(?:acct|account|a/c)\\.?)(?:\\s*(?:no\\.?|num(?:ber)?|#))?[\\s:#=-]*(\\d{1,17}(?:[ -]\\d{1,17})*)")
	reUSPassport     = regexp.MustCompile("(?i)\\bpassport(?:\\s+(?:number|no\\.?|num|#))?[\\s:#-]*([A-Z0-9]{6,12})\\b")
	reDriversLicense = regexp.MustCompile("(?i:\\b(?:driver'?s?\\s*licen[sc]e(?:\\s*(?:no\\.?|num(?:ber)?|id|#))?|DLN|DL(?:\\s*(?:no\\.?|num(?:ber)?|#))?|licen[sc]e\\s*(?:no\\.?|num(?:ber)?|#))\\s*[:#=-]?\\s*)([A-Za-z]\\d{3}-\\d{3}-\\d{2}-\\d{3}-\\d|[A-Za-z]{1,2}\\d{1,4}(?:-\\d{2,4}){1,4}|[A-Za-z]{1,2}-?\\d{5,12}|\\d{7,12})\\b")

	// Healthcare & checksummed identifiers (policy action: REDACT_REVERSIBLE)
	reNPI = regexp.MustCompile("\\b([12]\\d{9})\\b")
	reDEA = regexp.MustCompile("\\b([ABCDEFGHJKLMPRSTUX][A-Z9])(\\d{7})\\b")
	reMBI = regexp.MustCompile("\\b[1-9][AC-HJKMNPQRT-Y][0-9AC-HJKMNPQRT-Y][0-9]-?[AC-HJKMNPQRT-Y][0-9AC-HJKMNPQRT-Y][0-9]-?[AC-HJKMNPQRT-Y][AC-HJKMNPQRT-Y][0-9][0-9]\\b")
	reEIN         = regexp.MustCompile("\\b\\d{2}-\\d{7}\\b")
	reMRN         = regexp.MustCompile("(?i)\\b(?:MRN|medical\\s+record(?:\\s+(?:number|no\\.?|#))?|chart(?:\\s+(?:number|no\\.?|#))?)(?:\\s+is\\b)?[\\s\"':=#-]+([A-Z]{2,4}-\\d{5,10}|\\d{6,10}|[A-Z0-9][A-Z0-9-]{4,14})\\b")
	reMRNExplicit = regexp.MustCompile("(?i)\\bMRN[\\s:=#\"'\\-]+(\\d{5,10})\\b")
	reInsuranceID = regexp.MustCompile("(?i)\\b(?:member|subscriber|policy|insurance)\\s*(?:id|number|no\\.?|#)\\s*[:#=-]?\\s*([A-Z0-9][A-Z0-9-]{5,19})\\b")
	reAgeOver89S  = regexp.MustCompile("(?i)\\b(?:aged?\\s+)?(9\\d|1[0-4]\\d)(?:\\s*-\\s*|\\s+)(?:years?[ -]old|yo\\b|y/o|yrs?\\b)")
	reAgeOver89P  = regexp.MustCompile("(?i)\\baged?\\s*[:=]?\\s*(9\\d|1[0-4]\\d)\\b")
	reAgeIndirect = regexp.MustCompile("(?i)\\b(?:(?:9\\d|1[0-4]\\d|150)\\s*(?:yo|y/o|-?\\s*year-?\\s*old)|born\\s+in\\s+(?:19[0-2]\\d|193[0-6])|aged\\s+(?:9\\d|1[0-4]\\d|150)\\s+years?)\\b")
	reICD10       = regexp.MustCompile("\\b[A-TV-Z]\\d[0-9A-Z]\\.[0-9A-Z]{1,4}\\b")
	reCPTCode     = regexp.MustCompile("\\b(\\d{5})\\b")
	reCPTContext  = regexp.MustCompile("(?i)\\b(?:CPT|HCPCS|procedure\\s+code|proc)\\b")
	reLOINC       = regexp.MustCompile("(?i)\\bLOINC[\\s:=\"'#/-]+(\\d{1,5}-\\d)\\b")
	reNDC         = regexp.MustCompile("(?i)\\bNDC[\\s:=\"'#/-]+(\\d{4,5}-\\d{3,4}-\\d{1,2})\\b")
	reRxNorm      = regexp.MustCompile("(?i)\\bRxNorm[\\s:=\"'#/-]+(\\d{5,7})\\b")

	// General PII & network/location identifiers
	reEmail         = regexp.MustCompile("\\b[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}\\b")
	rePhoneE164     = regexp.MustCompile("(?:^|[\\s(\\[\\{:,\"'=])(\\+[1-9]\\d{7,14})\\b")
	rePhoneUS       = regexp.MustCompile("(?:^|[\\s:,;\"'\\[]|\\b)((?:\\+?1[-.\\s])?(?:\\(\\d{3}\\)[-.\\s]?\\d{3}[-.\\s]\\d{4}|\\d{3}[-.\\s]\\d{3}[-.\\s]\\d{4}))\\b")
	reIPv4          = regexp.MustCompile("\\b(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\b")
	reIPv6Cand      = regexp.MustCompile("(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})?")
	reStreetAddress  = regexp.MustCompile("(?i:\\d{1,6}[A-Za-z]?\\s+" + streetPreDirExpr + streetWordExpr + "(?:\\s+" + streetWordExpr + "){0,3}\\s+" + streetSuffixExpr + streetUnitExpr + ")")
	reDurationStreet = regexp.MustCompile("\\b(\\d{1,5}\\s+(?:Min|Day|Step|Second|Sec|Hour|Week|Month|Year)\\s+(?:Way|Rd|Road|Lane|Ln|Ave|Avenue|Blvd|Boulevard|Dr|Drive|Ct|Court|Pl|Place|St|Street|Pkwy|Parkway))\\b")
	rePOBox         = regexp.MustCompile("(?i)\\bP\\.?\\s?O\\.?\\s+Box\\s+\\d{1,6}\\b")
	rePostAddrZIP   = regexp.MustCompile("^(?:,\\s*(?:[A-Z][a-zA-Z.\\- ]{1,28},?\\s*)?)(\\d{5}(?:-\\d{4})?)")
	reZIPPlus4      = regexp.MustCompile("\\b(\\d{5}-\\d{4})\\b")
	reZIPLabel      = regexp.MustCompile("(?i)\\b(?:zip|postal)\\s*(?:code)?\\s*[:#-]?\\s*(\\d{5}(?:-\\d{4})?)\\b")
	reZIPState      = regexp.MustCompile("\\b" + usStateExpr + ",?\\s+(\\d{5}(?:-\\d{4})?)")
	reZIPJSON       = regexp.MustCompile("\"(?:zip|zip_code|postal_code)\"\\s*:\\s*\"(\\d{5}(?:-\\d{4})?)\"")
	reDateISO       = regexp.MustCompile("\\b(?:19|20)\\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\\d|3[01])\\b")
	reDateUS        = regexp.MustCompile("\\b(?:0?[1-9]|1[0-2])/(?:0?[1-9]|[12]\\d|3[01])/(?:19|20)\\d{2}\\b")
	reDateMonth     = regexp.MustCompile("\\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\\.?\\s+(?:0?[1-9]|[12]\\d|3[01])(?:st|nd|rd|th)?,?\\s+(?:19|20)\\d{2}\\b")
	reAmtSym        = regexp.MustCompile("(?:\\$|€|£)(?:\\d{1,3}(?:,\\d{3})+|\\d+)(?:\\.\\d{2})?\\b")
	reAmtCode       = regexp.MustCompile("\\b(?:USD|EUR|GBP|CAD|AUD)\\s+(?:\\d{1,3}(?:,\\d{3})+|\\d+)(?:\\.\\d{2})?\\b")
)

func isASCIILetterOrDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIIWordOrCurrencyPrefix(c byte) bool {
	return isASCIILetterOrDigit(c) || c == '_' || c == '$' || c == '#'
}

func isIPv6BoundaryChar(c byte) bool {
	return isASCIILetterOrDigit(c) || c == '_' || c == '-' || c == ':'
}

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
	addAll(reStripeKey, "API_SECRET_TOKEN", ModeBlock, PriorityBlock)
	spans = append(spans, extractBase64Secrets(text)...)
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
	// Spaced / dotted / slashed / newline-obfuscated SSNs
	for _, m := range reSSNObfuscated.FindAllStringSubmatchIndex(text, -1) {
		g1 := stripSpacesTabs(text[m[2]:m[3]])
		g2 := stripSpacesTabs(text[m[4]:m[5]])
		g3 := stripSpacesTabs(text[m[6]:m[7]])
		if ValidSSN(g1, g2, g3) {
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

	// US ABA Routing number (contextual + ABA checksum validated) + adjacent bank account number
	for _, m := range reABARouting.FindAllStringSubmatchIndex(text, -1) {
		digits := text[m[2]:m[3]]
		if ValidABARouting(digits) {
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "BANK_ROUTING",
				Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic",
			})
			tailEnd := m[3] + 32
			if tailEnd > len(text) {
				tailEnd = len(text)
			}
			if am := rePostABAAcct.FindStringSubmatchIndex(text[m[3]:tailEnd]); am != nil {
				spans = append(spans, Span{
					Start: m[3] + am[2], End: m[3] + am[3], EntityType: "BANK_ACCOUNT",
					Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic",
				})
			}
		}
	}

	// Context-gated Bank Account number (6-17 digits total; supports hyphen/space-grouped formats)
	for _, m := range reBankAccount.FindAllStringSubmatchIndex(text, -1) {
		if m[2] < 0 {
			continue
		}
		s, e := m[2], m[3]
		if e < len(text) && (text[e] == '-' || text[e] == ' ') && e+1 < len(text) && text[e+1] >= '0' && text[e+1] <= '9' {
			continue
		}
		digits := 0
		for i := s; i < e; i++ {
			if text[i] >= '0' && text[i] <= '9' {
				digits++
			}
		}
		if digits < 6 || digits > 17 {
			continue
		}
		spans = append(spans, Span{
			Start: s, End: e, EntityType: "BANK_ACCOUNT",
			Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic",
		})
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

	// US Driver's License (context-gated alphanumeric / numeric formats)
	for _, m := range reDriversLicense.FindAllStringSubmatchIndex(text, -1) {
		if m[2] >= 0 {
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "DRIVERS_LICENSE",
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

	// EIN (9-digit XX-XXXXXXX, guarded against adjacent digits/hyphens)
	for _, loc := range reEIN.FindAllStringIndex(text, -1) {
		s, e := loc[0], loc[1]
		if s > 0 && (text[s-1] == '-' || (text[s-1] >= '0' && text[s-1] <= '9')) {
			continue
		}
		if e < len(text) && (text[e] == '-' || (text[e] >= '0' && text[e] <= '9')) {
			continue
		}
		spans = append(spans, Span{
			Start: s, End: e, EntityType: "EIN",
			Mode: ModeReversible, Priority: PriorityHealthcare, Tier: "deterministic",
		})
	}

	// MRN (contextual: MRN, medical record number, chart number, JSON "mrn": "...")
	// plus same-request exact MRN coreference propagation so later bare references
	// to an already-identified MRN in the same prompt are also deterministically redacted.
	var seenMRNs []string
	seenMRNSet := make(map[string]bool)
	for _, reM := range []*regexp.Regexp{reMRN, reMRNExplicit} {
		for _, m := range reM.FindAllStringSubmatchIndex(text, -1) {
			if len(m) < 4 || m[2] < 0 {
				continue
			}
			val := text[m[2]:m[3]]
			if !strings.ContainsAny(val, "0123456789") {
				continue
			}
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "MRN",
				Mode: ModeReversible, Priority: PriorityExplicitZIPMRN, Tier: "deterministic",
			})
			if len(val) >= 6 && !seenMRNSet[val] {
				seenMRNSet[val] = true
				seenMRNs = append(seenMRNs, val)
			}
		}
	}
	for _, val := range seenMRNs {
		searchFrom := 0
		for searchFrom < len(text) {
			idx := strings.Index(text[searchFrom:], val)
			if idx < 0 {
				break
			}
			s := searchFrom + idx
			e := s + len(val)
			searchFrom = e
			if s > 0 && isASCIILetterOrDigit(text[s-1]) {
				continue
			}
			if e < len(text) && isASCIILetterOrDigit(text[e]) {
				continue
			}
			spans = append(spans, Span{
				Start: s, End: e, EntityType: "MRN",
				Mode: ModeReversible, Priority: PriorityHealthcare, Tier: "deterministic",
			})
		}
	}

	// Health-plan / Insurance Member ID (mapped to canonical EXACT_LITERAL per v0.1 policy)
	for _, m := range reInsuranceID.FindAllStringSubmatchIndex(text, -1) {
		if len(m) < 4 || m[2] < 0 {
			continue
		}
		val := text[m[2]:m[3]]
		if !strings.ContainsAny(val, "0123456789") {
			continue
		}
		spans = append(spans, Span{
			Start: m[2], End: m[3], EntityType: "EXACT_LITERAL",
			Mode: ModeReversible, Priority: PriorityHealthcare, Tier: "deterministic",
		})
	}

	// HIPAA Safe Harbor: ages over 89 (deterministic Tier 1 + indirect forms)
	for _, reAge := range []*regexp.Regexp{reAgeOver89S, reAgeOver89P} {
		for _, m := range reAge.FindAllStringSubmatchIndex(text, -1) {
			if len(m) >= 4 && m[2] >= 0 {
				spans = append(spans, Span{
					Start: m[2], End: m[3], EntityType: "AGE_OVER_89",
					Mode: ModeReversible, Priority: PriorityGeneralPII, Tier: "deterministic",
				})
			}
		}
	}
	for _, loc := range reAgeIndirect.FindAllStringIndex(text, -1) {
		spans = append(spans, Span{
			Start: loc[0], End: loc[1], EntityType: "AGE_OVER_89",
			Mode: ModeReversible, Priority: PriorityGeneralPII, Tier: "deterministic",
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

	// IPv6 (validated via net/netip.ParseAddr; excludes timestamps like 12:34:56 and bare "::")
	for _, loc := range reIPv6Cand.FindAllStringIndex(text, -1) {
		s, e := loc[0], loc[1]
		cand := text[s:e]
		if cand == "::" {
			continue
		}
		if s > 0 && isIPv6BoundaryChar(text[s-1]) {
			continue
		}
		if e < len(text) && isIPv6BoundaryChar(text[e]) {
			continue
		}
		if addr, err := netip.ParseAddr(cand); err == nil && addr.Is6() && !addr.Is4() {
			spans = append(spans, Span{
				Start: s, End: e, EntityType: "IPV6",
				Mode: ModeReversible, Priority: PriorityGeneralPII, Tier: "deterministic",
			})
		}
	}

	// US Street Address (USPS suffix + optional unit grammar, ported from eval Tier 1; case-insensitive)
	// and PO Box / P.O. Box addresses.
	var addrSpans []Span
	streetLocs := reStreetAddress.FindAllStringIndex(text, -1)
	streetLocs = append(streetLocs, rePOBox.FindAllStringIndex(text, -1)...)
	for _, loc := range streetLocs {
		s, e := loc[0], loc[1]
		if s > 0 && isASCIIWordOrCurrencyPrefix(text[s-1]) {
			continue
		}
		if e < len(text) && isASCIILetterOrDigit(text[e]) {
			continue
		}
		if isNonAddressDurationPhrase(text[s:e]) {
			continue
		}
		sp := Span{
			Start: s, End: e, EntityType: "STREET_ADDRESS",
			Mode: ModeReversible, Priority: PriorityAddress, Tier: "deterministic",
		}
		spans = append(spans, sp)
		addrSpans = append(addrSpans, sp)
	}

	// Explicit capitalized duration-word street addresses (e.g. "5 Min Drive", "7 Day Rd")
	for _, m := range reDurationStreet.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] >= 0 {
			sp := Span{
				Start: m[2], End: m[3], EntityType: "STREET_ADDRESS",
				Mode: ModeReversible, Priority: PriorityAddress, Tier: "deterministic",
			}
			spans = append(spans, sp)
			addrSpans = append(addrSpans, sp)
		}
	}

	// Post-street-address ZIP: e.g. "1733 Franklin Ln, 37282" or "1733 Franklin Ln, Nashville, 37282"
	for _, asp := range addrSpans {
		tailEnd := asp.End + 48
		if tailEnd > len(text) {
			tailEnd = len(text)
		}
		if m := rePostAddrZIP.FindStringSubmatchIndex(text[asp.End:tailEnd]); m != nil {
			zs, ze := asp.End+m[2], asp.End+m[3]
			if ze < len(text) && ((text[ze] >= '0' && text[ze] <= '9') || text[ze] == '-') {
				continue
			}
			spans = append(spans, Span{
				Start: zs, End: ze, EntityType: "ZIP_CODE",
				Mode: ModeReversible, Priority: PriorityExplicitZIPMRN, Tier: "deterministic",
			})
		}
	}

	// Context-guarded US ZIP / ZIP+4 rules (PriorityExplicitZIPMRN beats CLINICAL_ALLOW CPT shield)
	addExplicitZIP := func(re *regexp.Regexp) {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			if len(m) >= 4 && m[2] >= 0 {
				spans = append(spans, Span{
					Start: m[2], End: m[3], EntityType: "ZIP_CODE",
					Mode: ModeReversible, Priority: PriorityExplicitZIPMRN, Tier: "deterministic",
				})
			}
		}
	}
	// Bare ZIP+4 (guard against adjacent '-' or digits so 5-4-2 NDC codes like 00093-3109-05 never collide)
	for _, m := range reZIPPlus4.FindAllStringSubmatchIndex(text, -1) {
		zs, ze := m[2], m[3]
		if zs > 0 && (text[zs-1] == '-' || (text[zs-1] >= '0' && text[zs-1] <= '9')) {
			continue
		}
		if ze < len(text) && (text[ze] == '-' || (text[ze] >= '0' && text[ze] <= '9')) {
			continue
		}
		spans = append(spans, Span{
			Start: zs, End: ze, EntityType: "ZIP_CODE",
			Mode: ModeReversible, Priority: PriorityGeneralPII, Tier: "deterministic",
		})
	}
	addExplicitZIP(reZIPLabel)
	addExplicitZIP(reZIPJSON)
	for _, m := range reZIPState.FindAllStringSubmatchIndex(text, -1) {
		zs, ze := m[2], m[3]
		if ze < len(text) && ((text[ze] >= '0' && text[ze] <= '9') || text[ze] == '-') {
			continue
		}
		spans = append(spans, Span{
			Start: zs, End: ze, EntityType: "ZIP_CODE",
			Mode: ModeReversible, Priority: PriorityExplicitZIPMRN, Tier: "deterministic",
		})
	}

	addGeneral(reDateISO, "CLINICAL_DATE", 0)
	addGeneral(reDateUS, "CLINICAL_DATE", 0)
	addGeneral(reDateMonth, "CLINICAL_DATE", 0)
	addGeneral(reAmtSym, "EXACT_LITERAL", 0)
	addGeneral(reAmtCode, "EXACT_LITERAL", 0)

	return spans
}

// nonAddressUnitWords are duration, distance, and measurement unit words that commonly
// appear between a number and an English verb/noun that happens to be a USPS street suffix
// (e.g. "take 5 min walk", "10 minute run", "2 hr drive", "3 day pass", "5 mile walk").
var nonAddressUnitWords = map[string]bool{
	"min": true, "mins": true, "minute": true, "minutes": true,
	"sec": true, "secs": true, "second": true, "seconds": true,
	"hr": true, "hrs": true, "hour": true, "hours": true,
	"day": true, "days": true, "wk": true, "wks": true, "week": true, "weeks": true,
	"mo": true, "mos": true, "month": true, "months": true,
	"yr": true, "yrs": true, "year": true, "years": true,
	"mile": true, "miles": true, "mi": true, "km": true,
	"ft": true, "foot": true, "feet": true, "yard": true, "yards": true, "yd": true, "yds": true,
	"meter": true, "meters": true, "step": true, "steps": true,
	"lap": true, "laps": true, "round": true, "rounds": true,
	"rep": true, "reps": true, "set": true, "sets": true,
	"time": true, "times": true, "percent": true, "pct": true,
	"mg": true, "ml": true, "lb": true, "lbs": true, "oz": true, "kg": true,
}

var streetUnitDesignators = map[string]bool{
	"apt": true, "apt.": true, "apartment": true, "ste": true, "ste.": true, "suite": true,
	"unit": true, "bldg": true, "bldg.": true, "building": true, "fl": true, "fl.": true,
	"floor": true, "rm": true, "rm.": true, "room": true,
}

// ambiguousDurationSuffixes are street-suffix tokens (matched by the street regex) that are
// ALSO common English duration nouns/verbs. CSA PR #7 B2: a duration phrase is skipped ONLY
// when its trailing suffix is one of these ambiguous words. Unambiguous street suffixes
// (Way, Rd, Road, Lane, Ln, Ave, Avenue, St, Street, Dr, Drive, Blvd, Ct, Court, Pl, Place,
// Cir, Circle, Pkwy, Ter, Terrace, ...) are NEVER skipped, so "5 Min Way", "7 Day Rd",
// "12 Step Lane", "3 Mile Rd" and "4 Second Ave" remain redacted as street addresses.
var ambiguousDurationSuffixes = map[string]bool{
	"walk": true, "drive": true, "run": true, "pass": true,
}

// isNonAddressDurationPhrase returns true when a candidate street-address match has only
// duration/distance/quantity unit words between the leading number and the street suffix
// (e.g. "5 min walk", "15 minutes drive"), preventing false positives on everyday prose.
func isNonAddressDurationPhrase(matched string) bool {
	fields := strings.Fields(matched)
	if len(fields) < 3 {
		return false
	}
	// PO Box / P.O. Box is never a duration phrase.
	firstLower := strings.ToLower(strings.TrimRight(fields[0], "."))
	if firstLower == "p" || firstLower == "po" || firstLower == "p.o" {
		return false
	}
	// Locate the trailing street-suffix token, skipping an optional trailing unit
	// designator (e.g. "5 min walk Apt 2").
	suffixIdx := len(fields) - 1
	for k := 1; k < len(fields)-1; k++ {
		w := strings.ToLower(strings.Trim(fields[k], ".,"))
		if streetUnitDesignators[w] || strings.HasPrefix(fields[k], "#") {
			suffixIdx = k - 1
			break
		}
	}
	suffix := strings.ToLower(strings.Trim(fields[suffixIdx], ".,"))
	if !ambiguousDurationSuffixes[suffix] {
		return false
	}
	// Check words strictly between the leading house number (fields[0]) and the suffix.
	// If every middle token is a duration/unit word, treat it as a non-address phrase.
	middle := fields[1:suffixIdx]
	if len(middle) == 0 {
		return false
	}
	for _, tok := range middle {
		w := strings.ToLower(strings.Trim(tok, ".,"))
		if !nonAddressUnitWords[w] {
			return false
		}
	}
	return true
}

func isB64Char(c byte) bool {
	return isASCIILetterOrDigit(c) || c == '+' || c == '/' || c == '_' || c == '-' || c == '='
}

func stripSpacesTabs(s string) string {
	if !strings.ContainsAny(s, " \t") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != ' ' && s[i] != '\t' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

const (
	maxB64CandidateBytes = 64 << 10
	maxB64Candidates     = 256
)

func decodeBase64Candidate(blob string) (string, bool) {
	if len(blob) > maxB64CandidateBytes {
		return "", false
	}
	cleaned := blob
	if strings.ContainsAny(cleaned, "\r\n") {
		cleaned = strings.NewReplacer("\r", "", "\n", "").Replace(cleaned)
	}
	trimmed := strings.TrimRight(cleaned, "=")
	if len(trimmed) < 16 {
		return "", false
	}
	padded := trimmed
	if rem := len(padded) % 4; rem != 0 {
		padded += strings.Repeat("=", 4-rem)
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
		raw, err := enc.DecodeString(padded)
		if err == nil && len(raw) > 0 {
			return string(raw), true
		}
	}
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		raw, err := enc.DecodeString(trimmed)
		if err == nil && len(raw) > 0 {
			return string(raw), true
		}
	}
	return "", false
}

func scanDecodedBase64Payload(dec string, origStart, origEnd int) (Span, bool) {
	normDec := Normalize(dec)
	secretRes := []*regexp.Regexp{
		rePEMKey, reAWSKey, reAnthropic, reOpenAI, reStripeKey, reGoogleKey, reGitHubKey, reSlackKey, reJWT, reBearer, reDBConn, reURLCreds,
	}
	for _, re := range secretRes {
		if re.MatchString(normDec) {
			return Span{
				Start: origStart, End: origEnd, EntityType: "API_SECRET_TOKEN",
				Mode: ModeBlock, Priority: PriorityBlock, Tier: "deterministic",
			}, true
		}
	}
	// Embedded SSN (separated, bare-contextual, or obfuscated)
	for _, m := range reSSNSep.FindAllStringSubmatchIndex(normDec, -1) {
		if ValidSSN(normDec[m[2]:m[3]], normDec[m[4]:m[5]], normDec[m[6]:m[7]]) {
			return Span{
				Start: origStart, End: origEnd, EntityType: "SSN",
				Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic",
			}, true
		}
	}
	for _, m := range reSSNBareCtx.FindAllStringSubmatchIndex(normDec, -1) {
		if ValidSSN(normDec[m[2]:m[3]], normDec[m[4]:m[5]], normDec[m[6]:m[7]]) {
			return Span{
				Start: origStart, End: origEnd, EntityType: "SSN",
				Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic",
			}, true
		}
	}
	for _, m := range reSSNObfuscated.FindAllStringSubmatchIndex(normDec, -1) {
		g1 := stripSpacesTabs(normDec[m[2]:m[3]])
		g2 := stripSpacesTabs(normDec[m[4]:m[5]])
		g3 := stripSpacesTabs(normDec[m[6]:m[7]])
		if ValidSSN(g1, g2, g3) {
			return Span{
				Start: origStart, End: origEnd, EntityType: "SSN",
				Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic",
			}, true
		}
	}
	// Embedded MRN
	for _, reM := range []*regexp.Regexp{reMRN, reMRNExplicit} {
		for _, m := range reM.FindAllStringSubmatchIndex(normDec, -1) {
			if len(m) >= 4 && m[2] >= 0 && strings.ContainsAny(normDec[m[2]:m[3]], "0123456789") {
				return Span{
					Start: origStart, End: origEnd, EntityType: "MRN",
					Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic", ForceIrreversible: true,
				}, true
			}
		}
	}
	// Embedded DOB
	if reB64DOB.MatchString(normDec) {
		return Span{
			Start: origStart, End: origEnd, EntityType: "DOB",
			Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic", ForceIrreversible: true,
		}, true
	}
	return Span{}, false
}

// extractBase64Secrets inspects bounded candidate Base64 blobs (standard, URL-safe,
// unpadded, MIME-wrapped, 1-char prefix evasion, and double Base64) and flags any
// decoded payload containing credentials/secrets (ModeBlock, Priority 120) or embedded
// SSN/MRN/DOB (ModeIrreversible, Priority 100).
func extractBase64Secrets(text string) []Span {
	var spans []Span
	locs := reB64Blob.FindAllStringIndex(text, maxB64Candidates)
	for _, loc := range locs {
		s, e := loc[0], loc[1]
		if s > 0 && text[s-1] != '=' && isB64Char(text[s-1]) {
			continue
		}
		if e < len(text) && isB64Char(text[e]) {
			continue
		}
		rawBlob := text[s:e]
		if len(rawBlob) > maxB64CandidateBytes {
			continue
		}

		matched := false
		tryBlob := func(cand string) bool {
			dec, ok := decodeBase64Candidate(cand)
			if !ok {
				return false
			}
			if sp, hit := scanDecodedBase64Payload(dec, s, e); hit {
				spans = append(spans, sp)
				return true
			}
			// Double Base64 (depth 2): if decoded text is itself valid Base64 (len >= 16).
			trimmedDec := strings.TrimSpace(dec)
			if len(trimmedDec) >= 16 && len(trimmedDec) <= maxB64CandidateBytes {
				if dec2, ok2 := decodeBase64Candidate(trimmedDec); ok2 {
					if sp2, hit2 := scanDecodedBase64Payload(dec2, s, e); hit2 {
						spans = append(spans, sp2)
						return true
					}
				}
			}
			return false
		}

		matched = tryBlob(rawBlob)
		// 1-char prefix evasion: if blob failed or had no match and len > 17, try blob[1:].
		if !matched && len(rawBlob) > 17 {
			tryBlob(rawBlob[1:])
		}
	}
	return spans
}

// extractClinicalAllowSpans detects ICD-10, context-guarded CPT, LOINC, NDC, and RxNorm
// codes so they are preserved verbatim under default ALLOW policy (PriorityClinicalAllow = 92)
// and shielded from lower-priority Tier 1 rules and Tier 2 NER.
func extractClinicalAllowSpans(text string) []Span {
	var spans []Span
	for _, loc := range reICD10.FindAllStringIndex(text, -1) {
		spans = append(spans, Span{
			Start: loc[0], End: loc[1], EntityType: "ICD10_CODE",
			Mode: ModeAllow, Priority: PriorityClinicalAllow, Tier: "deterministic",
		})
	}
	for _, m := range reCPTCode.FindAllStringSubmatchIndex(text, -1) {
		s, e := m[2], m[3]
		ctxStart := s - 28
		if ctxStart < 0 {
			ctxStart = 0
		}
		if reCPTContext.MatchString(text[ctxStart:s]) {
			spans = append(spans, Span{
				Start: s, End: e, EntityType: "CPT_CODE",
				Mode: ModeAllow, Priority: PriorityClinicalAllow, Tier: "deterministic",
			})
		}
	}
	for _, m := range reLOINC.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] >= 0 {
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "LOINC_CODE",
				Mode: ModeAllow, Priority: PriorityClinicalAllow, Tier: "deterministic",
			})
		}
	}
	for _, m := range reNDC.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] >= 0 {
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "NDC_CODE",
				Mode: ModeAllow, Priority: PriorityClinicalAllow, Tier: "deterministic",
			})
		}
	}
	for _, m := range reRxNorm.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] >= 0 {
			spans = append(spans, Span{
				Start: m[2], End: m[3], EntityType: "RXNORM_CODE",
				Mode: ModeAllow, Priority: PriorityClinicalAllow, Tier: "deterministic",
			})
		}
	}
	return spans
}
