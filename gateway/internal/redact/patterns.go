package redact

import (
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
	PriorityBlock        = 120
	PriorityIrreversible = 100
	PriorityTenantDict   = 80
	PriorityHealthcare   = 60
	PriorityAddress      = 45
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
	reMRN = regexp.MustCompile("(?i)\\bMRN[\\s:#-]*[A-Z0-9][A-Z0-9-]{4,14}\\b")

	// General PII & network/location identifiers
	reEmail         = regexp.MustCompile("\\b[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}\\b")
	rePhoneE164     = regexp.MustCompile("(?:^|[\\s(\\[\\{:,\"'])(\\+[1-9]\\d{7,14})\\b")
	rePhoneUS       = regexp.MustCompile("(?:^|[\\s:,;\"'\\[]|\\b)((?:\\+?1[-.\\s])?(?:\\(\\d{3}\\)[-.\\s]?\\d{3}[-.\\s]\\d{4}|\\d{3}[-.\\s]\\d{3}[-.\\s]\\d{4}))\\b")
	reIPv4          = regexp.MustCompile("\\b(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\b")
	reIPv6Cand      = regexp.MustCompile("(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})?")
	reStreetAddress = regexp.MustCompile("(?i:\\d{1,6}[A-Za-z]?\\s+" + streetPreDirExpr + streetWordExpr + "(?:\\s+" + streetWordExpr + "){0,3}\\s+" + streetSuffixExpr + streetUnitExpr + ")")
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
		sp := Span{
			Start: s, End: e, EntityType: "STREET_ADDRESS",
			Mode: ModeReversible, Priority: PriorityAddress, Tier: "deterministic",
		}
		spans = append(spans, sp)
		addrSpans = append(addrSpans, sp)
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
				Mode: ModeReversible, Priority: PriorityGeneralPII, Tier: "deterministic",
			})
		}
	}

	// Context-guarded US ZIP / ZIP+4 rules (never fire on bare 5-digit CPT codes)
	addGeneral(reZIPPlus4, "ZIP_CODE", 1)
	addGeneral(reZIPLabel, "ZIP_CODE", 1)
	addGeneral(reZIPJSON, "ZIP_CODE", 1)
	for _, m := range reZIPState.FindAllStringSubmatchIndex(text, -1) {
		zs, ze := m[2], m[3]
		if ze < len(text) && ((text[ze] >= '0' && text[ze] <= '9') || text[ze] == '-') {
			continue
		}
		spans = append(spans, Span{
			Start: zs, End: ze, EntityType: "ZIP_CODE",
			Mode: ModeReversible, Priority: PriorityGeneralPII, Tier: "deterministic",
		})
	}

	addGeneral(reDateISO, "CLINICAL_DATE", 0)
	addGeneral(reDateUS, "CLINICAL_DATE", 0)
	addGeneral(reDateMonth, "CLINICAL_DATE", 0)
	addGeneral(reAmtSym, "EXACT_LITERAL", 0)
	addGeneral(reAmtCode, "EXACT_LITERAL", 0)

	return spans
}
