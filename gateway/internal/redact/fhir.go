package redact

import (
	"regexp"
	"strings"
)

// IsFHIR reports whether text appears to contain a FHIR R4 JSON or XML resource.
func IsFHIR(text string) bool {
	return isFHIRJSON(text) || isFHIRXML(text)
}

func isFHIRJSON(text string) bool {
	return strings.Contains(text, "\"resourceType\"") && strings.Contains(text, "{")
}

func isFHIRXML(text string) bool {
	return strings.Contains(text, "http://hl7.org/fhir") ||
		strings.Contains(text, "<Patient") ||
		strings.Contains(text, "<Bundle") ||
		strings.Contains(text, "<Observation") ||
		strings.Contains(text, "<DocumentReference")
}

type fhirStrVal struct {
	start int
	end   int
	val   string
}

type fhirNode struct {
	kind   byte // '{', '[', '"', 'v'
	fields map[string]*fhirNode
	elems  []*fhirNode
	str    fhirStrVal
}

// parseJSONOffsetTree parses a JSON value starting at pos, recording exact inner byte
// offsets for every JSON string value. It is bounded and never panics on malformed input.
func parseJSONOffsetTree(s string, pos int, depth int) (*fhirNode, int, bool) {
	if depth > 64 {
		return nil, pos, false
	}
	n := len(s)
	skipWS := func() {
		for pos < n && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\n' || s[pos] == '\r') {
			pos++
		}
	}
	parseStr := func() (fhirStrVal, bool) {
		if pos >= n || s[pos] != '"' {
			return fhirStrVal{}, false
		}
		start := pos + 1
		pos++
		for pos < n {
			c := s[pos]
			if c == '\\' {
				pos += 2
				continue
			}
			if c == '"' {
				end := pos
				pos++
				return fhirStrVal{start: start, end: end, val: s[start:end]}, true
			}
			pos++
		}
		return fhirStrVal{}, false
	}

	skipWS()
	if pos >= n {
		return nil, pos, false
	}
	switch s[pos] {
	case '{':
		pos++
		node := &fhirNode{kind: '{', fields: make(map[string]*fhirNode)}
		skipWS()
		if pos < n && s[pos] == '}' {
			return node, pos + 1, true
		}
		for pos < n {
			skipWS()
			key, ok := parseStr()
			if !ok {
				return nil, pos, false
			}
			skipWS()
			if pos >= n || s[pos] != ':' {
				return nil, pos, false
			}
			pos++
			val, nextPos, ok := parseJSONOffsetTree(s, pos, depth+1)
			if !ok {
				return nil, nextPos, false
			}
			pos = nextPos
			node.fields[key.val] = val
			skipWS()
			if pos < n && s[pos] == ',' {
				pos++
				continue
			}
			if pos < n && s[pos] == '}' {
				return node, pos + 1, true
			}
			return nil, pos, false
		}
		return nil, pos, false

	case '[':
		pos++
		node := &fhirNode{kind: '['}
		skipWS()
		if pos < n && s[pos] == ']' {
			return node, pos + 1, true
		}
		for pos < n {
			elem, nextPos, ok := parseJSONOffsetTree(s, pos, depth+1)
			if !ok {
				return nil, nextPos, false
			}
			pos = nextPos
			node.elems = append(node.elems, elem)
			skipWS()
			if pos < n && s[pos] == ',' {
				pos++
				continue
			}
			if pos < n && s[pos] == ']' {
				return node, pos + 1, true
			}
			return nil, pos, false
		}
		return nil, pos, false

	case '"':
		sv, ok := parseStr()
		if !ok {
			return nil, pos, false
		}
		return &fhirNode{kind: '"', str: sv}, pos, true

	default:
		start := pos
		for pos < n {
			c := s[pos]
			if c == ',' || c == '}' || c == ']' || c == ' ' || c == '\t' || c == '\n' || c == '\r' {
				break
			}
			pos++
		}
		if pos == start {
			return nil, pos, false
		}
		return &fhirNode{kind: 'v'}, pos, true
	}
}

func findFHIRJSONRoots(text string) []*fhirNode {
	var roots []*fhirNode
	search := 0
	for search < len(text) {
		idx := strings.IndexByte(text[search:], '{')
		if idx < 0 {
			break
		}
		pos := search + idx
		node, endPos, ok := parseJSONOffsetTree(text, pos, 0)
		if ok && node != nil && node.kind == '{' && node.fields["resourceType"] != nil {
			roots = append(roots, node)
			search = endPos
			continue
		}
		search = pos + 1
	}
	return roots
}

func clinicalAllowTypeForFHIRSystem(system string) (string, bool) {
	ls := strings.ToLower(system)
	switch {
	case strings.Contains(ls, "icd-10"):
		return "ICD10_CODE", true
	case strings.Contains(ls, "ama-assn.org/go/cpt") || strings.Contains(ls, "cpt"):
		return "CPT_CODE", true
	case strings.Contains(ls, "loinc.org"):
		return "LOINC_CODE", true
	case strings.Contains(ls, "hl7.org/fhir/sid/ndc"):
		return "NDC_CODE", true
	case strings.Contains(ls, "nlm.nih.gov/research/umls/rxnorm"):
		return "RXNORM_CODE", true
	default:
		return "", false
	}
}

func stripDrPrefix(sv fhirStrVal) (int, int) {
	s, e := sv.start, sv.end
	v := sv.val
	lower := strings.ToLower(v)
	if strings.HasPrefix(lower, "dr. ") {
		s += 4
	} else if strings.HasPrefix(lower, "dr ") {
		s += 3
	}
	return s, e
}

func parseFHIRJSON(text string) ([]Span, []byteRange, []string) {
	if !isFHIRJSON(text) {
		return nil, nil, nil
	}
	roots := findFHIRJSONRoots(text)
	if len(roots) == 0 {
		return nil, nil, nil
	}

	var spans []Span
	var narratives []byteRange
	var mrns []string

	addSpan := func(s, e int, entityType string, mode Mode, prio int) {
		if s >= e || s < 0 || e > len(text) {
			return
		}
		spans = append(spans, Span{
			Start:      s,
			End:        e,
			EntityType: entityType,
			Mode:       mode,
			Priority:   prio,
			Tier:       "deterministic",
		})
	}

	strField := func(obj *fhirNode, key string) (fhirStrVal, bool) {
		if obj == nil || obj.kind != '{' {
			return fhirStrVal{}, false
		}
		child := obj.fields[key]
		if child == nil || child.kind != '"' || strings.TrimSpace(child.str.val) == "" {
			return fhirStrVal{}, false
		}
		return child.str, true
	}

	var walk func(node *fhirNode, parentKey string, resourceType string)
	walk = func(node *fhirNode, parentKey string, resourceType string) {
		if node == nil {
			return
		}
		switch node.kind {
		case '[':
			for _, elem := range node.elems {
				walk(elem, parentKey, resourceType)
			}
		case '{':
			curRT := resourceType
			if rt, ok := strField(node, "resourceType"); ok {
				curRT = rt.val
			}

			if parentKey == "identifier" {
				if val, ok := strField(node, "value"); ok {
					sys, _ := strField(node, "system")
					if strings.Contains(strings.ToLower(sys.val), "us-ssn") {
						addSpan(val.start, val.end, "SSN", ModeIrreversible, PriorityIrreversible)
					} else {
						addSpan(val.start, val.end, "MRN", ModeReversible, PriorityStructured)
						if len(val.val) >= 6 && strings.ContainsAny(val.val, "0123456789") {
							mrns = append(mrns, val.val)
						}
					}
				}
			}

			if parentKey == "name" {
				if fam, ok := strField(node, "family"); ok {
					addSpan(fam.start, fam.end, "PERSON", ModeReversible, PriorityStructured)
				}
				if txt, ok := strField(node, "text"); ok {
					addSpan(txt.start, txt.end, "PERSON", ModeReversible, PriorityStructured)
				}
				if giv := node.fields["given"]; giv != nil && giv.kind == '[' {
					for _, g := range giv.elems {
						if g.kind == '"' && strings.TrimSpace(g.str.val) != "" {
							addSpan(g.str.start, g.str.end, "PERSON", ModeReversible, PriorityStructured)
						}
					}
				}
			}

			if parentKey == "telecom" {
				if val, ok := strField(node, "value"); ok {
					sys, _ := strField(node, "system")
					switch strings.ToLower(sys.val) {
					case "phone", "fax", "sms":
						addSpan(val.start, val.end, "PHONE", ModeReversible, PriorityStructured)
					case "email":
						addSpan(val.start, val.end, "EMAIL", ModeReversible, PriorityStructured)
					}
				}
			}

			if parentKey == "address" {
				if line := node.fields["line"]; line != nil && line.kind == '[' {
					for _, l := range line.elems {
						if l.kind == '"' && strings.TrimSpace(l.str.val) != "" {
							addSpan(l.str.start, l.str.end, "STREET_ADDRESS", ModeReversible, PriorityStructured)
						}
					}
				}
				if zip, ok := strField(node, "postalCode"); ok {
					addSpan(zip.start, zip.end, "ZIP_CODE", ModeReversible, PriorityStructured)
				}
			}

			if parentKey == "performer" || parentKey == "subject" || parentKey == "individual" {
				if disp, ok := strField(node, "display"); ok {
					s, e := stripDrPrefix(disp)
					addSpan(s, e, "PERSON", ModeReversible, PriorityStructured)
				}
			}

			if parentKey == "coding" {
				if code, ok := strField(node, "code"); ok {
					sys, _ := strField(node, "system")
					if entityType, match := clinicalAllowTypeForFHIRSystem(sys.val); match {
						addSpan(code.start, code.end, entityType, ModeAllow, PriorityClinicalAllow)
					}
				}
			}

			if bd, ok := strField(node, "birthDate"); ok {
				addSpan(bd.start, bd.end, "DOB", ModeReversible, PriorityStructured)
			}

			if parentKey == "note" {
				if txt, ok := strField(node, "text"); ok {
					narratives = append(narratives, byteRange{s: txt.start, e: txt.end})
				}
			}
			if parentKey == "text" {
				if div, ok := strField(node, "div"); ok {
					narratives = append(narratives, byteRange{s: div.start, e: div.end})
				}
			}
			if curRT == "DocumentReference" {
				if desc, ok := strField(node, "description"); ok {
					narratives = append(narratives, byteRange{s: desc.start, e: desc.end})
				}
			}

			for k, child := range node.fields {
				if child.kind == '{' || child.kind == '[' {
					walk(child, k, curRT)
				}
			}
		}
	}

	for _, root := range roots {
		walk(root, "", "")
	}
	return spans, narratives, mrns
}

var (
	reXMLBirthDate  = regexp.MustCompile("<birthDate\\s+value=\"([^\"]+)\"")
	reXMLFamily     = regexp.MustCompile("<family\\s+value=\"([^\"]+)\"")
	reXMLGiven      = regexp.MustCompile("<given\\s+value=\"([^\"]+)\"")
	reXMLLine       = regexp.MustCompile("<line\\s+value=\"([^\"]+)\"")
	reXMLPostalCode = regexp.MustCompile("<postalCode\\s+value=\"([^\"]+)\"")
	reXMLIdentBlock = regexp.MustCompile("(?s)<identifier>.*?</identifier>")
	reXMLTelecomBlk = regexp.MustCompile("(?s)<telecom>.*?</telecom>")
	reXMLCodingBlk  = regexp.MustCompile("(?s)<coding>.*?</coding>")
	reXMLSystemAttr = regexp.MustCompile("<system\\s+value=\"([^\"]+)\"")
	reXMLValueAttr  = regexp.MustCompile("<value\\s+value=\"([^\"]+)\"")
	reXMLCodeAttr   = regexp.MustCompile("<code\\s+value=\"([^\"]+)\"")
	reXMLDivNarr    = regexp.MustCompile("(?s)<div[^>]*>(.*?)</div>")
	reXMLNoteText   = regexp.MustCompile("(?s)<note>.*?<text\\s+value=\"([^\"]+)\".*?</note>")
)

func parseFHIRXML(text string) ([]Span, []byteRange, []string) {
	if !isFHIRXML(text) {
		return nil, nil, nil
	}
	var spans []Span
	var narratives []byteRange
	var mrns []string

	addSub := func(re *regexp.Regexp, entityType string, mode Mode, prio int) {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			if len(m) >= 4 && m[2] >= 0 && m[2] < m[3] {
				spans = append(spans, Span{
					Start: m[2], End: m[3], EntityType: entityType,
					Mode: mode, Priority: prio, Tier: "deterministic",
				})
			}
		}
	}

	addSub(reXMLBirthDate, "DOB", ModeReversible, PriorityStructured)
	addSub(reXMLFamily, "PERSON", ModeReversible, PriorityStructured)
	addSub(reXMLGiven, "PERSON", ModeReversible, PriorityStructured)
	addSub(reXMLLine, "STREET_ADDRESS", ModeReversible, PriorityStructured)
	addSub(reXMLPostalCode, "ZIP_CODE", ModeReversible, PriorityStructured)

	for _, loc := range reXMLIdentBlock.FindAllStringIndex(text, -1) {
		blk := text[loc[0]:loc[1]]
		vm := reXMLValueAttr.FindStringSubmatchIndex(blk)
		if vm == nil {
			continue
		}
		vs, ve := loc[0]+vm[2], loc[0]+vm[3]
		sys := ""
		if sm := reXMLSystemAttr.FindStringSubmatch(blk); len(sm) >= 2 {
			sys = sm[1]
		}
		if strings.Contains(strings.ToLower(sys), "us-ssn") {
			spans = append(spans, Span{
				Start: vs, End: ve, EntityType: "SSN",
				Mode: ModeIrreversible, Priority: PriorityIrreversible, Tier: "deterministic",
			})
		} else {
			spans = append(spans, Span{
				Start: vs, End: ve, EntityType: "MRN",
				Mode: ModeReversible, Priority: PriorityStructured, Tier: "deterministic",
			})
			val := text[vs:ve]
			if len(val) >= 6 && strings.ContainsAny(val, "0123456789") {
				mrns = append(mrns, val)
			}
		}
	}

	for _, loc := range reXMLTelecomBlk.FindAllStringIndex(text, -1) {
		blk := text[loc[0]:loc[1]]
		vm := reXMLValueAttr.FindStringSubmatchIndex(blk)
		if vm == nil {
			continue
		}
		vs, ve := loc[0]+vm[2], loc[0]+vm[3]
		sys := ""
		if sm := reXMLSystemAttr.FindStringSubmatch(blk); len(sm) >= 2 {
			sys = strings.ToLower(sm[1])
		}
		switch sys {
		case "phone", "fax", "sms":
			spans = append(spans, Span{
				Start: vs, End: ve, EntityType: "PHONE",
				Mode: ModeReversible, Priority: PriorityStructured, Tier: "deterministic",
			})
		case "email":
			spans = append(spans, Span{
				Start: vs, End: ve, EntityType: "EMAIL",
				Mode: ModeReversible, Priority: PriorityStructured, Tier: "deterministic",
			})
		}
	}

	for _, loc := range reXMLCodingBlk.FindAllStringIndex(text, -1) {
		blk := text[loc[0]:loc[1]]
		cm := reXMLCodeAttr.FindStringSubmatchIndex(blk)
		if cm == nil {
			continue
		}
		sys := ""
		if sm := reXMLSystemAttr.FindStringSubmatch(blk); len(sm) >= 2 {
			sys = sm[1]
		}
		if entityType, match := clinicalAllowTypeForFHIRSystem(sys); match {
			spans = append(spans, Span{
				Start: loc[0] + cm[2], End: loc[0] + cm[3], EntityType: entityType,
				Mode: ModeAllow, Priority: PriorityClinicalAllow, Tier: "deterministic",
			})
		}
	}

	for _, m := range reXMLDivNarr.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] < m[3] {
			narratives = append(narratives, byteRange{s: m[2], e: m[3]})
		}
	}
	for _, m := range reXMLNoteText.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[2] < m[3] {
			narratives = append(narratives, byteRange{s: m[2], e: m[3]})
		}
	}

	return spans, narratives, mrns
}

func extractFHIRSpans(text string) []Span {
	var spans []Span
	if isFHIRJSON(text) {
		js, _, _ := parseFHIRJSON(text)
		spans = append(spans, js...)
	}
	if isFHIRXML(text) {
		xs, _, _ := parseFHIRXML(text)
		spans = append(spans, xs...)
	}
	return spans
}

func fhirNarrativeRanges(text string) []byteRange {
	var ranges []byteRange
	if isFHIRJSON(text) {
		_, jn, _ := parseFHIRJSON(text)
		ranges = append(ranges, jn...)
	}
	if isFHIRXML(text) {
		_, xn, _ := parseFHIRXML(text)
		ranges = append(ranges, xn...)
	}
	return ranges
}

func fhirMRNs(text string) []string {
	var mrns []string
	if isFHIRJSON(text) {
		_, _, jm := parseFHIRJSON(text)
		mrns = append(mrns, jm...)
	}
	if isFHIRXML(text) {
		_, _, xm := parseFHIRXML(text)
		mrns = append(mrns, xm...)
	}
	return mrns
}
