package redact

import "strings"

// IsHL7v2 reports whether text contains an HL7v2 message (line starting with "MSH|").
func IsHL7v2(text string) bool {
	if strings.HasPrefix(text, "MSH|") {
		return true
	}
	return strings.Contains(text, "\nMSH|") || strings.Contains(text, "\rMSH|")
}

type hl7Field struct {
	start int
	end   int
	val   string
}

func splitHL7Fields(text string, lineStart, lineEnd int) []hl7Field {
	var fields []hl7Field
	cur := lineStart
	for i := lineStart; i <= lineEnd; i++ {
		if i == lineEnd || text[i] == '|' {
			fields = append(fields, hl7Field{start: cur, end: i, val: text[cur:i]})
			cur = i + 1
		}
	}
	return fields
}

func splitHL7Components(text string, f hl7Field) []hl7Field {
	var comps []hl7Field
	cur := f.start
	for i := f.start; i <= f.end; i++ {
		if i == f.end || text[i] == '^' {
			comps = append(comps, hl7Field{start: cur, end: i, val: text[cur:i]})
			cur = i + 1
		}
	}
	return comps
}

func trimHL7Span(text string, s, e int) (int, int) {
	for s < e && (text[s] == ' ' || text[s] == '\t') {
		s++
	}
	for e > s && (text[e-1] == ' ' || text[e-1] == '\t') {
		e--
	}
	return s, e
}

func parseHL7v2(text string) ([]Span, []byteRange, []string) {
	if !IsHL7v2(text) {
		return nil, nil, nil
	}

	var spans []Span
	var narratives []byteRange
	var mrns []string

	addSpan := func(s, e int, entityType string, mode Mode, prio int) {
		s, e = trimHL7Span(text, s, e)
		if s >= e {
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

	n := len(text)
	lineStart := 0
	for lineStart < n {
		lineEnd := lineStart
		for lineEnd < n && text[lineEnd] != '\n' && text[lineEnd] != '\r' {
			lineEnd++
		}
		nextStart := lineEnd
		if nextStart < n && text[nextStart] == '\r' {
			nextStart++
		}
		if nextStart < n && text[nextStart] == '\n' {
			nextStart++
		}

		if lineEnd-lineStart >= 4 && text[lineStart+3] == '|' {
			fields := splitHL7Fields(text, lineStart, lineEnd)
			if len(fields) > 1 {
				seg := fields[0].val
				switch seg {
				case "MSH":
					// MSH-1 is '|', so fields[1]=MSH-2, fields[2]=MSH-3, fields[3]=MSH-4 (Sending Facility).
					if len(fields) > 3 && strings.TrimSpace(fields[3].val) != "" {
						addSpan(fields[3].start, fields[3].end, "FACILITY", ModeReversible, PriorityStructured)
					}

				case "PID":
					// PID-3 comp 1 -> MRN
					if len(fields) > 3 && fields[3].val != "" {
						comps := splitHL7Components(text, fields[3])
						if len(comps) > 0 && strings.TrimSpace(comps[0].val) != "" {
							addSpan(comps[0].start, comps[0].end, "MRN", ModeReversible, PriorityStructured)
							if val := strings.TrimSpace(comps[0].val); len(val) >= 6 && strings.ContainsAny(val, "0123456789") {
								mrns = append(mrns, val)
							}
						}
					}
					// PID-5 (full LN^FN) -> PERSON
					if len(fields) > 5 && strings.TrimSpace(fields[5].val) != "" {
						addSpan(fields[5].start, fields[5].end, "PERSON", ModeReversible, PriorityStructured)
					}
					// PID-7 -> DOB
					if len(fields) > 7 && strings.TrimSpace(fields[7].val) != "" {
						addSpan(fields[7].start, fields[7].end, "DOB", ModeReversible, PriorityStructured)
					}
					// PID-11 comp 1 -> STREET_ADDRESS, comp 5 -> ZIP_CODE
					if len(fields) > 11 && fields[11].val != "" {
						comps := splitHL7Components(text, fields[11])
						if len(comps) > 0 && strings.TrimSpace(comps[0].val) != "" {
							addSpan(comps[0].start, comps[0].end, "STREET_ADDRESS", ModeReversible, PriorityStructured)
						}
						if len(comps) > 4 && strings.TrimSpace(comps[4].val) != "" {
							addSpan(comps[4].start, comps[4].end, "ZIP_CODE", ModeReversible, PriorityStructured)
						}
					}
					// PID-13, PID-14 -> PHONE
					for _, idx := range []int{13, 14} {
						if len(fields) > idx && strings.TrimSpace(fields[idx].val) != "" {
							addSpan(fields[idx].start, fields[idx].end, "PHONE", ModeReversible, PriorityStructured)
						}
					}
					// PID-18 -> ACCOUNT (canonical EXACT_LITERAL, REDACT_REVERSIBLE)
					if len(fields) > 18 && strings.TrimSpace(fields[18].val) != "" {
						addSpan(fields[18].start, fields[18].end, "EXACT_LITERAL", ModeReversible, PriorityStructured)
					}
					// PID-19 -> SSN (REDACT_IRREVERSIBLE, never vaulted)
					if len(fields) > 19 && strings.TrimSpace(fields[19].val) != "" {
						addSpan(fields[19].start, fields[19].end, "SSN", ModeIrreversible, PriorityIrreversible)
					}

				case "NK1":
					if len(fields) > 2 && strings.TrimSpace(fields[2].val) != "" {
						addSpan(fields[2].start, fields[2].end, "PERSON", ModeReversible, PriorityStructured)
					}
					if len(fields) > 4 && strings.TrimSpace(fields[4].val) != "" {
						addSpan(fields[4].start, fields[4].end, "STREET_ADDRESS", ModeReversible, PriorityStructured)
					}
					if len(fields) > 5 && strings.TrimSpace(fields[5].val) != "" {
						addSpan(fields[5].start, fields[5].end, "PHONE", ModeReversible, PriorityStructured)
					}

				case "GT1":
					if len(fields) > 3 && strings.TrimSpace(fields[3].val) != "" {
						addSpan(fields[3].start, fields[3].end, "PERSON", ModeReversible, PriorityStructured)
					}
					if len(fields) > 5 && strings.TrimSpace(fields[5].val) != "" {
						addSpan(fields[5].start, fields[5].end, "STREET_ADDRESS", ModeReversible, PriorityStructured)
					}
					if len(fields) > 6 && strings.TrimSpace(fields[6].val) != "" {
						addSpan(fields[6].start, fields[6].end, "PHONE", ModeReversible, PriorityStructured)
					}
					if len(fields) > 12 && strings.TrimSpace(fields[12].val) != "" {
						addSpan(fields[12].start, fields[12].end, "SSN", ModeIrreversible, PriorityIrreversible)
					}

				case "PV1":
					for _, idx := range []int{7, 8, 9, 17} {
						if len(fields) <= idx || fields[idx].val == "" {
							continue
						}
						comps := splitHL7Components(text, fields[idx])
						if len(comps) > 0 && strings.TrimSpace(comps[0].val) != "" {
							addSpan(comps[0].start, comps[0].end, "NPI", ModeReversible, PriorityStructured)
						}
						if len(comps) >= 3 && (strings.TrimSpace(comps[1].val) != "" || strings.TrimSpace(comps[2].val) != "") {
							addSpan(comps[1].start, comps[2].end, "PERSON", ModeReversible, PriorityStructured)
						} else if len(comps) == 2 && strings.TrimSpace(comps[1].val) != "" {
							addSpan(comps[1].start, comps[1].end, "PERSON", ModeReversible, PriorityStructured)
						}
					}

				case "IN1":
					if len(fields) > 16 && strings.TrimSpace(fields[16].val) != "" {
						addSpan(fields[16].start, fields[16].end, "PERSON", ModeReversible, PriorityStructured)
					}
					if len(fields) > 17 && strings.TrimSpace(fields[17].val) != "" {
						addSpan(fields[17].start, fields[17].end, "DOB", ModeReversible, PriorityStructured)
					}
					if len(fields) > 36 && strings.TrimSpace(fields[36].val) != "" {
						addSpan(fields[36].start, fields[36].end, "EXACT_LITERAL", ModeReversible, PriorityStructured)
					}

				case "DG1":
					if len(fields) > 3 && fields[3].val != "" {
						comps := splitHL7Components(text, fields[3])
						if len(comps) > 0 && strings.TrimSpace(comps[0].val) != "" {
							addSpan(comps[0].start, comps[0].end, "ICD10_CODE", ModeAllow, PriorityClinicalAllow)
						}
					}

				case "PR1":
					if len(fields) > 3 && fields[3].val != "" {
						comps := splitHL7Components(text, fields[3])
						if len(comps) > 0 && strings.TrimSpace(comps[0].val) != "" {
							addSpan(comps[0].start, comps[0].end, "CPT_CODE", ModeAllow, PriorityClinicalAllow)
						}
					}

				case "OBX":
					if len(fields) > 3 && fields[3].val != "" {
						comps := splitHL7Components(text, fields[3])
						if len(comps) > 0 && strings.TrimSpace(comps[0].val) != "" {
							addSpan(comps[0].start, comps[0].end, "LOINC_CODE", ModeAllow, PriorityClinicalAllow)
						}
					}
					// Free-text OBX-5 narrative when OBX-2 is TX/FT/ST and len > 20 -> NER-eligible.
					if len(fields) > 5 {
						valType := strings.TrimSpace(fields[2].val)
						if (valType == "TX" || valType == "FT" || valType == "ST") && len(strings.TrimSpace(fields[5].val)) > 20 {
							s, e := trimHL7Span(text, fields[5].start, fields[5].end)
							if s < e {
								narratives = append(narratives, byteRange{s: s, e: e})
							}
						}
					}
				}
			}
		}

		lineStart = nextStart
	}

	return spans, narratives, mrns
}

func extractHL7v2Spans(text string) []Span {
	spans, _, _ := parseHL7v2(text)
	return spans
}

func hl7v2NarrativeRanges(text string) []byteRange {
	_, narratives, _ := parseHL7v2(text)
	return narratives
}

func hl7v2MRNs(text string) []string {
	_, _, mrns := parseHL7v2(text)
	return mrns
}
