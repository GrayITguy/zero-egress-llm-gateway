package redact

import (
	"context"
	"regexp"
	"strings"

	"compliance-gateway/gateway/internal/config"
)

// requestMRNScope is a REQUEST-SCOPED set of labeled MRNs collected across every text
// field of one request before Tier 1 redaction (CSA PR #7 B3). It is carried only on the
// request context, so there is never cross-request or cross-tenant state.
type requestMRNScope struct {
	values []string
	set    map[string]bool
}

type requestMRNScopeKey struct{}

// labeledMRNs returns the MRN values that appear with an explicit MRN / medical record /
// chart label (including JSON "mrn" keys) in text.
func labeledMRNs(text string) []string {
	var out []string
	for _, reM := range []*regexp.Regexp{reMRN, reMRNExplicit} {
		for _, m := range reM.FindAllStringSubmatchIndex(text, -1) {
			if len(m) < 4 || m[2] < 0 {
				continue
			}
			val := text[m[2]:m[3]]
			if len(val) < 6 || !strings.ContainsAny(val, "0123456789") {
				continue
			}
			out = append(out, val)
		}
	}
	out = append(out, hl7v2MRNs(text)...)
	out = append(out, fhirMRNs(text)...)
	return out
}

// WithRequestMRNScope scans every supplied request text field (original, normalized and
// shadow-unescaped forms) for labeled MRNs and returns a child context carrying the
// request-scoped MRN set. Subsequent RedactTier1 calls made with that context redact bare
// whole-word repeats of those MRNs in ANY field of the same request, regardless of order.
func WithRequestMRNScope(ctx context.Context, texts []string) context.Context {
	scope := &requestMRNScope{set: map[string]bool{}}
	add := func(vals []string) {
		for _, v := range vals {
			if !scope.set[v] {
				scope.set[v] = true
				scope.values = append(scope.values, v)
			}
		}
	}
	for _, t := range texts {
		if t == "" {
			continue
		}
		escaped := EscapeSpoofedPlaceholders(Normalize(t), config.PlaceholderFormat(""))
		add(labeledMRNs(escaped))
		if decoded, _, _, changed := unescapeForDetection(escaped); changed {
			add(labeledMRNs(decoded))
		}
	}
	if len(scope.values) == 0 {
		return ctx
	}
	return context.WithValue(ctx, requestMRNScopeKey{}, scope)
}

func requestMRNsFromContext(ctx context.Context) []string {
	if ctx == nil {
		return nil
	}
	if scope, ok := ctx.Value(requestMRNScopeKey{}).(*requestMRNScope); ok && scope != nil {
		return scope.values
	}
	return nil
}

// appendRequestMRNCoreferences adds MRN spans for whole-word occurrences of request-scoped
// labeled MRNs (collected from other fields of the same request) in text.
func appendRequestMRNCoreferences(ctx context.Context, text string, spans []Span) []Span {
	for _, val := range requestMRNsFromContext(ctx) {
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
	return spans
}
