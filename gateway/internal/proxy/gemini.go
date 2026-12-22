package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"compliance-gateway/gateway/internal/sse"
)

var reSafeGeminiModel = regexp.MustCompile("^[a-zA-Z0-9._-]{1,128}$")

func parseGeminiModelAction(modelAction string) (model string, streaming bool, err error) {
	parts := strings.Split(modelAction, ":")
	if len(parts) != 2 {
		return "", false, errors.New("invalid Gemini model action path")
	}
	model = strings.TrimSpace(parts[0])
	action := strings.TrimSpace(parts[1])
	if !reSafeGeminiModel.MatchString(model) || strings.Contains(model, "..") {
		return "", false, errors.New("invalid Gemini model identifier")
	}
	switch action {
	case "generateContent":
		return model, false, nil
	case "streamGenerateContent":
		return model, true, nil
	default:
		return "", false, fmt.Errorf("unsupported Gemini action %q", action)
	}
}

func (g *Gateway) handleGemini(w http.ResponseWriter, r *http.Request) {
	modelAction := r.PathValue("modelAction")
	model, streaming, err := parseGeminiModelAction(modelAction)
	if err != nil {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		g.writeError(w, ProviderGemini, "", r.URL.Path, http.StatusBadRequest, "invalid_request", err.Error(), time.Now(), 0, false, "invalid_gemini_path")
		return
	}

	if !g.cfg.GeminiUpstreamAllowed() {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		g.writeError(w, ProviderGemini, "", r.URL.Path, http.StatusForbidden, "upstream_not_allowed", "Gemini upstream host is not in allowed_upstream_hosts", time.Now(), 0, false, "gemini_host_not_allowlisted")
		return
	}

	action := "generateContent"
	if streaming {
		action = "streamGenerateContent"
	}
	upstreamPath := "/v1beta/models/" + model + ":" + action
	if streaming {
		upstreamPath += "?alt=sse"
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	g.executeProxy(ProviderGemini, g.cfg.GeminiUpstreamURL, upstreamPath, model, streaming, w, r)
}

// rewriteGeminiChunk re-hydrates reversible placeholders across Gemini SSE chunks
// (candidates[].content.parts[].text and candidates[].content.parts[].functionCall.args),
// supporting arbitrary 1-byte token splits via StreamReInjector.
func rewriteGeminiChunk(top map[string]json.RawMessage, origPayload string, sr *sse.StreamReInjector) (string, []string) {
	candsRaw, ok := top["candidates"]
	if !ok {
		return origPayload, nil
	}
	var cands []map[string]any
	if err := json.Unmarshal(candsRaw, &cands); err != nil {
		return origPayload, nil
	}

	modified := false
	for ci, cand := range cands {
		finishReason, _ := cand["finishReason"].(string)
		contentObj, _ := cand["content"].(map[string]any)
		if contentObj == nil {
			continue
		}
		parts, _ := contentObj["parts"].([]any)
		for pi, pRaw := range parts {
			part, ok := pRaw.(map[string]any)
			if !ok {
				continue
			}
			slotKey := "gem:" + strconv.Itoa(ci) + ":" + strconv.Itoa(pi)
			if txt, isStr := part["text"].(string); isStr {
				out := sr.Feed(slotKey, false, txt)
				if finishReason != "" {
					out += sr.FlushKey(slotKey)
				}
				if out != txt {
					part["text"] = out
					modified = true
				}
			}
			if fc, isFC := part["functionCall"].(map[string]any); isFC {
				if args, hasArgs := fc["args"]; hasArgs {
					newArgs, changed := rehydrateAnyWithStream(slotKey+":fc", args, sr)
					if changed {
						fc["args"] = newArgs
						modified = true
					}
				}
			}
		}
	}

	if !modified {
		return origPayload, nil
	}
	encCands, err := marshalNoEscape(cands)
	if err != nil {
		return origPayload, nil
	}
	top["candidates"] = encCands
	out, err := marshalNoEscape(top)
	if err != nil {
		return origPayload, nil
	}
	return string(out), nil
}

func rehydrateAnyWithStream(slotPrefix string, v any, sr *sse.StreamReInjector) (any, bool) {
	switch t := v.(type) {
	case string:
		out := sr.Feed(slotPrefix, false, t) + sr.FlushKey(slotPrefix)
		return out, out != t
	case []any:
		changed := false
		out := make([]any, len(t))
		for i, e := range t {
			ne, ch := rehydrateAnyWithStream(slotPrefix+"["+strconv.Itoa(i)+"]", e, sr)
			out[i] = ne
			if ch {
				changed = true
			}
		}
		return out, changed
	case map[string]any:
		changed := false
		out := make(map[string]any, len(t))
		for k, e := range t {
			ne, ch := rehydrateAnyWithStream(slotPrefix+"."+k, e, sr)
			out[k] = ne
			if ch {
				changed = true
			}
		}
		return out, changed
	default:
		return v, false
	}
}
