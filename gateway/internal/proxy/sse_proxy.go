package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"compliance-gateway/gateway/internal/sse"
	"compliance-gateway/gateway/internal/vault"
)

func streamSSE(
	ctx context.Context,
	provider Provider,
	upstream io.Reader,
	w http.ResponseWriter,
	store vault.Store,
) error {
	flusher, _ := w.(http.Flusher)
	reader := bufio.NewReaderSize(upstream, 32*1024)
	sr := sse.NewStreamReInjector(store.Format(), store.Lookup)

	writeLine := func(line string) error {
		if _, err := io.WriteString(w, line); err != nil {
			return err
		}
		if flusher != nil {
			flusher.Flush()
		}
		return nil
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			trimmed := strings.TrimRight(line, "\r\n")
			newline := line[len(trimmed):]
			if newline == "" {
				newline = "\n"
			}

			if strings.HasPrefix(trimmed, "data:") {
				payload := strings.TrimSpace(strings.TrimPrefix(trimmed, "data:"))
				if payload == "[DONE]" {
					if err := emitRemainingOpenAIFlush(sr, writeLine); err != nil {
						return err
					}
					if err := writeLine(line); err != nil {
						return err
					}
					continue
				}

				rewritten, extraLines := rewriteSSEData(provider, payload, sr)
				for _, extra := range extraLines {
					if err := writeLine(extra); err != nil {
						return err
					}
				}
				if err := writeLine("data: " + rewritten + newline); err != nil {
					return err
				}
			} else {
				if err := writeLine(line); err != nil {
					return err
				}
			}
		}

		if err != nil {
			if err == io.EOF {
				_ = emitRemainingGenericFlush(provider, sr, writeLine)
				return nil
			}
			return err
		}
	}
}

func rewriteSSEData(provider Provider, payload string, sr *sse.StreamReInjector) (string, []string) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(payload), &top); err != nil {
		return payload, nil
	}

	switch provider {
	case ProviderOpenAIChat:
		return rewriteOpenAIChatChunk(top, payload, sr)
	case ProviderOpenAIResponses:
		return rewriteOpenAIResponsesChunk(top, payload, sr)
	case ProviderAnthropic:
		return rewriteAnthropicChunk(top, payload, sr)
	default:
		return payload, nil
	}
}

func rewriteOpenAIChatChunk(top map[string]json.RawMessage, orig string, sr *sse.StreamReInjector) (string, []string) {
	choicesRaw, ok := top["choices"]
	if !ok {
		return orig, nil
	}
	var choices []json.RawMessage
	if err := json.Unmarshal(choicesRaw, &choices); err != nil {
		return orig, nil
	}
	changed := false
	for i, cRaw := range choices {
		var c map[string]json.RawMessage
		if err := json.Unmarshal(cRaw, &c); err != nil {
			continue
		}
		choiceIdx := i
		if idxRaw, ok := c["index"]; ok {
			_ = json.Unmarshal(idxRaw, &choiceIdx)
		}
		finished := false
		if frRaw, ok := c["finish_reason"]; ok && string(frRaw) != "null" && string(frRaw) != "" {
			finished = true
		}

		if deltaRaw, ok := c["delta"]; ok {
			var delta map[string]json.RawMessage
			if err := json.Unmarshal(deltaRaw, &delta); err == nil {
				contentKey := fmt.Sprintf("choice:%d:content", choiceIdx)
				if contentRaw, ok := delta["content"]; ok {
					var s string
					if err := json.Unmarshal(contentRaw, &s); err == nil {
						out := sr.Feed(contentKey, false, s)
						if finished {
							out += sr.FlushKey(contentKey)
						}
						if b, err := json.Marshal(out); err == nil {
							delta["content"] = b
							changed = true
						}
					}
				} else if finished {
					if rem := sr.FlushKey(contentKey); rem != "" {
						if b, err := json.Marshal(rem); err == nil {
							delta["content"] = b
							changed = true
						}
					}
				}

				if tcRaw, ok := delta["tool_calls"]; ok {
					var calls []json.RawMessage
					if err := json.Unmarshal(tcRaw, &calls); err == nil {
						for j, callRaw := range calls {
							var call map[string]json.RawMessage
							if err := json.Unmarshal(callRaw, &call); err != nil {
								continue
							}
							toolIdx := j
							if tIdxRaw, ok := call["index"]; ok {
								_ = json.Unmarshal(tIdxRaw, &toolIdx)
							}
							toolKey := fmt.Sprintf("choice:%d:tool:%d", choiceIdx, toolIdx)
							if fnRaw, ok := call["function"]; ok {
								var fnObj map[string]json.RawMessage
								if err := json.Unmarshal(fnRaw, &fnObj); err == nil {
									if argsRaw, ok := fnObj["arguments"]; ok {
										var argsStr string
										if err := json.Unmarshal(argsRaw, &argsStr); err == nil {
											out := sr.Feed(toolKey, true, argsStr)
											if finished {
												out += sr.FlushKey(toolKey)
											}
											if b, err := json.Marshal(out); err == nil {
												fnObj["arguments"] = b
												if fb, err := json.Marshal(fnObj); err == nil {
													call["function"] = fb
													changed = true
												}
											}
										}
									}
								}
							}
							if cb, err := json.Marshal(call); err == nil {
								calls[j] = cb
							}
						}
						if tcb, err := json.Marshal(calls); err == nil {
							delta["tool_calls"] = tcb
						}
					}
				}

				if db, err := json.Marshal(delta); err == nil {
					c["delta"] = db
				}
			}
		}
		if cb, err := json.Marshal(c); err == nil {
			choices[i] = cb
		}
	}
	if !changed {
		return orig, nil
	}
	if b, err := json.Marshal(choices); err == nil {
		top["choices"] = b
	}
	out, err := json.Marshal(top)
	if err != nil {
		return orig, nil
	}
	return string(out), nil
}

func rewriteOpenAIResponsesChunk(top map[string]json.RawMessage, orig string, sr *sse.StreamReInjector) (string, []string) {
	var evType string
	if tRaw, ok := top["type"]; ok {
		_ = json.Unmarshal(tRaw, &evType)
	}
	outIdx := 0
	if raw, ok := top["output_index"]; ok {
		_ = json.Unmarshal(raw, &outIdx)
	}
	contentIdx := 0
	if raw, ok := top["content_index"]; ok {
		_ = json.Unmarshal(raw, &contentIdx)
	}

	switch evType {
	case "response.output_text.delta":
		if dRaw, ok := top["delta"]; ok {
			var s string
			if err := json.Unmarshal(dRaw, &s); err == nil {
				key := fmt.Sprintf("resp:%d:%d:text", outIdx, contentIdx)
				out := sr.Feed(key, false, s)
				if b, err := json.Marshal(out); err == nil {
					top["delta"] = b
					if res, err := json.Marshal(top); err == nil {
						return string(res), nil
					}
				}
			}
		}
	case "response.function_call_arguments.delta":
		if dRaw, ok := top["delta"]; ok {
			var s string
			if err := json.Unmarshal(dRaw, &s); err == nil {
				key := fmt.Sprintf("resp:%d:args", outIdx)
				out := sr.Feed(key, true, s)
				if b, err := json.Marshal(out); err == nil {
					top["delta"] = b
					if res, err := json.Marshal(top); err == nil {
						return string(res), nil
					}
				}
			}
		}
	case "response.output_text.done":
		key := fmt.Sprintf("resp:%d:%d:text", outIdx, contentIdx)
		var extra []string
		if rem := sr.FlushKey(key); rem != "" {
			ev, _ := json.Marshal(map[string]any{
				"type":          "response.output_text.delta",
				"output_index":  outIdx,
				"content_index": contentIdx,
				"delta":         rem,
			})
			extra = append(extra, "data: "+string(ev)+"\n\n")
		}
		return orig, extra
	case "response.function_call_arguments.done":
		key := fmt.Sprintf("resp:%d:args", outIdx)
		var extra []string
		if rem := sr.FlushKey(key); rem != "" {
			ev, _ := json.Marshal(map[string]any{
				"type":         "response.function_call_arguments.delta",
				"output_index": outIdx,
				"delta":        rem,
			})
			extra = append(extra, "data: "+string(ev)+"\n\n")
		}
		return orig, extra
	}
	return orig, nil
}

func rewriteAnthropicChunk(top map[string]json.RawMessage, orig string, sr *sse.StreamReInjector) (string, []string) {
	var evType string
	if tRaw, ok := top["type"]; ok {
		_ = json.Unmarshal(tRaw, &evType)
	}
	idx := 0
	if idxRaw, ok := top["index"]; ok {
		_ = json.Unmarshal(idxRaw, &idx)
	}

	switch evType {
	case "content_block_delta":
		deltaRaw, ok := top["delta"]
		if !ok {
			return orig, nil
		}
		var delta map[string]json.RawMessage
		if err := json.Unmarshal(deltaRaw, &delta); err != nil {
			return orig, nil
		}
		var dType string
		if dtRaw, ok := delta["type"]; ok {
			_ = json.Unmarshal(dtRaw, &dType)
		}
		switch dType {
		case "text_delta":
			if tRaw, ok := delta["text"]; ok {
				var s string
				if err := json.Unmarshal(tRaw, &s); err == nil {
					key := fmt.Sprintf("block:%d:text", idx)
					out := sr.Feed(key, false, s)
					if b, err := json.Marshal(out); err == nil {
						delta["text"] = b
						if db, err := json.Marshal(delta); err == nil {
							top["delta"] = db
							if res, err := json.Marshal(top); err == nil {
								return string(res), nil
							}
						}
					}
				}
			}
		case "input_json_delta":
			if pRaw, ok := delta["partial_json"]; ok {
				var s string
				if err := json.Unmarshal(pRaw, &s); err == nil {
					key := fmt.Sprintf("block:%d:json", idx)
					out := sr.Feed(key, true, s)
					if b, err := json.Marshal(out); err == nil {
						delta["partial_json"] = b
						if db, err := json.Marshal(delta); err == nil {
							top["delta"] = db
							if res, err := json.Marshal(top); err == nil {
								return string(res), nil
							}
						}
					}
				}
			}
		}
	case "content_block_stop":
		var extra []string
		if rem := sr.FlushKey(fmt.Sprintf("block:%d:text", idx)); rem != "" {
			ev, _ := json.Marshal(map[string]any{
				"type":  "content_block_delta",
				"index": idx,
				"delta": map[string]any{"type": "text_delta", "text": rem},
			})
			extra = append(extra, "event: content_block_delta\ndata: "+string(ev)+"\n\n")
		}
		if rem := sr.FlushKey(fmt.Sprintf("block:%d:json", idx)); rem != "" {
			ev, _ := json.Marshal(map[string]any{
				"type":  "content_block_delta",
				"index": idx,
				"delta": map[string]any{"type": "input_json_delta", "partial_json": rem},
			})
			extra = append(extra, "event: content_block_delta\ndata: "+string(ev)+"\n\n")
		}
		return orig, extra
	}
	return orig, nil
}

func emitRemainingOpenAIFlush(sr *sse.StreamReInjector, writeLine func(string) error) error {
	for k, rem := range sr.FlushAll() {
		if rem == "" {
			continue
		}
		var choiceIdx, toolIdx int
		if _, err := fmt.Sscanf(k, "choice:%d:tool:%d", &choiceIdx, &toolIdx); err == nil {
			ev, _ := json.Marshal(map[string]any{
				"choices": []any{
					map[string]any{
						"index": choiceIdx,
						"delta": map[string]any{
							"tool_calls": []any{
								map[string]any{
									"index":    toolIdx,
									"function": map[string]any{"arguments": rem},
								},
							},
						},
					},
				},
			})
			if err := writeLine("data: " + string(ev) + "\n\n"); err != nil {
				return err
			}
			continue
		}
		if _, err := fmt.Sscanf(k, "choice:%d:content", &choiceIdx); err == nil {
			ev, _ := json.Marshal(map[string]any{
				"choices": []any{
					map[string]any{
						"index": choiceIdx,
						"delta": map[string]any{"content": rem},
					},
				},
			})
			if err := writeLine("data: " + string(ev) + "\n\n"); err != nil {
				return err
			}
		}
	}
	return nil
}

func emitRemainingGenericFlush(provider Provider, sr *sse.StreamReInjector, writeLine func(string) error) error {
	if provider == ProviderOpenAIChat {
		return emitRemainingOpenAIFlush(sr, writeLine)
	}
	return nil
}
