package proxy

import (
	"context"
	"encoding/json"
	"fmt"

	"compliance-gateway/gateway/internal/redact"
	"compliance-gateway/gateway/internal/sse"
	"compliance-gateway/gateway/internal/vault"
)

type Provider string

const (
	ProviderOpenAIChat      Provider = "openai_chat"
	ProviderOpenAIResponses Provider = "openai_responses"
	ProviderAnthropic       Provider = "anthropic"
)

type RedactStats struct {
	Counts map[redact.CountKey]int
	Total  int
}

func (s *RedactStats) add(res redact.Result) {
	if s.Counts == nil {
		s.Counts = make(map[redact.CountKey]int)
	}
	for k, v := range res.Counts {
		s.Counts[k] += v
	}
	s.Total += res.TotalRedacted
}

func redactJSONRequest(
	ctx context.Context,
	provider Provider,
	tenantID string,
	rawBody []byte,
	pipeline *redact.Pipeline,
	store vault.Store,
) ([]byte, RedactStats, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(rawBody, &top); err != nil {
		return nil, RedactStats{}, fmt.Errorf("invalid json request: %w", err)
	}

	var stats RedactStats
	redactStr := func(s string) (string, error) {
		res, err := pipeline.Redact(ctx, tenantID, s, store)
		if err != nil {
			return "", err
		}
		stats.add(res)
		return res.Text, nil
	}

	switch provider {
	case ProviderOpenAIChat:
		if msgsRaw, ok := top["messages"]; ok {
			updated, err := walkOpenAIMessages(msgsRaw, redactStr)
			if err != nil {
				return nil, stats, err
			}
			top["messages"] = updated
		}
	case ProviderOpenAIResponses:
		if instrRaw, ok := top["instructions"]; ok {
			updated, err := transformRawString(instrRaw, redactStr)
			if err != nil {
				return nil, stats, err
			}
			top["instructions"] = updated
		}
		if inputRaw, ok := top["input"]; ok {
			updated, err := walkOpenAIResponsesInput(inputRaw, redactStr)
			if err != nil {
				return nil, stats, err
			}
			top["input"] = updated
		}
	case ProviderAnthropic:
		if sysRaw, ok := top["system"]; ok {
			updated, err := walkStringOrBlocks(sysRaw, redactStr)
			if err != nil {
				return nil, stats, err
			}
			top["system"] = updated
		}
		if msgsRaw, ok := top["messages"]; ok {
			updated, err := walkAnthropicMessages(msgsRaw, redactStr)
			if err != nil {
				return nil, stats, err
			}
			top["messages"] = updated
		}
	}

	out, err := json.Marshal(top)
	if err != nil {
		return nil, stats, fmt.Errorf("marshal redacted request: %w", err)
	}
	return out, stats, nil
}

func walkOpenAIMessages(raw json.RawMessage, fn func(string) (string, error)) (json.RawMessage, error) {
	var msgs []json.RawMessage
	if err := json.Unmarshal(raw, &msgs); err != nil {
		return raw, nil
	}
	for i, mRaw := range msgs {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(mRaw, &m); err != nil {
			continue
		}
		if contentRaw, ok := m["content"]; ok {
			updated, err := walkStringOrBlocks(contentRaw, fn)
			if err != nil {
				return nil, err
			}
			m["content"] = updated
		}
		if tcRaw, ok := m["tool_calls"]; ok {
			updated, err := walkOpenAIToolCalls(tcRaw, fn)
			if err != nil {
				return nil, err
			}
			m["tool_calls"] = updated
		}
		b, err := json.Marshal(m)
		if err != nil {
			return nil, err
		}
		msgs[i] = b
	}
	return json.Marshal(msgs)
}

func walkOpenAIToolCalls(raw json.RawMessage, fn func(string) (string, error)) (json.RawMessage, error) {
	var calls []json.RawMessage
	if err := json.Unmarshal(raw, &calls); err != nil {
		return raw, nil
	}
	for i, cRaw := range calls {
		var c map[string]json.RawMessage
		if err := json.Unmarshal(cRaw, &c); err != nil {
			continue
		}
		if fnRaw, ok := c["function"]; ok {
			var fnObj map[string]json.RawMessage
			if err := json.Unmarshal(fnRaw, &fnObj); err == nil {
				if argsRaw, ok := fnObj["arguments"]; ok {
					updated, err := transformRawString(argsRaw, fn)
					if err != nil {
						return nil, err
					}
					fnObj["arguments"] = updated
					if b, err := json.Marshal(fnObj); err == nil {
						c["function"] = b
					}
				}
			}
		}
		b, err := json.Marshal(c)
		if err != nil {
			return nil, err
		}
		calls[i] = b
	}
	return json.Marshal(calls)
}

func walkOpenAIResponsesInput(raw json.RawMessage, fn func(string) (string, error)) (json.RawMessage, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		out, err := fn(s)
		if err != nil {
			return nil, err
		}
		return json.Marshal(out)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return raw, nil
	}
	for i, itemRaw := range items {
		var item map[string]json.RawMessage
		if err := json.Unmarshal(itemRaw, &item); err != nil {
			continue
		}
		if contentRaw, ok := item["content"]; ok {
			updated, err := walkStringOrBlocks(contentRaw, fn)
			if err != nil {
				return nil, err
			}
			item["content"] = updated
		}
		if outRaw, ok := item["output"]; ok {
			updated, err := transformRawString(outRaw, fn)
			if err != nil {
				return nil, err
			}
			item["output"] = updated
		}
		if argsRaw, ok := item["arguments"]; ok {
			updated, err := transformRawString(argsRaw, fn)
			if err != nil {
				return nil, err
			}
			item["arguments"] = updated
		}
		b, err := json.Marshal(item)
		if err != nil {
			return nil, err
		}
		items[i] = b
	}
	return json.Marshal(items)
}

func walkAnthropicMessages(raw json.RawMessage, fn func(string) (string, error)) (json.RawMessage, error) {
	var msgs []json.RawMessage
	if err := json.Unmarshal(raw, &msgs); err != nil {
		return raw, nil
	}
	for i, mRaw := range msgs {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(mRaw, &m); err != nil {
			continue
		}
		if contentRaw, ok := m["content"]; ok {
			updated, err := walkStringOrBlocks(contentRaw, fn)
			if err != nil {
				return nil, err
			}
			m["content"] = updated
		}
		b, err := json.Marshal(m)
		if err != nil {
			return nil, err
		}
		msgs[i] = b
	}
	return json.Marshal(msgs)
}

func walkStringOrBlocks(raw json.RawMessage, fn func(string) (string, error)) (json.RawMessage, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		out, err := fn(s)
		if err != nil {
			return nil, err
		}
		return json.Marshal(out)
	}

	var blocks []json.RawMessage
	if err := json.Unmarshal(raw, &blocks); err != nil {
		return raw, nil
	}
	for i, blkRaw := range blocks {
		var blk map[string]json.RawMessage
		if err := json.Unmarshal(blkRaw, &blk); err != nil {
			continue
		}
		var blkType string
		if tRaw, ok := blk["type"]; ok {
			_ = json.Unmarshal(tRaw, &blkType)
		}
		if blkType == "thinking" || blkType == "redacted_thinking" {
			continue
		}
		if textRaw, ok := blk["text"]; ok {
			updated, err := transformRawString(textRaw, fn)
			if err != nil {
				return nil, err
			}
			blk["text"] = updated
		}
		if blkType == "tool_result" {
			if cRaw, ok := blk["content"]; ok {
				updated, err := walkStringOrBlocks(cRaw, fn)
				if err != nil {
					return nil, err
				}
				blk["content"] = updated
			}
		}
		if blkType == "tool_use" {
			if inpRaw, ok := blk["input"]; ok {
				updated, err := walkArbitraryJSONStrings(inpRaw, fn)
				if err != nil {
					return nil, err
				}
				blk["input"] = updated
			}
		}
		b, err := json.Marshal(blk)
		if err != nil {
			return nil, err
		}
		blocks[i] = b
	}
	return json.Marshal(blocks)
}

func walkArbitraryJSONStrings(raw json.RawMessage, fn func(string) (string, error)) (json.RawMessage, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		out, err := fn(s)
		if err != nil {
			return nil, err
		}
		return json.Marshal(out)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err == nil {
		for k, v := range obj {
			updated, err := walkArbitraryJSONStrings(v, fn)
			if err != nil {
				return nil, err
			}
			obj[k] = updated
		}
		return json.Marshal(obj)
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err == nil {
		for i, v := range arr {
			updated, err := walkArbitraryJSONStrings(v, fn)
			if err != nil {
				return nil, err
			}
			arr[i] = updated
		}
		return json.Marshal(arr)
	}
	return raw, nil
}

func transformRawString(raw json.RawMessage, fn func(string) (string, error)) (json.RawMessage, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return raw, nil
	}
	out, err := fn(s)
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

func restoreJSONResponse(provider Provider, rawBody []byte, store vault.Store) ([]byte, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(rawBody, &top); err != nil {
		return rawBody, nil
	}

	restorePlain := func(s string) (string, error) {
		ri := sse.NewReInjector(store.Format(), store.Lookup, false)
		return ri.Feed(s) + ri.Flush(), nil
	}
	restoreJSONEscaped := func(s string) (string, error) {
		ri := sse.NewReInjector(store.Format(), store.Lookup, true)
		return ri.Feed(s) + ri.Flush(), nil
	}

	switch provider {
	case ProviderOpenAIChat:
		if choicesRaw, ok := top["choices"]; ok {
			var choices []json.RawMessage
			if err := json.Unmarshal(choicesRaw, &choices); err == nil {
				for i, cRaw := range choices {
					var c map[string]json.RawMessage
					if err := json.Unmarshal(cRaw, &c); err != nil {
						continue
					}
					if msgRaw, ok := c["message"]; ok {
						var msg map[string]json.RawMessage
						if err := json.Unmarshal(msgRaw, &msg); err == nil {
							if contentRaw, ok := msg["content"]; ok {
								if updated, err := transformRawString(contentRaw, restorePlain); err == nil {
									msg["content"] = updated
								}
							}
							if tcRaw, ok := msg["tool_calls"]; ok {
								if updated, err := walkOpenAIToolCalls(tcRaw, restoreJSONEscaped); err == nil {
									msg["tool_calls"] = updated
								}
							}
							if b, err := json.Marshal(msg); err == nil {
								c["message"] = b
							}
						}
					}
					if b, err := json.Marshal(c); err == nil {
						choices[i] = b
					}
				}
				if b, err := json.Marshal(choices); err == nil {
					top["choices"] = b
				}
			}
		}
	case ProviderOpenAIResponses:
		if outRaw, ok := top["output"]; ok {
			var items []json.RawMessage
			if err := json.Unmarshal(outRaw, &items); err == nil {
				for i, itemRaw := range items {
					var item map[string]json.RawMessage
					if err := json.Unmarshal(itemRaw, &item); err != nil {
						continue
					}
					if contentRaw, ok := item["content"]; ok {
						if updated, err := walkStringOrBlocks(contentRaw, restorePlain); err == nil {
							item["content"] = updated
						}
					}
					if argsRaw, ok := item["arguments"]; ok {
						if updated, err := transformRawString(argsRaw, restoreJSONEscaped); err == nil {
							item["arguments"] = updated
						}
					}
					if b, err := json.Marshal(item); err == nil {
						items[i] = b
					}
				}
				if b, err := json.Marshal(items); err == nil {
					top["output"] = b
				}
			}
		}
	case ProviderAnthropic:
		if contentRaw, ok := top["content"]; ok {
			if updated, err := walkStringOrBlocks(contentRaw, restorePlain); err == nil {
				top["content"] = updated
			}
		}
	}

	return json.Marshal(top)
}
