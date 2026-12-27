package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
)

const openRouterURL = "https://openrouter.ai/api/v1/chat/completions"

// openRouter runs the model until it stops looking things up and answers.
func (c *AI) openRouter(ctx context.Context, l *lookups, key, prompt string) (string, error) {
	tools := []any{}
	for _, t := range l.tools {
		tools = append(tools, map[string]any{"type": "function", "function": map[string]any{
			"name": t.Name, "description": t.Description, "parameters": t.InputSchema,
		}})
	}
	messages := []any{
		map[string]string{"role": "system", "content": aiSystem},
		map[string]string{"role": "user", "content": prompt},
	}
	cost := 0.0
	defer func() { slog.Info("AI used", "provider", c.Provider, "model", c.Model, "cost_usd", cost) }()
	for round := range maxRounds {
		request := map[string]any{
			"model": c.Model, "max_tokens": maxTokens, "messages": messages, "tools": tools, "tool_choice": "auto",
			// Only companies that don't collect prompts, and that support every setting here.
			"provider": map[string]any{"data_collection": "deny", "require_parameters": true},
		}
		if round == maxRounds-1 {
			request["tool_choice"] = "none"
		}
		res, err := c.askOpenRouter(ctx, key, request)
		if err != nil {
			return "", err
		}
		cost += res.Usage.Cost
		choice := res.Choices[0]
		var m struct {
			Content   string `json:"content"`
			ToolCalls []struct {
				ID       string `json:"id"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		}
		if err := json.Unmarshal(choice.Message, &m); err != nil {
			return "", errors.New("OpenRouter's answer has an unexpected shape")
		}
		switch {
		case choice.FinishReason == "stop" && len(m.ToolCalls) == 0:
			return m.Content, nil
		case choice.FinishReason != "tool_calls" && choice.FinishReason != "stop", len(m.ToolCalls) == 0:
			return "", fmt.Errorf("the AI stopped early (%.40q)", choice.FinishReason)
		}
		// Sent back unchanged, because it can hold reasoning the model signed.
		messages = append(messages, choice.Message)
		for _, call := range m.ToolCalls {
			args := cmp.Or(call.Function.Arguments, "{}")
			result, _ := l.call(ctx, call.Function.Name, json.RawMessage(args))
			messages = append(messages, map[string]string{"role": "tool", "tool_call_id": call.ID, "content": result})
		}
	}
	return "", errors.New("the AI kept looking things up without answering")
}

type openRouterError struct {
	Code any `json:"code"`
}

type openRouterAnswer struct {
	Error   *openRouterError `json:"error"`
	Choices []struct {
		Error        *openRouterError `json:"error"`
		FinishReason string           `json:"finish_reason"`
		Message      json.RawMessage  `json:"message"`
	} `json:"choices"`
	Usage struct {
		Cost float64 `json:"cost"`
	} `json:"usage"`
}

func (c *AI) askOpenRouter(ctx context.Context, key string, request any) (*openRouterAnswer, error) {
	status, body, err := postJSON(ctx, cmp.Or(c.url, openRouterURL), http.Header{"Authorization": {"Bearer " + key}}, request)
	if err != nil {
		return nil, fmt.Errorf("OpenRouter: %w", err)
	}
	switch status {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return nil, errors.New("OpenRouter refused the API key")
	case http.StatusPaymentRequired:
		return nil, errors.New("OpenRouter: out of credits, or the key reached its spending limit")
	case http.StatusNotFound, http.StatusServiceUnavailable:
		return nil, fmt.Errorf("OpenRouter: HTTP %d, no provider for %q that supports tools and doesn't collect data", status, c.Model)
	default:
		return nil, fmt.Errorf("OpenRouter answered HTTP %d", status)
	}
	var out openRouterAnswer
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, errors.New("OpenRouter's answer isn't JSON")
	}
	// Errors while the model runs come with HTTP 200.
	failed := out.Error
	if failed == nil && len(out.Choices) > 0 {
		failed = out.Choices[0].Error
	}
	if failed != nil {
		return nil, fmt.Errorf("OpenRouter: the model failed (code %.40q)", fmt.Sprint(failed.Code))
	}
	if len(out.Choices) == 0 {
		return nil, errors.New("OpenRouter sent no answer")
	}
	return &out, nil
}
