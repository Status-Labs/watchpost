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

const claudeURL = "https://api.anthropic.com"

// claudeAPI runs Claude until it stops looking things up and answers. It's plain
// HTTP because the agent has no outside dependencies.
func (c *AI) claudeAPI(ctx context.Context, l *lookups, key, prompt string) (string, error) {
	tools := []any{}
	for _, t := range l.tools {
		tools = append(tools, map[string]any{"name": t.Name, "description": t.Description, "input_schema": t.InputSchema})
	}
	header := http.Header{
		"X-Api-Key":         {key},
		"Anthropic-Version": {"2026-10-21"},
		"Anthropic-Beta":    {"server-side-fallback-2026-07-01"},
	}
	messages := []any{map[string]any{"role": "user", "content": prompt}}
	in, out := 0, 0
	defer func() {
		slog.Info("AI used", "provider", c.Provider, "model", c.Model, "input_tokens", in, "output_tokens", out)
	}()
	for round := range maxRounds {
		choice := "auto"
		if round == maxRounds-1 {
			choice = "none"
		}
		status, body, err := postJSON(ctx, cmp.Or(c.url, claudeURL)+"/v1/messages", header, map[string]any{
			"model": c.Model, "max_tokens": maxTokens, "system": aiSystem, "messages": messages,
			"tools": tools, "tool_choice": map[string]string{"type": choice},
			"output_config": map[string]any{"format": map[string]any{"type": "json_schema", "schema": json.RawMessage(aiSchema)}},
			// Advisories describe attacks, which can trip a safety check. Then
			// Anthropic's recommended other model answers.
			"fallbacks": "default",
		})
		if err != nil {
			return "", fmt.Errorf("Claude API: %w", err)
		}
		switch status {
		case http.StatusOK:
		case http.StatusUnauthorized:
			return "", errors.New("the Claude API refused the key")
		default:
			return "", fmt.Errorf("the Claude API answered HTTP %d", status)
		}
		var res struct {
			Content    json.RawMessage `json:"content"`
			StopReason string          `json:"stop_reason"`
			Usage      struct {
				In  int `json:"input_tokens"`
				Out int `json:"output_tokens"`
			} `json:"usage"`
		}
		var blocks []struct {
			Type  string          `json:"type"`
			Text  string          `json:"text"`
			ID    string          `json:"id"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		}
		if json.Unmarshal(body, &res) != nil || json.Unmarshal(res.Content, &blocks) != nil {
			return "", errors.New("the Claude API's answer has an unexpected shape")
		}
		in, out = in+res.Usage.In, out+res.Usage.Out
		answer, results := "", []any{}
		for _, b := range blocks {
			switch {
			case b.Type == "text":
				answer += b.Text
			case b.Type == "tool_use" && res.StopReason == "tool_use":
				result, isError := l.call(ctx, b.Name, b.Input)
				results = append(results, map[string]any{"type": "tool_result", "tool_use_id": b.ID, "content": result, "is_error": isError})
			}
		}
		if res.StopReason == "end_turn" {
			return answer, nil
		}
		if len(results) == 0 {
			return "", fmt.Errorf("the AI stopped early (%.40q)", res.StopReason)
		}
		// Sent back unchanged, because it holds reasoning that Claude signed.
		messages = append(messages, map[string]any{"role": "assistant", "content": res.Content},
			map[string]any{"role": "user", "content": results})
	}
	return "", errors.New("the AI kept looking things up without answering")
}
