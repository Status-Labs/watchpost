package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/Status-Labs/watchpost/internal/text"
)

const mcpVersion = "2025-06-18"

// lookups are Watchpost's read-only MCP tools.
type lookups struct {
	endpoint, session string
	client            *http.Client
	tools             []mcpTool
	id, used          int
}

type mcpTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

func connectMCP(ctx context.Context, client *http.Client, endpoint string) (*lookups, error) {
	l := &lookups{endpoint: endpoint, client: client}
	err := l.request(ctx, "initialize", map[string]any{
		"protocolVersion": mcpVersion, "capabilities": struct{}{},
		"clientInfo": map[string]string{"name": "watchpost-agent", "version": "1"},
	}, nil)
	if err == nil {
		_, err = l.post(ctx, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	}
	var list struct {
		Tools []mcpTool `json:"tools"`
	}
	if err == nil {
		err = l.request(ctx, "tools/list", struct{}{}, &list)
	}
	if err != nil {
		return nil, fmt.Errorf("Watchpost's MCP server: %w", err)
	}
	for _, t := range list.Tools {
		if slices.Contains(lookupTools, t.Name) {
			l.tools = append(l.tools, t)
		}
	}
	if len(l.tools) == 0 {
		return nil, errors.New("Watchpost's MCP server has no lookup tools")
	}
	return l, nil
}

func (l *lookups) post(ctx context.Context, message any) ([]byte, error) {
	raw, err := json.Marshal(message)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", mcpVersion)
	if l.session != "" {
		req.Header.Set("Mcp-Session-Id", l.session)
	}
	res, err := l.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return nil, fmt.Errorf("answered HTTP %d", res.StatusCode)
	}
	if s := res.Header.Get("Mcp-Session-Id"); s != "" {
		l.session = s
	}
	return io.ReadAll(io.LimitReader(res.Body, maxResponse))
}

// request makes one call. The answer is JSON, or JSON in an event stream.
func (l *lookups) request(ctx context.Context, method string, params, result any) error {
	l.id++
	body, err := l.post(ctx, map[string]any{"jsonrpc": "2.0", "id": l.id, "method": method, "params": params})
	if err != nil {
		return err
	}
	for _, line := range append(strings.Split(string(body), "\n"), string(body)) {
		var answer struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		if json.Unmarshal([]byte(strings.TrimPrefix(line, "data:")), &answer) != nil || answer.ID != l.id {
			continue
		}
		if answer.Error != nil {
			return fmt.Errorf("%s failed (code %d)", method, answer.Error.Code)
		}
		if result == nil {
			return nil
		}
		return json.Unmarshal(answer.Result, result)
	}
	return fmt.Errorf("no answer to %s", method)
}

// call runs a tool for the model. Failures are answers too: the model can go on.
func (l *lookups) call(ctx context.Context, name string, args json.RawMessage) (result string, isError bool) {
	if !slices.ContainsFunc(l.tools, func(t mcpTool) bool { return t.Name == name }) {
		return "There is no such tool.", true
	}
	if l.used == maxLookups {
		return "No lookups left. Answer with what you know.", true
	}
	if !json.Valid(args) {
		return "The arguments aren't valid JSON.", true
	}
	l.used++
	var res struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := l.request(ctx, "tools/call", map[string]any{"name": name, "arguments": args}, &res); err != nil {
		slog.Warn("lookup failed", "tool", name, "error", err)
		return "The lookup failed.", true
	}
	for _, c := range res.Content {
		result += c.Text
	}
	return text.Truncate(result, maxResult), res.IsError
}
