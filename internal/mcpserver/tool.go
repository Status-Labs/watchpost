package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Status-Labs/watchpost/internal/db"
	"github.com/Status-Labs/watchpost/internal/text"
)

// toolError is a failure with a message meant for the assistant. Any other error
// is logged and replaced with a generic one.
type toolError string

func (e toolError) Error() string { return string(e) }

const internalError = toolError("Something went wrong on our side. Try again in a minute.")

// input is a tool's arguments. check enforces the limits in the tool's schema,
// with messages that never repeat the value: it could be a secret.
type input interface{ check() error }

// addTool registers a tool that returns its result as JSON text. The SDK's own
// typed AddTool isn't used because its validation errors echo the arguments.
func addTool[In input](s *mcp.Server, timeout time.Duration, tool *mcp.Tool, schema string, run func(context.Context, In) (any, error)) {
	tool.InputSchema = json.RawMessage(schema)
	s.AddTool(tool, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		out, err := guarded(ctx, tool.Name, req.Params.Arguments, run)
		if err != nil {
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}}}, nil
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: out}}}, nil
	})
}

// guarded runs a tool. Its errors are safe to show: unexpected ones (database
// errors can include parameters) are logged by type only.
func guarded[In input](ctx context.Context, name string, args json.RawMessage, run func(context.Context, In) (any, error)) (out string, err error) {
	defer func() {
		// The SDK runs tools on their own goroutine, where a panic would stop the server.
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %T", p)
		}
		var shown toolError
		if err != nil && !errors.As(err, &shown) {
			slog.Error("mcp tool failed", "tool", name, "kind", db.ErrorKind(err))
			shown = internalError
		}
		if err != nil {
			err = shown
		}
	}()
	var in In
	if err := decode(args, &in); err != nil {
		return "", toolError(fmt.Sprintf("Input validation error: Invalid arguments for tool %s: %s", name, err))
	}
	result, err := run(ctx, in)
	if err != nil {
		return "", err
	}
	return toJSON(result)
}

func decode[In input](args json.RawMessage, in *In) error {
	if len(args) > 0 {
		err := json.Unmarshal(args, in)
		if wrong := (*json.UnmarshalTypeError)(nil); errors.As(err, &wrong) {
			return fmt.Errorf("%s: wrong type", wrong.Field)
		}
		if err != nil {
			return errors.New("not valid JSON")
		}
	}
	return (*in).check()
}

func toJSON(v any) (string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(v)
	return strings.TrimSuffix(b.String(), "\n"), err
}

var (
	image = regexp.MustCompile(`!\[([^\]]*)\]\([^)]*\)`)
	link  = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
	tag   = regexp.MustCompile(`<[^>]{0,200}>`)
)

// cleanText returns plain text only: markdown links and images, HTML tags and
// control characters removed, so it can't render as a link or carry hidden
// content.
func cleanText(s string, max int) string {
	s = text.StripUnsafe(s)
	// Removing one link or tag can leave another behind, as in [[a](b)](c).
	for range 5 {
		before := s
		s = image.ReplaceAllString(s, "$1")
		s = link.ReplaceAllString(s, "$1")
		s = tag.ReplaceAllString(s, "")
		if s == before {
			break
		}
	}
	s = strings.ReplaceAll(s, "](", "] (")
	return text.Truncate(strings.TrimSpace(s), max)
}

func cleanOptional(s *string, max int) *string {
	if s == nil || *s == "" {
		return nil
	}
	clean := cleanText(*s, max)
	return &clean
}
