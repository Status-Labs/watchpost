package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// run starts a coding agent in an empty folder, with nothing of the user's
// project to read, and returns what it printed. The program signs in by itself:
// this agent never sees or stores its login.
func (c *AI) run(ctx context.Context, dir string, env []string, stdin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.Command, args...)
	cmd.Dir, cmd.Env, cmd.Stdin = dir, env, strings.NewReader(stdin)
	cmd.WaitDelay = 5 * time.Second
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		// Its own messages can hold account details, so only say how it failed.
		return out.Bytes(), fmt.Errorf("%s failed: %w. Run it by hand as the same user to see why", c.Provider, err)
	}
	return out.Bytes(), nil
}

func toJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err) // only called with maps and strings
	}
	return string(raw)
}

// claudeCode runs the user's own, unmodified Claude Code with no tools except
// Watchpost's lookups.
func (c *AI) claudeCode(ctx context.Context, endpoint, prompt string, hide []string) (string, error) {
	dir, err := os.MkdirTemp("", "watchpost-agent-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	var allowed []string
	for _, t := range lookupTools {
		allowed = append(allowed, "mcp__watchpost__"+t)
	}
	args := []string{
		"-p", "--output-format", "json", "--json-schema", aiSchema, "--system-prompt", aiSystem,
		"--tools", "", "--strict-mcp-config",
		"--mcp-config", toJSON(map[string]any{"mcpServers": map[string]any{"watchpost": map[string]string{"type": "http", "url": endpoint}}}),
		"--allowedTools", strings.Join(allowed, ","), "--permission-mode", "dontAsk",
		"--setting-sources", "", "--disable-slash-commands", "--no-session-persistence", "--max-turns", strconv.Itoa(maxLookups),
	}
	if c.Model != "" {
		args = append(args, "--model", c.Model)
	}
	out, err := c.run(ctx, dir, childEnv(hide), prompt, args...)
	if err != nil {
		return "", err
	}
	var res struct {
		IsError bool            `json:"is_error"`
		Subtype string          `json:"subtype"`
		Answer  json.RawMessage `json:"structured_output"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		return "", errors.New("Claude Code's answer isn't JSON")
	}
	if res.IsError || len(res.Answer) == 0 {
		return "", fmt.Errorf("Claude Code gave no answer (%.40q)", res.Subtype)
	}
	slog.Info("AI used", "provider", c.Provider)
	return string(res.Answer), nil
}

// openCode runs the user's own OpenCode with every tool denied except
// Watchpost's lookups.
func (c *AI) openCode(ctx context.Context, endpoint, prompt string, hide []string) (string, error) {
	dir, err := os.MkdirTemp("", "watchpost-agent-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	rules := []map[string]string{{"action": "*", "resource": "*", "effect": "deny"}}
	for _, t := range lookupTools {
		rules = append(rules, map[string]string{"action": "watchpost_" + t, "resource": "*", "effect": "allow"})
	}
	config := toJSON(map[string]any{
		"mcp": map[string]any{"servers": map[string]any{"watchpost": map[string]any{
			"type": "remote", "url": endpoint, "oauth": false, "codemode": false,
		}}},
		"permissions": rules,
		"agents": map[string]any{"watchpost": map[string]any{
			"mode": "primary", "system": aiSystem, "steps": maxRounds, "permissions": rules,
		}},
	})
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(work, "opencode.json"), []byte(config), 0o600); err != nil {
		return "", err
	}
	// Its sign-in is in the data folder. The user's settings could add tools.
	env := append(childEnv(append(hide, "XDG_CONFIG_HOME")), "XDG_CONFIG_HOME="+filepath.Join(dir, "config"),
		"OPENCODE_DISABLE_CLAUDE_CODE=1", "OPENCODE_DISABLE_CLAUDE_CODE_PROMPT=1")
	args := []string{"run", "--standalone", "--archived", "--title", "watchpost-agent", "--format", "json", "--agent", "watchpost"}
	if c.Model != "" {
		args = append(args, "--model", c.Model)
	}
	out, err := c.run(ctx, work, env, "", append(args, prompt)...)
	if err != nil {
		return "", err
	}
	answer := openCodeAnswer(out)
	if answer == "" {
		return "", errors.New("OpenCode gave no answer")
	}
	slog.Info("AI used", "provider", c.Provider)
	return answer, nil
}

// openCodeAnswer returns the last text in OpenCode's event list.
func openCodeAnswer(out []byte) (answer string) {
	lines := bufio.NewScanner(bytes.NewReader(out))
	lines.Buffer(nil, maxResponse)
	for lines.Scan() {
		var e struct {
			Type string `json:"type"`
			Part struct {
				Text string `json:"text"`
			} `json:"part"`
		}
		if json.Unmarshal(lines.Bytes(), &e) == nil && e.Type == "text" {
			answer = e.Part.Text
		}
	}
	return answer
}
