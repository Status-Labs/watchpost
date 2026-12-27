package agent

import (
	"strings"
	"testing"
)

func TestParseConfig(t *testing.T) {
	const apps = `"apps":[{"name":"a","files":["go.mod"]}]`
	const slack = `{"type":"slack","url_env":"S"}`
	tests := []struct{ name, json, wantErr string }{
		{"minimal", `{` + apps + `,"destinations":[` + slack + `]}`, ""},
		{"only names", `{"watch_names":["openssh"],"destinations":[` + slack + `]}`, ""},
		{"local http", `{"watchpost_url":"http://127.0.0.1:8102",` + apps + `,"destinations":[{"type":"meown","server":"http://[::1]:8080","channel_id":1,"token_file":"t"}]}`, ""},
		{"misspelled", `{` + apps + `,"destination":[]}`, "unknown field"},
		{"nothing to check", `{"destinations":[` + slack + `]}`, "nothing to check"},
		{"nowhere to post", `{` + apps + `}`, "destination"},
		{"plain http", `{` + apps + `,"destinations":[{"type":"webhook","url":"http://example.com/x"}]}`, "https://"},
		{"lookalike local host", `{` + apps + `,"destinations":[{"type":"webhook","url":"http://127.0.0.1.example.com/x"}]}`, "https://"},
		{"secret in config", `{` + apps + `,"destinations":[{"type":"slack","url":"https://hooks.slack.com/services/T/B/x"}]}`, "url_env"},
		{"two unnamed", `{` + apps + `,"destinations":[` + slack + `,` + slack + `]}`, "give each a name"},
		{"no channel", `{` + apps + `,"destinations":[{"type":"meown","server":"https://m.example","token_env":"T"}]}`, "channel_id"},
		{"bad severity", `{"min_severity":"urgent",` + apps + `,"destinations":[` + slack + `]}`, "min_severity"},
		{"ai", `{"mode":"ai","ai":{"provider":"openrouter","key_env":"K"},"weekly_summary":"monday 09:00",` + apps + `,"destinations":[` + slack + `]}`, ""},
		{"ai turned off", `{"mode":"direct","ai":{"provider":"claude-code"},` + apps + `,"destinations":[` + slack + `]}`, ""},
		{"ai without settings", `{"mode":"ai",` + apps + `,"destinations":[` + slack + `]}`, "ai settings"},
		{"ai without key", `{"mode":"ai","ai":{"provider":"openrouter"},` + apps + `,"destinations":[` + slack + `]}`, "key_env"},
		{"key for claude code", `{"mode":"ai","ai":{"provider":"claude-code","key_env":"K"},` + apps + `,"destinations":[` + slack + `]}`, "own sign-in"},
		{"key in config", `{"mode":"ai","ai":{"provider":"openrouter","key":"sk-x"},` + apps + `,"destinations":[` + slack + `]}`, "unknown field"},
		{"bad provider", `{"mode":"ai","ai":{"provider":"x"},` + apps + `,"destinations":[` + slack + `]}`, "provider must be"},
		{"bad mode", `{"mode":"mcp",` + apps + `,"destinations":[` + slack + `]}`, "mode must be"},
		{"bad weekly", `{"weekly_summary":"monday",` + apps + `,"destinations":[` + slack + `]}`, "weekly_summary"},
		{"bad type", `{` + apps + `,"destinations":[{"type":"email"}]}`, "type must be"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := parseConfig([]byte(tt.json))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if c.MinSeverity != "medium" || c.StateFile == "" {
					t.Errorf("defaults missing: %+v", c)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}
