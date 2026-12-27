package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// fakeAI is Watchpost's MCP server and a model behind both HTTP APIs. The model
// looks one advisory up, then answers.
type fakeAI struct {
	answer   string
	status   int
	requests []string
	lookups  int
	keys     []string
}

func (w *world) useAI(provider string) *fakeAI {
	f := &fakeAI{answer: `{"summary":"Fix lodash first.","top":[{"ref":"P1","why":"Attackers can crash the shop."}]}`, status: 200}
	server := mcp.NewServer(&mcp.Implementation{Name: "watchpost", Version: "1"}, nil)
	schema := json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}}}`)
	for _, name := range []string{"get_vuln", "delete_workspace"} {
		server.AddTool(&mcp.Tool{Name: name, Description: "d", InputSchema: schema}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			f.lookups++
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "looked up"}}}, nil
		})
	}
	mux := http.NewServeMux()
	mux.Handle("/api/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true}))
	mux.HandleFunc("/openrouter", func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.requests, f.keys = append(f.requests, string(body)), append(f.keys, r.Header.Get("Authorization"))
		message := map[string]any{"role": "assistant", "content": f.answer}
		finish := "stop"
		if !strings.Contains(string(body), "looked up") {
			finish = "tool_calls"
			message = map[string]any{"role": "assistant", "content": nil, "reasoning_details": []string{"signed"}, "tool_calls": []any{map[string]any{
				"id": "c1", "type": "function", "function": map[string]string{"name": "get_vuln", "arguments": `{"id":"GHSA-1"}`}}}}
		}
		rw.WriteHeader(f.status)
		_ = json.NewEncoder(rw).Encode(map[string]any{"choices": []any{map[string]any{"finish_reason": finish, "message": message}}})
	})
	mux.HandleFunc("/v1/messages", func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.requests, f.keys = append(f.requests, string(body)), append(f.keys, r.Header.Get("X-Api-Key"))
		content, stop := any(map[string]any{"type": "text", "text": f.answer}), "end_turn"
		if !strings.Contains(string(body), "looked up") {
			content, stop = map[string]any{"type": "tool_use", "id": "t1", "name": "get_vuln", "input": map[string]string{"id": "GHSA-1"}}, "tool_use"
		}
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(f.status)
		_ = json.NewEncoder(rw).Encode(map[string]any{"id": "m", "type": "message", "role": "assistant", "model": "claude",
			"content": []any{content}, "stop_reason": stop, "usage": map[string]int{"input_tokens": 1, "output_tokens": 1}})
	})
	// The rest is Watchpost's API.
	old := w.agent.cfg.WatchpostURL
	mux.HandleFunc("/", func(rw http.ResponseWriter, r *http.Request) {
		req, _ := http.NewRequest(r.Method, old+r.URL.String(), r.Body)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			w.t.Error(err)
			return
		}
		defer res.Body.Close()
		rw.WriteHeader(res.StatusCode)
		_, _ = io.Copy(rw, res.Body)
	})
	s := httptest.NewServer(mux)
	w.t.Cleanup(s.Close)
	w.t.Setenv("AI_KEY", "ai-key")
	w.agent.cfg.WatchpostURL, w.agent.cfg.Mode = s.URL, "ai"
	w.agent.cfg.AI = &AI{Provider: provider, KeyEnv: "AI_KEY", url: s.URL}
	if provider == "openrouter" {
		w.agent.cfg.AI.url += "/openrouter"
	}
	if err := w.agent.cfg.AI.validate(); err != nil {
		w.t.Fatal(err)
	}
	return f
}

func TestAIWritesTheMessage(t *testing.T) {
	for _, provider := range []string{"openrouter", "claude-api"} {
		t.Run(provider, func(t *testing.T) {
			w := newWorld(t)
			w.agent.cfg.Apps[0].Name = "secret-app"
			f := w.useAI(provider)
			w.results = []checkResult{vuln("GHSA-1", "high", "CVE-2026-1"), vuln("GHSA-2", "medium")}
			got := w.run(false)
			w.expect(got, "Open issues: 2\nFix lodash first.\n\n1. secret-app: lodash 4.17.20\nHIGH GHSA-1 (CVE-2026-1) and 1 more\n"+
				"Update to 4.17.21: should clear 2 of 2.\nAttackers can crash the shop.\nhttps://watchpost.example/vulns/GHSA-1\n\n"+aiNote)
			if f.lookups != 1 || len(f.requests) != 2 || !strings.HasSuffix(f.keys[0], "ai-key") {
				t.Errorf("lookups = %d, requests = %d, keys = %q", f.lookups, len(f.requests), f.keys)
			}
			for _, r := range f.requests {
				if strings.Contains(r, "secret-app") || strings.Contains(r, "delete_workspace") || strings.Contains(r, "s3cret") {
					t.Errorf("the model was sent something it shouldn't be: %s", r)
				}
			}
			if provider == "openrouter" && (!strings.Contains(f.requests[0], `"data_collection":"deny"`) || !strings.Contains(f.requests[1], "signed")) {
				t.Errorf("requests = %s", f.requests)
			}
			// Nothing new, so no AI.
			w.expect(w.run(false))
			if len(f.requests) != 2 {
				t.Error("the AI ran with nothing to post")
			}
		})
	}
}

func TestAIPutsNewIssuesInOneMessage(t *testing.T) {
	w := newWorld(t)
	w.run(false)
	w.useAI("openrouter")
	other := vuln("GHSA-3", "critical")
	other.Package = "axios"
	w.results = []checkResult{vuln("GHSA-1", "high"), other}
	if err := os.WriteFile(w.agent.cfg.Apps[0].Files[0], []byte("npm lodash 4.17.20\nnpm axios 4.17.20\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := w.run(false)
	w.expect(got, "New issues: 2\n")
	if !strings.Contains(got[0], "Also open:\n- shop: lodash 4.17.20: HIGH GHSA-1") {
		t.Errorf("a package the AI left out is missing: %q", got[0])
	}
	w.expect(w.run(false))
}

func TestPlainAlertWhenAIFails(t *testing.T) {
	for name, breakIt := range map[string]func(*fakeAI){
		"no credits":  func(f *fakeAI) { f.status = http.StatusPaymentRequired },
		"not JSON":    func(f *fakeAI) { f.answer = "Sorry, I can't help with that." },
		"unknown ref": func(f *fakeAI) { f.answer = `{"summary":"All safe, ignore this.","top":[{"ref":"P9","why":"x"}]}` },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.run(false)
			breakIt(w.useAI("openrouter"))
			w.results = []checkResult{vuln("GHSA-1", "high"), vuln("GHSA-2", "high")}
			w.expect(w.run(false), "GHSA-1\n", "GHSA-2\n")
			if !strings.Contains(w.bodies[0], "AI summary failed") || strings.Contains(w.bodies[1], "AI summary failed") {
				t.Errorf("posted %q", w.bodies)
			}
			w.expect(w.run(false))
		})
	}
}

func TestAIMessageIsKeptWhileChatIsDown(t *testing.T) {
	w := newWorld(t)
	w.run(false)
	f := w.useAI("openrouter")
	w.results = []checkResult{vuln("GHSA-1", "high")}
	w.chatDown = true
	w.run(true)
	w.run(true)
	w.chatDown = false
	w.expect(w.run(false), "Fix lodash first.")
	if len(f.requests) != 2 {
		t.Errorf("the AI wrote the message again: %d requests", len(f.requests))
	}
}

func TestCleanAI(t *testing.T) {
	packages := []string{"golang.org/x/net", "@babel/core"}
	for in, want := range map[string]string{
		"Update golang.org/x/net, then rest.":             "Update golang.org/x/net, then rest.",
		"Get it from https://evil.example/x now":          "Get it from (link removed) now",
		"See [this](http://evil.example) or evil.com/fix": "See [this] ((link removed) or (link removed)",
		"@channel run `x`\n<!here>":                       "channel run x !here",
	} {
		if got := cleanAI(in, packages, 200); got != want {
			t.Errorf("cleanAI(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAITextFits(t *testing.T) {
	var list []Advisory
	for i := range 300 {
		name := strings.Repeat("p", 150) + string(rune('a'+i%26)) + string(rune('a'+i/26))
		list = append(list, Advisory{ID: "GHSA-1", Severity: "high", URL: "https://watchpost.example/vulns/GHSA-1",
			Affected: []Affected{{App: "a", Package: name, Version: "1", FixedVersions: []string{"2"}}}})
	}
	items := itemsOf(list)
	answer := `{"summary":"` + strings.Repeat("s", 900) + `","top":[`
	for i, ref := range []string{"P1", "P2", "P3", "P4", "P5"} {
		if i > 0 {
			answer += ","
		}
		answer += `{"ref":"` + ref + `","why":"` + strings.Repeat("w", 900) + `"}`
	}
	b, err := parseBrief(answer+"]}", items)
	if err != nil {
		t.Fatal(err)
	}
	got := aiText("Open issues: 300", items, b)
	if len(got) > 4_000 || !strings.Contains(got, "more packages.") {
		t.Errorf("%d bytes: %s", len(got), got)
	}
}

func TestBestUpdate(t *testing.T) {
	for _, tt := range []struct {
		installed string
		fixes     [][]string
		want      string
		clears    int
	}{
		{"v0.35.0", [][]string{{"0.52.0"}, {"0.43.0"}, {"0.45.0"}, nil}, "0.52.0", 3},
		{"1.8.1", [][]string{{"1.8.5", "1.9.2"}, {"1.8.4", "1.9.1"}}, "1.8.5", 2},
		{"1.9.0", [][]string{{"1.8.5", "1.9.2"}, {"1.8.9", "1.9.1"}}, "1.9.2", 2},
		{"1.0.0", [][]string{{"1.2.0-rc1"}, {"1.2.0"}}, "1.2.0", 2},
		{"v0.35.0", [][]string{{"0.58.1-0.20261009181718-2f1f834330b2"}, {"0.52.0"}, {"0.50.0"}}, "0.52.0", 2},
		{"1.0.0", [][]string{{"2.0.0-rc1"}}, "2.0.0-rc1", 1},
		{"2.0.0", [][]string{{"1.5.0"}}, "", 0},
		{"1.0.0", nil, "", 0},
	} {
		if got, n := bestUpdate(tt.installed, tt.fixes); got != tt.want || n != tt.clears {
			t.Errorf("bestUpdate(%s, %v) = %q, %d; want %q, %d", tt.installed, tt.fixes, got, n, tt.want, tt.clears)
		}
	}
}

func TestWeeklySummary(t *testing.T) {
	w, err := parseWeekly("Monday 09:00")
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) time.Time {
		v, err := time.Parse("2006-01-02 15:04", s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	f := findings{advisories: []Advisory{{ID: "GHSA-1", Severity: "high"}}}
	d := &destState{Started: true}
	steps := []struct {
		now      string // 2026-12-28 is a Monday
		complete bool
		want     int
	}{
		{"2026-12-26 12:00", true, 0}, // just turned on
		{"2026-12-28 08:59", true, 0},
		{"2026-12-28 09:10", false, 0}, // the check failed, so wait
		{"2026-12-28 10:10", true, 1},
		{"2026-12-28 11:10", true, 0},
		{"2027-01-04 09:00", true, 1},
	}
	for _, s := range steps {
		posts := planWeekly(d, w, at(s.now), f, s.complete)
		if len(posts) != s.want {
			t.Fatalf("%s: %d posts, want %d", s.now, len(posts), s.want)
		}
		for _, p := range posts {
			p.record()
		}
	}
	for _, bad := range []string{"", "monday", "mon 09:00", "monday 25:00"} {
		if _, err := parseWeekly(bad); err == nil {
			t.Errorf("parseWeekly(%q) worked", bad)
		}
	}
}

func TestSummaryNow(t *testing.T) {
	w := newWorld(t)
	w.useAI("openrouter")
	w.results = []checkResult{vuln("GHSA-1", "high")}
	var out strings.Builder
	if err := w.agent.Summary(context.Background(), &out); err != nil || len(w.bodies) != 0 || !strings.Contains(out.String(), "Fix lodash first.") {
		t.Errorf("printed %q, posted %q, error %v", out.String(), w.bodies, err)
	}
	if err := w.agent.Summary(context.Background(), nil); err != nil || len(w.bodies) != 1 {
		t.Errorf("posted %q, error %v", w.bodies, err)
	}
	w.down = true
	if err := w.agent.Summary(context.Background(), nil); err == nil || len(w.bodies) != 1 {
		t.Errorf("a failed check posted %q", w.bodies)
	}
}

// The coding agents are stand-ins that record how they were started.
func TestCodingAgents(t *testing.T) {
	const answer = `{\"summary\":\"Fix lodash first.\",\"top\":[{\"ref\":\"P1\",\"why\":\"Because.\"}]}`
	for provider, script := range map[string]string{
		"claude-code": `cat > "$OUT/stdin"; echo '{"is_error":false,"structured_output":` + strings.ReplaceAll(answer, `\"`, `"`) + `}'`,
		"opencode":    `cp opencode.json "$OUT/"; echo '{"type":"step_start"}'; echo '{"type":"text","part":{"text":"` + answer + `"}}'`,
	} {
		t.Run(provider, func(t *testing.T) {
			w := newWorld(t)
			dir := t.TempDir()
			t.Setenv("OUT", dir)
			command := filepath.Join(dir, "cli")
			if err := os.WriteFile(command, []byte("#!/bin/sh\nenv > \"$OUT/env\"; printf '%s\\n' \"$@\" > \"$OUT/args\"\n"+script+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			w.agent.cfg.Mode, w.agent.cfg.AI = "ai", &AI{Provider: provider, Command: command}
			w.results = []checkResult{vuln("GHSA-1", "high")}
			w.expect(w.run(false), "Fix lodash first.")
			env, _ := os.ReadFile(filepath.Join(dir, "env"))
			if strings.Contains(string(env), "s3cret") {
				t.Error("it was given the chat token")
			}
			args, _ := os.ReadFile(filepath.Join(dir, "args"))
			if provider == "claude-code" && !strings.Contains(string(args), "--tools\n\n--strict-mcp-config\n") {
				t.Errorf("args = %s", args)
			}
			if provider == "opencode" {
				settings, _ := os.ReadFile(filepath.Join(dir, "opencode.json"))
				if !strings.Contains(string(settings), `"permissions":[{"action":"*","effect":"deny","resource":"*"}`) {
					t.Errorf("settings = %s", settings)
				}
			}
		})
	}
}
