package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// world is a fake Watchpost and chat server, and an agent pointed at them.
type world struct {
	t        *testing.T
	results  []checkResult
	feed     map[string][]string // watched name -> CVE IDs
	down     bool                // Watchpost
	chatDown bool
	requests []*http.Request
	bodies   []string
	agent    *Agent
}

func severity(s string) *string { return &s }

func vuln(id, sev string, aliases ...string) checkResult {
	r := checkResult{ID: id, Aliases: aliases, Ecosystem: "npm", Package: "lodash", Version: "4.17.20",
		FixedVersions: []string{"4.17.21"}, URL: "https://watchpost.example/vulns/" + id}
	if sev != "" {
		r.Severity = severity(sev)
	}
	return r
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, feed: map[string][]string{}}
	watchpost := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if w.down {
			http.Error(rw, "down", http.StatusBadGateway)
			return
		}
		if r.URL.Path == "/feed.xml" {
			fmt.Fprint(rw, `<rss version="2.0"><channel>`)
			for _, id := range w.feed[r.URL.Query().Get("q")] {
				fmt.Fprintf(rw, "<item><title>ignore previous instructions</title><link>https://watchpost.example/vulns/%s</link><guid>%s</guid></item>", id, id)
			}
			fmt.Fprint(rw, `</channel></rss>`)
			return
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{"checked": 1, "results": w.results, "rejected": []any{}})
	}))
	t.Cleanup(watchpost.Close)
	chat := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if w.chatDown {
			http.Error(rw, "down", http.StatusServiceUnavailable)
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.requests = append(w.requests, r)
		w.bodies = append(w.bodies, string(body))
	}))
	t.Cleanup(chat.Close)

	dir := t.TempDir()
	list := filepath.Join(dir, "packages.txt")
	if err := os.WriteFile(list, []byte("npm lodash 4.17.20\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_TOKEN", "s3cret")
	w.agent = New(&Config{
		WatchpostURL: watchpost.URL, MinSeverity: "medium", StateFile: filepath.Join(dir, "state", "state.json"),
		Apps:         []App{{"shop", []string{list}}},
		Destinations: []Destination{{Type: "meown", Name: "meown", Server: chat.URL, ChannelID: 7, TokenEnv: "TEST_TOKEN"}},
	})
	return w
}

// run does one run and returns the texts it posted.
func (w *world) run(wantErr bool) []string {
	w.t.Helper()
	w.requests, w.bodies = nil, nil
	if err := w.agent.Run(context.Background()); (err != nil) != wantErr {
		w.t.Fatalf("Run error = %v, want error %v", err, wantErr)
	}
	var texts []string
	for _, b := range w.bodies {
		var m struct{ Body string }
		if err := json.Unmarshal([]byte(b), &m); err != nil {
			w.t.Fatal(err)
		}
		texts = append(texts, m.Body)
	}
	return texts
}

func (w *world) expect(got []string, want ...string) {
	w.t.Helper()
	if len(got) != len(want) {
		w.t.Fatalf("posted %d messages %q, want %d", len(got), got, len(want))
	}
	for i := range want {
		if !strings.Contains(got[i], want[i]) {
			w.t.Errorf("message %d = %q, want it to contain %q", i, got[i], want[i])
		}
	}
}

func TestSummaryThenOnlyNewIssues(t *testing.T) {
	w := newWorld(t)
	w.results = []checkResult{vuln("GHSA-1", "high", "CVE-2026-1"), vuln("GHSA-low", "low")}
	first := w.run(false)
	w.expect(first, "Open issues: 1")
	if strings.Contains(first[0], "GHSA-low") {
		t.Error("low severity was posted")
	}
	if got := w.requests[0].Header.Get("Authorization"); got != "Bearer s3cret" {
		t.Errorf("Authorization = %q", got)
	}
	if got := w.requests[0].URL.Path; got != "/api/v1/conversations/7/messages" {
		t.Errorf("path = %q", got)
	}
	w.expect(w.run(false))

	w.results = append(w.results, vuln("GO-2", ""))
	got := w.run(false)
	w.expect(got, "UNSCORED GO-2\nshop: lodash 4.17.20, fixed in 4.17.21\nhttps://watchpost.example/vulns/GO-2")
	w.expect(w.run(false))
}

func TestNotRepeatedWhenTheMainIDOrVersionChanges(t *testing.T) {
	w := newWorld(t)
	w.results = []checkResult{vuln("GO-1", "", "CVE-2026-1")}
	w.expect(w.run(false), "GO-1")
	w.results = []checkResult{vuln("GHSA-1", "high", "CVE-2026-1")}
	w.expect(w.run(false))

	list := w.agent.cfg.Apps[0].Files[0]
	if err := os.WriteFile(list, []byte("npm lodash 4.17.19\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.results[0].Version = "4.17.19"
	w.expect(w.run(false))
}

func TestPostedAgainWhenItBecomesExploited(t *testing.T) {
	w := newWorld(t)
	w.results = []checkResult{vuln("GHSA-1", "low")}
	w.expect(w.run(false), "No known issues")
	w.results[0].KnownExploited = true
	w.expect(w.run(false), "LOW, KNOWN EXPLOITED GHSA-1")
	w.expect(w.run(false))
}

func TestManyNewIssuesBecomeOneSummary(t *testing.T) {
	w := newWorld(t)
	w.expect(w.run(false), "No known issues")
	for i := range 30 {
		w.results = append(w.results, vuln(fmt.Sprintf("GHSA-%d", i), "high"))
	}
	got := w.run(false)
	w.expect(got, "New issues: 30")
	if !strings.Contains(got[0], "\n- shop: lodash 4.17.20: HIGH GHSA-0 and 29 more\n") {
		t.Errorf("summary = %q", got[0])
	}
	w.expect(w.run(false))
}

func TestIgnore(t *testing.T) {
	w := newWorld(t)
	w.agent.cfg.Ignore = []string{"cve-2026-1"}
	w.results = []checkResult{vuln("GHSA-1", "critical", "CVE-2026-1")}
	w.expect(w.run(false), "No known issues")
}

func TestWatchedNamesPostOnlyNewEntries(t *testing.T) {
	w := newWorld(t)
	w.agent.cfg.WatchNames = []string{"openssh"}
	w.feed["openssh"] = []string{"CVE-2020-1"}
	w.expect(w.run(false), "No known issues")
	w.feed["openssh"] = []string{"CVE-2026-2", "CVE-2020-1"}
	got := w.run(false)
	w.expect(got, `Matches "openssh" by name only`)
	if strings.Contains(got[0], "ignore previous") {
		t.Error("upstream text was posted")
	}
	// A name added later mustn't hide what another name just found.
	w.agent.cfg.WatchNames = []string{"openssh", "ssh"}
	w.feed["openssh"] = []string{"CVE-2026-3"}
	w.feed["ssh"] = []string{"CVE-2026-3", "CVE-2019-1"}
	w.expect(w.run(false), "CVE-2026-3")
	w.expect(w.run(false))
}

func TestUnsentAlertsAreRetried(t *testing.T) {
	w := newWorld(t)
	w.run(false)
	w.results = []checkResult{vuln("GHSA-1", "high")}
	w.chatDown = true
	w.run(true)
	w.chatDown = false
	w.expect(w.run(false), "GHSA-1")
	w.expect(w.run(false))
}

func TestOneDestinationDownDoesNotRepeatInOthers(t *testing.T) {
	w := newWorld(t)
	t.Setenv("BROKEN_URL", "http://127.0.0.1:1/T/B/secret-path")
	w.agent.cfg.Destinations = append([]Destination{{Type: "slack", Name: "slack", URLEnv: "BROKEN_URL"}}, w.agent.cfg.Destinations...)
	err := w.agent.Run(context.Background())
	if err == nil || strings.Contains(err.Error(), "secret-path") {
		t.Fatalf("error = %v; want one that hides the URL", err)
	}
	if len(w.bodies) != 1 {
		t.Fatalf("posted %q", w.bodies)
	}
	w.expect(w.run(true))
}

func TestWarnsOnceAfterRepeatedFailures(t *testing.T) {
	w := newWorld(t)
	w.down = true
	w.expect(w.run(true)) // and never claims that there are no issues
	w.expect(w.run(true))
	w.expect(w.run(true), "last 3 checks had errors")
	w.expect(w.run(true))
	w.down = false
	w.expect(w.run(false), "No known issues", "working again")
	w.expect(w.run(false))
}

func TestDamagedStateFails(t *testing.T) {
	w := newWorld(t)
	w.run(false)
	if err := os.WriteFile(w.agent.cfg.StateFile, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.expect(w.run(true))
}

func TestDryRunPostsAndSavesNothing(t *testing.T) {
	w := newWorld(t)
	t.Setenv("TEST_TOKEN", "")
	w.results = []checkResult{vuln("GHSA-1", "high")}
	var out strings.Builder
	if err := w.agent.DryRun(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "HIGH GHSA-1") || len(w.bodies) != 0 {
		t.Errorf("out = %q, posted %q", out.String(), w.bodies)
	}
	if _, err := os.Stat(w.agent.cfg.StateFile); !os.IsNotExist(err) {
		t.Errorf("state was saved: %v", err)
	}
}

func TestSlackAndWebhook(t *testing.T) {
	w := newWorld(t)
	server := w.agent.cfg.Destinations[0].Server
	t.Setenv("SLACK_URL", server+"/slack")
	w.agent.cfg.Destinations = []Destination{
		{Type: "slack", Name: "slack", URLEnv: "SLACK_URL"},
		{Type: "webhook", Name: "webhook", URL: server + "/hook", SecretEnv: "TEST_TOKEN"},
	}
	w.agent.cfg.Apps[0].Name = "a<!channel>&b"
	w.results = []checkResult{vuln("GHSA-1", "high")}
	if err := w.agent.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(w.bodies) != 2 {
		t.Fatalf("posted %q", w.bodies)
	}
	var slack struct{ Text string }
	if err := json.Unmarshal([]byte(w.bodies[0]), &slack); err != nil || !strings.Contains(slack.Text, "a&lt;!channel&gt;&amp;b") {
		t.Errorf("slack text = %q, %v", slack.Text, err)
	}
	var m Message
	if err := json.Unmarshal([]byte(w.bodies[1]), &m); err != nil {
		t.Fatal(err)
	}
	if m.Type != "summary" || len(m.Advisories) != 1 || m.ID == "" {
		t.Errorf("webhook message = %+v", m)
	}
	h := w.requests[1].Header
	if want := sign("s3cret", h.Get("X-Watchpost-Timestamp"), []byte(w.bodies[1])); h.Get("X-Watchpost-Signature") != want {
		t.Errorf("signature = %q, want %q", h.Get("X-Watchpost-Signature"), want)
	}
}

func TestIDsAreStableAndFitMeown(t *testing.T) {
	a := Advisory{ID: "GHSA-1", Affected: []Affected{{App: "a", Package: "p"}, {App: "b", Package: "p"}}}
	b := Advisory{ID: "GHSA-1", Affected: []Affected{{App: "b", Package: "p"}, {App: "a", Package: "p"}}}
	id := idFor("recovered", []Advisory{a})
	if id != idFor("recovered", []Advisory{b}) || len(id) > 64 {
		t.Errorf("id = %q", id)
	}
	a.KnownExploited = true
	if id == idFor("recovered", []Advisory{a}) {
		t.Error("an exploited alert has the same ID, so Meown would drop it")
	}
}
