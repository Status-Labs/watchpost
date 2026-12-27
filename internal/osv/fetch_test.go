package osv

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// serve answers with bodies by URL path, and 404 for the rest.
func serve(bodies map[string]string) *http.Client {
	return &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		body, ok := bodies[r.URL.EscapedPath()]
		status := http.StatusOK
		if !ok {
			status = http.StatusNotFound
		} else if body == "503" {
			status = http.StatusServiceUnavailable
		}
		// One byte at a time, to check lines that span reads.
		return &http.Response{StatusCode: status, ContentLength: -1, Header: http.Header{}, Request: r,
			Body: io.NopCloser(iotest.OneByteReader(strings.NewReader(body)))}, nil
	})}
}

func change(modified, id string) Change { return Change{normalizeTimestamp(modified), "npm", id} }

func ids(changes []Change) string {
	var out []string
	for _, c := range changes {
		out = append(out, c.ID)
	}
	return strings.Join(out, " ")
}

func TestNormalizeTimestamp(t *testing.T) {
	for in, want := range map[string]string{
		"2026-10-23T02:45:05.1Z":           "2026-10-23T02:45:05.100000000Z",
		"2026-10-23T02:45:05.123456789Z":   "2026-10-23T02:45:05.123456789Z",
		" 2026-10-23T02:45:05Z":            "2026-10-23T02:45:05.000000000Z",
		"2026-10-23T02:45:05.1234567890Z":  "",
		"2026-10-23T02:45:05+02:00":        "",
		"yesterday":                        "",
		"2026-10-23T02:45:05Z; drop table": "",
	} {
		if got := normalizeTimestamp(in); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
	if normalizeTimestamp("2026-10-23T02:45:05.1Z") >= normalizeTimestamp("2026-10-23T02:45:05.12Z") {
		t.Error("string order doesn't match time order")
	}
}

func TestParseLine(t *testing.T) {
	want := Change{"2026-10-23T13:00:05.430000000Z", "GitHub Actions", "GHSA-abcd-efgh-ijkl"}
	if got, ok := parseLine("2026-10-23T13:00:05.43Z,GitHub Actions/GHSA-abcd-efgh-ijkl\r"); !ok || got != want {
		t.Errorf("got %+v, %v", got, ok)
	}
	for _, line := range []string{"", "not,a line", "a/b,c", "2026-10-23T13:00:05Z,npm/", "2026-10-23T13:00:05Z,/X", "later,npm/X"} {
		if got, ok := parseLine(line); ok {
			t.Errorf("%q parsed as %+v", line, got)
		}
	}
}

func TestNextBatch(t *testing.T) {
	changes := []Change{
		change("2026-10-23T00:00:04Z", "E"), change("2026-10-23T00:00:02Z", "C"),
		change("2026-10-23T00:00:02Z", "B"), change("2026-10-23T00:00:01Z", "A"),
	}
	for limit, want := range map[int]string{10: "A B C E", 2: "A B", 0: ""} {
		if got := ids(nextBatch(changes, limit)); got != want {
			t.Errorf("limit %d = %q, want %q", limit, got, want)
		}
	}
	if ids(changes) != "E C B A" {
		t.Error("input was reordered")
	}
}

const list = `2026-10-23T00:00:05Z,npm/NEW-2
2026-10-23T00:00:04Z,Debian/DEBIAN-1
2026-10-23T00:00:03Z,PyPI/NEW-1
2026-10-23T00:00:02Z,npm/SAME-C
2026-10-23T00:00:02Z,npm/SAME-A
2026-10-23T00:00:02Z,npm/SAME-B
2026-10-23T00:00:01Z,npm/OLD`

func TestReadChanges(t *testing.T) {
	client := serve(map[string]string{"/modified_id.csv": list})
	at := normalizeTimestamp("2026-10-23T00:00:02Z")
	for name, tt := range map[string]struct{ cursor, want string }{
		"a time only keeps everything at it": {at + "\t/", "NEW-2 NEW-1 SAME-C SAME-A SAME-B"},
		"partway through a shared timestamp": {at + "\tnpm/SAME-B", "NEW-2 NEW-1 SAME-C"},
		"up to date":                         {change("2026-10-23T00:00:05Z", "NEW-2").key(), ""},
		"older than the list":                {normalizeTimestamp("2026-10-01T00:00:00Z") + "\t/", "NEW-2 NEW-1 SAME-C SAME-A SAME-B OLD"},
	} {
		got, err := readChanges(t.Context(), client, tt.cursor)
		if err != nil || ids(got) != tt.want {
			t.Errorf("%s: got %q, %v; want %q", name, ids(got), err, tt.want)
		}
	}
	if _, err := readChanges(t.Context(), serve(map[string]string{"/modified_id.csv": "503"}), at); err == nil || !strings.Contains(err.Error(), "HTTP 503") {
		t.Errorf("got %v, want HTTP 503", err)
	}
}

// Small batches must cover every change exactly once, even when the cutoff
// falls between records sharing a timestamp.
func TestCursorResumes(t *testing.T) {
	client := serve(map[string]string{"/modified_id.csv": list})
	cursor := normalizeTimestamp("2026-10-23T00:00:01.5Z") + "\t/"
	var seen []Change
	for range 10 {
		changes, err := readChanges(t.Context(), client, cursor)
		if err != nil {
			t.Fatal(err)
		}
		batch := nextBatch(changes, 2)
		if len(batch) == 0 {
			break
		}
		seen = append(seen, batch...)
		cursor = batch[len(batch)-1].key()
	}
	if got, want := ids(seen), "SAME-A SAME-B SAME-C NEW-1 NEW-2"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestInitialCursor(t *testing.T) {
	now := time.Date(2026, 10, 23, 0, 0, 0, 0, time.UTC)
	if got, want := initialCursor(now), "2026-10-16T00:00:00.000000000Z\t/"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestFetchRecords(t *testing.T) {
	const ghsa = "GHSA-558c-9hv2-4prj"
	record := string(fixture(t, ghsa))
	client := serve(map[string]string{
		"/PyPI/" + ghsa + ".json":     record,
		"/PyPI/OTHER.json":            record,
		"/PyPI/BROKEN.json":           "{ truncated",
		"/PyPI/HUGE.json":             strings.Repeat(" ", maxRecordBytes+1),
		"/GitHub%20Actions/DOWN.json": "503",
	})
	tests := []struct {
		change Change
		err    string
	}{
		{Change{"", "PyPI", ghsa}, ""},
		{Change{"", "PyPI", "GONE"}, ""},
		{Change{"", "PyPI", "OTHER"}, "does not match the listing"},
		{Change{"", "PyPI", "BROKEN"}, "invalid JSON"},
		{Change{"", "PyPI", "HUGE"}, "too large"},
		{Change{"", "GitHub Actions", "DOWN"}, "HTTP 503"},
	}
	var changes []Change
	for _, tt := range tests {
		changes = append(changes, tt.change)
	}
	for i, o := range FetchRecords(t.Context(), client, changes, time.Minute) {
		want := tests[i]
		if !o.Started || o.Change != want.change || (o.Record != nil) != (want.change.ID == ghsa) {
			t.Errorf("%s: got %+v", want.change.ID, o)
		}
		if (o.Err != nil) != (want.err != "") || (o.Err != nil && !strings.Contains(o.Err.Error(), want.err)) {
			t.Errorf("%s: got error %v, want %q", want.change.ID, o.Err, want.err)
		}
	}
}

func TestFetchByID(t *testing.T) {
	const ghsa = "GHSA-558c-9hv2-4prj"
	client := serve(map[string]string{"/v1/vulns/" + ghsa: string(fixture(t, ghsa)), "/v1/vulns/DOWN": "503"})
	if r, err := FetchByID(t.Context(), client, ghsa); err != nil || r == nil || r.ID != ghsa {
		t.Errorf("got %+v, %v", r, err)
	}
	if r, err := FetchByID(t.Context(), client, "GONE"); r != nil || err != nil {
		t.Errorf("missing: got %+v, %v", r, err)
	}
	if _, err := FetchByID(t.Context(), client, "DOWN"); err == nil {
		t.Error("an outage looks like a missing record")
	}
}

func TestFetchRecordsStops(t *testing.T) {
	changes := []Change{{"", "npm", "A"}, {"", "npm", "B"}}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for name, out := range map[string][]Outcome{
		"budget spent": FetchRecords(t.Context(), serve(nil), changes, 0),
		"cancelled":    FetchRecords(cancelled, serve(nil), changes, time.Minute),
	} {
		if len(out) != 2 || startedPrefix(out) != 0 {
			t.Errorf("%s: got %+v", name, out)
		}
	}
}

func TestStartedPrefix(t *testing.T) {
	on, off := Outcome{Started: true}, Outcome{}
	for want, outcomes := range [][]Outcome{{off, on}, {on, off, on}, {on, on}} {
		if got := startedPrefix(outcomes); got != want {
			t.Errorf("got %d, want %d", got, want)
		}
	}
}

func TestNewestByID(t *testing.T) {
	old, recent := &Record{ID: "A", Modified: time.Unix(1, 0)}, &Record{ID: "A", Modified: time.Unix(2, 0)}
	other := &Record{ID: "B"}
	if got := newestByID([]*Record{old, other, recent}); len(got) != 2 || got[0] != recent || got[1] != other {
		t.Errorf("got %v", got)
	}
	if got := newestByID([]*Record{recent, old}); len(got) != 1 || got[0] != recent {
		t.Errorf("got %v", got)
	}
}
