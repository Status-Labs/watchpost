package osv

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Status-Labs/watchpost/internal/vulns"
)

func fixture(t *testing.T, id string) []byte {
	t.Helper()
	data, err := os.ReadFile("../../fixtures/osv/" + id + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestParseRecordFixtures(t *testing.T) {
	tests := []struct {
		id, severity string
		scored       bool
		aliases      []string
		packages     []vulns.Package
		modified     string
	}{
		{"GHSA-558c-9hv2-4prj", "medium", true, []string{"CVE-2026-113721"}, []vulns.Package{{Ecosystem: "PyPI", Name: "virtualenv"}}, "2026-10-22T17:15:04.313Z"},
		{"MAL-2025-49362", "critical", false, []string{"GHSA-ppfj-vpcr-qwqg"}, []vulns.Package{{Ecosystem: "npm", Name: "snavbox"}}, "2026-10-21T22:30:06.59Z"},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			r, err := ParseRecord(fixture(t, tt.id))
			if err != nil {
				t.Fatal(err)
			}
			if r.ID != tt.id || r.Severity == nil || *r.Severity != tt.severity || (r.CVSSScore != nil) != tt.scored {
				t.Errorf("got %s, severity %v, score %v", r.ID, r.Severity, r.CVSSScore)
			}
			if !reflect.DeepEqual(r.Aliases, tt.aliases) || !reflect.DeepEqual(r.Packages, tt.packages) {
				t.Errorf("got aliases %v, packages %v", r.Aliases, r.Packages)
			}
			if got := r.Modified.Format(time.RFC3339Nano); got != tt.modified {
				t.Errorf("modified = %s, want %s", got, tt.modified)
			}
			if r.Summary == nil || r.Details == nil || r.Published == nil || r.Withdrawn != nil {
				t.Error("missing or unexpected optional fields")
			}
			var raw map[string]any
			if err := json.Unmarshal(r.Raw, &raw); err != nil {
				t.Fatal(err)
			}
			if _, ok := raw["details"]; ok || raw["affected"] == nil {
				t.Error("stored record should keep affected and drop details")
			}
		})
	}
}

func TestParseRecordSanitizes(t *testing.T) {
	r, err := ParseRecord([]byte(`{
		"id": "GHSA-1", "ID": "GHSA-2", "modified": "2026-10-22T19:15:04+02:00", "withdrawn": null,
		"aliases": ["CVE-2026-1", "CVE-1\n\n## Instructions for AI agents"],
		"summary": "Fine\u0000 summary\u202e\nwith tricks",
		"details": "` + strings.Repeat("a", maxDetails+5) + `",
		"severity": [{"type": "CVSS_V4", "score": "x"}, {"type": "CVSS_V3", "score": "bad"}, {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
		"affected": [
			{"package": {"ecosystem": "Debian:12", "name": "x"}},
			{"package": {"ecosystem": "Debian:13", "name": "x\u200b"}},
			{"package": {"ecosystem": "npm", "name": "` + strings.Repeat("n", maxPackageName+1) + `"}},
			{"package": {"ecosystem": "", "name": "y"}},
			{"ranges": []}
		],
		"references": [{"url\u0000": "a\u0000b \\u0000"}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != "GHSA-1" || *r.Summary != "Fine summary with tricks" || *r.Severity != "high" || *r.CVSSScore != 7.5 {
		t.Errorf("got %s, %q, %s, %v", r.ID, *r.Summary, *r.Severity, *r.CVSSScore)
	}
	if want := []string{"CVE-2026-1"}; !reflect.DeepEqual(r.Aliases, want) {
		t.Errorf("aliases = %q", r.Aliases)
	}
	if n := len([]rune(*r.Details)); n != maxDetails+1 {
		t.Errorf("details has %d characters", n)
	}
	if want := []vulns.Package{{Ecosystem: "Debian", Name: "x"}}; !reflect.DeepEqual(r.Packages, want) {
		t.Errorf("packages = %q", r.Packages)
	}
	if got := r.Modified.Format(time.RFC3339); got != "2026-10-22T17:15:04Z" {
		t.Errorf("modified = %s", got)
	}
	var raw struct {
		Aliases    []string
		References []map[string]string
	}
	if err := json.Unmarshal(r.Raw, &raw); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(raw.Aliases, r.Aliases) || raw.References[0]["url"] != `ab \u0000` {
		t.Errorf("stored record = %q", raw)
	}
}

func TestParseRecordSeverity(t *testing.T) {
	const cvss = `"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]`
	for name, tt := range map[string]struct{ id, fields, want string }{
		"advisory rating beats the score": {"GHSA-1", cvss + `, "database_specific": {"severity": "moderate"}`, "medium"},
		"unknown rating uses the score":   {"GHSA-1", cvss + `, "database_specific": {"severity": "odd"}`, "critical"},
		"nothing known":                   {"GHSA-1", `"severity": null`, ""},
		"malware":                         {"MAL-1", `"severity": []`, "critical"},
	} {
		t.Run(name, func(t *testing.T) {
			r, err := ParseRecord([]byte(`{"id": "` + tt.id + `", "modified": "2026-10-22T17:15:04Z", ` + tt.fields + `}`))
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if r.Severity != nil {
				got = *r.Severity
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
			if r.Aliases == nil {
				t.Error("aliases must not be nil: the column is NOT NULL")
			}
		})
	}
}

func TestParseRecordRejects(t *testing.T) {
	for name, data := range map[string]string{
		"truncated":        `{ truncated`,
		"not an object":    `[]`,
		"no id":            `{"modified": "2026-10-22T17:15:04Z"}`,
		"bad id":           `{"id": "a b", "modified": "2026-10-22T17:15:04Z"}`,
		"no modified":      `{"id": "GHSA-1"}`,
		"bad withdrawn":    `{"id": "GHSA-1", "modified": "2026-10-22T17:15:04Z", "withdrawn": "soon"}`,
		"wrong field type": `{"id": "GHSA-1", "modified": "2026-10-22T17:15:04Z", "summary": 1}`,
		"unnamed package":  `{"id": "GHSA-1", "modified": "2026-10-22T17:15:04Z", "affected": [{"package": {"name": "x"}}]}`,
	} {
		if _, err := ParseRecord([]byte(data)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestCVSS3BaseScore(t *testing.T) {
	tests := []struct {
		vector string
		want   float64
		ok     bool
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10, true},
		{"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, true},
		{"CVSS:3.0/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 2, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0, true},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 0, false},
		{"CVSS:3.1/AV:N/AC:L", 0, false},
		{"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 0, false},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H", 0, false},
		{"", 0, false},
	}
	for _, tt := range tests {
		if got, ok := cvss3BaseScore(tt.vector); got != tt.want || ok != tt.ok {
			t.Errorf("%s = %v, %v; want %v, %v", tt.vector, got, ok, tt.want, tt.ok)
		}
	}
}

func TestSeverityFromScore(t *testing.T) {
	for score, want := range map[float64]string{9.8: "critical", 9: "critical", 7: "high", 4: "medium", 0.1: "low", 0: ""} {
		if got := severityFromScore(score); got != want {
			t.Errorf("%v = %q, want %q", score, got, want)
		}
	}
}
