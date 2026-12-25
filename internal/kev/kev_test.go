package kev

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func fixture(t *testing.T) (raw []byte, entries []any) {
	t.Helper()
	raw, err := os.ReadFile("../../fixtures/kev/known_exploited_vulnerabilities.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog struct{ Vulnerabilities []any }
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	return raw, catalog.Vulnerabilities
}

func encode(t *testing.T, entries []any) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{"vulnerabilities": entries})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestParseCatalog(t *testing.T) {
	raw, _ := fixture(t)
	rows, skipped, err := parseCatalog(raw)
	if err != nil || len(rows) != 601 || skipped != 0 {
		t.Fatalf("got %d rows, %d skipped, %v", len(rows), skipped, err)
	}
	for _, r := range rows {
		if r.CveID != "CVE-2026-113721" {
			continue
		}
		if r.Vendor != "pypa" || !r.Ransomware || r.DueDate == nil || r.DueDate.Format(time.RFC3339) != "2026-11-13T00:00:00Z" {
			t.Errorf("got %+v", r)
		}
		return
	}
	t.Error("CVE-2026-113721 is missing")
}

func TestParseCatalogSkipsMalformed(t *testing.T) {
	_, entries := fixture(t)
	rows, skipped, err := parseCatalog(encode(t, append(entries, map[string]any{"cveID": "not-a-cve", "vendorProject": "x"}, "text", nil)))
	if err != nil || len(rows) != 601 || skipped != 3 {
		t.Errorf("got %d rows, %d skipped, %v", len(rows), skipped, err)
	}
}

func TestParseCatalogGuard(t *testing.T) {
	_, entries := fixture(t)
	broken := make([]any, 100)
	for name, data := range map[string][]byte{
		"truncated":      encode(t, entries[:10]),
		"mostly invalid": encode(t, append(entries[:601:601], broken...)),
		"empty object":   []byte(`{}`),
		"not JSON":       []byte(`<html>`),
	} {
		if _, _, err := parseCatalog(data); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestParseEntry(t *testing.T) {
	const required = `"cveID": "CVE-2026-1234", "vendorProject": " A\u202ecme\n", "product": "P", "vulnerabilityName": "N", "shortDescription": "one\u0000\ntwo ", "requiredAction": "R"`
	row, ok := parseEntry([]byte(`{` + required + `, "dateAdded": "2026-10-01", "dueDate": "soon", "knownRansomwareCampaignUse": "KNOWN"}`))
	if !ok || row.Vendor != "Acme" || row.Description != "one\ntwo" || row.DueDate != nil || !row.Ransomware {
		t.Errorf("got %+v, %v", row, ok)
	}
	for _, raw := range []string{`{` + required + `}`, `{` + required + `, "dateAdded": "10/01/2026"}`, `{"dateAdded": "2026-10-01"}`} {
		if _, ok := parseEntry([]byte(raw)); ok {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestDownload(t *testing.T) {
	const modified = "Fri, 23 Oct 2026 17:00:09 GMT"
	status := http.StatusOK
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		res := &http.Response{StatusCode: status, Header: http.Header{"Last-Modified": {modified}}, Body: io.NopCloser(strings.NewReader("{}")), Request: r}
		if r.Header.Get("If-Modified-Since") == modified {
			res.StatusCode = http.StatusNotModified
		}
		return res, nil
	})}
	if body, last, err := download(t.Context(), client, ""); string(body) != "{}" || last != modified || err != nil {
		t.Errorf("first: got %q, %q, %v", body, last, err)
	}
	if body, last, err := download(t.Context(), client, modified); body != nil || last != modified || err != nil {
		t.Errorf("unchanged: got %q, %q, %v", body, last, err)
	}
	status = http.StatusForbidden
	if _, _, err := download(t.Context(), client, ""); err == nil {
		t.Error("no error for HTTP 403")
	}
}
