package osv

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Status-Labs/watchpost/internal/text"
	"github.com/Status-Labs/watchpost/internal/vulns"
)

// Caps keep a malformed or hostile upstream record from bloating the database.
const (
	maxSummary     = 500
	maxDetails     = 20_000
	maxPackageName = 300
)

var advisorySeverity = map[string]string{
	"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low",
}

// Record is an OSV advisory, sanitized and ready to store.
type Record struct {
	ID        string
	Aliases   []string
	Summary   *string
	Details   *string
	Severity  *string
	CVSSScore *float32
	Published *time.Time
	Modified  time.Time
	Withdrawn *time.Time
	// Raw is the upstream record minus details, for version matching.
	Raw      json.RawMessage
	Packages []vulns.Package
}

// ParseRecord reads the parts of the OSV schema we use.
// https://ossf.github.io/osv-schema/
func ParseRecord(data []byte) (*Record, error) {
	var (
		r                    Record
		modified             string
		published, withdrawn *string
		summary, details     string
		severity             []struct{ Type, Score *string }
		affected             []struct {
			Package *struct{ Ecosystem, Name *string }
		}
		specific struct{ Severity string }
	)
	// Decoded by exact key: encoding/json matches struct fields in any case, so
	// an "ID" key could otherwise replace "id".
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	for key, dst := range map[string]any{
		"id": &r.ID, "modified": &modified, "published": &published, "withdrawn": &withdrawn, "aliases": &r.Aliases,
		"summary": &summary, "details": &details, "severity": &severity, "affected": &affected, "database_specific": &specific,
	} {
		if raw, ok := fields[key]; ok && json.Unmarshal(raw, dst) != nil {
			return nil, errors.New("record does not match the OSV schema: " + key)
		}
	}

	if !text.IsVulnID(r.ID) {
		return nil, errors.New("record does not match the OSV schema: id")
	}
	mod, err := parseTime(&modified)
	if err != nil {
		return nil, err
	}
	r.Modified = *mod
	if r.Published, err = parseTime(published); err != nil {
		return nil, err
	}
	if r.Withdrawn, err = parseTime(withdrawn); err != nil {
		return nil, err
	}

	// Aliases that don't look like advisory IDs are dropped, not stored.
	r.Aliases = slices.DeleteFunc(r.Aliases, func(a string) bool { return !text.IsVulnID(a) })
	if r.Aliases == nil {
		r.Aliases = []string{}
	}
	r.Summary = optional(text.Truncate(text.OneLine(summary), maxSummary))
	r.Details = optional(text.Truncate(strings.TrimSpace(text.StripUnsafe(details)), maxDetails))

	var level string
	for _, s := range severity {
		if s.Type == nil || s.Score == nil {
			return nil, errors.New("record does not match the OSV schema: severity")
		}
		if *s.Type != "CVSS_V3" || r.CVSSScore != nil {
			continue
		}
		if score, ok := cvss3BaseScore(*s.Score); ok {
			r.CVSSScore = new(float32(score))
			level = severityFromScore(score)
		}
	}
	if s, ok := advisorySeverity[strings.ToUpper(specific.Severity)]; ok {
		level = s
	}
	// MAL- records are known malicious packages: installing one is a compromise.
	if level == "" && strings.HasPrefix(r.ID, "MAL-") {
		level = "critical"
	}
	r.Severity = optional(level)

	seen := map[vulns.Package]bool{}
	for _, a := range affected {
		if a.Package == nil {
			continue
		}
		if a.Package.Ecosystem == nil || a.Package.Name == nil {
			return nil, errors.New("record does not match the OSV schema: affected")
		}
		// Ecosystems can carry a release suffix, like "Debian:12". Match on the base name.
		ecosystem, _, _ := strings.Cut(text.OneLine(*a.Package.Ecosystem), ":")
		p := vulns.Package{Ecosystem: ecosystem, Name: text.OneLine(*a.Package.Name)}
		if p.Ecosystem == "" || p.Name == "" || utf8.RuneCountInString(p.Name) > maxPackageName || seen[p] {
			continue
		}
		seen[p] = true
		r.Packages = append(r.Packages, p)
	}

	r.Raw, err = storedRecord(data, r.Aliases)
	return &r, err
}

// storedRecord is the raw record minus the long free text, which lives
// (sanitized) in its own column, and with only the valid aliases.
func storedRecord(data []byte, aliases []string) (json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	delete(doc, "details")
	doc["aliases"] = aliases
	return json.Marshal(stripNUL(doc))
}

// stripNUL removes NUL characters, which Postgres rejects anywhere in a jsonb
// document.
func stripNUL(v any) any {
	switch v := v.(type) {
	case string:
		return strings.ReplaceAll(v, "\x00", "")
	case []any:
		for i := range v {
			v[i] = stripNUL(v[i])
		}
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			out[strings.ReplaceAll(k, "\x00", "")] = stripNUL(item)
		}
		return out
	}
	return v
}

func parseTime(s *string) (*time.Time, error) {
	if s == nil {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339Nano, *s)
	if err != nil {
		return nil, errors.New("record does not match the OSV schema: timestamp")
	}
	// Coarser than Postgres's microseconds, so a stored time compares equal to
	// the record it came from.
	return new(t.UTC().Truncate(time.Millisecond)), nil
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
