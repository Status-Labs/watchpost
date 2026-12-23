package vulns

import (
	"encoding/json"
	"strings"

	"github.com/Status-Labs/watchpost/internal/text"
)

const (
	maxRanges         = 20
	maxEvents         = 20
	maxAffected       = 50
	unrecognized      = "(unrecognized version)"
	MaxFixedVersions  = 10
	gitRange          = "GIT"
	everythingVersion = "all versions"
)

type event struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
	Limit        string `json:"limit"`
}

type affectedEntry struct {
	Package *Package `json:"package"`
	Ranges  []struct {
		Type   string  `json:"type"`
		Events []event `json:"events"`
	} `json:"ranges"`
	Versions []string `json:"versions"`
}

func affectedEntries(record json.RawMessage) []affectedEntry {
	var r struct {
		Affected []affectedEntry `json:"affected"`
	}
	if json.Unmarshal(record, &r) != nil {
		return nil
	}
	return r.Affected
}

// Affected is a package and its affected version ranges, as display text.
type Affected struct {
	Ecosystem    string
	Name         string
	Ranges       []string
	VersionCount int
}

// AffectedPackages reads affected ranges from a stored OSV record. Names and
// versions that don't look like names and versions are dropped or replaced:
// these fields reach pages, feeds and assistants as plain values.
func AffectedPackages(record json.RawMessage) []Affected {
	entries := affectedEntries(record)
	var out []Affected
	for _, e := range entries[:min(len(entries), maxAffected)] {
		if e.Package == nil || !text.PackageNameShape.MatchString(e.Package.Name) || !ecosystemShape(e.Package.Ecosystem) {
			continue
		}
		a := Affected{Ecosystem: e.Package.Ecosystem, Name: e.Package.Name, VersionCount: len(e.Versions)}
		for _, r := range e.Ranges {
			if r.Type != gitRange && len(a.Ranges) < maxRanges {
				a.Ranges = append(a.Ranges, describeEvents(r.Events))
			}
		}
		out = append(out, a)
	}
	return out
}

// Like a package name, but "GitHub Actions" has a space.
func ecosystemShape(s string) bool {
	return text.PackageNameShape.MatchString(strings.ReplaceAll(s, " ", ""))
}

// describeEvents turns range events into text like ">= 1.0.0, < 1.4.2".
func describeEvents(events []event) string {
	v := func(s string) string {
		if text.VersionShape.MatchString(s) {
			return s
		}
		return unrecognized
	}
	var parts []string
	for _, e := range events[:min(len(events), maxEvents)] {
		// "0" means from the first release, so it only needs saying when nothing else bounds the range.
		if e.Introduced != "" && e.Introduced != "0" {
			parts = append(parts, ">= "+v(e.Introduced))
		}
		if e.Fixed != "" {
			parts = append(parts, "< "+v(e.Fixed)+" (fixed in "+v(e.Fixed)+")")
		}
		if e.LastAffected != "" {
			parts = append(parts, "<= "+v(e.LastAffected))
		}
		if e.Limit != "" {
			parts = append(parts, "< "+v(e.Limit))
		}
	}
	if len(parts) == 0 {
		return everythingVersion
	}
	return strings.Join(parts, ", ")
}

// FixedVersions lists the versions that fix an advisory for one package.
func FixedVersions(record json.RawMessage, ecosystem, name string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, e := range affectedEntries(record) {
		if e.Package == nil || e.Package.Name != name {
			continue
		}
		if base, _, _ := strings.Cut(e.Package.Ecosystem, ":"); base != ecosystem {
			continue
		}
		for _, r := range e.Ranges {
			if r.Type == gitRange {
				continue
			}
			for _, ev := range r.Events {
				if !seen[ev.Fixed] && text.VersionShape.MatchString(ev.Fixed) && len(out) < MaxFixedVersions {
					seen[ev.Fixed] = true
					out = append(out, ev.Fixed)
				}
			}
		}
	}
	return out
}
