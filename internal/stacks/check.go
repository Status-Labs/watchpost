package stacks

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Status-Labs/watchpost/internal/config"
	"github.com/Status-Labs/watchpost/internal/db"
	"github.com/Status-Labs/watchpost/internal/osv"
	"github.com/Status-Labs/watchpost/internal/text"
	"github.com/Status-Labs/watchpost/internal/vulns"
)

const (
	maxRecordFetches = 300
	checkFetchBudget = 30 * time.Second
	storeFetchBudget = time.Minute
	maxSummary       = 200
)

type advisory struct {
	// Whether we have our own page for it; older advisories link to osv.dev.
	local     bool
	aliases   []string
	severity  *string
	summary   *string
	withdrawn bool
	record    json.RawMessage
}

type match struct {
	item Item
	id   string
	advisory
}

// Check returns the known vulnerabilities in items, known exploited first, then
// worst first.
//
// OSV says which advisories affect each package version. Details come from our
// public copy of OSV, or are fetched into memory when missing.
func (c *Checker) Check(ctx context.Context, items []Item) ([]Result, error) {
	found, err := c.QueryOSV(ctx, items)
	if err != nil {
		return nil, err
	}
	advisories, err := c.loadAdvisories(ctx, found)
	if err != nil {
		return nil, err
	}
	var rows []match
	for _, f := range found {
		if a := advisories[f.VulnID]; !a.withdrawn {
			rows = append(rows, match{f.Item, f.VulnID, a})
		}
	}
	rows = Dedupe(rows,
		func(m match) string { return m.item.Ecosystem + "\x00" + m.item.Name + "\x00" + m.item.Version },
		func(m match) (string, []string) { return m.id, m.aliases },
		func(m match) *string { return m.severity })

	exploited, err := c.exploitedCVEs(ctx, rows)
	if err != nil {
		return nil, err
	}
	results := make([]Result, len(rows))
	for i, m := range rows {
		r := Result{
			ID: m.id, Aliases: []string{}, Severity: m.severity,
			Ecosystem: m.item.Ecosystem, Package: m.item.Name, Version: m.item.Version,
			FixedVersions:  vulns.FixedVersions(m.record, m.item.Ecosystem, m.item.Name),
			KnownExploited: exploited[m.id],
			URL:            "https://osv.dev/vulnerability/" + url.PathEscape(m.id),
		}
		for _, a := range m.aliases {
			if isCVE(a) {
				r.Aliases = append(r.Aliases, a)
				r.KnownExploited = r.KnownExploited || exploited[a]
			}
		}
		if m.summary != nil && *m.summary != "" {
			r.Summary = new(text.Truncate(text.OneLine(*m.summary), maxSummary))
		}
		if m.local {
			r.URL = c.cfg.URL(config.VulnPath(m.id))
		}
		results[i] = r
	}
	slices.SortStableFunc(results, compareResults)
	return results, nil
}

// Fetch gets an advisory that's older than our copy, by ID. Nothing is stored.
// It returns nil without an error when OSV doesn't have it.
func (c *Checker) Fetch(ctx context.Context, id string) (*osv.Record, error) {
	return osv.FetchByID(ctx, c.client, id)
}

func compareResults(a, b Result) int {
	if a.KnownExploited != b.KnownExploited {
		if a.KnownExploited {
			return -1
		}
		return 1
	}
	return cmp.Or(
		cmp.Compare(severityRank(a.Severity), severityRank(b.Severity)),
		cmp.Compare(strings.ToLower(a.Package), strings.ToLower(b.Package)),
		cmp.Compare(a.Package, b.Package),
		cmp.Compare(a.ID, b.ID),
	)
}

func severityRank(s *string) int {
	ranks := []string{"critical", "high", "medium", "low"}
	if s != nil {
		if i := slices.Index(ranks, *s); i >= 0 {
			return i
		}
	}
	return len(ranks)
}

func isCVE(id string) bool { return strings.HasPrefix(id, "CVE-") }

func (c *Checker) exploitedCVEs(ctx context.Context, rows []match) (map[string]bool, error) {
	var cves []string
	for _, m := range rows {
		for _, id := range append([]string{m.id}, m.aliases...) {
			if isCVE(id) {
				cves = append(cves, id)
			}
		}
	}
	exploited := map[string]bool{}
	if len(cves) == 0 {
		return exploited, nil
	}
	slices.Sort(cves)
	listed, err := db.New(c.pool).ListExploitedCVEs(ctx, slices.Compact(cves))
	for _, id := range listed {
		exploited[id] = true
	}
	return exploited, err
}

func (c *Checker) loadAdvisories(ctx context.Context, found []PackageVuln) (map[string]advisory, error) {
	advisories := map[string]advisory{}
	if len(found) == 0 {
		return advisories, nil
	}
	rows, err := db.New(c.pool).ListAdvisories(ctx, vulnIDs(found))
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		advisories[r.ID] = advisory{true, r.Aliases, r.Severity, r.Summary, r.Withdrawn != nil, r.Record}
	}
	// Older advisories aren't in our copy; fetch them, but don't store them, so
	// the database never reflects what anyone checked.
	records, err := c.fetchMissing(ctx, found, func(id string) bool { _, ok := advisories[id]; return ok }, checkFetchBudget)
	for _, r := range records {
		advisories[r.ID] = advisory{false, r.Aliases, r.Severity, r.Summary, r.Withdrawn != nil, r.Raw}
	}
	return advisories, err
}

// StoreMissing fetches and stores advisories we don't have yet, within a limit
// and time budget. Only for reported stacks; one-off checks never write. The
// rest show as IDs until a later report or sync fills them in.
func (c *Checker) StoreMissing(ctx context.Context, found []PackageVuln) error {
	if len(found) == 0 {
		return nil
	}
	rows, err := db.New(c.pool).ListVulnModified(ctx, vulnIDs(found))
	if err != nil {
		return err
	}
	have := make(map[string]bool, len(rows))
	for _, r := range rows {
		have[r.ID] = true
	}
	records, err := c.fetchMissing(ctx, found, func(id string) bool { return have[id] }, storeFetchBudget)
	if err != nil {
		return err
	}
	_, _, err = osv.UpsertRecords(ctx, c.pool, records)
	return err
}

// fetchMissing fetches the first maxRecordFetches advisories we don't have.
// Ones that fail are left out.
func (c *Checker) fetchMissing(ctx context.Context, found []PackageVuln, have func(id string) bool, budget time.Duration) ([]*osv.Record, error) {
	seen := map[string]bool{}
	var missing []osv.Change
	for _, f := range found {
		if len(missing) == maxRecordFetches {
			break
		}
		if !seen[f.VulnID] && !have(f.VulnID) {
			seen[f.VulnID] = true
			missing = append(missing, osv.Change{Modified: f.Modified, Ecosystem: f.Item.Ecosystem, ID: f.VulnID})
		}
	}
	var records []*osv.Record
	for _, o := range osv.FetchRecords(ctx, c.client, missing, budget) {
		if o.Record != nil {
			records = append(records, o.Record)
		}
	}
	return records, ctx.Err()
}

func vulnIDs(found []PackageVuln) []string {
	ids := make([]string, len(found))
	for i, f := range found {
		ids[i] = f.VulnID
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// Dedupe shows a vulnerability once per package when OSV has it under several
// IDs (GHSA-…, GO-…, PYSEC-…), each listing the others as aliases. It prefers
// the record with a severity, then the GHSA one. Order is kept. group identifies
// the package (and stack) a row belongs to.
func Dedupe[T any](rows []T, group func(T) string, ids func(T) (id string, aliases []string), severity func(T) *string) []T {
	preference := make([]int, len(rows))
	order := make([]int, len(rows))
	for i, row := range rows {
		order[i] = i
		if s := severity(row); s == nil || *s == "" {
			preference[i] += 2
		}
		if id, _ := ids(row); !strings.HasPrefix(id, "GHSA-") {
			preference[i]++
		}
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(preference[a], preference[b]) })

	type name struct{ group, id string }
	seen := map[name]bool{}
	keep := make([]bool, len(rows))
	for _, i := range order {
		g := group(rows[i])
		id, aliases := ids(rows[i])
		names := append([]string{id}, aliases...)
		if slices.ContainsFunc(names, func(n string) bool { return seen[name{g, n}] }) {
			continue
		}
		for _, n := range names {
			seen[name{g, n}] = true
		}
		keep[i] = true
	}
	kept := make([]T, 0, len(rows))
	for i, row := range rows {
		if keep[i] {
			kept = append(kept, row)
		}
	}
	return kept
}

// FormatText is the plain-text summary for cron jobs and terminals.
func FormatText(checked int, results []Result, rejected []Rejected) string {
	var b strings.Builder
	packages, vulnerabilities := "packages", "vulnerabilities"
	if checked == 1 {
		packages = "package"
	}
	if len(results) == 1 {
		vulnerabilities = "vulnerability"
	}
	if len(results) == 0 {
		fmt.Fprintf(&b, "No known vulnerabilities in %d %s checked.\n", checked, packages)
	} else {
		fmt.Fprintf(&b, "%d known %s in %d %s checked.\n", len(results), vulnerabilities, checked, packages)
	}
	for _, r := range results {
		severity, fix, exploited := "unknown", "no fix listed", ""
		if r.Severity != nil {
			severity = *r.Severity
		}
		if len(r.FixedVersions) > 0 {
			fix = "fixed in " + strings.Join(r.FixedVersions, ", ")
		}
		if r.KnownExploited {
			exploited = "  EXPLOITED (CISA KEV)"
		}
		fmt.Fprintf(&b, "%-8s %s/%s@%s  %s  %s  %s%s\n",
			strings.ToUpper(severity), r.Ecosystem, r.Package, r.Version, r.ID, fix, r.URL, exploited)
	}
	if len(rejected) > 0 {
		fmt.Fprintf(&b, "Skipped %d entries that didn't look like package names and versions.\n", len(rejected))
	}
	return b.String()
}
