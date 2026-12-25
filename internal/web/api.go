package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/Status-Labs/watchpost/internal/config"
	"github.com/Status-Labs/watchpost/internal/db"
	"github.com/Status-Labs/watchpost/internal/httpx"
	"github.com/Status-Labs/watchpost/internal/stacks"
	"github.com/Status-Labs/watchpost/internal/vulns"
)

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

type kevFields struct {
	CVE             string  `json:"cve"`
	DateAdded       string  `json:"date_added"`
	DueDate         *string `json:"due_date"`
	KnownRansomware bool    `json:"known_ransomware_use"`
	RequiredAction  string  `json:"required_action"`
}

func toKevFields(e db.Kev) kevFields {
	f := kevFields{CVE: e.CveID, DateAdded: day(e.DateAdded), KnownRansomware: e.Ransomware, RequiredAction: e.RequiredAction}
	if e.DueDate != nil {
		due := day(*e.DueDate)
		f.DueDate = &due
	}
	return f
}

type affectedJSON struct {
	Ecosystem    string   `json:"ecosystem"`
	Name         string   `json:"name"`
	Ranges       []string `json:"ranges"`
	VersionCount int      `json:"versionCount"`
}

type vulnJSON struct {
	ID             string         `json:"id"`
	Aliases        []string       `json:"aliases"`
	Summary        *string        `json:"summary"`
	Details        *string        `json:"details"`
	Severity       *string        `json:"severity"`
	CVSSScore      *float32       `json:"cvss_score"`
	Published      *string        `json:"published"`
	Modified       string         `json:"modified"`
	Withdrawn      *string        `json:"withdrawn"`
	KnownExploited []kevFields    `json:"known_exploited"`
	Affected       []affectedJSON `json:"affected"`
	URL            string         `json:"url"`
	OSVURL         string         `json:"osv_url"`
	Attribution    string         `json:"attribution"`
}

func isoPointer(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := isoTime(*t)
	return &s
}

func toVulnJSON(cfg *config.Config, v *vulns.Detail) vulnJSON {
	out := vulnJSON{
		ID: v.ID, Aliases: notNil(v.Aliases), Summary: v.Summary, Details: v.Details, Severity: v.Severity, CVSSScore: v.CvssScore,
		Published: isoPointer(v.Published), Modified: isoTime(v.Modified), Withdrawn: isoPointer(v.Withdrawn),
		KnownExploited: []kevFields{}, Affected: []affectedJSON{},
		URL: cfg.URL(config.VulnPath(v.ID)), OSVURL: osvURL(v.ID), Attribution: config.OSVAttribution,
	}
	for _, e := range v.Exploits {
		out.KnownExploited = append(out.KnownExploited, toKevFields(e))
	}
	for _, a := range vulns.AffectedPackages(v.Record) {
		out.Affected = append(out.Affected, affectedJSON{a.Ecosystem, a.Name, notNil(a.Ranges), a.VersionCount})
	}
	return out
}

type kevJSON struct {
	ID             string      `json:"id"`
	Source         string      `json:"source"`
	Vendor         string      `json:"vendor"`
	Product        string      `json:"product"`
	Name           string      `json:"name"`
	Description    string      `json:"description"`
	KnownExploited []kevFields `json:"known_exploited"`
	URL            string      `json:"url"`
	CatalogURL     string      `json:"catalog_url"`
}

// notNil makes an empty list encode as [] rather than null.
func notNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// vulnAPI is public, read-only JSON for one vulnerability. CVE IDs resolve
// through aliases.
func (h *Handler) vulnAPI(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	found, err := h.vulns.Lookup(r.Context(), id)
	if err != nil {
		httpx.ServerError(w, "look up vulnerability", err)
		return
	}
	if !found.Found() {
		httpx.JSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	w.Header().Set("Cache-Control", httpx.PublicCache)
	switch {
	case found.Vuln != nil:
		httpx.JSON(w, http.StatusOK, toVulnJSON(h.cfg, found.Vuln))
	case found.Exploit != nil:
		e := found.Exploit
		httpx.JSON(w, http.StatusOK, kevJSON{
			ID: e.CveID, Source: "CISA Known Exploited Vulnerabilities catalog", Vendor: e.Vendor, Product: e.Product, Name: e.Name,
			Description: e.Description, KnownExploited: []kevFields{toKevFields(*e)},
			URL: h.cfg.URL(config.VulnPath(e.CveID)), CatalogURL: config.KEVCatalogURL,
		})
	default:
		type match struct {
			ID  string `json:"id"`
			URL string `json:"url"`
		}
		matches := []match{}
		for _, m := range found.AliasMatches {
			matches = append(matches, match{m, h.cfg.URL("/api" + config.VulnPath(m))})
		}
		httpx.JSON(w, http.StatusOK, struct {
			Alias   string  `json:"alias"`
			Matches []match `json:"matches"`
		}{id, matches})
	}
}

func (h *Handler) vulnMarkdown(w http.ResponseWriter, r *http.Request, id string) {
	found, err := h.vulns.Lookup(r.Context(), id)
	if err != nil {
		httpx.ServerError(w, "look up vulnerability", err)
		return
	}
	var body string
	switch {
	case found.Vuln != nil:
		body = vulnMarkdown(h.cfg, found.Vuln)
	case found.Exploit != nil:
		body = kevMarkdown(h.cfg, found.Exploit)
	default:
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Cache-Control", httpx.PublicCache)
	_, _ = io.WriteString(w, body)
}

const (
	maxCheckBody = 1_000_000
	checkTimeout = time.Minute
)

var errBadPackages = errors.New("bad package list")

// readPackages checks shape and size. Whether each entry looks like a package is
// up to stacks.Validate.
func readPackages(body io.Reader) ([]stacks.Item, error) {
	raw, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	var in struct{ Packages []stacks.Item }
	if json.Unmarshal(raw, &in) != nil || len(in.Packages) == 0 || len(in.Packages) > stacks.MaxItems {
		return nil, errBadPackages
	}
	for _, p := range in.Packages {
		if utf8.RuneCountInString(p.Ecosystem) > 40 || utf8.RuneCountInString(p.Name) > 500 || utf8.RuneCountInString(p.Version) > 200 {
			return nil, errBadPackages
		}
	}
	return in.Packages, nil
}

// check is stateless: send package names and versions, get back the known
// vulnerabilities that affect them. Nothing is stored or logged, and no key is
// needed. ?format=text returns a plain summary for cron jobs and terminals.
func (h *Handler) check(w http.ResponseWriter, r *http.Request) {
	httpx.Private(w)
	asText := r.URL.Query().Get("format") == "text"
	fail := func(status int, message string, rejected []stacks.Rejected) {
		if asText {
			http.Error(w, message, status)
			return
		}
		httpx.JSON(w, status, struct {
			Error    string            `json:"error"`
			Rejected []stacks.Rejected `json:"rejected"`
		}{message, notNil(rejected)})
	}

	packages, err := readPackages(http.MaxBytesReader(w, r.Body, maxCheckBody))
	if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
		fail(http.StatusRequestEntityTooLarge, "Request body too large.", nil)
		return
	}
	if err != nil {
		fail(http.StatusBadRequest, fmt.Sprintf(`Send JSON like {"packages": [{"ecosystem": "npm", "name": "lodash", "version": "4.17.21"}]}, up to %d packages.`, stacks.MaxItems), nil)
		return
	}
	items, rejected := stacks.Validate(packages)
	if len(items) == 0 {
		fail(http.StatusBadRequest, "No valid packages to check.", rejected)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), checkTimeout)
	defer cancel()
	results, err := h.checker.Check(ctx, items)
	if err != nil {
		// The error could quote the request, so only its occurrence is logged.
		slog.Error("package check failed")
		fail(http.StatusBadGateway, "The vulnerability lookup is unavailable. Try again in a few minutes.", nil)
		return
	}
	if asText {
		plain(w, stacks.FormatText(len(items), results, rejected))
		return
	}
	vulnerable := map[stacks.Item]bool{}
	for _, res := range results {
		vulnerable[stacks.Item{Ecosystem: res.Ecosystem, Name: res.Package, Version: res.Version}] = true
	}
	httpx.JSON(w, http.StatusOK, struct {
		Checked            int               `json:"checked"`
		VulnerablePackages int               `json:"vulnerable_packages"`
		Results            []stacks.Result   `json:"results"`
		Rejected           []stacks.Rejected `json:"rejected"`
	}{len(items), len(vulnerable), notNil(results), notNil(rejected)})
}
