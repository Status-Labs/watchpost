package vulns

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Status-Labs/watchpost/internal/catalog"
)

type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type Product struct{ Vendor, Product string }

// Summary is one row of the list. Text comes from upstream and is untrusted.
type Summary struct {
	ID        string
	Aliases   []string
	Summary   *string
	Severity  *string
	Published *time.Time
	Packages  []Package
	// Listed in CISA's Known Exploited Vulnerabilities catalog.
	Exploited  bool
	Ransomware bool
	// Set for CISA KEV entries that have no package advisory.
	Product *Product
}

// args collects query parameters, so values never become part of the SQL text.
type args []any

func (a *args) add(v any) string {
	*a = append(*a, v)
	return fmt.Sprintf("$%d", len(*a))
}

func likePattern(s string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s) + "%"
}

func osvConditions(f Filter, a *args) string {
	c := []string{"v.withdrawn IS NULL"}
	// OSV's malicious-package reports (MAL-...) arrive by the hundred, mostly typosquats.
	switch f.Kind {
	case "advisories", "packages":
		c = append(c, "v.id NOT LIKE 'MAL-%'")
	case "malware":
		c = append(c, "v.id LIKE 'MAL-%'")
	case "exploited":
		c = append(c, "exploit.ransomware IS NOT NULL")
	}
	if len(f.Severities) > 0 {
		c = append(c, "v.severity = ANY("+a.add(f.Severities)+"::text[])")
	}
	if !f.PublishedSince.IsZero() {
		c = append(c, "v.published >= "+a.add(f.PublishedSince)+"::timestamptz")
	}
	if len(f.Ecosystems)+len(f.Packages) > 0 {
		match := "p.vuln_id = v.id"
		if len(f.Ecosystems) > 0 {
			match += " AND p.ecosystem = ANY(" + a.add(f.Ecosystems) + "::text[])"
		}
		if len(f.Packages) > 0 {
			match += " AND p.name = ANY(" + a.add(f.Packages) + "::text[])"
		}
		c = append(c, "EXISTS (SELECT 1 FROM vuln_packages p WHERE "+match+")")
	}
	if len(f.Categories) > 0 {
		var any []string
		for _, id := range f.Categories {
			category, _ := catalog.CategoryByID(id)
			any = append(any, "p.name ~* "+a.add(category.Pattern())+"::text")
			if len(category.Ecosystems) > 0 {
				any = append(any, "p.ecosystem = ANY("+a.add(category.Ecosystems)+"::text[])")
			}
		}
		c = append(c, "EXISTS (SELECT 1 FROM vuln_packages p WHERE p.vuln_id = v.id AND ("+strings.Join(any, " OR ")+"))")
	}
	if f.Query != "" {
		q, like := a.add(f.Query)+"::text", a.add(likePattern(f.Query))+"::text"
		c = append(c, `(lower(v.id) = lower(`+q+`) OR upper(`+q+`) = ANY(v.aliases) OR v.summary ILIKE `+like+`
			OR EXISTS (SELECT 1 FROM vuln_packages p WHERE p.vuln_id = v.id AND p.name ILIKE `+like+`))`)
	}
	return strings.Join(c, " AND ")
}

// KEV entries have no packages or severity score, so package and severity
// filters leave them out. Entries with a package advisory show as that advisory.
func kevConditions(f Filter, a *args) (string, bool) {
	if f.Kind == "packages" || f.Kind == "malware" || len(f.Severities)+len(f.Ecosystems)+len(f.Packages) > 0 {
		return "", false
	}
	c := []string{`NOT EXISTS (SELECT 1 FROM vulns v WHERE v.withdrawn IS NULL AND (v.aliases @> ARRAY[k.cve_id] OR v.id = k.cve_id))`}
	if !f.PublishedSince.IsZero() {
		c = append(c, "k.date_added >= "+a.add(f.PublishedSince)+"::timestamptz")
	}
	if len(f.Categories) > 0 {
		var any []string
		for _, id := range f.Categories {
			category, _ := catalog.CategoryByID(id)
			// Vendor and product only: vulnerability names say things like "SQL Injection".
			any = append(any, "(k.vendor || ' ' || k.product) ~* "+a.add(category.Pattern())+"::text")
		}
		c = append(c, "("+strings.Join(any, " OR ")+")")
	}
	if f.Query != "" {
		q, like := a.add(f.Query)+"::text", a.add(likePattern(f.Query))+"::text"
		c = append(c, "(k.cve_id = upper("+q+") OR k.vendor ILIKE "+like+" OR k.product ILIKE "+like+" OR k.name ILIKE "+like+")")
	}
	return strings.Join(c, " AND "), true
}

const newestFirst = "published DESC NULLS LAST"

func orderBy(sort string) string {
	switch sort {
	case "severity":
		// CISA publishes no score, but being exploited ranks an entry with high ones.
		return `CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3
			ELSE CASE WHEN exploited THEN 1 ELSE 4 END END, ` + newestFirst
	case "updated":
		return "updated DESC"
	default:
		return newestFirst
	}
}

func buildList(f Filter, sort string, limit, offset int) (string, []any) {
	var a args
	query := `SELECT id, aliases, summary, severity, published, packages, exploited, ransomware, vendor, kev_product FROM (
		SELECT v.id, v.aliases, v.summary, v.severity, v.published, v.modified AS updated,
			coalesce((SELECT json_agg(json_build_object('ecosystem', p.ecosystem, 'name', p.name) ORDER BY p.ecosystem, p.name)
				FROM vuln_packages p WHERE p.vuln_id = v.id), '[]'::json) AS packages,
			exploit.ransomware IS NOT NULL AS exploited, coalesce(exploit.ransomware, false) AS ransomware,
			NULL::text AS vendor, NULL::text AS kev_product
		FROM vulns v
		LEFT JOIN LATERAL (SELECT ek.ransomware FROM kev ek WHERE ek.cve_id = ANY(v.aliases || v.id) LIMIT 1) exploit ON true
		WHERE ` + osvConditions(f, &a)
	if where, ok := kevConditions(f, &a); ok {
		query += `
		UNION ALL
		SELECT k.cve_id, ARRAY[]::text[], k.name, NULL::text, k.date_added, k.date_added, '[]'::json, true, k.ransomware, k.vendor, k.product
		FROM kev k WHERE ` + where
	}
	query += ") AS listed ORDER BY " + orderBy(sort) + ", id LIMIT " + a.add(limit) + "::int OFFSET " + a.add(offset) + "::int"
	return query, a
}

func (s *Service) list(ctx context.Context, f Filter, sort string, page, limit int) ([]Summary, error) {
	query, a := buildList(f, sort, limit, (max(page, 1)-1)*limit)
	rows, err := s.pool.Query(ctx, query, a...)
	if err != nil {
		return nil, fmt.Errorf("list vulns: %w", err)
	}
	defer rows.Close()
	out := []Summary{}
	for rows.Next() {
		var v Summary
		var packages []byte
		var vendor, product *string
		if err := rows.Scan(&v.ID, &v.Aliases, &v.Summary, &v.Severity, &v.Published, &packages, &v.Exploited, &v.Ransomware, &vendor, &product); err != nil {
			return nil, fmt.Errorf("list vulns: %w", err)
		}
		if err := json.Unmarshal(packages, &v.Packages); err != nil {
			return nil, fmt.Errorf("list vulns: %w", err)
		}
		if vendor != nil && product != nil {
			v.Product = &Product{*vendor, *product}
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
