-- name: GetVuln :one
SELECT id, aliases, summary, details, severity, cvss_score, published, modified, withdrawn, record
FROM vulns WHERE id = $1;

-- name: ListVulnPackages :many
SELECT ecosystem, name FROM vuln_packages WHERE vuln_id = $1 ORDER BY ecosystem, name;

-- name: ListKevByCVEs :many
SELECT * FROM kev WHERE cve_id = ANY(@cve_ids::text[]) ORDER BY cve_id;

-- name: FindVulnIDsByAlias :many
SELECT id FROM vulns WHERE aliases @> ARRAY[@alias::text] ORDER BY id LIMIT 20;

-- name: CountRecentVulns :many
SELECT severity, (id LIKE 'MAL-%')::boolean AS malware, count(*) AS n
FROM vulns
WHERE withdrawn IS NULL AND published >= @since::timestamptz
GROUP BY severity, malware;

-- name: CountRecentKev :one
SELECT count(*) FROM kev WHERE date_added >= $1;

-- Sitemap pages: every advisory, plus KEV entries without one.
-- name: CountPages :one
SELECT ((SELECT count(*) FROM vulns WHERE withdrawn IS NULL)
    + (SELECT count(*) FROM kev k WHERE NOT EXISTS (
        SELECT 1 FROM vulns v WHERE v.withdrawn IS NULL AND (v.aliases @> ARRAY[k.cve_id] OR v.id = k.cve_id)
    )))::bigint AS total;

-- name: ListPages :many
SELECT pages.id, pages.modified FROM (
    SELECT v.id, v.modified FROM vulns v WHERE v.withdrawn IS NULL
    UNION ALL
    SELECT k.cve_id, k.date_added FROM kev k WHERE NOT EXISTS (
        SELECT 1 FROM vulns v WHERE v.withdrawn IS NULL AND (v.aliases @> ARRAY[k.cve_id] OR v.id = k.cve_id)
    )
) AS pages
ORDER BY pages.id LIMIT $1 OFFSET $2;
