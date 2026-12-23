-- name: ListAdvisories :many
SELECT id, aliases, severity, summary, withdrawn, record FROM vulns WHERE id = ANY(@ids::text[]);

-- name: ListExploitedCVEs :many
SELECT cve_id FROM kev WHERE cve_id = ANY(@cve_ids::text[]);
