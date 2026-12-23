-- name: GetSyncCursor :one
SELECT cursor FROM sync_state WHERE source = $1;

-- Records a run. Only a run without an error updates last_success_at, which is
-- what a staleness alert should watch.
-- name: SaveSyncState :exec
INSERT INTO sync_state AS s (source, cursor, last_run_at, last_success_at, last_error)
VALUES (@source, @cursor, @run_at::timestamptz, CASE WHEN sqlc.narg(last_error)::text IS NULL THEN @run_at::timestamptz END, sqlc.narg(last_error))
ON CONFLICT (source) DO UPDATE SET
    cursor = excluded.cursor,
    last_run_at = excluded.last_run_at,
    last_success_at = coalesce(excluded.last_success_at, s.last_success_at),
    last_error = excluded.last_error;

-- name: ListSyncRetries :many
SELECT modified, ecosystem, vuln_id FROM sync_failures
WHERE source = @source AND attempts < @max_attempts::int
ORDER BY updated_at LIMIT $1;

-- name: ClearSyncFailures :exec
DELETE FROM sync_failures WHERE source = @source AND vuln_id = ANY(@vuln_ids::text[]);

-- name: RecordSyncFailure :batchexec
INSERT INTO sync_failures AS f (source, ecosystem, vuln_id, modified, last_error, updated_at)
VALUES (@source, @ecosystem, @vuln_id, @modified, @last_error, @updated_at)
ON CONFLICT (source, ecosystem, vuln_id) DO UPDATE SET
    attempts = f.attempts + 1,
    modified = excluded.modified,
    last_error = excluded.last_error,
    updated_at = excluded.updated_at;

-- name: ListVulnModified :many
SELECT id, modified FROM vulns WHERE id = ANY(@ids::text[]);

-- name: UpsertVuln :batchexec
INSERT INTO vulns (id, aliases, summary, details, severity, cvss_score, published, modified, withdrawn, record)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
ON CONFLICT (id) DO UPDATE SET
    aliases = excluded.aliases,
    summary = excluded.summary,
    details = excluded.details,
    severity = excluded.severity,
    cvss_score = excluded.cvss_score,
    published = excluded.published,
    modified = excluded.modified,
    withdrawn = excluded.withdrawn,
    record = excluded.record,
    synced_at = now();

-- name: DeleteVulnPackages :exec
DELETE FROM vuln_packages WHERE vuln_id = ANY(@vuln_ids::text[]);

-- name: InsertVulnPackages :exec
INSERT INTO vuln_packages (vuln_id, ecosystem, name)
SELECT unnest(@vuln_ids::text[]), unnest(@ecosystems::text[]), unnest(@names::text[])
ON CONFLICT DO NOTHING;

-- name: DeleteKev :exec
DELETE FROM kev;

-- name: InsertKev :copyfrom
INSERT INTO kev (cve_id, vendor, product, name, description, required_action, date_added, due_date, ransomware)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);
