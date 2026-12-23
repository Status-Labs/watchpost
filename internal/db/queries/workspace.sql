-- name: LockWorkspace :execrows
SELECT id FROM workspaces WHERE id = $1 FOR UPDATE;

-- name: CountItemsInOtherStacks :one
SELECT count(*) FROM stack_items i JOIN stacks s ON s.id = i.stack_id
WHERE s.workspace_id = @workspace_id AND s.name <> @name;

-- name: CountWorkspaceStacks :one
SELECT count(*) FROM stacks WHERE workspace_id = $1;

-- name: TouchStack :one
UPDATE stacks SET updated_at = now() WHERE workspace_id = $1 AND name = $2 RETURNING id;

-- name: CreateStack :one
INSERT INTO stacks (workspace_id, name) VALUES ($1, $2) RETURNING id;

-- name: LockStack :execrows
SELECT id FROM stacks WHERE id = $1 FOR UPDATE;

-- name: DeleteStackItems :exec
DELETE FROM stack_items WHERE stack_id = $1;

-- name: AddStackItems :exec
INSERT INTO stack_items (stack_id, ecosystem, name, version)
SELECT @stack_id::uuid, unnest(@ecosystems::text[]), unnest(@names::text[]), unnest(@versions::text[]);

-- name: DeleteOldMatches :exec
DELETE FROM matches m WHERE m.stack_id = @stack_id::uuid AND NOT EXISTS (
    SELECT 1 FROM (
        SELECT unnest(@ecosystems::text[]) AS ecosystem, unnest(@names::text[]) AS name,
            unnest(@versions::text[]) AS version, unnest(@vuln_ids::text[]) AS vuln_id
    ) AS f
    WHERE f.ecosystem = m.ecosystem AND f.name = m.name AND f.version = m.version AND f.vuln_id = m.vuln_id
);

-- Known matches keep their first_seen_at.
-- name: AddMatches :exec
INSERT INTO matches (stack_id, ecosystem, name, version, vuln_id)
SELECT @stack_id::uuid, unnest(@ecosystems::text[]), unnest(@names::text[]), unnest(@versions::text[]), unnest(@vuln_ids::text[])
ON CONFLICT DO NOTHING;

-- name: ListAlerts :many
SELECT m.vuln_id, v.severity, v.aliases, s.name AS stack, m.ecosystem, m.name, m.version, m.first_seen_at, v.record,
    EXISTS (SELECT 1 FROM kev k WHERE k.cve_id = ANY(v.aliases || m.vuln_id)) AS exploited
FROM matches m
JOIN stacks s ON s.id = m.stack_id
LEFT JOIN vulns v ON v.id = m.vuln_id
WHERE s.workspace_id = @workspace_id
    AND (sqlc.narg('stack')::text IS NULL OR s.name = sqlc.narg('stack'))
    AND (sqlc.narg('since')::timestamptz IS NULL OR m.first_seen_at >= sqlc.narg('since'))
    AND v.withdrawn IS NULL
ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
    m.first_seen_at DESC, m.vuln_id
LIMIT @max_rows;

-- name: ListWorkspaceStacks :many
SELECT s.name, s.updated_at,
    (SELECT count(*) FROM stack_items i WHERE i.stack_id = s.id) AS items,
    (SELECT count(*) FROM matches m WHERE m.stack_id = s.id) AS alerts
FROM stacks s WHERE s.workspace_id = $1 ORDER BY s.name;

-- name: DeleteStack :execrows
DELETE FROM stacks WHERE workspace_id = $1 AND name = $2;
