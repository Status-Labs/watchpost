-- Takes the lease unless someone holds it or the job already ran in this interval.
-- name: AcquireLease :execrows
INSERT INTO job_leases AS l (name, started_at, locked_until)
VALUES (@name, now(), now() + make_interval(secs => @lease_seconds::float8))
ON CONFLICT (name) DO UPDATE SET started_at = excluded.started_at, locked_until = excluded.locked_until
WHERE l.locked_until < now() AND l.started_at <= now() - make_interval(secs => @min_gap_seconds::float8);

-- name: ReleaseLease :exec
UPDATE job_leases SET locked_until = now() WHERE name = $1;
