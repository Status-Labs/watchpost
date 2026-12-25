// Package osv syncs advisories from OSV.dev.
package osv

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Status-Labs/watchpost/internal/db"
	"github.com/Status-Labs/watchpost/internal/text"
)

const (
	source          = "osv"
	initialLookback = 7 * 24 * time.Hour
	maxPerRun       = 500
	// Stop starting fetches well before the job's timeout, leaving time to write.
	fetchBudget   = 3 * time.Minute
	maxAttempts   = 5
	retriesPerRun = 50
)

type SyncResult struct {
	Cursor    string `json:"cursor"`
	Processed int    `json:"processed"`
	Upserted  int    `json:"upserted"`
	Failed    int    `json:"failed"`
	Retried   int    `json:"retried"`
	// Changes left for the next run.
	Remaining int `json:"remaining"`
}

// Sync runs one incremental sync from the saved checkpoint.
func Sync(ctx context.Context, pool *pgxpool.Pool, client *http.Client) (SyncResult, error) {
	now := time.Now()
	q := db.New(pool)
	cursor, err := q.GetSyncCursor(ctx, source)
	if errors.Is(err, pgx.ErrNoRows) {
		cursor = initialCursor(now)
	} else if err != nil {
		return SyncResult{}, err
	}

	result, err := run(ctx, pool, client, cursor, now)
	state := db.SaveSyncStateParams{Source: source, Cursor: result.Cursor, RunAt: now}
	if err != nil {
		state.Cursor, state.LastError = cursor, new(errorText(err, 1000))
	}
	// Record the failure even when the job was cancelled or timed out.
	save, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return result, errors.Join(err, q.SaveSyncState(save, state))
}

func initialCursor(now time.Time) string {
	return Change{Modified: now.Add(-initialLookback).UTC().Format("2006-01-02T15:04:05.000000000Z")}.key()
}

func run(ctx context.Context, pool *pgxpool.Pool, client *http.Client, cursor string, now time.Time) (SyncResult, error) {
	start := time.Now()
	result := SyncResult{Cursor: cursor}
	changes, err := readChanges(ctx, client, cursor)
	if err != nil {
		return result, err
	}
	batch := nextBatch(changes, maxPerRun)
	q := db.New(pool)
	rows, err := q.ListSyncRetries(ctx, db.ListSyncRetriesParams{Source: source, MaxAttempts: maxAttempts, Limit: retriesPerRun})
	if err != nil {
		return result, err
	}
	todo := batch
	for _, r := range rows {
		todo = append(todo, Change{r.Modified, r.Ecosystem, r.VulnID})
	}

	outcomes := FetchRecords(ctx, client, todo, fetchBudget-time.Since(start))
	// Cancelled requests say nothing about their records: don't count them as
	// failures or move past them.
	if err := ctx.Err(); err != nil {
		return result, err
	}
	processed := startedPrefix(outcomes[:len(batch)])
	var done []Outcome
	var records []*Record
	for i, o := range outcomes {
		if !o.Started || (i >= processed && i < len(batch)) {
			continue
		}
		done = append(done, o)
		if o.Record != nil {
			records = append(records, o.Record)
		}
	}

	upserted, rejected, err := UpsertRecords(ctx, pool, records)
	result.Upserted = upserted
	if err != nil {
		return result, err
	}
	for i, o := range done {
		if err := rejected[o.Change.ID]; err != nil {
			done[i].Err = err
		}
		if done[i].Err != nil {
			result.Failed++
		}
	}
	if err := recordFailures(ctx, q, done, now); err != nil {
		return result, err
	}
	if processed > 0 {
		result.Cursor = batch[processed-1].key()
	}
	result.Processed, result.Retried, result.Remaining = processed, len(rows), len(changes)-processed
	return result, nil
}

// startedPrefix counts the leading outcomes that were attempted. The cursor only
// moves over those; anything after a time-budget cutoff is picked up next run.
func startedPrefix(outcomes []Outcome) int {
	for i, o := range outcomes {
		if !o.Started {
			return i
		}
	}
	return len(outcomes)
}

// UpsertRecords writes records, skipping any older than what's stored so a late
// retry can't overwrite newer data. If the database rejects the batch, records
// are written one at a time and the rejected ones are returned by ID instead of
// failing the whole run.
func UpsertRecords(ctx context.Context, pool *pgxpool.Pool, records []*Record) (upserted int, rejected map[string]error, err error) {
	records = newestByID(records)
	if len(records) == 0 {
		return 0, nil, nil
	}
	ids := make([]string, len(records))
	for i, r := range records {
		ids[i] = r.ID
	}
	rows, err := db.New(pool).ListVulnModified(ctx, ids)
	if err != nil {
		return 0, nil, err
	}
	stored := make(map[string]time.Time, len(rows))
	for _, row := range rows {
		stored[row.ID] = row.Modified
	}
	var fresh []*Record
	for _, r := range records {
		if !r.Modified.Before(stored[r.ID]) {
			fresh = append(fresh, r)
		}
	}
	if len(fresh) == 0 {
		return 0, nil, nil
	}

	if writeRecords(ctx, pool, fresh) == nil {
		return len(fresh), nil, nil
	}
	rejected = map[string]error{}
	for _, r := range fresh {
		err := writeRecords(ctx, pool, []*Record{r})
		if ctx.Err() != nil {
			return upserted, rejected, ctx.Err()
		}
		if err != nil {
			rejected[r.ID] = fmt.Errorf("database rejected record: %w", err)
			continue
		}
		upserted++
	}
	return upserted, rejected, nil
}

// newestByID keeps the newest copy of each record.
func newestByID(records []*Record) []*Record {
	index := map[string]int{}
	var out []*Record
	for _, r := range records {
		if i, ok := index[r.ID]; !ok {
			index[r.ID] = len(out)
			out = append(out, r)
		} else if r.Modified.After(out[i].Modified) {
			out[i] = r
		}
	}
	return out
}

func writeRecords(ctx context.Context, pool *pgxpool.Pool, records []*Record) error {
	ids := make([]string, len(records))
	rows := make([]db.UpsertVulnParams, len(records))
	var packages db.InsertVulnPackagesParams
	for i, r := range records {
		ids[i] = r.ID
		rows[i] = db.UpsertVulnParams{
			ID: r.ID, Aliases: r.Aliases, Summary: r.Summary, Details: r.Details, Severity: r.Severity, CvssScore: r.CVSSScore,
			Published: r.Published, Modified: r.Modified, Withdrawn: r.Withdrawn, Record: r.Raw,
		}
		for _, p := range r.Packages {
			packages.VulnIds = append(packages.VulnIds, r.ID)
			packages.Ecosystems = append(packages.Ecosystems, p.Ecosystem)
			packages.Names = append(packages.Names, p.Name)
		}
	}
	return db.InTx(ctx, pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if err := execBatch(q.UpsertVuln(ctx, rows)); err != nil {
			return err
		}
		if err := q.DeleteVulnPackages(ctx, ids); err != nil {
			return err
		}
		return q.InsertVulnPackages(ctx, packages)
	})
}

func recordFailures(ctx context.Context, q *db.Queries, done []Outcome, now time.Time) error {
	var recovered []string
	var failures []db.RecordSyncFailureParams
	for _, o := range done {
		if o.Err == nil {
			recovered = append(recovered, o.Change.ID)
			continue
		}
		msg := errorText(o.Err, 500)
		slog.Warn("OSV record failed", "record", o.Change.Ecosystem+"/"+o.Change.ID, "error", msg)
		failures = append(failures, db.RecordSyncFailureParams{
			Source: source, Ecosystem: o.Change.Ecosystem, VulnID: o.Change.ID, Modified: o.Change.Modified,
			LastError: msg, UpdatedAt: now,
		})
	}
	// A record that now fetches cleanly no longer needs retrying.
	if len(recovered) > 0 {
		if err := q.ClearSyncFailures(ctx, db.ClearSyncFailuresParams{Source: source, VulnIds: recovered}); err != nil {
			return err
		}
	}
	if len(failures) == 0 {
		return nil
	}
	return execBatch(q.RecordSyncFailure(ctx, failures))
}

// execBatch runs a sqlc batch and returns its first error.
func execBatch(batch interface{ Exec(func(int, error)) }) (first error) {
	batch.Exec(func(_ int, err error) {
		if first == nil {
			first = err
		}
	})
	return first
}

func errorText(err error, max int) string { return text.Truncate(text.OneLine(err.Error()), max) }
