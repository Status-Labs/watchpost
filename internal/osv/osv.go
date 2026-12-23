// Package osv syncs advisories from OSV.dev.
package osv

import (
	"context"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
)

type SyncResult struct {
	Changed  int `json:"changed"`
	Upserted int `json:"upserted"`
	Failed   int `json:"failed"`
	// Changes left for the next run.
	Remaining int `json:"remaining"`
}

// Sync runs one incremental sync from the saved checkpoint.
func Sync(ctx context.Context, pool *pgxpool.Pool, client *http.Client) (SyncResult, error) {
	return SyncResult{}, errors.New("not implemented")
}
