// Package kev syncs CISA's Known Exploited Vulnerabilities catalog.
package kev

import (
	"context"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
)

type SyncResult struct {
	Changed bool `json:"changed"`
	Entries int  `json:"entries"`
	Skipped int  `json:"skipped"`
}

// Sync downloads the catalog if it changed and replaces our copy.
func Sync(ctx context.Context, pool *pgxpool.Pool, client *http.Client) (SyncResult, error) {
	return SyncResult{}, errors.New("not implemented")
}
