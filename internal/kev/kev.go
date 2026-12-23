// Package kev syncs CISA's Known Exploited Vulnerabilities catalog.
package kev

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Status-Labs/watchpost/internal/db"
	"github.com/Status-Labs/watchpost/internal/httpx"
	"github.com/Status-Labs/watchpost/internal/text"
)

const (
	feedURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	source   = "kev"
	timeout  = time.Minute
	maxBytes = 20_000_000
	maxShort = 300
	maxLong  = 2_000
	// The catalog only grows (1,500+ entries). A much smaller or mostly invalid
	// file means something is wrong upstream, so keep what we have.
	minEntries      = 500
	minValidPercent = 90
)

type SyncResult struct {
	Changed bool `json:"changed"`
	Entries int  `json:"entries"`
	Skipped int  `json:"skipped"`
}

// Sync downloads the catalog if it changed and replaces our copy.
//
// CISA's server ignores ETags but honors If-Modified-Since, so the cursor holds
// the Last-Modified header of the file we stored.
func Sync(ctx context.Context, pool *pgxpool.Pool, client *http.Client) (SyncResult, error) {
	now := time.Now()
	q := db.New(pool)
	cursor, err := q.GetSyncCursor(ctx, source)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return SyncResult{}, err
	}

	result, lastModified, err := run(ctx, pool, client, cursor)
	state := db.SaveSyncStateParams{Source: source, Cursor: lastModified, RunAt: now}
	if err != nil {
		state.Cursor, state.LastError = cursor, new(text.Truncate(text.OneLine(err.Error()), 1000))
	}
	// Record the failure even when the job was cancelled or timed out.
	save, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return result, errors.Join(err, q.SaveSyncState(save, state))
}

func run(ctx context.Context, pool *pgxpool.Pool, client *http.Client, since string) (result SyncResult, lastModified string, err error) {
	body, lastModified, err := download(ctx, client, since)
	if err != nil || body == nil {
		return result, lastModified, err
	}
	rows, skipped, err := parseCatalog(body)
	if err != nil {
		return result, "", err
	}
	err = db.InTx(ctx, pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if err := q.DeleteKev(ctx); err != nil {
			return err
		}
		_, err := q.InsertKev(ctx, rows)
		return err
	})
	if err != nil {
		return result, "", err
	}
	return SyncResult{Changed: true, Entries: len(rows), Skipped: skipped}, lastModified, nil
}

// download returns a nil body when the catalog hasn't changed since the given
// Last-Modified value.
func download(ctx context.Context, client *http.Client, since string) (body []byte, lastModified string, err error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Cache-Control", "no-cache")
	if since != "" {
		req.Header.Set("If-Modified-Since", since)
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusNotModified:
		return nil, since, nil
	default:
		return nil, "", fmt.Errorf("CISA KEV: HTTP %d", res.StatusCode)
	}
	if body, err = httpx.ReadBody(res, maxBytes); err != nil {
		return nil, "", fmt.Errorf("CISA KEV: %w", err)
	}
	return body, res.Header.Get("Last-Modified"), nil
}

var cveID = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

type entry struct {
	CVEID             *string `json:"cveID"`
	VendorProject     *string `json:"vendorProject"`
	Product           *string `json:"product"`
	VulnerabilityName *string `json:"vulnerabilityName"`
	DateAdded         *string `json:"dateAdded"`
	ShortDescription  *string `json:"shortDescription"`
	RequiredAction    *string `json:"requiredAction"`
	Ransomware        string  `json:"knownRansomwareCampaignUse"`
	// Optional, and ignored when malformed.
	DueDate any `json:"dueDate"`
}

// parseCatalog skips malformed entries, but fails if too few are left.
func parseCatalog(data []byte) (rows []db.InsertKevParams, skipped int, err error) {
	var catalog struct {
		Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &catalog); err != nil {
		return nil, 0, fmt.Errorf("CISA KEV: %w", err)
	}
	index := map[string]int{}
	for _, raw := range catalog.Vulnerabilities {
		row, ok := parseEntry(raw)
		if !ok {
			skipped++
			continue
		}
		if i, seen := index[row.CveID]; seen {
			rows[i] = row
			continue
		}
		index[row.CveID] = len(rows)
		rows = append(rows, row)
	}
	total := len(catalog.Vulnerabilities)
	if len(rows) < minEntries || len(rows)*100 < total*minValidPercent {
		return nil, 0, fmt.Errorf("CISA KEV: only %d of %d entries are valid; keeping the current catalog", len(rows), total)
	}
	return rows, skipped, nil
}

func parseEntry(raw json.RawMessage) (row db.InsertKevParams, ok bool) {
	var e entry
	if json.Unmarshal(raw, &e) != nil {
		return row, false
	}
	for _, required := range []*string{e.CVEID, e.VendorProject, e.Product, e.VulnerabilityName, e.DateAdded, e.ShortDescription, e.RequiredAction} {
		if required == nil {
			return row, false
		}
	}
	added, err := time.Parse(time.DateOnly, *e.DateAdded)
	if err != nil || !cveID.MatchString(*e.CVEID) {
		return row, false
	}
	var due *time.Time
	if s, ok := e.DueDate.(string); ok {
		if t, err := time.Parse(time.DateOnly, s); err == nil {
			due = &t
		}
	}
	// CISA is a trusted source, but the text still goes to browsers, feeds and
	// AI assistants, so it gets the same sanitizing as any upstream text.
	short := func(s *string) string { return text.Truncate(text.OneLine(*s), maxShort) }
	long := func(s *string) string { return text.Truncate(strings.TrimSpace(text.StripUnsafe(*s)), maxLong) }
	return db.InsertKevParams{
		CveID: *e.CVEID, Vendor: short(e.VendorProject), Product: short(e.Product), Name: short(e.VulnerabilityName),
		Description: long(e.ShortDescription), RequiredAction: long(e.RequiredAction),
		DateAdded: added, DueDate: due, Ransomware: strings.EqualFold(e.Ransomware, "known"),
	}, true
}
