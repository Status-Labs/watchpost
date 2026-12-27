package osv

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Status-Labs/watchpost/internal/catalog"
	"github.com/Status-Labs/watchpost/internal/httpx"
)

const (
	bucketURL        = "https://osv-vulnerabilities.storage.googleapis.com"
	apiURL           = "https://api.osv.dev/v1/vulns"
	listTimeout      = time.Minute
	recordTimeout    = 15 * time.Second
	maxListBytes     = 1 << 30 // The full list is about 180 MB.
	maxRecordBytes   = 2_000_000
	fetchConcurrency = 16
)

// Change is a line of OSV's modified list, or a record to fetch.
type Change struct{ Modified, Ecosystem, ID string }

// key orders changes. It's also the checkpoint format.
func (c Change) key() string { return c.Modified + "\t" + c.Ecosystem + "/" + c.ID }

// readChanges reads OSV's modified_id.csv, which lists every record as
// "<modified>,<ecosystem>/<id>", newest first. It stops once lines are older
// than the cursor.
//
// Only language package ecosystems are kept. OS distros (Debian, Ubuntu,
// Alpine...) change ~25k records a day and come later, with OS package matching.
func readChanges(ctx context.Context, client *http.Client, cursor string) ([]Change, error) {
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, bucketURL+"/modified_id.csv", nil)
	if err != nil {
		return nil, err
	}
	// OSV serves this with max-age=3600; never let a cache hand us an old copy.
	req.Header.Set("Cache-Control", "no-cache")
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV modified_id.csv: HTTP %d", res.StatusCode)
	}

	cursorModified, _, _ := strings.Cut(cursor, "\t")
	var changes []Change
	body := &io.LimitedReader{R: res.Body, N: maxListBytes}
	lines := bufio.NewScanner(body)
	for lines.Scan() {
		c, ok := parseLine(lines.Text())
		if !ok {
			continue
		}
		if c.Modified < cursorModified {
			return changes, nil
		}
		if catalog.IsEcosystem(c.Ecosystem) && c.key() > cursor {
			changes = append(changes, c)
		}
	}
	if err := lines.Err(); err != nil {
		return nil, fmt.Errorf("OSV modified_id.csv: %w", err)
	}
	// A cut-off list is missing the oldest changes, and the cursor would skip them.
	if body.N == 0 {
		return nil, fmt.Errorf("OSV modified_id.csv: %w", httpx.ErrTooLarge)
	}
	return changes, nil
}

func parseLine(line string) (Change, bool) {
	line = strings.ToValidUTF8(line, "\uFFFD")
	modified, path, _ := strings.Cut(line, ",")
	slash := strings.LastIndexByte(path, '/')
	if slash < 0 {
		return Change{}, false
	}
	c := Change{normalizeTimestamp(modified), path[:slash], strings.TrimSpace(path[slash+1:])}
	return c, c.Modified != "" && c.Ecosystem != "" && c.ID != ""
}

var timestamp = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$`)

// normalizeTimestamp pads OSV's 0 to 9 fractional digits to 9, so plain string
// comparison orders them ("05.1Z" would otherwise sort after "05.12Z"). It
// returns "" for anything else.
func normalizeTimestamp(ts string) string {
	m := timestamp.FindStringSubmatch(strings.TrimSpace(ts))
	if m == nil {
		return ""
	}
	return m[1] + "." + (m[2] + "000000000")[:9] + "Z"
}

// nextBatch takes the oldest changes first, in a fixed order, so the cursor only
// moves forward.
func nextBatch(changes []Change, limit int) []Change {
	sorted := slices.SortedFunc(slices.Values(changes), func(a, b Change) int { return cmp.Compare(a.key(), b.key()) })
	return slices.Clip(sorted[:min(len(sorted), limit)])
}

// Outcome is the result of fetching one record. With neither Record nor Err set,
// the record was deleted upstream or, if Started is false, never requested.
type Outcome struct {
	Change  Change
	Started bool
	Record  *Record
	Err     error
}

// FetchRecords fetches records in order with limited concurrency, starting no
// new request after the budget is spent. One bad record is an outcome with an
// error, never a failed run.
func FetchRecords(ctx context.Context, client *http.Client, changes []Change, budget time.Duration) []Outcome {
	out := make([]Outcome, len(changes))
	for i, c := range changes {
		out[i].Change = c
	}
	deadline := time.Now().Add(budget)
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(fetchConcurrency, len(changes)) {
		wg.Go(func() {
			for ctx.Err() == nil && time.Now().Before(deadline) {
				i := int(next.Add(1)) - 1
				if i >= len(out) {
					return
				}
				out[i].Started = true
				out[i].Record, out[i].Err = fetchRecord(ctx, client, changes[i])
			}
		})
	}
	wg.Wait()
	return out
}

// fetchRecord returns nil without an error for a deleted record.
func fetchRecord(ctx context.Context, client *http.Client, c Change) (*Record, error) {
	return fetchURL(ctx, client, bucketURL+"/"+url.PathEscape(c.Ecosystem)+"/"+url.PathEscape(c.ID)+".json", c.ID)
}

// FetchByID fetches one record of any age. It returns nil without an error when
// OSV doesn't have it.
func FetchByID(ctx context.Context, client *http.Client, id string) (*Record, error) {
	return fetchURL(ctx, client, apiURL+"/"+url.PathEscape(id), id)
}

func fetchURL(ctx context.Context, client *http.Client, u, id string) (*Record, error) {
	ctx, cancel := context.WithTimeout(ctx, recordTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		// A record can be deleted between the listing and the fetch.
		return nil, nil
	default:
		return nil, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	body, err := httpx.ReadBody(res, maxRecordBytes)
	if err != nil {
		return nil, err
	}
	r, err := ParseRecord(body)
	if err != nil {
		return nil, err
	}
	if r.ID != id {
		return nil, errors.New("record ID does not match the listing")
	}
	return r, nil
}
