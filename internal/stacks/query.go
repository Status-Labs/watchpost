package stacks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/Status-Labs/watchpost/internal/httpx"
	"github.com/Status-Labs/watchpost/internal/text"
)

const (
	queryURL      = "https://api.osv.dev/v1/querybatch"
	queryBatch    = 1_000
	queryMaxPages = 3
	queryTimeout  = 30 * time.Second
	queryMaxBytes = 20_000_000
)

// PackageVuln is a match from OSV. Modified can be empty.
type PackageVuln struct {
	Item     Item
	VulnID   string
	Modified string
}

type query struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
	item      Item
}

type queryResult struct {
	Vulns []struct {
		ID       string `json:"id"`
		Modified string `json:"modified"`
	} `json:"vulns"`
	NextPageToken string `json:"next_page_token"`
}

// QueryOSV asks OSV which known vulnerabilities affect each package version. OSV
// does the version matching for every ecosystem, against its full history.
//
// Privacy: this sends package names and versions to OSV (Google) from our
// server. Nothing identifies the workspace or the person: no stack names, no
// IDs, and requests come from our servers, mixed with everyone else's.
func (c *Checker) QueryOSV(ctx context.Context, items []Item) ([]PackageVuln, error) {
	var found []PackageVuln
	for chunk := range slices.Chunk(items, queryBatch) {
		pending := make([]query, len(chunk))
		for i, item := range chunk {
			pending[i] = query{Version: osvVersion(item), item: item}
			pending[i].Package.Ecosystem, pending[i].Package.Name = item.Ecosystem, item.Name
		}
		for page := 0; page < queryMaxPages && len(pending) > 0; page++ {
			results, err := c.postQueries(ctx, pending)
			if err != nil {
				return nil, fmt.Errorf("OSV querybatch: %w", err)
			}
			var next []query
			for i, r := range results {
				q := pending[i]
				for _, v := range r.Vulns {
					// IDs are stored and returned to assistants, so they must look like advisory IDs.
					if text.IsVulnID(v.ID) {
						found = append(found, PackageVuln{q.item, v.ID, v.Modified})
					}
				}
				if r.NextPageToken != "" {
					q.PageToken = r.NextPageToken
					next = append(next, q)
				}
			}
			pending = next
		}
	}
	return found, nil
}

func (c *Checker) postQueries(ctx context.Context, queries []query) ([]queryResult, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	body, err := json.Marshal(map[string]any{"queries": queries})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, queryURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	if body, err = httpx.ReadBody(res, queryMaxBytes); err != nil {
		return nil, err
	}
	var parsed struct {
		Results []queryResult `json:"results"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	if len(parsed.Results) != len(queries) {
		return nil, errors.New("result count mismatch")
	}
	return parsed.Results, nil
}

var goVersion = regexp.MustCompile(`^v\d`)

// osvVersion drops the "v" that go.mod versions have and OSV's don't.
func osvVersion(item Item) string {
	if item.Ecosystem == "Go" && goVersion.MatchString(item.Version) {
		return item.Version[1:]
	}
	return item.Version
}
