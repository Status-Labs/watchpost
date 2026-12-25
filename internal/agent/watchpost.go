package agent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Status-Labs/watchpost/internal/text"
)

const (
	checkBatch  = 2_000 // the server takes up to 5,000 packages and 1 MB
	maxResponse = 20_000_000
	maxFixed    = 3
)

// Advisory is one vulnerability and everything here that it affects.
type Advisory struct {
	ID             string     `json:"id"`
	Aliases        []string   `json:"aliases"`
	Severity       string     `json:"severity"` // "unknown" when nobody has scored it
	KnownExploited bool       `json:"known_exploited"`
	URL            string     `json:"url"`
	Affected       []Affected `json:"affected"`
	// Set when only a name matched, so nobody knows if this version is affected.
	MatchedName string `json:"matched_name,omitempty"`
}

type Affected struct {
	App           string   `json:"app"`
	Ecosystem     string   `json:"ecosystem"`
	Package       string   `json:"package"`
	Version       string   `json:"version"`
	FixedVersions []string `json:"fixed_versions"`
}

func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 90 * time.Second, // a check can take the server a minute
		// A redirect could send a token or package list somewhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// do sends a request and returns the body of a 2xx answer. Errors leave out the
// URL and the body: a Slack URL is a secret, and bodies aren't ours to trust.
func do(client *http.Client, req *http.Request) ([]byte, error) {
	req.Header.Set("User-Agent", "watchpost-agent")
	res, err := client.Do(req)
	if err != nil {
		if u := (*url.Error)(nil); errors.As(err, &u) {
			err = u.Err
		}
		return nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponse))
	if err != nil {
		return nil, err
	}
	if res.StatusCode/100 != 2 {
		return nil, fmt.Errorf("answered HTTP %d", res.StatusCode)
	}
	return body, nil
}

type checkResult struct {
	ID             string   `json:"id"`
	Aliases        []string `json:"aliases"`
	Severity       *string  `json:"severity"`
	Ecosystem      string   `json:"ecosystem"`
	Package        string   `json:"package"`
	Version        string   `json:"version"`
	FixedVersions  []string `json:"fixed_versions"`
	KnownExploited bool     `json:"known_exploited"`
	URL            string   `json:"url"`
}

// check asks Watchpost which advisories affect the inventory, worst first.
func check(ctx context.Context, client *http.Client, base string, inv Inventory) ([]Advisory, error) {
	packages := make([]Package, 0, len(inv))
	for p := range inv {
		packages = append(packages, p)
	}
	slices.SortFunc(packages, func(a, b Package) int {
		return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
	})
	byID := map[string]*Advisory{}
	for batch := range slices.Chunk(packages, checkBatch) {
		body, err := json.Marshal(map[string]any{"packages": batch})
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/check", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		raw, err := do(client, req)
		if err != nil {
			return nil, fmt.Errorf("package check: %w", err)
		}
		var res struct {
			Checked  *int          `json:"checked"`
			Results  []checkResult `json:"results"`
			Rejected []struct {
				Ecosystem, Name, Version, Reason string
			} `json:"rejected"`
		}
		if err := json.Unmarshal(raw, &res); err != nil || res.Checked == nil {
			return nil, errors.New("package check: the answer isn't from Watchpost")
		}
		for _, r := range res.Rejected {
			slog.Warn("package not checked", "ecosystem", r.Ecosystem, "name", r.Name, "version", r.Version, "reason", r.Reason)
		}
		for _, r := range res.Results {
			apps := inv[Package{r.Ecosystem, r.Package, r.Version}]
			if !text.IsVulnID(r.ID) || len(apps) == 0 {
				continue
			}
			a := byID[r.ID]
			if a == nil {
				a = &Advisory{ID: r.ID, Aliases: keep(r.Aliases, text.IsVulnID), Severity: "unknown", URL: safeURL(r.URL, r.ID)}
				if r.Severity != nil && slices.Contains(severities, *r.Severity) {
					a.Severity = *r.Severity
				}
				byID[r.ID] = a
			}
			a.KnownExploited = a.KnownExploited || r.KnownExploited
			for _, app := range apps {
				a.Affected = append(a.Affected, Affected{app, r.Ecosystem, r.Package, r.Version, keep(r.FixedVersions, text.VersionShape.MatchString)})
			}
		}
	}
	out := make([]Advisory, 0, len(byID))
	for _, a := range byID {
		out = append(out, *a)
	}
	slices.SortFunc(out, func(a, b Advisory) int {
		if a.KnownExploited != b.KnownExploited {
			if a.KnownExploited {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(severityRank(a.Severity), severityRank(b.Severity)), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

// severityRank puts unknown last.
func severityRank(s string) int {
	if i := slices.Index(severities, s); i >= 0 {
		return i
	}
	return len(severities)
}

func keep(list []string, ok func(string) bool) []string {
	out := []string{}
	for _, s := range list {
		if ok(s) {
			out = append(out, s)
		}
	}
	return out
}

var plainURL = regexp.MustCompile(`^https?://[A-Za-z0-9.:\[\]-]+/[A-Za-z0-9._~%/:-]*$`)

func safeURL(s, id string) string {
	if plainURL.MatchString(s) {
		return s
	}
	return "https://osv.dev/vulnerability/" + url.PathEscape(id)
}

// exploitedByName lists recent known exploited CVEs that mention a name.
func exploitedByName(ctx context.Context, client *http.Client, base, name string) ([]Advisory, error) {
	query := url.Values{"type": {"exploited"}, "q": {name}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/feed.xml?"+query.Encode(), nil)
	if err != nil {
		return nil, err
	}
	raw, err := do(client, req)
	if err != nil {
		return nil, fmt.Errorf("known exploited feed: %w", err)
	}
	var feed struct {
		XMLName xml.Name `xml:"rss"`
		Items   []struct {
			Link string `xml:"link"`
			GUID string `xml:"guid"`
		} `xml:"channel>item"`
	}
	if err := xml.Unmarshal(raw, &feed); err != nil {
		return nil, errors.New("known exploited feed: the answer isn't RSS")
	}
	out := []Advisory{}
	for _, item := range feed.Items {
		if id := strings.TrimSpace(item.GUID); text.IsVulnID(id) {
			out = append(out, Advisory{ID: id, Aliases: []string{}, Severity: "unknown", KnownExploited: true,
				URL: safeURL(strings.TrimSpace(item.Link), id), Affected: []Affected{}, MatchedName: name})
		}
	}
	return out, nil
}
