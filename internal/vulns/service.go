// Package vulns reads public vulnerability data: the filtered list, single
// advisories, and CISA's exploited catalog.
package vulns

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/errgroup"

	"github.com/Status-Labs/watchpost/internal/db"
	"github.com/Status-Labs/watchpost/internal/text"
	"github.com/Status-Labs/watchpost/internal/ttlcache"
)

// Other instances don't hear about this one's syncs, so entries stay short-lived.
const cacheTTL = time.Minute

const overviewDays = 7

// Service reads through a small in-memory cache. Everything here is public and
// the same for every visitor; never cache workspace data this way.
type Service struct {
	pool     *pgxpool.Pool
	q        *db.Queries
	lists    *ttlcache.Cache[[]Summary]
	details  *ttlcache.Cache[*Lookup]
	overview *ttlcache.Cache[*Overview]
}

func NewService(pool *pgxpool.Pool) *Service {
	return &Service{
		pool: pool, q: db.New(pool),
		lists:    ttlcache.New[[]Summary](cacheTTL, 500),
		details:  ttlcache.New[*Lookup](cacheTTL, 2_000),
		overview: ttlcache.New[*Overview](cacheTTL, 1),
	}
}

// Invalidate drops cached reads. The syncs call it after writing.
func (s *Service) Invalidate() {
	s.lists.Clear()
	s.details.Clear()
	s.overview.Clear()
}

// List returns one page. Callers must not modify the result.
func (s *Service) List(ctx context.Context, f Filter, sort string, page, limit int) ([]Summary, error) {
	key := fmt.Sprintf("%q %q %d %d", fmt.Sprintf("%q", []any{f.Ecosystems, f.Packages, f.Categories, f.Severities, f.Query, f.Kind, f.PublishedSince.Unix()}), sort, page, limit)
	return s.lists.Get(ctx, key, func(ctx context.Context) ([]Summary, error) {
		return s.list(ctx, f, sort, page, limit)
	})
}

// Detail is a full advisory. Text comes from upstream and is untrusted.
type Detail struct {
	db.GetVulnRow
	Packages []Package
	// CISA KEV entries for this advisory's CVEs.
	Exploits []db.Kev
}

// Lookup is the result of looking up an ID. At most one field is set; all empty
// means not found.
type Lookup struct {
	Vuln *Detail
	// Advisories that list the ID as an alias. CVE IDs usually appear this way.
	AliasMatches []string
	// A CVE in CISA's exploited catalog that no package advisory covers.
	Exploit *db.Kev
}

func (l *Lookup) Found() bool { return l.Vuln != nil || len(l.AliasMatches) > 0 || l.Exploit != nil }

// Lookup finds an advisory by ID or alias.
func (s *Service) Lookup(ctx context.Context, id string) (*Lookup, error) {
	if !text.IsVulnID(id) {
		return &Lookup{}, nil
	}
	return s.details.Get(ctx, id, func(ctx context.Context) (*Lookup, error) {
		detail, err := s.detail(ctx, id)
		if err != nil || detail != nil {
			return &Lookup{Vuln: detail}, err
		}
		matches, err := s.q.FindVulnIDsByAlias(ctx, id)
		if err != nil || len(matches) > 0 || !strings.HasPrefix(id, "CVE-") {
			return &Lookup{AliasMatches: matches}, err
		}
		exploits, err := s.q.ListKevByCVEs(ctx, []string{id})
		if err != nil || len(exploits) == 0 {
			return &Lookup{}, err
		}
		return &Lookup{Exploit: &exploits[0]}, nil
	})
}

func (s *Service) detail(ctx context.Context, id string) (*Detail, error) {
	row, err := s.q.GetVuln(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	d := &Detail{GetVulnRow: row}
	packages, err := s.q.ListVulnPackages(ctx, id)
	if err != nil {
		return nil, err
	}
	for _, p := range packages {
		d.Packages = append(d.Packages, Package(p))
	}
	d.Exploits, err = s.q.ListKevByCVEs(ctx, append([]string{id}, row.Aliases...))
	return d, err
}

// Overview is what the home page shows for the last week.
type Overview struct {
	WindowDays int
	// Advisories by severity ("critical", ..., "unknown"), malicious packages
	// apart ("malware"), and CVEs CISA added to its catalog ("exploited").
	Counts   map[string]int64
	Critical []Summary
	Recent   []Summary
}

func (s *Service) Overview(ctx context.Context, priority, latest int) (*Overview, error) {
	return s.overview.Get(ctx, fmt.Sprint(priority, latest), func(ctx context.Context) (*Overview, error) {
		since := time.Now().AddDate(0, 0, -overviewDays)
		o := &Overview{WindowDays: overviewDays, Counts: map[string]int64{}}
		var exploited int64
		g, ctx := errgroup.WithContext(ctx)
		g.Go(func() (err error) { exploited, err = s.q.CountRecentKev(ctx, since); return })
		g.Go(func() error {
			rows, err := s.q.CountRecentVulns(ctx, since)
			for _, r := range rows {
				key := "unknown"
				if r.Malware {
					key = "malware"
				} else if r.Severity != nil {
					key = *r.Severity
				}
				o.Counts[key] += r.N
			}
			return err
		})
		g.Go(func() (err error) {
			o.Critical, err = s.list(ctx, Filter{Severities: []string{"critical", "high"}, PublishedSince: since, Kind: "advisories"}, "severity", 1, priority)
			return
		})
		g.Go(func() (err error) {
			o.Recent, err = s.list(ctx, Filter{Kind: "advisories"}, "newest", 1, latest)
			return
		})
		err := g.Wait()
		o.Counts["exploited"] = exploited
		return o, err
	})
}

// CountPages and ListPages cover every public vulnerability page, for sitemaps.
func (s *Service) CountPages(ctx context.Context) (int64, error) { return s.q.CountPages(ctx) }

func (s *Service) ListPages(ctx context.Context, offset, limit int) ([]db.ListPagesRow, error) {
	return s.q.ListPages(ctx, db.ListPagesParams{Limit: int32(limit), Offset: int32(offset)})
}
