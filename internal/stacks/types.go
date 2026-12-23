// Package stacks validates package lists and checks them against known
// vulnerabilities. Nothing here stores or logs what was checked.
package stacks

import (
	"context"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Status-Labs/watchpost/internal/config"
)

const MaxItems = 5_000

// Item is an installed package version.
type Item struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

// Rejected is an input that doesn't look like a package name and version. It's
// listed back to the caller, never stored or logged.
type Rejected struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Reason    string `json:"reason"`
}

// Result is a vulnerability affecting one package version.
type Result struct {
	ID            string   `json:"id"`
	Aliases       []string `json:"aliases"`
	Severity      *string  `json:"severity"`
	Ecosystem     string   `json:"ecosystem"`
	Package       string   `json:"package"`
	Version       string   `json:"version"`
	FixedVersions []string `json:"fixed_versions"`
	// Listed in CISA's Known Exploited Vulnerabilities catalog.
	KnownExploited bool `json:"known_exploited"`
	// Upstream text, one short line. Never include it in MCP tool output.
	Summary *string `json:"summary"`
	URL     string  `json:"url"`
}

type Checker struct {
	cfg    *config.Config
	pool   *pgxpool.Pool
	client *http.Client
}

func NewChecker(cfg *config.Config, pool *pgxpool.Pool, client *http.Client) *Checker {
	return &Checker{cfg, pool, client}
}

// Validate splits input into usable packages (deduplicated) and rejected ones.
func Validate(input []Item) (items []Item, rejected []Rejected) { return nil, nil }

// Check returns the known vulnerabilities in items, known exploited first, then
// worst first.
func (c *Checker) Check(ctx context.Context, items []Item) ([]Result, error) {
	return nil, errors.New("not implemented")
}

// PackageVuln is a match from OSV. Modified can be empty.
type PackageVuln struct {
	Item     Item
	VulnID   string
	Modified string
}

// QueryOSV asks OSV which known vulnerabilities affect each package version.
func (c *Checker) QueryOSV(ctx context.Context, items []Item) ([]PackageVuln, error) {
	return nil, errors.New("not implemented")
}

// StoreMissing fetches and stores advisories we don't have yet, within a limit
// and time budget. Only for reported stacks; one-off checks never write.
func (c *Checker) StoreMissing(ctx context.Context, found []PackageVuln) error {
	return errors.New("not implemented")
}

// Dedupe shows a vulnerability once per package when OSV has it under several
// IDs, preferring the record with a severity, then the GHSA one. Order is kept.
// group identifies the package (and stack) a row belongs to.
func Dedupe[T any](rows []T, group func(T) string, ids func(T) (id string, aliases []string), severity func(T) *string) []T {
	return rows
}

// FormatText is the plain-text summary for cron jobs and terminals.
func FormatText(checked int, results []Result, rejected []Rejected) string { return "" }
