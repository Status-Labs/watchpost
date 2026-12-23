// Package stacks validates package lists and checks them against known
// vulnerabilities. Nothing here stores or logs what was checked.
package stacks

import (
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
