// Package workspace keeps the stacks that signed-in assistants report, and the
// vulnerabilities found in them. Never cache or log anything from here.
package workspace

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Status-Labs/watchpost/internal/config"
	"github.com/Status-Labs/watchpost/internal/db"
	"github.com/Status-Labs/watchpost/internal/stacks"
	"github.com/Status-Labs/watchpost/internal/vulns"
)

const (
	maxStacks = 50
	// Across all stacks in a workspace, so one key can't fill the database.
	maxItems  = 20_000
	maxAlerts = 200

	// ISOTime is the format of timestamps in tool output.
	ISOTime = "2006-01-02T15:04:05.000Z"
)

// LimitError is a workspace limit, with a message for the assistant.
type LimitError string

func (e LimitError) Error() string { return string(e) }

type Service struct {
	cfg     *config.Config
	pool    *pgxpool.Pool
	q       *db.Queries
	checker *stacks.Checker
}

func NewService(cfg *config.Config, pool *pgxpool.Pool, checker *stacks.Checker) *Service {
	return &Service{cfg, pool, db.New(pool), checker}
}

// Alert has structured fields only: no advisory text, which is written by
// whoever files the advisory and could try to steer an assistant.
type Alert struct {
	ID             string   `json:"id"`
	Aliases        []string `json:"aliases"`
	Severity       *string  `json:"severity"`
	Stack          string   `json:"stack"`
	Ecosystem      string   `json:"ecosystem"`
	Package        string   `json:"package"`
	Version        string   `json:"version"`
	FixedVersions  []string `json:"fixed_versions"`
	KnownExploited bool     `json:"known_exploited"`
	FirstSeen      string   `json:"first_seen"`
	URL            string   `json:"url"`
	OSVURL         string   `json:"osv_url"`
}

type Report struct {
	Stack  string  `json:"stack"`
	Items  int     `json:"items"`
	Alerts []Alert `json:"alerts"`
	// "ok", or "unavailable" when the stack was saved but the lookup failed.
	Matching string `json:"matching"`
}

// Report replaces a stack's packages, asks OSV which of them are affected, and
// records the matches. Matches already known keep their first_seen date.
func (s *Service) Report(ctx context.Context, workspaceID, name string, items []stacks.Item) (*Report, error) {
	stackID, err := s.saveStack(ctx, workspaceID, name, items)
	if err != nil {
		return nil, err
	}
	r := &Report{Stack: name, Items: len(items), Matching: "ok"}
	if err := s.match(ctx, stackID, items); err != nil {
		// Keep the stack and earlier matches; the assistant can try again.
		slog.Warn("stack matching failed", "kind", db.ErrorKind(err))
		r.Matching = "unavailable"
	}
	r.Alerts, err = s.Alerts(ctx, workspaceID, name, time.Time{})
	return r, err
}

func (s *Service) saveStack(ctx context.Context, workspaceID, name string, items []stacks.Item) (stackID string, err error) {
	err = db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		// Serializes reports within a workspace, so concurrent calls can't both
		// create the same stack or slip past the limits below.
		if n, err := q.LockWorkspace(ctx, workspaceID); err != nil || n == 0 {
			return errors.Join(errors.New("workspace not found"), err)
		}
		others, err := q.CountItemsInOtherStacks(ctx, db.CountItemsInOtherStacksParams{WorkspaceID: workspaceID, Name: name})
		if err != nil {
			return err
		}
		if int(others)+len(items) > maxItems {
			return LimitError(fmt.Sprintf("A workspace can hold at most %d packages across its stacks.", maxItems))
		}
		stackID, err = q.TouchStack(ctx, db.TouchStackParams{WorkspaceID: workspaceID, Name: name})
		if errors.Is(err, pgx.ErrNoRows) {
			var n int64
			if n, err = q.CountWorkspaceStacks(ctx, workspaceID); err != nil {
				return err
			}
			if n >= maxStacks {
				return LimitError(fmt.Sprintf("A workspace can have at most %d stacks. Delete one first.", maxStacks))
			}
			stackID, err = q.CreateStack(ctx, db.CreateStackParams{WorkspaceID: workspaceID, Name: name})
		}
		if err != nil {
			return err
		}
		if err := q.DeleteStackItems(ctx, stackID); err != nil {
			return err
		}
		add := db.AddStackItemsParams{StackID: stackID}
		for _, i := range items {
			add.Ecosystems = append(add.Ecosystems, i.Ecosystem)
			add.Names = append(add.Names, i.Name)
			add.Versions = append(add.Versions, i.Version)
		}
		return q.AddStackItems(ctx, add)
	})
	return stackID, err
}

func (s *Service) match(ctx context.Context, stackID string, items []stacks.Item) error {
	found, err := s.checker.QueryOSV(ctx, items)
	if err != nil {
		return err
	}
	if err := s.saveMatches(ctx, stackID, found); err != nil {
		return err
	}
	return s.checker.StoreMissing(ctx, found)
}

func (s *Service) saveMatches(ctx context.Context, stackID string, found []stacks.PackageVuln) error {
	// Empty, not nil: a nil slice would be a SQL NULL.
	m := db.AddMatchesParams{StackID: stackID, Ecosystems: []string{}, Names: []string{}, Versions: []string{}, VulnIds: []string{}}
	for _, f := range found {
		m.Ecosystems = append(m.Ecosystems, f.Item.Ecosystem)
		m.Names = append(m.Names, f.Item.Name)
		m.Versions = append(m.Versions, f.Item.Version)
		m.VulnIds = append(m.VulnIds, f.VulnID)
	}
	return db.InTx(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		// Two reports of one stack would otherwise deadlock on each other's rows.
		if n, err := q.LockStack(ctx, stackID); err != nil || n == 0 {
			return errors.Join(errors.New("stack not found"), err)
		}
		if err := q.DeleteOldMatches(ctx, db.DeleteOldMatchesParams(m)); err != nil {
			return err
		}
		return q.AddMatches(ctx, m)
	})
}

// Alerts lists what affects the workspace's stacks, worst first. An empty stack
// means all of them; a zero since means any time.
func (s *Service) Alerts(ctx context.Context, workspaceID, stack string, since time.Time) ([]Alert, error) {
	params := db.ListAlertsParams{WorkspaceID: workspaceID, MaxRows: maxAlerts}
	if stack != "" {
		params.Stack = &stack
	}
	if !since.IsZero() {
		params.Since = &since
	}
	rows, err := s.q.ListAlerts(ctx, params)
	if err != nil {
		return nil, err
	}
	rows = stacks.Dedupe(rows,
		func(r db.ListAlertsRow) string {
			return strings.Join([]string{r.Stack, r.Ecosystem, r.Name, r.Version}, "\x00")
		},
		func(r db.ListAlertsRow) (string, []string) { return r.VulnID, r.Aliases },
		func(r db.ListAlertsRow) *string { return r.Severity })
	alerts := make([]Alert, 0, len(rows))
	for _, r := range rows {
		cves := []string{}
		for _, a := range r.Aliases {
			if strings.HasPrefix(a, "CVE-") {
				cves = append(cves, a)
			}
		}
		alerts = append(alerts, Alert{
			ID: r.VulnID, Aliases: cves, Severity: r.Severity, Stack: r.Stack,
			Ecosystem: r.Ecosystem, Package: r.Name, Version: r.Version,
			FixedVersions:  vulns.FixedVersions(r.Record, r.Ecosystem, r.Name),
			KnownExploited: r.Exploited, FirstSeen: r.FirstSeenAt.UTC().Format(ISOTime),
			URL: s.cfg.URL(config.VulnPath(r.VulnID)), OSVURL: "https://osv.dev/vulnerability/" + url.PathEscape(r.VulnID),
		})
	}
	return alerts, nil
}

type Stack struct {
	Name    string `json:"name"`
	Items   int64  `json:"items"`
	Alerts  int64  `json:"alerts"`
	Updated string `json:"updated"`
}

func (s *Service) Stacks(ctx context.Context, workspaceID string) ([]Stack, error) {
	rows, err := s.q.ListWorkspaceStacks(ctx, workspaceID)
	out := make([]Stack, 0, len(rows))
	for _, r := range rows {
		out = append(out, Stack{r.Name, r.Items, r.Alerts, r.UpdatedAt.UTC().Format(ISOTime)})
	}
	return out, err
}

// DeleteStack returns false if there's no such stack.
func (s *Service) DeleteStack(ctx context.Context, workspaceID, name string) (bool, error) {
	n, err := s.q.DeleteStack(ctx, db.DeleteStackParams{WorkspaceID: workspaceID, Name: name})
	return n > 0, err
}

// Delete removes the workspace with every stack, alert and token in it.
func (s *Service) Delete(ctx context.Context, workspaceID string) error {
	return s.q.DeleteWorkspace(ctx, workspaceID)
}
