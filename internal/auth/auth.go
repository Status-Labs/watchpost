// Package auth is the OAuth server for MCP apps, plus static keys from /key.
package auth

import (
	"context"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Status-Labs/watchpost/internal/config"
)

type Service struct {
	cfg  *config.Config
	pool *pgxpool.Pool
}

func NewService(cfg *config.Config, pool *pgxpool.Pool) *Service { return &Service{cfg, pool} }

// Register adds /oauth/*, /.well-known/oauth-*, /connect, /connect/approve and /key.
func (s *Service) Register(mux *http.ServeMux) {}

type CleanupResult struct {
	Workspaces int64 `json:"workspaces"`
	Tokens     int64 `json:"tokens"`
	Codes      int64 `json:"codes"`
	Clients    int64 `json:"clients"`
}

// Cleanup deletes idle workspaces, expired tokens and abandoned sign-ins.
func (s *Service) Cleanup(ctx context.Context) (CleanupResult, error) {
	return CleanupResult{}, errors.New("not implemented")
}
