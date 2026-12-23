// Package auth is the OAuth server for MCP apps, plus static keys from /key.
package auth

import (
	"context"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Status-Labs/watchpost/internal/config"
	"github.com/Status-Labs/watchpost/internal/db"
)

type Service struct {
	cfg   *config.Config
	q     *db.Queries
	store store
}

func NewService(cfg *config.Config, pool *pgxpool.Pool) *Service {
	q := db.New(pool)
	return &Service{cfg, q, pgStore{q, pool}}
}

// Register adds /oauth/*, /.well-known/oauth-*, /connect, /connect/approve and /key.
func (s *Service) Register(mux *http.ServeMux) {
	public := func(method, path string, h http.HandlerFunc) {
		mux.HandleFunc(method+" "+path, allowCORS(h))
		mux.HandleFunc("OPTIONS "+path, allowCORS(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	}
	public("POST", "/oauth/register", s.handleRegister)
	public("POST", "/oauth/token", s.handleToken)
	public("POST", "/oauth/revoke", s.handleRevoke)
	public("GET", "/.well-known/oauth-authorization-server", s.handleServerMetadata)
	public("GET", resourceMetadataPath, s.handleResourceMetadata)
	// Some MCP apps look for the metadata at the root path instead.
	public("GET", "/.well-known/oauth-protected-resource", s.handleResourceMetadata)

	mux.HandleFunc("GET /connect", s.handleConnect)
	mux.HandleFunc("POST /connect/approve", s.sameOriginOnly(s.handleApprove))
	mux.HandleFunc("GET /key", s.handleKeyPage)
	mux.HandleFunc("POST /key", s.sameOriginOnly(s.handleCreateKey))
}

type CleanupResult struct {
	Workspaces int64 `json:"workspaces"`
	Tokens     int64 `json:"tokens"`
	Codes      int64 `json:"codes"`
	Clients    int64 `json:"clients"`
}

// Cleanup deletes idle workspaces, expired tokens and abandoned sign-ins.
func (s *Service) Cleanup(ctx context.Context) (CleanupResult, error) {
	var r CleanupResult
	var unreachable int64
	// In this order: a workspace is unreachable, and a client abandoned, once
	// its expired tokens and codes are gone.
	for _, step := range []struct {
		count *int64
		run   func(context.Context) (int64, error)
	}{
		{&r.Workspaces, s.q.DeleteIdleWorkspaces},
		{&r.Codes, s.q.DeleteExpiredAuthCodes},
		{&r.Tokens, s.q.DeleteExpiredTokens},
		{&unreachable, s.q.DeleteUnreachableWorkspaces},
		{&r.Clients, s.q.DeleteAbandonedClients},
	} {
		n, err := step.run(ctx)
		if err != nil {
			return r, err
		}
		*step.count = n
	}
	r.Workspaces += unreachable
	return r, nil
}
