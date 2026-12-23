// Package mcpserver serves the MCP tools at /api/mcp (no sign-in, stores
// nothing) and /api/mcp/workspace (signed in).
package mcpserver

import (
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Status-Labs/watchpost/internal/auth"
	"github.com/Status-Labs/watchpost/internal/config"
	"github.com/Status-Labs/watchpost/internal/stacks"
	"github.com/Status-Labs/watchpost/internal/vulns"
)

func Register(mux *http.ServeMux, cfg *config.Config, pool *pgxpool.Pool, v *vulns.Service, checker *stacks.Checker, a *auth.Service) {
}
