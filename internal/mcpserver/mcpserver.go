// Package mcpserver serves the MCP tools at /api/mcp (no sign-in, stores
// nothing) and /api/mcp/workspace (signed in).
package mcpserver

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Status-Labs/watchpost/internal/auth"
	"github.com/Status-Labs/watchpost/internal/config"
	"github.com/Status-Labs/watchpost/internal/db"
	"github.com/Status-Labs/watchpost/internal/httpx"
	"github.com/Status-Labs/watchpost/internal/stacks"
	"github.com/Status-Labs/watchpost/internal/vulns"
	"github.com/Status-Labs/watchpost/internal/workspace"
)

// Room for stacks.MaxItems packages with the longest names we accept.
const maxBody = 4 << 20

func Register(mux *http.ServeMux, cfg *config.Config, pool *pgxpool.Pool, v *vulns.Service, checker *stacks.Checker, a *auth.Service) {
	t := &tools{cfg, db.New(pool), v, checker, workspace.NewService(cfg, pool, checker)}

	lookup := newServer(strings.ToLower(cfg.SiteName), lookupInstructions(cfg))
	t.addLookup(lookup)
	handle(mux, "/api/mcp", endpoint(cfg, streamable(lookup)))

	signedIn := newServer(strings.ToLower(cfg.SiteName)+"-workspace", workspaceInstructions(cfg))
	t.addLookup(signedIn)
	t.addWorkspace(signedIn)
	handle(mux, auth.ResourcePath, endpoint(cfg, requireBearer(a, streamable(signedIn))))
}

// handle names each method, because a pattern without one conflicts with the
// site's "GET /" catch-all. The SDK answers the ones it doesn't support.
func handle(mux *http.ServeMux, path string, h http.Handler) {
	for _, method := range []string{"GET", "POST", "DELETE"} {
		mux.Handle(method+" "+path, h)
	}
}

func newServer(name, instructions string) *mcp.Server {
	return mcp.NewServer(&mcp.Implementation{Name: name, Version: "0.1.0"}, &mcp.ServerOptions{
		Instructions: instructions,
		// The tools never change, so there's nothing for clients to subscribe to.
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
		// The SDK's default lets shared caches keep results.
		SetCacheable: func(_ context.Context, _ mcp.Request, c *mcp.Cacheable) { c.CacheScope = "private" },
	})
}

func streamable(s *mcp.Server) http.Handler {
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{
		Stateless:           true,
		MaxRequestBodyBytes: maxBody,
		// It refuses public Host headers on loopback connections, which is what a
		// reverse proxy on the same machine sends. The Origin check in endpoint
		// stops DNS rebinding.
		DisableLocalhostProtection: true,
	})
}

// endpoint rejects browser requests from other origins and marks every response
// private.
//
// MCP apps don't send an Origin header; browsers do. Rejecting other origins
// stops a web page from calling tools in a visitor's browser, and DNS-rebinding
// attacks against local copies.
func endpoint(cfg *config.Config, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w = &privateWriter{ResponseWriter: w}
		if origin := r.Header.Get("Origin"); origin != "" && origin != cfg.Origin() {
			httpx.JSON(w, http.StatusForbidden, map[string]string{"error": "forbidden_origin"})
			return
		}
		// Old spec versions allow several calls in one request, which would get
		// around the per-request rate limits.
		body := bufio.NewReader(r.Body)
		if isBatch(body) {
			httpx.JSON(w, http.StatusBadRequest, map[string]string{"error": "batches_not_supported"})
			return
		}
		r.Body = struct {
			io.Reader
			io.Closer
		}{body, r.Body}
		next.ServeHTTP(w, r)
	})
}

// isBatch reports whether a JSON body is an array, without consuming it.
func isBatch(body *bufio.Reader) bool {
	for n := 1; ; n++ {
		b, _ := body.Peek(n)
		if len(b) < n {
			// The body ended, or it's all whitespace as far as the buffer goes.
			return n > body.Size()
		}
		switch b[n-1] {
		case ' ', '\t', '\r', '\n':
		default:
			return b[n-1] == '['
		}
	}
}

// privateWriter sets the private headers last, over the SDK's own Cache-Control.
type privateWriter struct {
	http.ResponseWriter
	wrote bool
}

func (w *privateWriter) WriteHeader(status int) {
	if !w.wrote {
		w.wrote = true
		httpx.Private(w)
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *privateWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

func (w *privateWriter) FlushError() error {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

type workspaceKey struct{}

// requireBearer accepts bearer tokens only, never cookies. A request without a
// valid one gets a 401 pointing at our OAuth metadata, which is what starts the
// sign-in flow in MCP apps.
func requireBearer(a *auth.Service, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") {
			token = ""
		}
		id, err := a.VerifyBearer(r.Context(), strings.TrimSpace(token))
		if err != nil {
			httpx.ServerError(w, "verify bearer", err)
			return
		}
		if id == "" {
			const code, message = "invalid_token", "Invalid token"
			w.Header().Set("WWW-Authenticate", fmt.Sprintf("Bearer error=%q, error_description=%q, resource_metadata=%q", code, message, a.ResourceMetadataURL()))
			httpx.JSON(w, http.StatusUnauthorized, map[string]string{"error": code, "error_description": message})
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), workspaceKey{}, id)))
	})
}
