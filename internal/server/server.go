// Package server wires the handlers together and runs the HTTP server.
package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Status-Labs/watchpost/internal/assets"
	"github.com/Status-Labs/watchpost/internal/auth"
	"github.com/Status-Labs/watchpost/internal/config"
	"github.com/Status-Labs/watchpost/internal/jobs"
	"github.com/Status-Labs/watchpost/internal/kev"
	"github.com/Status-Labs/watchpost/internal/mcpserver"
	"github.com/Status-Labs/watchpost/internal/osv"
	"github.com/Status-Labs/watchpost/internal/stacks"
	"github.com/Status-Labs/watchpost/internal/vulns"
	"github.com/Status-Labs/watchpost/internal/web"
)

// New builds the app: its HTTP handler and its scheduled jobs.
func New(cfg *config.Config, pool *pgxpool.Pool) (http.Handler, *jobs.Runner) {
	// Requests set their own deadlines; this is a backstop.
	client := &http.Client{Timeout: 5 * time.Minute}
	v := vulns.NewService(pool)
	checker := stacks.NewChecker(cfg, pool, client)
	authService := auth.NewService(cfg, pool)

	runner := jobs.NewRunner(pool,
		// OSV publishes most changes on the quarter hour, so run just after.
		jobs.Job{Name: "sync-osv", Every: 15 * time.Minute, Offset: 2 * time.Minute, Timeout: 5 * time.Minute,
			Run: func(ctx context.Context) (any, error) {
				result, err := osv.Sync(ctx, pool, client)
				if result.Upserted > 0 {
					v.Invalidate()
				}
				return result, err
			}},
		jobs.Job{Name: "sync-kev", Every: time.Hour, Offset: 7 * time.Minute, Timeout: 2 * time.Minute,
			Run: func(ctx context.Context) (any, error) {
				result, err := kev.Sync(ctx, pool, client)
				if result.Changed {
					v.Invalidate()
				}
				return result, err
			}},
		jobs.Job{Name: "cleanup", Every: 24 * time.Hour, Offset: 4*time.Hour + 10*time.Minute, Timeout: 2 * time.Minute,
			Run: func(ctx context.Context) (any, error) { return authService.Cleanup(ctx) }},
	)

	mux := http.NewServeMux()
	mux.Handle("GET /static/", assets.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := pool.Ping(ctx); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	runner.Register(mux, cfg.CronSecret)
	authService.Register(mux)
	mcpserver.Register(mux, cfg, pool, v, checker, authService)
	web.Register(mux, cfg, v, checker)
	return recovered(securityHeaders(cfg, mux)), runner
}

func securityHeaders(cfg *config.Config, next http.Handler) http.Handler {
	csp := []string{
		"default-src 'self'", "script-src 'self'", "style-src 'self'", "img-src 'self' data:", "font-src 'self'",
		"connect-src 'self'", "object-src 'none'", "base-uri 'self'", "frame-ancestors 'none'",
	}
	if cfg.HTTPS() {
		csp = append(csp, "upgrade-insecure-requests")
	}
	// The OAuth approval form redirects to the connecting app's callback URL,
	// which can be any host or a custom scheme, and browsers apply form-action to
	// that redirect. So /connect goes without it.
	connect := strings.Join(csp, "; ")
	policy := connect + "; form-action 'self'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", policy)
		if r.URL.Path == "/connect" {
			h.Set("Content-Security-Policy", connect)
		}
		if cfg.HTTPS() {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		}
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), browsing-topics=()")
		next.ServeHTTP(w, r)
	})
}

// recovered turns a panic into a 500. The log leaves out the request, which can
// hold package lists or tokens.
func recovered(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if p := recover(); p != nil {
				if err, ok := p.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					panic(p)
				}
				slog.Error("panic", "stack", string(debug.Stack()))
				http.Error(w, "Something went wrong on our side.", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// Run serves until ctx ends, then drains requests and jobs.
func Run(ctx context.Context, cfg *config.Config, pool *pgxpool.Pool) error {
	handler, runner := New(cfg, pool)
	srv := &http.Server{
		Addr: cfg.Addr, Handler: handler,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		// Checks and cron calls can take minutes.
		WriteTimeout: 6 * time.Minute, IdleTimeout: 2 * time.Minute,
		MaxHeaderBytes: 64 << 10,
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	jobsDone := make(chan struct{})
	go func() {
		defer close(jobsDone)
		if cfg.Scheduler {
			runner.Start(ctx)
		}
	}()
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()
	slog.Info("listening", "addr", cfg.Addr, "site", cfg.Origin(), "scheduler", cfg.Scheduler)
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err := srv.Shutdown(shutdown)
	select {
	case <-jobsDone:
	case <-shutdown.Done():
	}
	return err
}
