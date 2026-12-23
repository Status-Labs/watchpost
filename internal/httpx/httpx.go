// Package httpx has response helpers shared by the HTTP handlers.
package httpx

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/a-h/templ"
)

// Public data, refreshed every 15 minutes by the sync. A CDN can serve cached copies.
const PublicCache = "public, s-maxage=900, stale-while-revalidate=3600"

// Private marks a response as never cacheable and never indexed.
func Private(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Robots-Tag", "noindex")
}

func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// HTML renders a component. It's buffered, so a render error is still a clean 500.
func HTML(w http.ResponseWriter, r *http.Request, status int, c templ.Component) {
	templ.Handler(c, templ.WithStatus(status)).ServeHTTP(w, r)
}

// ServerError logs an unexpected error and sends a plain 500. Errors are logged
// by operation and type of failure only; never pass request data in op.
func ServerError(w http.ResponseWriter, op string, err error) {
	slog.Error(op, "error", err)
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "Something went wrong on our side. Try again in a minute.", http.StatusInternalServerError)
}
