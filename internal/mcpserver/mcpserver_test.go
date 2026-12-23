package mcpserver

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Status-Labs/watchpost/internal/config"
)

func TestEndpoint(t *testing.T) {
	echo := endpoint(config.ForSite("https://site.example"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, r.Body)
	}))
	tests := []struct {
		name, origin, body string
		status             int
	}{
		{"single call", "", ` {"a":1}`, 200},
		{"own origin", "https://site.example", "{}", 200},
		{"empty body", "", "", 200},
		{"other origin", "https://evil.example", "{}", 403},
		{"opaque origin", "null", "{}", 403},
		{"batch", "", `[{"a":1},{"a":2}]`, 400},
		{"batch after whitespace", "", "\r\n\t [{}]", 400},
		{"batch hidden behind padding", "", strings.Repeat(" ", 10_000) + "[{}]", 400},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/api/mcp", strings.NewReader(tt.body))
			if tt.origin != "" {
				r.Header.Set("Origin", tt.origin)
			}
			w := httptest.NewRecorder()
			echo.ServeHTTP(w, r)
			if w.Code != tt.status {
				t.Fatalf("got %d, want %d", w.Code, tt.status)
			}
			if tt.status == 200 && w.Body.String() != tt.body {
				t.Errorf("body changed: %q", w.Body)
			}
			if got := w.Header().Get("Cache-Control"); got != "private, no-store" {
				t.Errorf("Cache-Control = %q", got)
			}
		})
	}
}
