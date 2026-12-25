// Package assets embeds and serves static files.
package assets

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed static
var embedded embed.FS

var (
	static, _ = fs.Sub(embedded, "static")
	versions  = hashAll()
)

func hashAll() map[string]string {
	out := map[string]string{}
	_ = fs.WalkDir(static, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(static, path)
		sum := sha256.Sum256(b)
		out[path] = hex.EncodeToString(sum[:6])
		return err
	})
	return out
}

// URL is the path of a static file, versioned by content so it can be cached forever.
func URL(name string) string { return "/static/" + name + "?v=" + versions[name] }

// Read returns a static file's contents.
func Read(name string) ([]byte, error) { return fs.ReadFile(static, name) }

func Handler() http.Handler {
	files := http.StripPrefix("/static/", http.FileServerFS(static))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/static/")
		version, ok := versions[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		// JS modules import each other without a version, so only versioned URLs are
		// immutable. Fonts have their version in the file name.
		cache := "public, max-age=300"
		if r.URL.Query().Get("v") == version || strings.HasSuffix(name, ".woff2") {
			cache = "public, max-age=31536000, immutable"
		}
		w.Header().Set("Cache-Control", cache)
		w.Header().Set("ETag", `"`+version+`"`)
		files.ServeHTTP(w, r)
	})
}
