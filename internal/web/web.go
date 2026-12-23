// Package web serves the public pages, feeds and JSON API.
package web

import (
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"github.com/a-h/templ"

	"github.com/Status-Labs/watchpost/internal/config"
	"github.com/Status-Labs/watchpost/internal/httpx"
	"github.com/Status-Labs/watchpost/internal/stacks"
	"github.com/Status-Labs/watchpost/internal/vulns"
)

const (
	homePriority = 10
	homeLatest   = 15
	previewSize  = 10
)

type Handler struct {
	cfg     *config.Config
	vulns   *vulns.Service
	checker *stacks.Checker
}

func Register(mux *http.ServeMux, cfg *config.Config, v *vulns.Service, checker *stacks.Checker) {
	h := &Handler{cfg, v, checker}
	mux.HandleFunc("GET /", h.home)
	mux.HandleFunc("GET /vulns", h.list)
	mux.HandleFunc("GET /vulns/{id}", h.vuln)
	mux.HandleFunc("GET /rss", h.rss)
	mux.HandleFunc("GET /check", h.static(checkPage(cfg)))
	mux.HandleFunc("GET /docs", h.static(docsPage(cfg)))

	mux.HandleFunc("GET /feed.xml", h.feed)
	mux.HandleFunc("GET /api/vulns/{id}", h.vulnAPI)
	mux.HandleFunc("GET /api/vulns/{id}/markdown", func(w http.ResponseWriter, r *http.Request) { h.vulnMarkdown(w, r, r.PathValue("id")) })
	mux.HandleFunc("POST /api/check", h.check)

	mux.HandleFunc("GET /llms.txt", h.llmsTxt)
	mux.HandleFunc("GET /robots.txt", h.robots)
	mux.HandleFunc("GET /sitemap.xml", h.sitemapIndex)
	mux.HandleFunc("GET /sitemaps/{name}", h.sitemap)
	mux.HandleFunc("GET /manifest.webmanifest", h.manifest)
	mux.HandleFunc("GET /.well-known/security.txt", h.securityTxt)
	mux.HandleFunc("GET /favicon.ico", icon("icon-192.png", "image/png"))
	mux.HandleFunc("GET /icon.svg", icon("icon.svg", "image/svg+xml"))
	mux.HandleFunc("GET /icon-192.png", icon("icon-192.png", "image/png"))
	mux.HandleFunc("GET /icon-512.png", icon("icon-512.png", "image/png"))
	mux.HandleFunc("GET /apple-icon.png", icon("apple-icon.png", "image/png"))
}

// page sends HTML that depends on the clock or the query string.
func page(w http.ResponseWriter, r *http.Request, status int, c templ.Component) {
	w.Header().Set("Cache-Control", "no-cache")
	httpx.HTML(w, r, status, c)
}

func (h *Handler) static(c templ.Component) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", httpx.PublicCache)
		httpx.HTML(w, r, http.StatusOK, c)
	}
}

func (h *Handler) notFound(w http.ResponseWriter, r *http.Request) {
	page(w, r, http.StatusNotFound, notFoundPage(h.cfg))
}

// home also catches every path nothing else matches.
func (h *Handler) home(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		h.notFound(w, r)
		return
	}
	overview, err := h.vulns.Overview(r.Context(), homePriority, homeLatest)
	if err != nil {
		httpx.ServerError(w, "load overview", err)
		return
	}
	page(w, r, http.StatusOK, homePage(h.cfg, overview))
}

// isFragment reports whether htmx asked for just the results area.
func isFragment(r *http.Request) bool {
	return r.Header.Get("HX-Request") == "true" && r.Header.Get("HX-History-Restore-Request") != "true"
}

// currentURL is the page an htmx request came from.
func currentURL(r *http.Request) *url.URL {
	u, err := url.Parse(r.Header.Get("HX-Current-URL"))
	if err != nil {
		return &url.URL{}
	}
	return u
}

// setURL gives the browser the short URL of a filtered view. Typing replaces the
// history entry, so Back doesn't step through keystrokes.
func setURL(w http.ResponseWriter, r *http.Request, target string) {
	header := "HX-Push-Url"
	switch r.Header.Get("HX-Trigger-Name") {
	case "q", "package":
		header = "HX-Replace-Url"
	}
	if currentURL(r).RequestURI() == target {
		header = "HX-Replace-Url"
	}
	w.Header().Set(header, target)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	params := r.URL.Query()
	view := vulns.Parse(params, vulns.ListDefaults)
	// Entering or leaving the exploited view resets severity to that view's
	// default: CISA publishes no scores.
	reset := false
	if isFragment(r) && r.Header.Get("HX-Trigger-Name") == "type" {
		previous := vulns.Parse(currentURL(r).Query(), vulns.ListDefaults).Filter.Kind
		reset = previous != view.Filter.Kind && (previous == "exploited" || view.Filter.Kind == "exploited")
	}
	if reset {
		params.Del("severity")
		view = vulns.Parse(params, vulns.ListDefaults)
	}

	// One extra row says whether a next page exists.
	rows, err := h.vulns.List(r.Context(), view.Filter, view.Sort, view.Page, vulns.PageSize+1)
	if err != nil {
		httpx.ServerError(w, "list vulnerabilities", err)
		return
	}
	l := listing{view: view, rows: rows[:min(len(rows), vulns.PageSize)], hasNext: len(rows) > vulns.PageSize && view.Page < vulns.MaxPage}
	w.Header().Set("Vary", "HX-Request")
	if isFragment(r) {
		setURL(w, r, "/vulns"+view.Query(vulns.ListDefaults))
		page(w, r, http.StatusOK, vulnsFragment(l, reset))
		return
	}
	page(w, r, http.StatusOK, vulnsPage(h.cfg, l))
}

func feedView(f vulns.Filter) vulns.View { return vulns.View{Filter: f, Sort: "newest", Page: 1} }

func (h *Handler) rss(w http.ResponseWriter, r *http.Request) {
	params := r.URL.Query()
	// People separate package names with spaces too. No package name has one.
	for i, names := range params["package"] {
		params["package"][i] = strings.Join(strings.FieldsFunc(names, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }), ",")
	}
	// The feed's own defaults: no severity default, unlike the list page.
	f := vulns.Parse(params, vulns.Defaults{}).Filter
	rows, err := h.vulns.List(r.Context(), f, "newest", 1, previewSize)
	if err != nil {
		httpx.ServerError(w, "list feed preview", err)
		return
	}
	query := feedView(f).Query(vulns.Defaults{})
	b := feedBuilder{filter: f, feedURL: h.cfg.URL("/feed.xml" + query), rows: rows}
	w.Header().Set("Vary", "HX-Request")
	if isFragment(r) {
		setURL(w, r, "/rss"+query)
		page(w, r, http.StatusOK, feedFragment(b))
		return
	}
	page(w, r, http.StatusOK, rssPage(h.cfg, b))
}

// vuln serves /vulns/{id} and /vulns/{id}.md: ServeMux can't match a suffix.
func (h *Handler) vuln(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id, ok := strings.CutSuffix(id, ".md"); ok {
		h.vulnMarkdown(w, r, id)
		return
	}
	found, err := h.vulns.Lookup(r.Context(), id)
	if err != nil {
		httpx.ServerError(w, "look up vulnerability", err)
		return
	}
	var c templ.Component
	switch {
	case found.Vuln != nil:
		c = vulnPage(h.cfg, found.Vuln)
	case found.Exploit != nil:
		c = kevPage(h.cfg, found.Exploit)
	case len(found.AliasMatches) > 1:
		c = aliasPage(h.cfg, id, found.AliasMatches)
	case len(found.AliasMatches) == 1:
		// Browsers keep a 308 indefinitely, but another advisory can claim the alias later.
		w.Header().Set("Cache-Control", "no-cache")
		http.Redirect(w, r, config.VulnPath(found.AliasMatches[0]), http.StatusPermanentRedirect)
		return
	default:
		h.notFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", httpx.PublicCache)
	httpx.HTML(w, r, http.StatusOK, c)
}
