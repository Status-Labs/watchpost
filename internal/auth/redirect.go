package auth

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

const maxURILength = 500

var (
	// Printable ASCII without double quotes, angle brackets, backslashes or a fragment.
	// Browsers and Go disagree on how to read some of the rest, which could make
	// the host we check differ from the one the browser goes to.
	plainURI = regexp.MustCompile(`^[!$-;=?-\[\]_a-z~]+$`)

	// App schemes: reverse-DNS ones (RFC 8252, like com.example.app:) plus a few
	// MCP apps that use short schemes. Anything else could hand the browser to an
	// OS protocol handler (ms-msdt:, search-ms:, ...).
	appScheme = regexp.MustCompile(`^(cursor|vscode|vscode-insiders|windsurf|zed|[a-z][a-z0-9+-]*(\.[a-z0-9+-]+)+)$`)
)

// parseRedirect accepts https anywhere, http only on loopback (native apps, RFC
// 8252), or an app scheme. No fragments or embedded credentials.
func parseRedirect(s string) (*url.URL, bool) {
	if len(s) > maxURILength || !plainURI.MatchString(s) {
		return nil, false
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil {
		return nil, false
	}
	switch u.Scheme {
	case "https":
		return u, u.Hostname() != ""
	case "http":
		return u, isLoopback(u)
	}
	return u, appScheme.MatchString(u.Scheme)
}

func isLoopback(u *url.URL) bool {
	return slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, strings.ToLower(u.Hostname()))
}

// redirectMatches wants an exact match, except loopback redirects may use any
// port (RFC 8252 7.3).
func redirectMatches(registered []string, requested string) bool {
	if slices.Contains(registered, requested) {
		return true
	}
	req, ok := parseRedirect(requested)
	if !ok || req.Scheme != "http" {
		return false
	}
	path := func(u *url.URL) string { return "/" + strings.TrimPrefix(u.EscapedPath(), "/") }
	return slices.ContainsFunc(registered, func(s string) bool {
		reg, ok := parseRedirect(s)
		return ok && reg.Scheme == "http" && strings.EqualFold(reg.Hostname(), req.Hostname()) &&
			path(reg) == path(req) && reg.RawQuery == req.RawQuery
	})
}

// addParams sets query parameters (name, value, ...) on a redirect URI and
// leaves the rest of it exactly as the app registered it.
func addParams(uri string, params ...string) string {
	base, query, _ := strings.Cut(uri, "?")
	added := url.Values{}
	for i := 0; i < len(params); i += 2 {
		added.Set(params[i], params[i+1])
	}
	var pairs []string
	for pair := range strings.SplitSeq(query, "&") {
		name, _, _ := strings.Cut(pair, "=")
		if name, err := url.QueryUnescape(name); pair != "" && (err != nil || !added.Has(name)) {
			pairs = append(pairs, pair)
		}
	}
	return base + "?" + strings.Join(append(pairs, added.Encode()), "&")
}

// redirectHost is where a redirect goes, for showing to the user.
func redirectHost(uri string) string {
	u, err := url.Parse(uri)
	if err != nil {
		return ""
	}
	if u.Scheme == "http" || u.Scheme == "https" {
		return u.Host
	}
	return u.Scheme + "://" + u.Host
}
