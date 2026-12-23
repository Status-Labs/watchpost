package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Status-Labs/watchpost/internal/httpx"
)

const maxBody = 10_000

// allowCORS is for the public OAuth endpoints, which MCP apps (sometimes
// browser-based) call without credentials.
func allowCORS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "Content-Type, Authorization, MCP-Protocol-Version")
		next(w, r)
	}
}

// sameOriginOnly stops other sites from creating workspaces or approving
// connections in a visitor's browser. It's stricter than net/http's
// CrossOriginProtection, which lets requests without either header through.
func (s *Service) sameOriginOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Every current browser sends Sec-Fetch-Site. Origin is the fallback; with
		// our no-referrer policy, browsers send "null" there for form posts.
		same := r.Header.Get("Origin") == s.cfg.Origin()
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
			same = site == "same-origin"
		}
		if !same {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func noStoreJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	httpx.JSON(w, status, v)
}

func fail(w http.ResponseWriter, op string, err error) {
	var oe *oauthError
	if !errors.As(err, &oe) {
		httpx.ServerError(w, op, err)
		return
	}
	status := http.StatusBadRequest
	if oe.Code == "invalid_client" {
		status = http.StatusUnauthorized
	}
	noStoreJSON(w, status, oe)
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
		return nil, &oauthError{"invalid_request", "Request body too large."}
	}
	if err != nil {
		return nil, &oauthError{"invalid_request", "Couldn't read the request body."}
	}
	return body, nil
}

// readForm reads form fields, or the string fields of a JSON object.
func readForm(w http.ResponseWriter, r *http.Request) (map[string]string, error) {
	body, err := readBody(w, r)
	if err != nil {
		return nil, err
	}
	form := map[string]string{}
	if !strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		// Malformed pairs are skipped.
		values, _ := url.ParseQuery(string(body))
		for name, v := range values {
			form[name] = strings.ToValidUTF8(v[len(v)-1], "\uFFFD")
		}
		return form, nil
	}
	var parsed any
	if len(body) > 0 && json.Unmarshal(body, &parsed) != nil {
		return nil, &oauthError{"invalid_request", "The body isn't valid JSON."}
	}
	fields, _ := parsed.(map[string]any)
	for name, v := range fields {
		if v, ok := v.(string); ok {
			form[name] = v
		}
	}
	return form, nil
}

// detached lets a token change finish when the app hangs up partway: a code or
// refresh token can't be used twice, and reuse must still revoke the grant.
func detached(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Second)
}

func (s *Service) handleRegister(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(w, r)
	if err != nil {
		fail(w, "oauth register", err)
		return
	}
	client, err := s.registerClient(r.Context(), body)
	if err != nil {
		fail(w, "oauth register", err)
		return
	}
	noStoreJSON(w, http.StatusCreated, client)
}

func (s *Service) handleToken(w http.ResponseWriter, r *http.Request) {
	form, err := readForm(w, r)
	if err != nil {
		fail(w, "oauth token", err)
		return
	}
	ctx, cancel := detached(r)
	defer cancel()
	issued, err := s.exchangeToken(ctx, form)
	if err != nil {
		fail(w, "oauth token", err)
		return
	}
	noStoreJSON(w, http.StatusOK, issued)
}

// handleRevoke answers 200 even for unknown tokens (RFC 7009).
func (s *Service) handleRevoke(w http.ResponseWriter, r *http.Request) {
	form, err := readForm(w, r)
	if err != nil {
		fail(w, "oauth revoke", err)
		return
	}
	if sized(form["token"], maxTokenLength) {
		ctx, cancel := detached(r)
		defer cancel()
		if err := s.revokeToken(ctx, form["token"]); err != nil {
			fail(w, "oauth revoke", err)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}

// handleServerMetadata serves RFC 8414 metadata, which MCP apps read to find
// the sign-in, token and registration endpoints.
func (s *Service) handleServerMetadata(w http.ResponseWriter, r *http.Request) {
	httpx.JSON(w, http.StatusOK, map[string]any{
		"issuer":                                         s.cfg.Origin(),
		"authorization_endpoint":                         s.cfg.URL("/connect"),
		"token_endpoint":                                 s.cfg.URL("/oauth/token"),
		"registration_endpoint":                          s.cfg.URL("/oauth/register"),
		"revocation_endpoint":                            s.cfg.URL("/oauth/revoke"),
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"revocation_endpoint_auth_methods_supported":     []string{"none"},
		"scopes_supported":                               []string{Scope},
		"authorization_response_iss_parameter_supported": true,
		// Client ID Metadata Documents would mean fetching a URL the client
		// chooses; we don't make requests to user-supplied URLs.
		"client_id_metadata_document_supported": false,
	})
}

// handleResourceMetadata serves RFC 9728 metadata, which tells MCP apps which
// authorization server issues tokens for the workspace endpoint.
func (s *Service) handleResourceMetadata(w http.ResponseWriter, r *http.Request) {
	httpx.JSON(w, http.StatusOK, map[string]any{
		"resource":                 s.ResourceURL(),
		"authorization_servers":    []string{s.cfg.Origin()},
		"scopes_supported":         []string{Scope},
		"bearer_methods_supported": []string{"header"},
		"resource_name":            s.cfg.SiteName,
		"resource_documentation":   s.cfg.URL("/docs#mcp"),
	})
}

// handleConnect is the approval page. An MCP app opens it in the browser;
// approving creates a new, empty workspace and sends a one-time code back.
func (s *Service) handleConnect(w http.ResponseWriter, r *http.Request) {
	httpx.Private(w)
	params := map[string]string{}
	for name, v := range r.URL.Query() {
		params[name] = strings.ToValidUTF8(v[0], "\uFFFD")
	}
	a, err := s.validateAuthorize(r.Context(), params)
	if oe := (*oauthError)(nil); errors.As(err, &oe) {
		httpx.HTML(w, r, http.StatusBadRequest, connectProblem(s.cfg, oe.Description))
		return
	}
	if err != nil {
		httpx.ServerError(w, "connect", err)
		return
	}
	httpx.HTML(w, r, http.StatusOK, connectPage(s.cfg, a))
}

func (s *Service) handleApprove(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	form, err := readForm(w, r)
	var location string
	if err == nil {
		location, err = s.decide(r.Context(), form)
	}
	if oe := (*oauthError)(nil); errors.As(err, &oe) {
		http.Error(w, oe.Description, http.StatusBadRequest)
		return
	}
	if err != nil {
		httpx.ServerError(w, "approve", err)
		return
	}
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusSeeOther)
}

// decide returns where to send the browser after the user approves or cancels.
func (s *Service) decide(ctx context.Context, form map[string]string) (string, error) {
	a, err := s.validateAuthorize(ctx, form)
	if err != nil {
		return "", err
	}
	if form["decision"] != "approve" {
		return a.redirect("error", "access_denied"), nil
	}
	return s.approve(ctx, a)
}

func (s *Service) handleKeyPage(w http.ResponseWriter, r *http.Request) {
	httpx.Private(w)
	httpx.HTML(w, r, http.StatusOK, keyPage(s.cfg, s.ResourceURL(), ""))
}

// handleCreateKey shows the key once, in the response to the form. Only its
// hash is stored.
func (s *Service) handleCreateKey(w http.ResponseWriter, r *http.Request) {
	httpx.Private(w)
	key, err := s.createKey(r.Context())
	if err != nil {
		httpx.ServerError(w, "create key", err)
		return
	}
	httpx.HTML(w, r, http.StatusOK, keyPage(s.cfg, s.ResourceURL(), key))
}
