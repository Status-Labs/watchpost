package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/Status-Labs/watchpost/internal/db"
	"github.com/Status-Labs/watchpost/internal/text"
)

// A small OAuth 2.1 authorization server for the MCP endpoint, following the
// MCP authorization spec: public clients, PKCE (S256) required, Dynamic Client
// Registration, and tokens bound to the MCP server as their resource.
//
// There are no accounts. Approving a connection creates a new, empty workspace,
// so a malicious client that gets a user to approve it only gets an empty workspace.

const (
	// Scope is the only scope.
	Scope = "stack"
	// ResourcePath is the MCP endpoint that tokens are for.
	ResourcePath         = "/api/mcp/workspace"
	resourceMetadataPath = "/.well-known/oauth-protected-resource" + ResourcePath

	accessTokenTTL  = time.Hour
	refreshTokenTTL = 90 * 24 * time.Hour
	codeTTL         = 5 * time.Minute

	maxRedirectURIs = 5
	maxTokenLength  = 200
)

var (
	clientIDShape  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,100}$`)
	challengeShape = regexp.MustCompile(`^[A-Za-z0-9_-]{43,128}$`)
	verifierShape  = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
)

// oauthError is a failure to report to the app, in OAuth's format.
type oauthError struct {
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (e *oauthError) Error() string { return e.Description }

// ResourceURL is the MCP server that tokens are issued for.
func (s *Service) ResourceURL() string { return s.cfg.URL(ResourcePath) }

// ResourceMetadataURL tells apps where to sign in. It goes in the 401 response.
func (s *Service) ResourceMetadataURL() string { return s.cfg.URL(resourceMetadataPath) }

func (s *Service) isOurResource(resource string) bool {
	return resource == "" || strings.TrimRight(resource, "/") == s.ResourceURL()
}

// --- Client registration (RFC 7591) ---

type registration struct {
	RedirectURIs            []string `json:"redirect_uris"`
	ClientName              string   `json:"client_name"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
}

type registeredClient struct {
	ClientID                string   `json:"client_id"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
}

func (s *Service) registerClient(ctx context.Context, body []byte) (*registeredClient, error) {
	if !json.Valid(body) {
		return nil, &oauthError{"invalid_client_metadata", "The body must be JSON."}
	}
	var meta registration
	if err := json.Unmarshal(body, &meta); err != nil || len(meta.RedirectURIs) == 0 || len(meta.RedirectURIs) > maxRedirectURIs ||
		utf8.RuneCountInString(meta.ClientName) > 2_000 {
		return nil, &oauthError{"invalid_client_metadata", "Invalid metadata: redirect_uris (1 to 5 URIs) is required."}
	}
	for _, uri := range meta.RedirectURIs {
		if _, ok := parseRedirect(uri); !ok {
			return nil, &oauthError{"invalid_redirect_uri", "Redirect URIs must be https, http on localhost, or an app scheme."}
		}
	}
	if m := meta.TokenEndpointAuthMethod; m != "" && m != "none" {
		return nil, &oauthError{"invalid_client_metadata", "Only public clients are supported (token_endpoint_auth_method: none)."}
	}
	id, name := newClientID(), cleanName(meta.ClientName)
	if err := s.store.CreateOAuthClient(ctx, db.CreateOAuthClientParams{ID: id, Name: name, RedirectUris: meta.RedirectURIs}); err != nil {
		return nil, err
	}
	return &registeredClient{
		ClientID: id, ClientIDIssuedAt: time.Now().Unix(), ClientName: name, RedirectURIs: meta.RedirectURIs,
		TokenEndpointAuthMethod: "none", GrantTypes: []string{"authorization_code", "refresh_token"}, ResponseTypes: []string{"code"},
	}, nil
}

// cleanName makes an app's name one short line. It's still untrusted text.
func cleanName(s string) string {
	name := []rune(text.OneLine(s))
	if len(name) == 0 {
		return "An MCP app"
	}
	return string(name[:min(len(name), 60)])
}

// --- Authorization request (the /connect page) ---

// The parameters of an authorization request, in the order we check them. A
// param that wasn't sent is missing from the map, which differs from empty.
var authorizeParams = []struct {
	name  string
	valid func(string) bool
}{
	{"response_type", func(v string) bool { return v == "code" }},
	{"client_id", func(v string) bool { return v != "" && len(v) <= 100 }},
	{"redirect_uri", func(v string) bool { return v != "" && len(v) <= maxURILength }},
	{"code_challenge", func(v string) bool { return challengeShape.MatchString(v) }},
	{"code_challenge_method", func(v string) bool { return v == "S256" }},
	{"state", func(v string) bool { return utf8.RuneCountInString(v) <= 1000 }},
	{"scope", func(v string) bool { return len(v) <= 200 }},
	{"resource", func(v string) bool { return len(v) <= maxURILength }},
}

// authorization is an authorization request that passed every check.
type authorization struct {
	params     map[string]string
	clientName string
}

func (a *authorization) redirect(params ...string) string {
	if state, ok := a.params["state"]; ok {
		params = append(params, "state", state)
	}
	return addParams(a.params["redirect_uri"], params...)
}

// validateAuthorize's errors are shown on our own page, never sent to the
// redirect URI: an attacker could otherwise use us as an open redirect.
func (s *Service) validateAuthorize(ctx context.Context, params map[string]string) (*authorization, error) {
	for _, p := range authorizeParams {
		if !p.valid(params[p.name]) {
			return nil, &oauthError{"invalid_request", "The sign-in request is missing or has an invalid " + p.name + "."}
		}
	}
	unknown := &oauthError{"invalid_client", "This app isn't registered. Try connecting again from the app."}
	if !clientIDShape.MatchString(params["client_id"]) {
		return nil, unknown
	}
	client, err := s.store.GetOAuthClient(ctx, params["client_id"])
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, unknown
	}
	if err != nil {
		return nil, err
	}
	if !redirectMatches(client.RedirectUris, params["redirect_uri"]) {
		return nil, &oauthError{"invalid_redirect_uri", "The app's callback address doesn't match its registration."}
	}
	if !s.isOurResource(params["resource"]) {
		return nil, &oauthError{"invalid_request", "This sign-in is for a different server."}
	}
	return &authorization{params, client.Name}, nil
}

// approve creates a fresh workspace and a one-time code, and returns the URL
// that takes the code to the app.
func (s *Service) approve(ctx context.Context, a *authorization) (string, error) {
	code := newSecret(codePrefix)
	err := s.store.CreateWorkspaceWithCode(ctx, db.CreateWorkspaceWithCodeParams{
		CodeHash: hashSecret(code), ClientID: a.params["client_id"], RedirectUri: a.params["redirect_uri"],
		CodeChallenge: a.params["code_challenge"], ExpiresAt: time.Now().Add(codeTTL),
	})
	if err != nil {
		return "", err
	}
	return a.redirect("code", code, "iss", s.cfg.Origin()), nil
}

// --- Token endpoint ---

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

func (s *Service) exchangeToken(ctx context.Context, params map[string]string) (*tokenResponse, error) {
	switch params["grant_type"] {
	case "authorization_code":
		return s.exchangeCode(ctx, params)
	case "refresh_token":
		return s.refresh(ctx, params)
	}
	return nil, &oauthError{"unsupported_grant_type", "Use authorization_code or refresh_token."}
}

func sized(s string, max int) bool { return s != "" && len(s) <= max }

var errWrongResource = &oauthError{"invalid_grant", "Tokens can only be issued for this server's MCP endpoint."}

func (s *Service) exchangeCode(ctx context.Context, p map[string]string) (*tokenResponse, error) {
	if !sized(p["code"], maxTokenLength) || !sized(p["redirect_uri"], maxURILength) || !sized(p["client_id"], 100) ||
		!verifierShape.MatchString(p["code_verifier"]) || len(p["resource"]) > maxURILength {
		return nil, &oauthError{"invalid_request", "Missing or invalid code, redirect_uri, client_id or code_verifier."}
	}
	if !s.isOurResource(p["resource"]) {
		return nil, errWrongResource
	}
	// From here on the code is used up, even if a check below fails.
	code, err := s.store.TakeAuthCode(ctx, hashSecret(p["code"]))
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	switch {
	case err != nil || code.ExpiresAt.Before(time.Now()):
		return nil, &oauthError{"invalid_grant", "The code is invalid or expired."}
	case code.ClientID != p["client_id"] || code.RedirectUri != p["redirect_uri"]:
		return nil, &oauthError{"invalid_grant", "The code was issued to a different client or redirect URI."}
	case subtle.ConstantTimeCompare([]byte(pkceChallenge(p["code_verifier"])), []byte(code.CodeChallenge)) != 1:
		return nil, &oauthError{"invalid_grant", "PKCE verification failed."}
	}
	issued, row := newTokens(code.WorkspaceID, code.ClientID, uuid.New().String())
	if err := s.store.CreateTokenPair(ctx, *row); err != nil {
		return nil, err
	}
	return issued, nil
}

func (s *Service) refresh(ctx context.Context, p map[string]string) (*tokenResponse, error) {
	if !sized(p["refresh_token"], maxTokenLength) || !sized(p["client_id"], 100) || len(p["resource"]) > maxURILength {
		return nil, &oauthError{"invalid_request", "Missing or invalid refresh_token or client_id."}
	}
	if !s.isOurResource(p["resource"]) {
		return nil, errWrongResource
	}
	var issued *tokenResponse
	var refused *oauthError
	err := s.store.UpdateGrant(ctx, hashSecret(p["refresh_token"]), func(t *db.Token) (change grantChange) {
		used := &oauthError{"invalid_grant", "The refresh token is invalid or was already used."}
		switch {
		case t == nil || t.Kind != "refresh":
			refused = used
		case t.RotatedAt != nil:
			// A used refresh token presented again means it may have been stolen:
			// revoke everything issued from that approval.
			refused, change.revoke = used, true
		case t.ClientID == nil || *t.ClientID != p["client_id"] || t.GrantID == nil:
			refused = &oauthError{"invalid_grant", "The refresh token was issued to a different client."}
		case t.ExpiresAt != nil && t.ExpiresAt.Before(time.Now()):
			refused = &oauthError{"invalid_grant", "The refresh token has expired."}
		default:
			issued, change.rotate = newTokens(t.WorkspaceID, *t.ClientID, *t.GrantID)
		}
		return change
	})
	if err != nil {
		return nil, err
	}
	if refused != nil {
		return nil, refused
	}
	return issued, nil
}

// newTokens makes a token pair: what the app gets, and the hashes we store.
func newTokens(workspaceID, clientID, grantID string) (*tokenResponse, *db.CreateTokenPairParams) {
	access, refresh := newSecret(accessPrefix), newSecret(refreshPrefix)
	now := time.Now()
	accessExpires, refreshExpires := now.Add(accessTokenTTL), now.Add(refreshTokenTTL)
	return &tokenResponse{access, "Bearer", int(accessTokenTTL.Seconds()), refresh, Scope}, &db.CreateTokenPairParams{
		WorkspaceID: workspaceID, ClientID: &clientID, GrantID: &grantID,
		AccessHash: hashSecret(access), AccessExpiresAt: &accessExpires,
		RefreshHash: hashSecret(refresh), RefreshExpiresAt: &refreshExpires,
	}
}

// revokeToken ends the token's whole grant (RFC 7009). Unknown tokens are not
// an error, per the RFC.
func (s *Service) revokeToken(ctx context.Context, token string) error {
	return s.store.UpdateGrant(ctx, hashSecret(token), func(*db.Token) grantChange { return grantChange{revoke: true} })
}

// createKey makes a workspace with a static key, for apps without OAuth.
func (s *Service) createKey(ctx context.Context) (string, error) {
	key := newSecret(keyPrefix)
	return key, s.store.CreateWorkspaceWithKey(ctx, hashSecret(key))
}

// --- Verifying bearer tokens ---

// VerifyBearer returns the workspace an access token or static key opens, or ""
// if it isn't valid.
func (s *Service) VerifyBearer(ctx context.Context, token string) (workspaceID string, err error) {
	if len(token) > maxTokenLength || !strings.HasPrefix(token, accessPrefix) && !strings.HasPrefix(token, keyPrefix) {
		return "", nil
	}
	t, err := s.store.GetToken(ctx, hashSecret(token))
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if t.Kind != "access" && t.Kind != "key" || t.ExpiresAt != nil && !t.ExpiresAt.After(time.Now()) {
		return "", nil
	}
	// Activity keeps a workspace from being deleted after 90 idle days.
	return t.WorkspaceID, s.store.TouchWorkspace(ctx, t.WorkspaceID)
}
