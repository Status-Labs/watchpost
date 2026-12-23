package auth

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Status-Labs/watchpost/internal/config"
	"github.com/Status-Labs/watchpost/internal/db"
)

// fakeStore keeps the same promises as pgStore: each method is atomic.
type fakeStore struct {
	mu      sync.Mutex
	clients map[string]db.OauthClient
	codes   map[string]db.AuthCode
	tokens  map[string]db.Token
	touched int
}

func newTestService() (*Service, *fakeStore) {
	f := &fakeStore{clients: map[string]db.OauthClient{}, codes: map[string]db.AuthCode{}, tokens: map[string]db.Token{}}
	return &Service{cfg: config.ForSite("http://localhost:3000"), store: f}, f
}

func (f *fakeStore) CreateOAuthClient(_ context.Context, p db.CreateOAuthClientParams) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clients[p.ID] = db.OauthClient{ID: p.ID, Name: p.Name, RedirectUris: p.RedirectUris}
	return nil
}

func (f *fakeStore) GetOAuthClient(_ context.Context, id string) (db.OauthClient, error) {
	return get(f, f.clients, id)
}

func (f *fakeStore) CreateWorkspaceWithCode(_ context.Context, p db.CreateWorkspaceWithCodeParams) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.codes[p.CodeHash] = db.AuthCode{
		CodeHash: p.CodeHash, ClientID: p.ClientID, WorkspaceID: "workspace-" + p.CodeHash,
		RedirectUri: p.RedirectUri, CodeChallenge: p.CodeChallenge, ExpiresAt: p.ExpiresAt,
	}
	return nil
}

func (f *fakeStore) CreateWorkspaceWithKey(_ context.Context, hash string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens[hash] = db.Token{Hash: hash, Kind: "key", WorkspaceID: "workspace-" + hash}
	return nil
}

func (f *fakeStore) TakeAuthCode(_ context.Context, hash string) (db.AuthCode, error) {
	code, err := get(f, f.codes, hash)
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.codes, hash)
	return code, err
}

func (f *fakeStore) CreateTokenPair(_ context.Context, p db.CreateTokenPairParams) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.add(p)
	return nil
}

func (f *fakeStore) add(p db.CreateTokenPairParams) {
	f.tokens[p.AccessHash] = db.Token{Hash: p.AccessHash, Kind: "access", WorkspaceID: p.WorkspaceID, ClientID: p.ClientID, GrantID: p.GrantID, ExpiresAt: p.AccessExpiresAt}
	f.tokens[p.RefreshHash] = db.Token{Hash: p.RefreshHash, Kind: "refresh", WorkspaceID: p.WorkspaceID, ClientID: p.ClientID, GrantID: p.GrantID, ExpiresAt: p.RefreshExpiresAt}
}

func (f *fakeStore) GetToken(_ context.Context, hash string) (db.Token, error) {
	return get(f, f.tokens, hash)
}

func (f *fakeStore) TouchWorkspace(context.Context, string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.touched++
	return nil
}

func (f *fakeStore) UpdateGrant(_ context.Context, hash string, decide func(*db.Token) grantChange) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.tokens[hash]
	if !ok {
		decide(nil)
		return nil
	}
	change := decide(&t)
	inGrant := func(o db.Token) bool { return t.GrantID != nil && o.GrantID != nil && *o.GrantID == *t.GrantID }
	switch {
	case change.revoke:
		maps.DeleteFunc(f.tokens, func(h string, o db.Token) bool { return h == hash || inGrant(o) })
	case change.rotate != nil:
		t.RotatedAt = new(time.Now())
		f.tokens[hash] = t
		maps.DeleteFunc(f.tokens, func(_ string, o db.Token) bool { return o.Kind == "access" && inGrant(o) })
		f.add(*change.rotate)
	}
	return nil
}

// expire backdates every code and token of a kind ("code" for codes).
func (f *fakeStore) expire(kind string) {
	past := time.Now().Add(-time.Second)
	for h, c := range f.codes {
		if kind == "code" {
			c.ExpiresAt = past
			f.codes[h] = c
		}
	}
	for h, t := range f.tokens {
		if t.Kind == kind {
			t.ExpiresAt = &past
			f.tokens[h] = t
		}
	}
}

func get[V any](f *fakeStore, m map[string]V, key string) (V, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := m[key]
	if !ok {
		return v, pgx.ErrNoRows
	}
	return v, nil
}

const (
	registeredURI = "http://127.0.0.1:33418/callback"
	requestedURI  = "http://127.0.0.1:50123/callback"
)

func register(t *testing.T, s *Service, uris ...string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"client_name": "Test app", "redirect_uris": uris})
	client, err := s.registerClient(t.Context(), body)
	if err != nil {
		t.Fatal(err)
	}
	return client.ClientID
}

// signIn runs the browser half of the flow (register, open /connect, approve)
// and returns the token request that finishes it.
func signIn(t *testing.T, s *Service) (grant map[string]string, redirect *url.URL) {
	t.Helper()
	id, verifier := register(t, s, registeredURI), randomString(32)
	a, err := s.validateAuthorize(t.Context(), map[string]string{
		"response_type": "code", "client_id": id, "redirect_uri": requestedURI,
		"code_challenge": pkceChallenge(verifier), "code_challenge_method": "S256",
		"state": "xyz", "resource": "http://localhost:3000/api/mcp/workspace",
	})
	if err != nil {
		t.Fatal(err)
	}
	location, err := s.approve(t.Context(), a)
	if err != nil {
		t.Fatal(err)
	}
	redirect, err = url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"grant_type": "authorization_code", "client_id": id, "code": redirect.Query().Get("code"),
		"code_verifier": verifier, "redirect_uri": requestedURI,
	}, redirect
}

func exchange(t *testing.T, s *Service, params map[string]string) *tokenResponse {
	t.Helper()
	issued, err := s.exchangeToken(t.Context(), params)
	if err != nil {
		t.Fatal(err)
	}
	return issued
}

func refreshGrant(client, token string) map[string]string {
	return map[string]string{"grant_type": "refresh_token", "client_id": client, "refresh_token": token}
}

func wantError(t *testing.T, err error, substring string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), substring) {
		t.Errorf("got error %v, want one with %q", err, substring)
	}
}

func works(t *testing.T, s *Service, token string) bool {
	t.Helper()
	id, err := s.VerifyBearer(t.Context(), token)
	if err != nil {
		t.Fatal(err)
	}
	return id != ""
}

// with returns a copy of params with some replaced (name, value, ...).
func with(params map[string]string, changes ...string) map[string]string {
	out := maps.Clone(params)
	for i := 0; i < len(changes); i += 2 {
		out[changes[i]] = changes[i+1]
	}
	return out
}

func TestPKCEChallenge(t *testing.T) {
	// The example in RFC 7636, appendix B.
	if got := pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Errorf("got %s", got)
	}
}

func TestSignIn(t *testing.T) {
	s, f := newTestService()
	grant, redirect := signIn(t, s)
	// Loopback redirects may use any port; state and issuer come back.
	if redirect.Port() != "50123" || redirect.Query().Get("state") != "xyz" || redirect.Query().Get("iss") != "http://localhost:3000" {
		t.Errorf("redirect: %s", redirect)
	}
	issued := exchange(t, s, grant)
	if !strings.HasPrefix(issued.AccessToken, "wpa_") || !strings.HasPrefix(issued.RefreshToken, "wpr_") || !strings.HasPrefix(grant["code"], "wpc_") {
		t.Errorf("wrong prefixes: %+v", issued)
	}
	if !works(t, s, issued.AccessToken) || f.touched != 1 {
		t.Error("access token doesn't work")
	}
	// Only hashes are stored.
	if _, ok := f.tokens[hashSecret(issued.AccessToken)]; !ok || f.tokens[issued.AccessToken].Hash != "" {
		t.Error("token not stored by hash")
	}
}

func TestExchangeCodeRefuses(t *testing.T) {
	for name, tt := range map[string]struct {
		changes []string
		expired bool
		want    string
		// Whether the attempt uses up the code.
		burns bool
	}{
		"wrong verifier":     {changes: []string{"code_verifier", strings.Repeat("x", 43)}, want: "PKCE", burns: true},
		"another client":     {changes: []string{"client_id", "wpcl_other"}, want: "different client", burns: true},
		"another redirect":   {changes: []string{"redirect_uri", registeredURI}, want: "redirect URI", burns: true},
		"expired":            {expired: true, want: "expired", burns: true},
		"unknown code":       {changes: []string{"code", "wpc_unknown"}, want: "invalid or expired"},
		"missing verifier":   {changes: []string{"code_verifier", ""}, want: "Missing or invalid"},
		"another resource":   {changes: []string{"resource", "https://other.example/mcp"}, want: "this server's MCP endpoint"},
		"another grant type": {changes: []string{"grant_type", "password"}, want: "Use authorization_code"},
	} {
		t.Run(name, func(t *testing.T) {
			s, f := newTestService()
			grant, _ := signIn(t, s)
			if tt.expired {
				f.expire("code")
			}
			_, err := s.exchangeToken(t.Context(), with(grant, tt.changes...))
			wantError(t, err, tt.want)
			_, err = s.exchangeToken(t.Context(), grant)
			if (err != nil) != tt.burns {
				t.Errorf("retry with the right request: %v, want used up = %v", err, tt.burns)
			}
		})
	}
}

func TestCodeWorksOnce(t *testing.T) {
	s, _ := newTestService()
	grant, _ := signIn(t, s)
	exchange(t, s, grant)
	_, err := s.exchangeToken(t.Context(), grant)
	wantError(t, err, "invalid or expired")
}

func TestRefreshRotation(t *testing.T) {
	s, _ := newTestService()
	grant, _ := signIn(t, s)
	client := grant["client_id"]
	first := exchange(t, s, grant)
	second := exchange(t, s, refreshGrant(client, first.RefreshToken))
	if works(t, s, first.AccessToken) || !works(t, s, second.AccessToken) {
		t.Error("refreshing should replace the access token")
	}

	// Replaying the first refresh token looks like theft: everything from this
	// approval stops working.
	_, err := s.exchangeToken(t.Context(), refreshGrant(client, first.RefreshToken))
	wantError(t, err, "already used")
	if works(t, s, second.AccessToken) {
		t.Error("access token survived refresh token reuse")
	}
	_, err = s.exchangeToken(t.Context(), refreshGrant(client, second.RefreshToken))
	wantError(t, err, "invalid")
}

func TestConcurrentRefresh(t *testing.T) {
	s, f := newTestService()
	grant, _ := signIn(t, s)
	issued := exchange(t, s, grant)
	var wg sync.WaitGroup
	var mu sync.Mutex
	won := 0
	for range 8 {
		wg.Go(func() {
			if _, err := s.exchangeToken(t.Context(), refreshGrant(grant["client_id"], issued.RefreshToken)); err == nil {
				mu.Lock()
				defer mu.Unlock()
				won++
			}
		})
	}
	wg.Wait()
	if won != 1 || len(f.tokens) != 0 {
		t.Errorf("%d refreshes succeeded and %d tokens are left, want 1 and 0", won, len(f.tokens))
	}
}

func TestRefreshRefuses(t *testing.T) {
	s, f := newTestService()
	grant, _ := signIn(t, s)
	client := grant["client_id"]
	issued := exchange(t, s, grant)

	_, err := s.exchangeToken(t.Context(), refreshGrant("wpcl_other", issued.RefreshToken))
	wantError(t, err, "different client")
	_, err = s.exchangeToken(t.Context(), refreshGrant(client, issued.AccessToken))
	wantError(t, err, "invalid")
	_, err = s.exchangeToken(t.Context(), with(refreshGrant(client, issued.RefreshToken), "resource", "https://other.example"))
	wantError(t, err, "this server's MCP endpoint")
	// None of those used up the token or ended the grant.
	if !works(t, s, issued.AccessToken) {
		t.Error("a refused refresh ended the grant")
	}
	f.expire("refresh")
	_, err = s.exchangeToken(t.Context(), refreshGrant(client, issued.RefreshToken))
	wantError(t, err, "expired")
}

func TestVerifyBearer(t *testing.T) {
	s, f := newTestService()
	grant, _ := signIn(t, s)
	issued := exchange(t, s, grant)
	key, err := s.createKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for token, want := range map[string]bool{
		issued.AccessToken: true, key: true, issued.RefreshToken: false, "": false,
		"wpa_unknown": false, "wpa_" + strings.Repeat("a", 300): false,
	} {
		if got := works(t, s, token); got != want {
			t.Errorf("%.8s… works = %v, want %v", token, got, want)
		}
	}
	f.expire("access")
	if works(t, s, issued.AccessToken) {
		t.Error("expired access token works")
	}
}

func TestRevoke(t *testing.T) {
	s, _ := newTestService()
	grant, _ := signIn(t, s)
	issued := exchange(t, s, grant)
	key, _ := s.createKey(t.Context())
	for _, token := range []string{"wpa_unknown", issued.RefreshToken} {
		if err := s.revokeToken(t.Context(), token); err != nil {
			t.Fatal(err)
		}
	}
	if works(t, s, issued.AccessToken) {
		t.Error("revoking the refresh token should end the whole grant")
	}
	if !works(t, s, key) {
		t.Error("revoking a grant ended an unrelated key")
	}
	if err := s.revokeToken(t.Context(), key); err != nil || works(t, s, key) {
		t.Error("key still works after revoking it")
	}
}

func TestValidateAuthorize(t *testing.T) {
	s, _ := newTestService()
	base := map[string]string{
		"response_type": "code", "client_id": register(t, s, "https://app.example/callback"), "redirect_uri": "https://app.example/callback",
		"code_challenge": strings.Repeat("a", 43), "code_challenge_method": "S256",
	}
	if _, err := s.validateAuthorize(t.Context(), base); err != nil {
		t.Error(err)
	}
	for _, tt := range []struct{ name, value, want string }{
		{"redirect_uri", "https://evil.example/callback", "doesn't match"},
		{"code_challenge_method", "plain", "code_challenge_method"},
		{"code_challenge", "", "code_challenge"},
		{"response_type", "token", "response_type"},
		{"resource", "https://other.example/mcp", "different server"},
		{"client_id", "wpcl_unknown", "isn't registered"},
		{"client_id", "wpcl_\x00", "isn't registered"},
	} {
		_, err := s.validateAuthorize(t.Context(), with(base, tt.name, tt.value))
		wantError(t, err, tt.want)
	}
}

func TestParseRedirect(t *testing.T) {
	for uri, want := range map[string]bool{
		"https://claude.ai/api/mcp/auth_callback":         true,
		"http://localhost:8080/cb":                        true,
		"http://[::1]:8080/cb":                            true,
		"cursor://anysphere.cursor-mcp/oauth/callback":    true,
		"com.example.app:/oauth/callback":                 true,
		"http://app.example/cb":                           false,
		"http://localhost.evil.example/cb":                false,
		"javascript:alert(1)":                             false,
		"data:text/html,hi":                               false,
		"ms-msdt:/id PCWDiagnostic":                       false,
		"search-ms:query=x":                               false,
		"https://user:pass@app.example/cb":                false,
		"https://app.example/cb#frag":                     false,
		"https:///evil.example":                           false,
		"https:evil.example":                              false,
		`https://evil.example\@app.example/`:              false,
		"https://app.example/\r\nSet-Cookie:x":            false,
		"/callback":                                       false,
		"":                                                false,
		"https://app.example/" + strings.Repeat("a", 500): false,
	} {
		if _, got := parseRedirect(uri); got != want {
			t.Errorf("%q allowed = %v, want %v", uri, got, want)
		}
	}
}

func TestRedirectMatches(t *testing.T) {
	registered := []string{"http://127.0.0.1:33418/callback?a=1", "https://app.example/cb", "com.example.app:/cb"}
	for uri, want := range map[string]bool{
		"http://127.0.0.1:33418/callback?a=1":      true,
		"http://127.0.0.1:1/callback?a=1":          true,
		"http://127.0.0.1/callback?a=1":            true,
		"https://app.example/cb":                   true,
		"com.example.app:/cb":                      true,
		"http://127.0.0.1:1/callback":              false,
		"http://127.0.0.1:1/other?a=1":             false,
		"http://localhost:1/callback?a=1":          false,
		"http://127.0.0.1:1/callback?a=1#x":        false,
		"http://x@127.0.0.1:1/callback?a=1":        false,
		"https://app.example:444/cb":               false,
		"https://app.example/cb/":                  false,
		"http://127.0.0.1:1@evil.example/callback": false,
	} {
		if got := redirectMatches(registered, uri); got != want {
			t.Errorf("%q matches = %v, want %v", uri, got, want)
		}
	}
}

func TestAddParams(t *testing.T) {
	for uri, want := range map[string]string{
		"https://app.example/cb":                    "https://app.example/cb?code=c+%26&state=s",
		"https://app.example/cb?z=1&code=old&a=%2F": "https://app.example/cb?z=1&a=%2F&code=c+%26&state=s",
		"com.example.app:/cb":                       "com.example.app:/cb?code=c+%26&state=s",
	} {
		if got := addParams(uri, "code", "c &", "state", "s"); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}

func TestRegisterClient(t *testing.T) {
	s, _ := newTestService()
	for body, want := range map[string]string{
		`{`:  "must be JSON",
		`[]`: "Invalid metadata",
		`{}`: "Invalid metadata",
		`{"redirect_uris":["https://a.example","https://a.example","https://a.example","https://a.example","https://a.example","https://a.example"]}`: "Invalid metadata",
		`{"redirect_uris":["https://a.example","data:text/html,hi"]}`:                                                                                 "Redirect URIs",
		`{"redirect_uris":["https://a.example"],"token_endpoint_auth_method":"client_secret_basic"}`:                                                  "public clients",
	} {
		_, err := s.registerClient(t.Context(), []byte(body))
		wantError(t, err, want)
	}

	// Hostile names are kept to one short line of text.
	body, _ := json.Marshal(map[string]any{
		"client_name": "Claude\u202e\x00 Official\n" + strings.Repeat("!", 300), "redirect_uris": []string{registeredURI},
	})
	client, err := s.registerClient(t.Context(), body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(client.ClientName, "Claude Official") || len(client.ClientName) > 60 {
		t.Errorf("name: %q", client.ClientName)
	}
}

func TestSameOriginOnly(t *testing.T) {
	s, _ := newTestService()
	h := s.sameOriginOnly(func(w http.ResponseWriter, r *http.Request) {})
	for _, tt := range []struct {
		site, origin string
		want         int
	}{
		{"same-origin", "null", 200},
		{"", "http://localhost:3000", 200},
		{"cross-site", "http://localhost:3000", 403},
		{"same-site", "", 403},
		{"none", "", 403},
		{"", "https://evil.example", 403},
		{"", "null", 403},
		{"", "", 403},
	} {
		r := httptest.NewRequest("POST", "/key", nil)
		for name, v := range map[string]string{"Sec-Fetch-Site": tt.site, "Origin": tt.origin} {
			if v != "" {
				r.Header.Set(name, v)
			}
		}
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != tt.want {
			t.Errorf("site %q, origin %q: %d, want %d", tt.site, tt.origin, w.Code, tt.want)
		}
	}
}
