// Tests for the MCP OAuth sign-in on the real router and a real Postgres: the metadata documents, the 401 challenge,
// registration, authorize, consent, code exchange with PKCE, MCP calls with an access token that reach tools with the
// key's own token, refresh rotation, and the revocation a replayed code or refresh token causes or a client asks for.

package oauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/config"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/mcp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/testdb"
)

// These are the addresses the test server uses.
const (
	issuer   = "https://mcp.example.com"
	resource = "https://mcp.example.com/mcp"
	consent  = "https://console.example.com/oauth/consent"
	callback = "https://claude.ai/api/mcp/auth_callback"
	verifier = "a-very-long-pkce-verifier-that-is-at-least-forty-three-characters"
)

// rig is one test server and what the tests need to reach it.
type rig struct {
	t      *testing.T
	db     *postgres.DB
	engine *gin.Engine
	seen   *[]string
}

// newRig builds the real router, behind the same engine middleware as the service, with a read tool that records the Authorization it is handed, a write tool and one other API key route.
func newRig(t *testing.T) rig {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db := testdb.New(t)
	sealer, err := secret.NewLocalSealer(base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))
	require.NoError(t, err)
	fetcher, err := auth.NewJWKSFetcher(auth.Issuer{Name: "test-staff", JWKSURL: "https://issuer.invalid/jwks.json", Kind: auth.User})
	require.NoError(t, err)
	guards := authn.NewGuards(db.DB, auth.NewVerifier(fetcher), authn.Config{
		Audience: "test", StaffIssuer: "test-staff", MFAWindow: time.Minute, LastUsedEvery: time.Minute, RateLimitRPS: 10000, RateLimitBurst: 10000,
		IdempotencyTTL: time.Hour, KeyStore: middleware.NewMemoryIdempotencyStore(100),
	})
	cfg := config.Config{
		Server: config.Server{RequestTimeout: 30 * time.Second, MaxBodyBytes: 1 << 20},
		MCP:    config.MCP{OAuthIssuer: issuer, ResourceURL: resource, ConsentURL: consent, RequestTTL: time.Hour, CodeTTL: time.Minute, AccessTokenTTL: time.Hour, RefreshTokenTTL: time.Hour},
	}
	svc := NewService(db.DB, sealer, credential.NewService(db.DB, sealer, time.Hour), cfg.MCP, zap.NewNop())
	var seen []string
	tools := func(httpapi.Deps) []mcp.Tool {
		return []mcp.Tool{
			{Name: "list_customers", Scope: apikey.ScopeCustomersRead, Call: func(ctx context.Context, _ model.App, _ mcp.Args) (any, error) {
				creds, _ := mcp.CredentialsFrom(ctx)
				seen = append(seen, creds.Authorization)
				return "ok", nil
			}},
			{Name: "place_order", Scope: apikey.ScopeTradingWrite, Secret: true, Write: true, Call: func(context.Context, model.App, mcp.Args) (any, error) {
				return "placed", nil
			}},
		}
	}
	engine, err := httpapi.NewEngine(zap.NewNop(), httpapi.EngineConfig{GzipThreshold: 5120})
	require.NoError(t, err)
	deps := httpapi.Deps{DB: db, Log: zap.NewNop(), Sealer: sealer, Cfg: cfg, Errors: httpapi.NewErrorMapper(), MCPTokens: svc}
	probe := func(_ httpapi.Deps, routes httpapi.Routes) {
		routes.API.GET("/probe", func(c *gin.Context) { c.Status(http.StatusNoContent) })
	}
	httpapi.Register(engine, deps, guards, "{}", mcp.Register(tools), Register(svc, tools), probe)
	return rig{t: t, db: db, engine: engine, seen: &seen}
}

// do sends a request with an optional bearer token and content type and returns the recorder.
func (r rig) do(method, path, token, contentType, body string) *httptest.ResponseRecorder {
	r.t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Accept-Encoding", "gzip")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	r.engine.ServeHTTP(rec, req)
	return rec
}

// session gives a new member of the organization the role and returns their session token with a second factor checked.
func (r rig) session(org model.Organization, role string) string {
	r.t.Helper()
	user := testdb.ConsoleUser(r.t, r.db)
	testdb.Member(r.t, r.db, org, user, role)
	token := authn.SessionTokenPrefix + secret.Token(32)
	now := time.Now()
	row := model.ConsoleSession{ID: store.NewID(), ConsoleUserID: user.ID, TokenHash: secret.Hash(token), ExpiresAt: now.Add(time.Hour), MFASatisfiedAt: &now}
	_, err := r.db.NewInsert().Model(&row).Exec(context.Background())
	require.NoError(r.t, err)
	return token
}

// register registers the test client and returns its id.
func (r rig) register() string {
	r.t.Helper()
	return r.registerAs("Claude")
}

// registerAs registers a client with the given name on the test callback and returns its id.
func (r rig) registerAs(name string) string {
	r.t.Helper()
	rec := r.do(http.MethodPost, RegisterPath, "", "application/json", `{"client_name":"`+name+`","redirect_uris":["`+callback+`"],"token_endpoint_auth_method":"none"}`)
	require.Equal(r.t, http.StatusCreated, rec.Code, rec.Body.String())
	var out RegisterResponse
	require.NoError(r.t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out.ClientID
}

// begin starts a sign-in for the client and returns the request handle from the consent page address.
func (r rig) begin(clientID string) string {
	r.t.Helper()
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {callback}, "state": {"xyz"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}, "resource": {resource}, "scope": {"mcp"},
	}
	rec := r.do(http.MethodGet, AuthorizePath+"?"+q.Encode(), "", "", "")
	require.Equal(r.t, http.StatusFound, rec.Code, rec.Body.String())
	to, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(r.t, err)
	require.True(r.t, strings.HasPrefix(to.String(), consent))
	return to.Query().Get("request")
}

// approve approves a request for the app as the session and returns the redirect address query.
func (r rig) approve(org model.Organization, app model.App, session, handle, mode string) (int, url.Values) {
	r.t.Helper()
	path := "/console/v1/organizations/" + org.PublicID.String() + "/apps/" + app.PublicID.String() + "/oauth/requests/" + handle + "/approve"
	rec := r.do(http.MethodPost, path, session, "application/json", `{"mode":"`+mode+`","access":"read"}`)
	if rec.Code != http.StatusOK {
		return rec.Code, nil
	}
	var out RedirectResponse
	require.NoError(r.t, json.Unmarshal(rec.Body.Bytes(), &out))
	to, err := url.Parse(out.RedirectTo)
	require.NoError(r.t, err)
	require.True(r.t, strings.HasPrefix(out.RedirectTo, callback))
	return rec.Code, to.Query()
}

// token posts a token request form and returns the status and the decoded body.
func (r rig) token(form url.Values) (int, map[string]any) {
	r.t.Helper()
	rec := r.do(http.MethodPost, TokenPath, "", "application/x-www-form-urlencoded", form.Encode())
	require.Equal(r.t, "no-store", rec.Header().Get("Cache-Control"))
	var out map[string]any
	require.NoError(r.t, json.Unmarshal(rec.Body.Bytes(), &out))
	return rec.Code, out
}

// signIn approves a new sign-in of the client for the app and returns the access token and refresh token it gets.
func (r rig) signIn(org model.Organization, app model.App, session, clientID string) (string, string) {
	r.t.Helper()
	_, q := r.approve(org, app, session, r.begin(clientID), "live")
	status, body := r.token(url.Values{"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {q.Get("code")}, "code_verifier": {verifier}})
	require.Equal(r.t, http.StatusOK, status, body)
	return body["access_token"].(string), body["refresh_token"].(string)
}

// revoke posts a revocation request form and returns the recorder, checking the reply is never cached.
func (r rig) revoke(form url.Values) *httptest.ResponseRecorder {
	r.t.Helper()
	rec := r.do(http.MethodPost, RevokePath, "", "application/x-www-form-urlencoded", form.Encode())
	require.Equal(r.t, "no-store", rec.Header().Get("Cache-Control"))
	return rec
}

// revokedKeys counts the app's revoked API keys and the api_key.revoked audit events written for it.
func (r rig) revokedKeys(app model.App) (int, int) {
	r.t.Helper()
	ctx := context.Background()
	keys, err := r.db.NewSelect().Model((*model.APIKey)(nil)).Where("app_id = ?", app.AppID).Where("revoked_at is not null").Count(ctx)
	require.NoError(r.t, err)
	events, err := r.db.NewSelect().Table("audit_event").Where("scope_id = ?", app.AppID).Where("action = ?", "api_key.revoked").Count(ctx)
	require.NoError(r.t, err)
	return int(keys), int(events)
}

// pings reports whether the MCP endpoint accepts the access token.
func (r rig) pings(access string) bool {
	r.t.Helper()
	return r.rpc(access, `{"jsonrpc":"2.0","id":1,"method":"ping"}`).Code == http.StatusOK
}

// rpc posts one JSON-RPC message to the MCP endpoint with the token.
func (r rig) rpc(token, body string) *httptest.ResponseRecorder {
	r.t.Helper()
	return r.do(http.MethodPost, "/v1"+mcp.Path, token, "application/json", body)
}

// TestMetadataAndChallenge checks both metadata documents and that a 401 from the MCP endpoint names the resource metadata, adding invalid_token when a token was sent.
func TestMetadataAndChallenge(t *testing.T) {
	r := newRig(t)
	for _, path := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
		rec := r.do(http.MethodGet, path, "", "", "")
		require.Equal(t, http.StatusOK, rec.Code, path)
		require.JSONEq(t, `{"resource":"`+resource+`","authorization_servers":["`+issuer+`"],"scopes_supported":["mcp"],"bearer_methods_supported":["header"],"resource_name":"UltraFinance MCP"}`, rec.Body.String())
	}
	for _, path := range []string{ServerMetadataPath, OpenIDPath} {
		var meta ServerMetadata
		rec := r.do(http.MethodGet, path, "", "", "")
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &meta))
		require.Equal(t, issuer, meta.Issuer)
		require.Equal(t, issuer+TokenPath, meta.TokenEndpoint)
		require.Equal(t, issuer+RegisterPath, meta.RegistrationEndpoint)
		require.Equal(t, issuer+RevokePath, meta.RevocationEndpoint)
		require.Equal(t, meta.TokenEndpointAuthMethodsSupported, meta.RevocationEndpointAuthMethodsSupported)
		require.Contains(t, rec.Body.String(), `"revocation_endpoint":"`+issuer+`/oauth/revoke"`)
		require.Contains(t, rec.Body.String(), `"revocation_endpoint_auth_methods_supported":["none"]`)
		require.Equal(t, []string{"S256"}, meta.CodeChallengeMethodsSupported)
		require.Equal(t, []string{"none"}, meta.TokenEndpointAuthMethodsSupported)
		require.Equal(t, []string{"authorization_code", "refresh_token"}, meta.GrantTypesSupported)
	}
	rec := r.rpc("", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Equal(t, `Bearer resource_metadata="`+issuer+`/.well-known/oauth-protected-resource"`, rec.Header().Get("WWW-Authenticate"))
	for _, garbage := range []string{"garbage", accessPrefix + "nope", "uf_sk_live_abc.def"} {
		rec = r.rpc(garbage, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
		require.Equal(t, http.StatusUnauthorized, rec.Code, garbage)
		require.Contains(t, rec.Header().Get("WWW-Authenticate"), `error="invalid_token"`)
	}
	require.Equal(t, http.StatusUnauthorized, r.do(http.MethodGet, "/v1"+mcp.Path, "", "", "").Code)
	require.True(t, BrowserOpen("/.well-known/oauth-protected-resource/mcp"))
	require.True(t, BrowserOpen(TokenPath))
	require.True(t, BrowserOpen(RevokePath))
	require.False(t, BrowserOpen(AuthorizePath))
	require.False(t, BrowserOpen("/console/v1/me"))
}

// TestRegister checks a registration is public, a repeat gives the same client and a bad redirect address is refused.
func TestRegister(t *testing.T) {
	r := newRig(t)
	id := r.register()
	require.Equal(t, id, r.register())
	require.True(t, strings.HasPrefix(id, clientPrefix))
	n, err := r.db.NewSelect().Model((*model.OAuthClient)(nil)).Count(context.Background())
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	for _, body := range []string{`{"redirect_uris":["http://evil.example/cb"]}`, `{"redirect_uris":[]}`, `{"redirect_uris":["javascript:alert(1)"]}`, `{"redirect_uris":["https://a.example/cb#x"]}`} {
		rec := r.do(http.MethodPost, RegisterPath, "", "application/json", body)
		require.Equal(t, http.StatusBadRequest, rec.Code, body)
		require.Contains(t, rec.Body.String(), "invalid_redirect_uri")
	}
	rec := r.do(http.MethodPost, RegisterPath, "", "application/json", `{"client_name":"Inspector","redirect_uris":["http://localhost:6274/oauth/callback","cursor://anysphere.cursor-mcp/oauth/callback"]}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `"token_endpoint_auth_method":"none"`)
}

// TestAuthorizeRefusals checks an unknown client or redirect is answered here, and other mistakes go back to the client with the state.
func TestAuthorizeRefusals(t *testing.T) {
	r := newRig(t)
	id := r.register()
	rec := r.do(http.MethodGet, AuthorizePath+"?response_type=code&client_id=ufc_unknownunknownunknown&code_challenge_method=S256", "", "", "")
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "invalid_client")
	rec = r.do(http.MethodGet, AuthorizePath+"?"+url.Values{"response_type": {"code"}, "client_id": {id}, "redirect_uri": {"https://evil.example/cb"}}.Encode(), "", "", "")
	require.Equal(t, http.StatusBadRequest, rec.Code)
	for want, q := range map[string]url.Values{
		"invalid_request": {"response_type": {"code"}, "client_id": {id}, "state": {"s1"}, "code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"plain"}},
		"invalid_target":  {"response_type": {"code"}, "client_id": {id}, "state": {"s1"}, "code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"}, "resource": {"https://other.example/mcp"}},
	} {
		rec = r.do(http.MethodGet, AuthorizePath+"?"+q.Encode(), "", "", "")
		require.Equal(t, http.StatusFound, rec.Code)
		to, err := url.Parse(rec.Header().Get("Location"))
		require.NoError(t, err)
		require.True(t, strings.HasPrefix(to.String(), callback))
		require.Equal(t, want, to.Query().Get("error"))
		require.Equal(t, "s1", to.Query().Get("state"))
		require.Equal(t, issuer, to.Query().Get("iss"))
	}
}

// TestSignInFlow checks consent, approval and its retry, PKCE, MCP calls with the access token, refresh rotation and that a replayed refresh token revokes the grant and its key.
func TestSignInFlow(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	org := testdb.Organization(t, r.db)
	app := testdb.LiveApp(t, r.db, org)
	admin, viewer := r.session(org, authn.RoleAdmin), r.session(org, authn.RoleViewer)
	id := r.register()
	handle := r.begin(id)

	rec := r.do(http.MethodGet, "/console/v1/oauth/requests/"+handle, viewer, "", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `"client_name":"Claude"`)
	require.Contains(t, rec.Body.String(), `"redirect_host":"claude.ai"`)
	require.Equal(t, http.StatusUnauthorized, r.do(http.MethodGet, "/console/v1/oauth/requests/"+handle, "", "", "").Code)
	require.Equal(t, http.StatusNotFound, r.do(http.MethodGet, "/console/v1/oauth/requests/nope", viewer, "", "").Code)

	status, _ := r.approve(org, app, viewer, handle, "live")
	require.Equal(t, http.StatusForbidden, status)
	_, first := r.approve(org, app, admin, handle, "live")
	_, second := r.approve(org, app, admin, handle, "live")
	require.Equal(t, "xyz", second.Get("state"))
	require.Equal(t, issuer, second.Get("iss"))
	require.NotEqual(t, first.Get("code"), second.Get("code"))
	keys, err := r.db.NewSelect().Model((*model.APIKey)(nil)).Where("app_id = ?", app.AppID).Count(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, keys)
	var key model.APIKey
	require.NoError(t, r.db.NewSelect().Model(&key).Where("app_id = ?", app.AppID).Scan(ctx))
	require.Equal(t, []string{apikey.ScopeCustomersRead}, key.Scopes)
	require.Equal(t, "MCP: Claude", key.Label)

	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {id}, "code": {first.Get("code")}, "code_verifier": {verifier}, "redirect_uri": {callback}, "resource": {resource}}
	status, body := r.token(form)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invalid_grant", body["error"])
	form.Set("code", second.Get("code"))
	form.Set("code_verifier", strings.Repeat("b", 43))
	status, body = r.token(form)
	require.Equal(t, "invalid_grant", body["error"], status)
	form.Set("code_verifier", verifier)
	status, body = r.token(form)
	require.Equal(t, http.StatusOK, status, body)
	access, refresh := body["access_token"].(string), body["refresh_token"].(string)
	require.Equal(t, "Bearer", body["token_type"])
	require.Equal(t, "mcp", body["scope"])
	status, _ = r.approve(org, app, admin, handle, "live")
	require.Equal(t, http.StatusConflict, status)

	rec = r.rpc(access, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_customers","arguments":{}}}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `"isError":false`)
	require.Len(t, *r.seen, 1)
	require.True(t, strings.HasPrefix((*r.seen)[0], "Bearer "+key.KeyID+"."))
	require.NotContains(t, (*r.seen)[0], access)
	require.Contains(t, r.rpc(access, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"place_order","arguments":{}}}`).Body.String(), "trading:write")
	require.Equal(t, http.StatusUnauthorized, r.do(http.MethodGet, "/v1/probe", access, "", "").Code)

	_, apiToken := testdb.APIKey(t, r.db, app, apikey.KindSecret, "live", nil, apikey.ScopeCustomersRead)
	require.Contains(t, r.rpc(apiToken, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_customers","arguments":{}}}`).Body.String(), `"isError":false`)

	refreshForm := url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh}}
	status, body = r.token(refreshForm)
	require.Equal(t, http.StatusOK, status, body)
	newAccess := body["access_token"].(string)
	require.NotEqual(t, refresh, body["refresh_token"])
	require.Equal(t, http.StatusOK, r.rpc(newAccess, `{"jsonrpc":"2.0","id":4,"method":"ping"}`).Code)

	status, body = r.token(refreshForm)
	require.Equal(t, "invalid_grant", body["error"], status)
	require.Equal(t, http.StatusUnauthorized, r.rpc(newAccess, `{"jsonrpc":"2.0","id":5,"method":"ping"}`).Code)
	require.NoError(t, r.db.NewSelect().Model(&key).Where("app_id = ?", app.AppID).Where("id = ?", key.ID).Scan(ctx))
	require.NotNil(t, key.RevokedAt)
}

// TestCodeReplayAndDeny checks a code used twice revokes its tokens, and a denied request redirects with access_denied, denies again the same way and cannot be approved.
func TestCodeReplayAndDeny(t *testing.T) {
	r := newRig(t)
	org := testdb.Organization(t, r.db)
	app := testdb.LiveApp(t, r.db, org)
	admin := r.session(org, authn.RoleAdmin)
	id := r.register()

	_, q := r.approve(org, app, admin, r.begin(id), "test")
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {id}, "code": {q.Get("code")}, "code_verifier": {verifier}}
	status, body := r.token(form)
	require.Equal(t, http.StatusOK, status, body)
	access := body["access_token"].(string)
	require.Equal(t, http.StatusOK, r.rpc(access, `{"jsonrpc":"2.0","id":1,"method":"ping"}`).Code)
	status, body = r.token(form)
	require.Equal(t, "invalid_grant", body["error"], status)
	require.Equal(t, http.StatusUnauthorized, r.rpc(access, `{"jsonrpc":"2.0","id":2,"method":"ping"}`).Code)

	handle := r.begin(id)
	for range 2 {
		rec := r.do(http.MethodPost, "/console/v1/oauth/requests/"+handle+"/deny", admin, "", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Contains(t, rec.Body.String(), "error=access_denied")
		require.Contains(t, rec.Body.String(), "state=xyz")
	}
	status, _ = r.approve(org, app, admin, handle, "live")
	require.Equal(t, http.StatusConflict, status)
}

// TestRevoke checks a client revoking its refresh token or access token ends the grant and its API key at once, and that a repeat, an unknown, expired or swapped token and another client's token answer 200 and change nothing.
func TestRevoke(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	org := testdb.Organization(t, r.db)
	app := testdb.LiveApp(t, r.db, org)
	admin := r.session(org, authn.RoleAdmin)
	id, other := r.register(), r.registerAs("Another client")
	access, refresh := r.signIn(org, app, admin, id)
	require.True(t, r.pings(access))

	rec := r.revoke(url.Values{"client_id": {id}})
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.JSONEq(t, `{"error":"invalid_request","error_description":"token is required"}`, rec.Body.String())
	rec = r.revoke(url.Values{"token": {refresh}})
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Contains(t, rec.Body.String(), `"error":"invalid_client"`)
	rec = r.revoke(url.Values{"client_id": {"ufc_unknownunknownunknown"}, "token": {refresh}})
	require.Equal(t, http.StatusOK, rec.Code, "a client nobody registered owns no token, so nothing is revoked")
	rec = r.revoke(url.Values{"token": {"made-up"}})
	require.Equal(t, http.StatusOK, rec.Code, "an unknown token is done whoever sends it")
	rec = r.do(http.MethodPost, RevokePath, "", "application/json", `{"token":"`+refresh+`","client_id":"`+id+`"}`)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	for _, token := range []string{"garbage", accessPrefix + "nope", refreshPrefix + strings.Repeat("a", tokenLength), "uf_sk_live_abc.def"} {
		rec = r.revoke(url.Values{"client_id": {id}, "token": {token}, "token_type_hint": {"refresh_token"}})
		require.Equal(t, http.StatusOK, rec.Code, token)
		require.Empty(t, rec.Body.String())
	}
	for _, token := range []string{access, refresh} {
		rec = r.revoke(url.Values{"client_id": {other}, "token": {token}})
		require.Equal(t, http.StatusOK, rec.Code)
		require.Empty(t, rec.Body.String())
	}
	keys, events := r.revokedKeys(app)
	require.Zero(t, keys)
	require.Zero(t, events)
	require.True(t, r.pings(access))
	status, body := r.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh}})
	require.Equal(t, http.StatusOK, status, body)
	swapped, access, refresh := refresh, body["access_token"].(string), body["refresh_token"].(string)
	require.Equal(t, http.StatusOK, r.revoke(url.Values{"client_id": {id}, "token": {swapped}}).Code)
	require.True(t, r.pings(access))

	for range 2 {
		rec = r.revoke(url.Values{"client_id": {id}, "token": {refresh}, "token_type_hint": {"access_token"}})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Empty(t, rec.Body.String())
		keys, events = r.revokedKeys(app)
		require.Equal(t, 1, keys)
		require.Equal(t, 1, events)
	}
	require.False(t, r.pings(access))
	status, body = r.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh}})
	require.Equal(t, "invalid_grant", body["error"], status)
	var key model.APIKey
	require.NoError(t, r.db.NewSelect().Model(&key).Where("app_id = ?", app.AppID).Where("revoked_at is not null").Scan(ctx))
	require.Equal(t, clientRevokedReason, *key.RevokedReason)

	access, refresh = r.signIn(org, app, admin, id)
	require.True(t, r.pings(access))
	for range 2 {
		rec = r.revoke(url.Values{"client_id": {id}, "token": {access}, "token_type_hint": {"something_else"}})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Empty(t, rec.Body.String())
		keys, events = r.revokedKeys(app)
		require.Equal(t, 2, keys)
		require.Equal(t, 2, events)
	}
	require.False(t, r.pings(access))
	status, body = r.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh}})
	require.Equal(t, "invalid_grant", body["error"], status)

	access, refresh = r.signIn(org, app, admin, id)
	_, err := r.db.NewUpdate().Model((*model.OAuthToken)(nil)).Set("expires_at = ?", time.Now().Add(-time.Minute)).Where("token_hash = ?", secret.Hash(access)).Exec(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, r.revoke(url.Values{"client_id": {id}, "token": {access}}).Code)
	keys, events = r.revokedKeys(app)
	require.Equal(t, 2, keys)
	require.Equal(t, 2, events)
	status, body = r.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh}})
	require.Equal(t, http.StatusOK, status, body)
}

// TestHelpers checks redirect matching, resource matching, the PKCE check and the verifier rules.
func TestHelpers(t *testing.T) {
	require.True(t, sameRedirect("http://127.0.0.1:3000/cb", "http://127.0.0.1:51234/cb"))
	require.False(t, sameRedirect("http://127.0.0.1:3000/cb", "http://127.0.0.1:51234/other"))
	require.False(t, sameRedirect("https://claude.ai/cb", "https://claude.ai/cb2"))
	s := &Service{cfg: config.MCP{ResourceURL: resource}}
	for raw, ok := range map[string]bool{resource: true, resource + "/": true, "HTTPS://MCP.EXAMPLE.COM/mcp": true, issuer: true, "https://mcp.example.com/other": false, resource + "#x": false, "mcp.example.com": false} {
		require.Equal(t, ok, s.ownResource(raw), raw)
	}
	sum := sha256.Sum256([]byte(verifier))
	require.True(t, challengeMet(base64.RawURLEncoding.EncodeToString(sum[:]), verifier))
	require.False(t, challengeMet(base64.RawURLEncoding.EncodeToString(sum[:]), verifier+"x"))
	require.False(t, validVerifier("short"))
	require.False(t, validVerifier(strings.Repeat("a", 42)+"!"))
	require.Equal(t, defaultName, cleanName(" \x00 "))
}
