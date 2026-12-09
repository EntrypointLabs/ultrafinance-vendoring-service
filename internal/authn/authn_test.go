// Runs the guards on a real router and test database and checks each case's status: console sessions (expired,
// revoked, pinned, closed organization, removed seat, locked user), session-method rules, API keys (secret, expiry,
// address and origin lists, bundle id, scopes, paused agent, app status, retries) and staff and service tokens (roles,
// grants, disabled staff, scopes).

package authn_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/idempotency"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/testdb"
)

// These are the audience and issuer names used by the test tokens.
const (
	audience      = "vendoring"
	staffIssuer   = "staff-idp"
	serviceIssuer = "wallet"
)

// fixture holds a database, the guards built on it and the signers that make test tokens.
type fixture struct {
	db      *postgres.DB
	guards  *authn.Guards
	staff   *auth.Signer
	service *auth.Signer
}

// newSigner returns a signer with a fresh random key.
func newSigner(t *testing.T, name string, opts ...auth.SignerOption) *auth.Signer {
	t.Helper()
	seed := make([]byte, 32)
	_, err := rand.Read(seed)
	require.NoError(t, err)
	s, err := auth.NewSigner(name, base64.StdEncoding.EncodeToString(seed), name+"-1", opts...)
	require.NoError(t, err)
	return s
}

// newFixture builds guards over a fresh database with a staff issuer and one service issuer.
func newFixture(t *testing.T) fixture {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db := testdb.New(t)
	staff := newSigner(t, "staff-signer", auth.WithUserTokens(staffIssuer, time.Hour, audience))
	service := newSigner(t, serviceIssuer)
	staffKeys := httptest.NewServer(staff.JWKSHandler())
	t.Cleanup(staffKeys.Close)
	serviceKeys := httptest.NewServer(service.JWKSHandler())
	t.Cleanup(serviceKeys.Close)
	fetcher, err := auth.NewJWKSFetcher(
		auth.Issuer{Name: staffIssuer, JWKSURL: staffKeys.URL + auth.JWKSPath, Kind: auth.User},
		auth.Issuer{Name: serviceIssuer, JWKSURL: serviceKeys.URL + auth.JWKSPath, Kind: auth.Service},
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = fetcher.Close() })
	require.NoError(t, fetcher.FetchOnStartup(context.Background()))
	guards := authn.NewGuards(db.DB, auth.NewVerifier(fetcher), authn.Config{
		Audience:       audience,
		StaffIssuer:    staffIssuer,
		MFAWindow:      time.Minute,
		LastUsedEvery:  time.Minute,
		RateLimitRPS:   1000,
		RateLimitBurst: 1000,
		IdempotencyTTL: time.Hour,
		KeyStore:       middleware.NewMemoryIdempotencyStore(100),
		AppStore:       idempotency.New(db.DB, time.Minute, []byte("test-key"), authn.IdempotencyCaller),
	})
	return fixture{db: db, guards: guards, staff: staff, service: service}
}

// call sends one request with a bearer token through the router and returns the reply.
func call(t *testing.T, r http.Handler, method, path, token string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(`{"n":1}`))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// ok replies 200 so tests can tell that every guard let the request through.
func ok(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// session inserts a console session for a user and returns its raw token.
func session(t *testing.T, db *postgres.DB, user model.ConsoleUser, change func(*model.ConsoleSession)) string {
	t.Helper()
	token := authn.SessionTokenPrefix + secret.Token(43)
	row := model.ConsoleSession{ID: store.NewID(), ConsoleUserID: user.ID, TokenHash: secret.Hash(token), ExpiresAt: store.Now().Add(time.Hour)}
	if change != nil {
		change(&row)
	}
	_, err := db.NewInsert().Model(&row).Exec(context.Background())
	require.NoError(t, err)
	return token
}

// TestSessionMemberRoleAndApp checks the console guards: live sessions only, seats only in the caller's organization, roles and app ownership.
func TestSessionMemberRoleAndApp(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	org, other := testdb.Organization(t, f.db), testdb.Organization(t, f.db)
	viewer, admin := testdb.ConsoleUser(t, f.db), testdb.ConsoleUser(t, f.db)
	testdb.Member(t, f.db, org, viewer, authn.RoleViewer)
	testdb.Member(t, f.db, org, admin, authn.RoleAdmin)
	app, otherApp := testdb.App(t, f.db, org), testdb.App(t, f.db, other)

	r := gin.New()
	g := f.guards
	orgGroup := r.Group("/o/:"+authn.OrgParam, g.Session(), g.Member())
	orgGroup.GET("", ok)
	orgGroup.POST("/admin", g.Role(authn.RoleAdmin), ok)
	orgGroup.POST("/mfa", g.MFA(), ok)
	orgGroup.GET("/apps/:"+authn.AppParam, g.OrgApp(), ok)

	viewerToken := session(t, f.db, viewer, nil)
	adminToken := session(t, f.db, admin, func(s *model.ConsoleSession) { now := store.Now(); s.MFASatisfiedAt = &now })
	base := "/o/" + org.PublicID.String()

	require.Equal(t, http.StatusUnauthorized, call(t, r, http.MethodGet, base, "").Code)
	require.Equal(t, http.StatusUnauthorized, call(t, r, http.MethodGet, base, "ufs_wrong").Code)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodGet, base, viewerToken).Code)
	require.Equal(t, http.StatusNotFound, call(t, r, http.MethodGet, "/o/"+other.PublicID.String(), viewerToken).Code)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodPost, base+"/admin", viewerToken).Code)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodPost, base+"/admin", adminToken).Code)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodPost, base+"/mfa", viewerToken).Code)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodPost, base+"/mfa", adminToken).Code)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodGet, base+"/apps/"+app.PublicID.String(), viewerToken).Code)
	require.Equal(t, http.StatusNotFound, call(t, r, http.MethodGet, base+"/apps/"+otherApp.PublicID.String(), viewerToken).Code)

	expired := session(t, f.db, viewer, func(s *model.ConsoleSession) {
		s.CreatedAt = store.Now().Add(-2 * time.Hour)
		s.ExpiresAt = store.Now().Add(-time.Hour)
	})
	require.Equal(t, http.StatusUnauthorized, call(t, r, http.MethodGet, base, expired).Code)
	revoked := session(t, f.db, viewer, func(s *model.ConsoleSession) { now := store.Now(); s.RevokedAt = &now })
	require.Equal(t, http.StatusUnauthorized, call(t, r, http.MethodGet, base, revoked).Code)
	pinned := session(t, f.db, viewer, func(s *model.ConsoleSession) { s.OrganizationID = &other.ID })
	require.Equal(t, http.StatusNotFound, call(t, r, http.MethodGet, base, pinned).Code)

	_, err := f.db.NewUpdate().Model((*model.Organization)(nil)).Set("status = 'closed'").Where("id = ?", org.ID).Exec(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusConflict, call(t, r, http.MethodPost, base+"/admin", adminToken).Code)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodGet, base, adminToken).Code)

	_, err = f.db.NewUpdate().Model((*model.OrgMember)(nil)).Set("status = 'removed'").Set("removed_at = now()").
		Where("organization_id = ?", org.ID).Where("console_user_id = ?", viewer.ID).Exec(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusNotFound, call(t, r, http.MethodGet, base, viewerToken).Code)
	_, err = f.db.NewUpdate().Model((*model.ConsoleUser)(nil)).Set("status = 'locked'").Where("id = ?", admin.ID).Exec(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusUnauthorized, call(t, r, http.MethodGet, base, adminToken).Code)
}

// TestSessionKinds checks the rules that depend on how a session was started: single sign-on confinement, the first factor door and enforced single sign-on.
func TestSessionKinds(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	org := testdb.Organization(t, f.db)
	owner, member, newcomer, enrolled := testdb.ConsoleUser(t, f.db), testdb.ConsoleUser(t, f.db), testdb.ConsoleUser(t, f.db), testdb.ConsoleUser(t, f.db)
	testdb.Member(t, f.db, org, owner, authn.RoleOwner)
	testdb.Member(t, f.db, org, member, authn.RoleAdmin)
	exec := func(_ any, err error) { require.NoError(t, err) }
	connection := func(providerID string) model.SSOConnection {
		conn := model.SSOConnection{
			OrganizationID: org.ID, ID: store.NewID(), Protocol: "saml", EntityID: "https://idp.example", SSOURL: "https://idp.example/sso",
			Certificate: "certificate", Domains: []string{"example.com"}, StytchConnectionID: &providerID,
		}
		exec(f.db.NewInsert().Model(&conn).Exec(ctx))
		return conn
	}
	main, spare := connection("connection-main"), connection("connection-spare")
	set := func(conn model.SSOConnection, change string) {
		exec(f.db.NewUpdate().Model((*model.SSOConnection)(nil)).Set(change).Where("organization_id = ?", org.ID).Where("id = ?", conn.ID).Exec(ctx))
	}
	started := func(user model.ConsoleUser, method string, age time.Duration) string {
		return session(t, f.db, user, func(s *model.ConsoleSession) { s.AuthMethod, s.CreatedAt = method, store.Now().Add(-age) })
	}
	through := func(conn model.SSOConnection, hasMFA bool) string {
		return session(t, f.db, member, func(s *model.ConsoleSession) {
			s.AuthMethod, s.OrganizationID, s.SSOConnectionID = authn.MethodSSO, &org.ID, &conn.ID
			if now := store.Now(); hasMFA {
				s.MFASatisfiedAt = &now
			}
		})
	}

	r := gin.New()
	g := f.guards
	r.GET("/own", g.Session(), g.NoSSO(), ok)
	r.POST("/mfa", g.Session(), g.MFA(), ok)
	r.GET("/o/:"+authn.OrgParam, g.Session(), g.Member(), ok)
	r.POST("/enrol", g.Session(), g.MFAOrFirstFactor(), func(c *gin.Context) {
		caller, _ := authn.Console(c)
		c.JSON(http.StatusOK, gin.H{"first_factor": caller.FirstFactor})
	})
	refused := func(method, path, token, code string) {
		t.Helper()
		reply := call(t, r, method, path, token)
		require.Equal(t, http.StatusForbidden, reply.Code)
		require.Contains(t, reply.Body.String(), code)
	}

	byPasskey, bySSO := started(member, authn.MethodPasskey, 0), through(main, true)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodGet, "/own", byPasskey).Code)
	refused(http.MethodGet, "/own", bySSO, authn.CodeSSOSession)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodPost, "/mfa", bySSO).Code)

	for _, method := range []string{authn.MethodEmailCode, authn.MethodGoogle} {
		fresh := started(newcomer, method, time.Minute)
		refused(http.MethodPost, "/mfa", fresh, authn.CodeMFARequired)
		first := call(t, r, http.MethodPost, "/enrol", fresh)
		require.Equal(t, http.StatusOK, first.Code)
		require.JSONEq(t, `{"first_factor":true}`, first.Body.String())
		refused(http.MethodPost, "/enrol", started(newcomer, method, authn.FirstFactorWindow+time.Minute), authn.CodeMFARequired)
	}
	refused(http.MethodPost, "/enrol", started(newcomer, authn.MethodPasskey, 0), authn.CodeMFARequired)
	refused(http.MethodPost, "/enrol", through(main, false), authn.CodeMFARequired)
	verified := session(t, f.db, newcomer, func(s *model.ConsoleSession) { now := store.Now(); s.MFASatisfiedAt = &now })
	require.JSONEq(t, `{"first_factor":false}`, call(t, r, http.MethodPost, "/enrol", verified).Body.String())
	app := model.ConsoleMFA{ID: store.NewID(), ConsoleUserID: newcomer.ID, Kind: authn.FactorTOTP, SecretEnc: []byte("sealed"), KMSKeyRef: "test"}
	exec(f.db.NewInsert().Model(&app).Exec(ctx))
	fresh := started(newcomer, authn.MethodEmailCode, 0)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodPost, "/enrol", fresh).Code)
	exec(f.db.NewUpdate().Model((*model.ConsoleMFA)(nil)).Set("confirmed_at = now()").Where("id = ?", app.ID).Exec(ctx))
	refused(http.MethodPost, "/enrol", fresh, authn.CodeMFARequired)
	passkey := model.ConsolePasskey{ID: store.NewID(), ConsoleUserID: enrolled.ID, CredentialID: []byte("credential"), PublicKey: []byte("key"), Label: "Laptop"}
	exec(f.db.NewInsert().Model(&passkey).Exec(ctx))
	mailbox := started(enrolled, authn.MethodEmailCode, 0)
	refused(http.MethodPost, "/enrol", mailbox, authn.CodeMFARequired)
	exec(f.db.NewUpdate().Model((*model.ConsolePasskey)(nil)).Set("revoked_at = now()").Where("id = ?", passkey.ID).Exec(ctx))
	require.Equal(t, http.StatusOK, call(t, r, http.MethodPost, "/enrol", mailbox).Code)

	base := "/o/" + org.PublicID.String()
	byOwner, byEmail, bySpare := started(owner, authn.MethodPasskey, 0), started(member, authn.MethodEmailCode, 0), through(spare, true)
	everyone := []string{byPasskey, byEmail, bySSO, bySpare, byOwner}
	allowed := func(tokens ...string) {
		t.Helper()
		for _, token := range everyone {
			if slices.Contains(tokens, token) {
				require.Equal(t, http.StatusOK, call(t, r, http.MethodGet, base, token).Code)
				continue
			}
			refused(http.MethodGet, base, token, authn.CodeSSORequired)
		}
	}
	allowed(everyone...)
	set(main, "enforced = true")
	allowed(bySSO, bySpare, byOwner)
	set(spare, "disabled_at = now()")
	allowed(bySSO, byOwner)
	set(main, "stytch_connection_id = null")
	allowed(byPasskey, byEmail, byOwner)
	set(main, "stytch_connection_id = 'connection-main'")
	allowed(bySSO, byOwner)
	set(main, "disabled_at = now()")
	allowed(byPasskey, byEmail, byOwner)
	ownerSSO := session(t, f.db, owner, func(s *model.ConsoleSession) {
		s.AuthMethod, s.OrganizationID, s.SSOConnectionID = authn.MethodSSO, &org.ID, &main.ID
	})
	refused(http.MethodGet, base, ownerSSO, authn.CodeSSORequired)
	stranger := started(newcomer, authn.MethodPasskey, 0)
	require.Equal(t, http.StatusNotFound, call(t, r, http.MethodGet, base, stranger).Code)
}

// TestAPIKey checks key sign-in: the secret, expiry, revocation, address and origin lists, scopes, an agent's channel and expiry, app status and retry keys.
func TestAPIKey(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	org := testdb.Organization(t, f.db)
	user := testdb.ConsoleUser(t, f.db)
	app := testdb.App(t, f.db, org)

	newKey := func(kind, mode string, change func(*model.APIKey)) (model.APIKey, string) {
		prefix := map[string]string{apikey.KindSecret: "sk", apikey.KindPublishable: "pk"}[kind]
		key := model.APIKey{AppID: app.AppID, ID: store.NewID(), Kind: kind, KeyID: "uf_" + prefix + "_" + mode + "_" + secret.Token(24), Label: "k", CreatedBy: user.ID}
		token := key.KeyID
		if kind != apikey.KindPublishable {
			raw := secret.Token(48)
			key.SecretHash = secret.Hash(raw)
			token += "." + raw
		}
		if change != nil {
			change(&key)
		}
		_, err := f.db.NewInsert().Model(&key).Exec(ctx)
		require.NoError(t, err)
		return key, token
	}

	hits := 0
	r := gin.New()
	g := f.guards
	api := r.Group("/v1", g.APIKey())
	api.GET("/read", g.Scope(apikey.ScopeMarketsRead), ok)
	api.POST("/write", g.SecretKey(), g.Scope(apikey.ScopeCustomersWrite), g.KeyIdempotency(), func(c *gin.Context) {
		hits++
		c.JSON(http.StatusCreated, gin.H{"hit": hits})
	})

	all := func(k *model.APIKey) { k.Scopes = apikey.Scopes }
	_, test := newKey(apikey.KindSecret, "test", all)
	_, live := newKey(apikey.KindSecret, "live", all)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodGet, "/v1/read", test).Code)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodGet, "/v1/read", live).Code)
	keyID, _, _ := strings.Cut(test, ".")
	require.Equal(t, http.StatusUnauthorized, call(t, r, http.MethodGet, "/v1/read", keyID).Code)
	require.Equal(t, http.StatusUnauthorized, call(t, r, http.MethodGet, "/v1/read", keyID+".wrong").Code)

	_, noScope := newKey(apikey.KindSecret, "test", nil)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodGet, "/v1/read", noScope).Code)
	_, expired := newKey(apikey.KindSecret, "test", func(k *model.APIKey) { all(k); past := store.Now().Add(-time.Minute); k.ExpiresAt = &past })
	require.Equal(t, http.StatusUnauthorized, call(t, r, http.MethodGet, "/v1/read", expired).Code)
	_, revoked := newKey(apikey.KindSecret, "test", func(k *model.APIKey) { all(k); now := store.Now(); k.RevokedAt = &now })
	require.Equal(t, http.StatusUnauthorized, call(t, r, http.MethodGet, "/v1/read", revoked).Code)
	_, wrongNet := newKey(apikey.KindSecret, "test", func(k *model.APIKey) { all(k); k.AllowedIPs = []string{"10.9.0.0/16"} })
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodGet, "/v1/read", wrongNet).Code)
	_, rightNet := newKey(apikey.KindSecret, "test", func(k *model.APIKey) { all(k); k.AllowedIPs = []string{"192.0.2.0/24"} })
	require.Equal(t, http.StatusOK, call(t, r, http.MethodGet, "/v1/read", rightNet).Code)

	_, pub := newKey(apikey.KindPublishable, "test", func(k *model.APIKey) {
		k.Scopes = apikey.Scopes
		k.AllowedOrigins = []string{"https://shop.example"}
	})
	require.Equal(t, http.StatusUnauthorized, call(t, r, http.MethodGet, "/v1/read", pub).Code)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodGet, "/v1/read", pub, "Origin", "https://evil.example").Code)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodGet, "/v1/read", pub, "Origin", "https://shop.example").Code)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodPost, "/v1/write", pub, "Origin", "https://shop.example", "Idempotency-Key", "p1").Code)

	_, mobile := newKey(apikey.KindPublishable, "test", func(k *model.APIKey) {
		k.Scopes = apikey.Scopes
		k.AllowedBundleIDs = []string{"com.shop.app"}
	})
	require.Equal(t, http.StatusUnauthorized, call(t, r, http.MethodGet, "/v1/read", mobile, apikey.BundleIDHeader, "com.other").Code)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodGet, "/v1/read", mobile, apikey.BundleIDHeader, "com.shop.app").Code)

	agent := model.Agent{AppID: app.AppID, ID: store.NewID(), Name: "bot", Status: "active", AllowedTools: []string{}, CreatedBy: user.ID}
	_, err := f.db.NewInsert().Model(&agent).Exec(ctx)
	require.NoError(t, err)
	agentKey := model.APIKey{AppID: app.AppID, ID: store.NewID(), Kind: apikey.KindAgent, KeyID: "uf_ak_test_" + secret.Token(24), SecretHash: secret.Hash("agentsecret"), AgentID: &agent.ID, Label: "a", Scopes: apikey.Scopes, CreatedBy: user.ID}
	_, err = f.db.NewInsert().Model(&agentKey).Exec(ctx)
	require.NoError(t, err)
	agentToken := agentKey.KeyID + ".agentsecret"
	r.GET("/mcp", g.MCP(nil, "https://api.example/.well-known/oauth-protected-resource"), ok)
	setAgent := func(column string, value any) {
		_, err := f.db.NewUpdate().Model((*model.Agent)(nil)).Set(column+" = ?", value).Where("app_id = ?", app.AppID).Where("id = ?", agent.ID).Exec(ctx)
		require.NoError(t, err)
	}
	refusedWith := func(path string, status int, code string) {
		rec := call(t, r, http.MethodGet, path, agentToken)
		require.Equal(t, status, rec.Code, rec.Body.String())
		var reply httperror.Response
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &reply))
		require.Equal(t, code, reply.Error.Code)
	}
	for _, path := range []string{"/v1/read", "/mcp"} {
		require.Equal(t, http.StatusOK, call(t, r, http.MethodGet, path, agentToken).Code)
		require.Equal(t, http.StatusOK, call(t, r, http.MethodGet, path, test).Code)
	}
	setAgent("access", apikey.AgentAccessAPI)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodGet, "/v1/read", agentToken).Code)
	refusedWith("/mcp", http.StatusForbidden, apikey.CodeAgentAccessDenied)
	setAgent("access", apikey.AgentAccessMCP)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodGet, "/mcp", agentToken).Code)
	refusedWith("/v1/read", http.StatusForbidden, apikey.CodeAgentAccessDenied)
	setAgent("access", apikey.AgentAccessBoth)
	setAgent("expires_at", store.Now().Add(-time.Minute))
	refusedWith("/v1/read", http.StatusUnauthorized, apikey.CodeAgentExpired)
	refusedWith("/mcp", http.StatusUnauthorized, apikey.CodeAgentExpired)
	setAgent("expires_at", store.Now().Add(time.Hour))
	require.Equal(t, http.StatusOK, call(t, r, http.MethodGet, "/v1/read", agentToken).Code)
	_, err = f.db.NewUpdate().Model((*model.Agent)(nil)).Set("status = 'paused'").Set("paused_at = now()").Where("app_id = ?", app.AppID).Where("id = ?", agent.ID).Exec(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodGet, "/v1/read", agentToken).Code)

	var count int64
	first := call(t, r, http.MethodPost, "/v1/write", test, "Idempotency-Key", "abc")
	second := call(t, r, http.MethodPost, "/v1/write", test, "Idempotency-Key", "abc")
	require.Equal(t, http.StatusCreated, first.Code)
	require.Equal(t, http.StatusCreated, second.Code)
	require.JSONEq(t, first.Body.String(), second.Body.String())
	require.Equal(t, "true", second.Header().Get(middleware.IdempotencyReplayedHeader))
	require.Equal(t, 1, hits)
	require.Equal(t, http.StatusBadRequest, call(t, r, http.MethodPost, "/v1/write", test).Code)
	count, err = f.db.NewSelect().Model((*model.IdempotencyRecord)(nil)).Where("app_id = ?", app.AppID).Where("status = 'done'").Count(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, count)

	_, err = f.db.NewUpdate().Model((*model.App)(nil)).Set("status = 'live'").Set("live_at = now()").Where("app_id = ?", app.AppID).Exec(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodGet, "/v1/read", live).Code)
	_, err = f.db.NewUpdate().Model((*model.App)(nil)).Set("status = 'suspended'").Where("app_id = ?", app.AppID).Exec(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodGet, "/v1/read", live).Code)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodGet, "/v1/read", test).Code)
}

// TestStaffGrantAndService checks staff tokens map to active staff rows by sign-in subject, roles come from the row, strangers and disabled staff get 403, and break-glass grants and service scopes apply.
func TestStaffGrantAndService(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	org := testdb.Organization(t, f.db)
	app := testdb.App(t, f.db, org)
	support := testdb.PlatformUser(t, f.db, authn.StaffSupport)
	risk := testdb.PlatformUser(t, f.db, authn.StaffRisk)
	admin := testdb.PlatformUser(t, f.db, authn.StaffAdmin)

	r := gin.New()
	g := f.guards
	staff := r.Group("/admin", g.Staff()...)
	staff.GET("/me", ok)
	staff.POST("/risk", g.StaffRole(authn.StaffRisk), ok)
	staff.GET("/apps/:"+authn.AppParam+"/data", g.Grant(authn.GrantRead), ok)
	staff.POST("/apps/:"+authn.AppParam+"/data", g.Grant(authn.GrantWrite), ok)
	r.POST("/internal", g.Service("vendoring:write"), ok)

	token := func(u model.PlatformUser) string {
		raw, err := f.staff.UserToken(u.ID.String(), nil)
		require.NoError(t, err)
		return raw
	}
	require.Equal(t, http.StatusUnauthorized, call(t, r, http.MethodGet, "/admin/me", "").Code)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodGet, "/admin/me", token(support)).Code)
	stranger, err := f.staff.UserToken(store.NewID().String(), nil, authn.StaffAdmin)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodGet, "/admin/me", stranger).Code)

	member := model.PlatformUser{ID: store.NewID(), Subject: "member-live-fde03dd1-fff7-4b3c-9b31-ead3fbc224de", Email: "stytch-staff@example.com", FullName: "Stytch Staff", Role: authn.StaffSupport}
	_, err = f.db.NewInsert().Model(&member).Exec(ctx)
	require.NoError(t, err)
	bySubject, err := f.staff.UserToken(member.Subject, nil, authn.StaffAdmin)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodGet, "/admin/me", bySubject).Code)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodPost, "/admin/risk", bySubject).Code)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodGet, "/admin/me", token(member)).Code)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodPost, "/admin/risk", token(support)).Code)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodPost, "/admin/risk", token(risk)).Code)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodPost, "/admin/risk", token(admin)).Code)

	data := "/admin/apps/" + app.PublicID.String() + "/data"
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodGet, data, token(admin)).Code)
	now := store.Now()
	grant := model.PlatformAccessGrant{
		ID: store.NewID(), PlatformUserID: support.ID, AppID: app.AppID, Scope: authn.GrantRead,
		Reason: "ticket", TicketRef: "T-1", ApprovedBy: admin.ID, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	_, err = f.db.NewInsert().Model(&grant).Exec(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodGet, data, token(support)).Code)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodPost, data, token(support)).Code)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodGet, data, token(risk)).Code)
	_, err = f.db.NewUpdate().Model((*model.PlatformAccessGrant)(nil)).Set("revoked_at = now()").Where("id = ?", grant.ID).Exec(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodGet, data, token(support)).Code)

	_, err = f.db.NewUpdate().Model((*model.PlatformUser)(nil)).Set("status = 'disabled'").Where("id = ?", risk.ID).Exec(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodPost, "/admin/risk", token(risk)).Code)

	read, err := f.service.ServiceTokenWithScopes(audience, "vendoring:read")
	require.NoError(t, err)
	write, err := f.service.ServiceTokenWithScopes(audience, "vendoring:read", "vendoring:write")
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodPost, "/internal", read).Code)
	require.Equal(t, http.StatusOK, call(t, r, http.MethodPost, "/internal", write).Code)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodPost, "/internal", token(admin)).Code)
	require.Equal(t, http.StatusForbidden, call(t, r, http.MethodGet, "/admin/me", write).Code)
}

// TestMCPRateLimitByToken checks MCP requests are limited by address before sign-in, made-up tokens included, while a token that has signed in gets its own allowance until it is refused.
func TestMCPRateLimitByToken(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tdb := testdb.New(t)
	db := tdb.DB
	guards := authn.NewGuards(db, nil, authn.Config{RateLimitRPS: 0.001, RateLimitBurst: 2})
	org := testdb.Organization(t, tdb)
	user := testdb.ConsoleUser(t, tdb)
	app := testdb.App(t, tdb, org)
	newKey := func() (model.APIKey, string) {
		raw := secret.Token(48)
		key := model.APIKey{AppID: app.AppID, ID: store.NewID(), Kind: apikey.KindSecret, KeyID: "uf_sk_test_" + secret.Token(24), Label: "k", CreatedBy: user.ID, SecretHash: secret.Hash(raw)}
		_, err := db.NewInsert().Model(&key).Exec(context.Background())
		require.NoError(t, err)
		return key, key.KeyID + "." + raw
	}
	first, firstToken := newKey()
	_, secondToken := newKey()
	r := gin.New()
	r.POST("/v1/mcp", guards.MCPRateLimit(), guards.MCP(nil, "https://mcp.example/meta"), ok)
	post := func(token, address string) int {
		return call(t, r, http.MethodPost, "/v1/mcp", token, "X-Forwarded-For", address).Code
	}

	require.Equal(t, http.StatusOK, post(firstToken, "10.0.0.1"), "the first call of a key is counted against its address")
	for range 2 {
		require.Equal(t, http.StatusOK, post(firstToken, "10.0.0.1"), "a key that signed in has its own allowance")
	}
	require.Equal(t, http.StatusTooManyRequests, post(firstToken, "10.0.0.1"))
	require.Equal(t, http.StatusOK, post(secondToken, "10.0.0.1"), "another key at the same address is not throttled by the first")

	for i := range 2 {
		require.Equal(t, http.StatusUnauthorized, post(fmt.Sprintf("uf_sk_live_made_up_%d.secret", i), "10.0.0.2"))
	}
	require.Equal(t, http.StatusTooManyRequests, post("uf_sk_live_made_up_9.secret", "10.0.0.2"), "made-up tokens share their address's allowance")
	require.Equal(t, http.StatusTooManyRequests, post("ufoa_made_up", "10.0.0.2"))
	require.Equal(t, http.StatusTooManyRequests, post("", "10.0.0.2"), "no token counts against the address too")

	_, err := db.NewUpdate().Model((*model.APIKey)(nil)).Set("revoked_at = now()").Where("id = ?", first.ID).Exec(context.Background())
	require.NoError(t, err)
	require.Equal(t, http.StatusTooManyRequests, post(firstToken, "10.0.0.3"), "the revoked key still spends its own used-up allowance")
	other, otherToken := newKey()
	require.Equal(t, http.StatusOK, post(otherToken, "10.0.0.4"))
	_, err = db.NewUpdate().Model((*model.APIKey)(nil)).Set("revoked_at = now()").Where("id = ?", other.ID).Exec(context.Background())
	require.NoError(t, err)
	require.Equal(t, http.StatusUnauthorized, post(otherToken, "10.0.0.4"), "a refused key is forgotten")
	require.Equal(t, http.StatusUnauthorized, post(otherToken, "10.0.0.4"), "and counts against its address from then on")
	require.Equal(t, http.StatusTooManyRequests, post(otherToken, "10.0.0.4"))
}
