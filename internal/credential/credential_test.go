// End-to-end tests for agents, API keys, webhook endpoints and the internal key check. Every step is an HTTP request
// through the real router and sign-in checks on a real Postgres with two tenants. Keys made through the console are
// used on a probe route behind the real API key check and on the key check another service calls. Each test walks
// one flow and reads the database and audit trail where it matters: lifecycles, access, isolation, retries, secrets.

package credential

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/abuse"
	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun/dialect/pgdialect"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/config"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/testdb"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// These are the probe route behind the real API key guard, the names the test guards are built with and the webhook secret grace time.
const (
	probePath       = "/v1/probe"
	testAudience    = "vendoring-test"
	testStaffIssuer = "staff-test"
	testService     = "ultrafinance-routing-service"
	verifyPath      = "/internal/v1/api-keys/verify"
	testGrace       = 24 * time.Hour
)

// tenant is one organization with an app and the admin user who owns it.
type tenant struct {
	org  model.Organization
	user model.ConsoleUser
	app  model.App
}

// site is the service's real routes and guards on a fresh database holding two separate tenants, with a stand-in for routing's agent spend route.
type site struct {
	db      *postgres.DB
	sealer  secret.Sealer
	engine  *gin.Engine
	service *auth.Signer
	spend   *fakeSpend
	a, b    tenant
}

// fakeSpend stands in for routing's agent spend route: it answers what each agent spent today, or fails when told to.
type fakeSpend struct {
	mu     sync.Mutex
	spent  map[string]string
	failed bool
	asked  []string
}

// ServeHTTP answers the spend of the agents asked about, leaving out those with none.
func (f *fakeSpend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failed || r.URL.Path != agentSpendPath {
		http.Error(w, "down", http.StatusInternalServerError)
		return
	}
	f.asked = r.URL.Query()["agent_id"]
	items := []agentSpendItem{}
	for _, id := range f.asked {
		if amount, ok := f.spent[id]; ok {
			items = append(items, agentSpendItem{AgentID: uuid.MustParse(id), SpentUSD: amount})
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"day": "2026-12-09", "items": items})
}

// set changes what the stand-in answers: the spend per agent id and whether it fails.
func (f *fakeSpend) set(spent map[string]string, failed bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.spent, f.failed = spent, failed
}

// call describes one HTTP request made in a test.
type call struct {
	method, path, token, retry, origin string
	body                               any
}

// newSite builds a fresh database, two tenants and the real router with this package's routes and the probe route.
func newSite(t *testing.T) site {
	t.Helper()
	return newSiteWith(t, abuse.Settings{})
}

// newSiteWith builds a site whose guards use the given lockout and strict limits.
func newSiteWith(t *testing.T, limits abuse.Settings) site {
	t.Helper()
	db := testdb.New(t)
	service, err := auth.NewSigner(testService, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), testService+"-1")
	require.NoError(t, err)
	sealer, err := secret.NewLocalSealer(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	require.NoError(t, err)
	gin.SetMode(gin.TestMode)
	var cfg config.Config
	cfg.Server.RequestTimeout = 10 * time.Second
	cfg.Server.MaxBodyBytes = 1 << 20
	cfg.Secrets.WebhookSecretGrace = testGrace
	guards := authn.NewGuards(db.DB, newVerifier(t, service), authn.Config{
		Audience:       testAudience,
		StaffIssuer:    testStaffIssuer,
		MFAWindow:      15 * time.Minute,
		LastUsedEvery:  time.Minute,
		RateLimitRPS:   1000,
		RateLimitBurst: 1000,
		IdempotencyTTL: time.Hour,
		KeyStore:       middleware.NewMemoryIdempotencyStore(1000),
		Abuse:          limits,
	})
	deps := httpapi.Deps{DB: db, Log: zap.NewNop(), Sealer: sealer, Cfg: cfg, Errors: httpapi.NewErrorMapper()}
	engine := gin.New()
	spend := &fakeSpend{}
	routing := httptest.NewServer(spend)
	t.Cleanup(routing.Close)
	httpapi.Register(engine, deps, guards, "{}", Register(upstream.New("routing", routing.URL, routing.Client()), fakeSamples{}), probe)
	return site{db: db, sealer: sealer, engine: engine, service: service, spend: spend, a: newTenant(t, db), b: newTenant(t, db)}
}

// fakeSamples gives a fixed sample for customer.created and the app events, and none for anything else.
type fakeSamples struct{}

// Testable lists customer.created and app.signing_paused.
func (fakeSamples) Testable() []string {
	return []string{EventCustomerCreated, EventAppSigningPaused}
}

// Sample returns a small fixed payload for a testable event type.
func (fakeSamples) Sample(_ context.Context, app model.App, eventType string) (json.RawMessage, error) {
	return json.RawMessage(`{"event":"` + eventType + `","app":"` + app.PublicID.String() + `"}`), nil
}

// newVerifier returns a token checker that trusts a local, empty staff key set and the given service signer's keys.
func newVerifier(t *testing.T, service *auth.Signer) *auth.Verifier {
	t.Helper()
	serviceKeys := httptest.NewServer(service.JWKSHandler())
	t.Cleanup(serviceKeys.Close)
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"keys":[]}`)); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(keys.Close)
	fetcher, err := auth.NewJWKSFetcher(
		auth.Issuer{Name: testStaffIssuer, JWKSURL: keys.URL, Kind: auth.User},
		auth.Issuer{Name: testService, JWKSURL: serviceKeys.URL + auth.JWKSPath, Kind: auth.Service},
	)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, fetcher.Close()) })
	require.NoError(t, fetcher.FetchOnStartup(context.Background()))
	return auth.NewVerifier(fetcher)
}

// probe adds a route behind the API key guard that says which key and app the guard let through.
func probe(_ httpapi.Deps, r httpapi.Routes) {
	r.API.GET("/probe", func(c *gin.Context) {
		caller, _ := authn.Key(c)
		c.JSON(http.StatusOK, gin.H{"key": caller.Key.ID, "app": caller.App.PublicID})
	})
}

// newTenant inserts an organization, its admin user and an app.
func newTenant(t *testing.T, db *postgres.DB) tenant {
	t.Helper()
	org := testdb.Organization(t, db)
	user := testdb.ConsoleUser(t, db)
	testdb.Member(t, db, org, user, authn.RoleAdmin)
	return tenant{org: org, user: user, app: testdb.App(t, db, org)}
}

// signIn returns a console session token for the tenant's admin, or for a new member when another role is asked for.
func (s site) signIn(t *testing.T, in tenant, role string, mfa bool) string {
	t.Helper()
	user := in.user
	if role != authn.RoleAdmin {
		user = testdb.ConsoleUser(t, s.db)
		testdb.Member(t, s.db, in.org, user, role)
	}
	token := authn.SessionTokenPrefix + secret.Token(32)
	now := store.Now()
	session := model.ConsoleSession{ID: store.NewID(), ConsoleUserID: user.ID, TokenHash: secret.Hash(token), ExpiresAt: now.Add(time.Hour)}
	if mfa {
		session.MFASatisfiedAt = &now
	}
	require.NoError(t, insertRow(context.Background(), s.db, &session))
	return token
}

// base returns the console URL prefix for a tenant's app.
func base(in tenant) string {
	return "/console/v1/organizations/" + in.org.PublicID.String() + "/apps/" + in.app.PublicID.String()
}

// do sends one request to the site and returns the recorded answer.
func (s site) do(t *testing.T, in call) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	if in.body != nil {
		require.NoError(t, json.NewEncoder(&body).Encode(in.body))
	}
	req := httptest.NewRequestWithContext(context.Background(), in.method, in.path, &body)
	req.Header.Set("Content-Type", "application/json")
	if in.token != "" {
		req.Header.Set("Authorization", "Bearer "+in.token)
	}
	if in.retry != "" {
		req.Header.Set(middleware.IdempotencyKeyHeader, in.retry)
	}
	if in.origin != "" {
		req.Header.Set("Origin", in.origin)
	}
	rec := httptest.NewRecorder()
	s.engine.ServeHTTP(rec, req)
	return rec
}

// fetch makes one request and reads its JSON answer into the wanted shape after checking the status.
func fetch[T any](t *testing.T, s site, in call, status int) T {
	t.Helper()
	rec := s.do(t, in)
	require.Equal(t, status, rec.Code, rec.Body.String())
	var out T
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out
}

// probeStatus uses an API key token on the probe route and returns the status the real key guard answered with.
func (s site) probeStatus(t *testing.T, token, origin string) int {
	t.Helper()
	return s.do(t, call{method: http.MethodGet, path: probePath, token: token, origin: origin}).Code
}

// mint creates an API key for tenant a through the console and returns it with its one-time token.
func (s site) mint(t *testing.T, admin string, req CreateAPIKeyRequest) CreatedAPIKeyResponse {
	t.Helper()
	in := call{method: http.MethodPost, path: base(s.a) + "/api-keys", token: admin, retry: uuid.NewString(), body: req}
	return fetch[CreatedAPIKeyResponse](t, s, in, http.StatusCreated)
}

// secretKey returns a valid request for a test-mode secret key.
func secretKey() CreateAPIKeyRequest {
	return CreateAPIKeyRequest{Kind: apikey.KindSecret, Mode: ModeTest, Label: "server", Scopes: []string{apikey.ScopeCustomersRead}}
}

// auditCount returns how many audit events an app has, for one action or for all when action is empty.
func (s site) auditCount(t *testing.T, appID int, action string) int {
	t.Helper()
	q := s.db.NewSelect().Model((*model.AuditEvent)(nil)).Where("scope_type = ?", audit.ScopeApp).Where("scope_id = ?", appID)
	if action != "" {
		q = q.Where("action = ?", action)
	}
	n, err := q.Count(context.Background())
	require.NoError(t, err)
	return int(n)
}

// auditText returns every before and after snapshot written to an app's audit trail as one JSON text.
func (s site) auditText(t *testing.T, appID int) string {
	t.Helper()
	var details []model.AuditEventDetail
	require.NoError(t, s.db.NewSelect().Model(&details).Where("scope_type = ?", audit.ScopeApp).Where("scope_id = ?", appID).Scan(context.Background()))
	text, err := json.Marshal(details)
	require.NoError(t, err)
	return string(text)
}

// keyEmails returns the payloads of the key emails queued for an app under one topic, oldest first.
func (s site) keyEmails(t *testing.T, appID int, topic string) []KeyEmail {
	t.Helper()
	var rows []model.Outbox
	require.NoError(t, s.db.NewSelect().Model(&rows).Where("app_id = ?", appID).Where("topic = ?", topic).Order("id").Scan(context.Background()))
	out := make([]KeyEmail, 0, len(rows))
	for _, row := range rows {
		var event KeyEmail
		require.NoError(t, json.Unmarshal(row.Payload, &event))
		out = append(out, event)
	}
	return out
}

// TestAPIKeyLifecycle walks a secret key through create, use, rotate and revoke, with retries, and checks what is stored, audited and queued for email.
func TestAPIKeyLifecycle(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := s.signIn(t, s.a, authn.RoleAdmin, true)
	keysPath := base(s.a) + "/api-keys"

	create := call{method: http.MethodPost, path: keysPath, token: admin, retry: "create-1", body: secretKey()}
	first, replay := s.do(t, create), s.do(t, create)
	require.Equal(t, "no-store", first.Header().Get("Cache-Control"))
	require.Equal(t, "true", replay.Header().Get(middleware.IdempotencyReplayedHeader))
	require.JSONEq(t, first.Body.String(), replay.Body.String())
	made := fetch[CreatedAPIKeyResponse](t, s, create, http.StatusCreated)
	require.Equal(t, 1, s.auditCount(t, s.a.app.AppID, actionKeyCreated))
	createdEmails := s.keyEmails(t, s.a.app.AppID, KeyCreatedEmailTopic)
	require.Len(t, createdEmails, 1)
	require.Equal(t, made.KeyID, createdEmails[0].KeyID)
	require.Equal(t, "server", createdEmails[0].Label)
	require.Equal(t, []string{apikey.ScopeCustomersRead}, createdEmails[0].Scopes)
	require.Equal(t, audit.ActorConsoleUser, createdEmails[0].ActorType)
	keyID, keySecret, _ := strings.Cut(made.Token, ".")
	require.Equal(t, made.KeyID, keyID)
	require.Regexp(t, `^uf_sk_test_[A-Za-z0-9]{24}$`, keyID)
	var stored model.APIKey
	require.NoError(t, s.db.NewSelect().Model(&stored).Where("id = ?", made.ID).Scan(context.Background()))
	require.True(t, secret.Equal(secret.Hash(keySecret), stored.SecretHash))
	probed := fetch[map[string]string](t, s, call{method: http.MethodGet, path: probePath, token: made.Token}, http.StatusOK)
	require.Equal(t, map[string]string{"key": made.ID.String(), "app": s.a.app.PublicID.String()}, probed)
	require.Equal(t, http.StatusUnauthorized, s.probeStatus(t, made.KeyID, ""))
	require.Equal(t, http.StatusUnauthorized, s.probeStatus(t, made.KeyID+".wrong", ""))
	shown := s.do(t, call{method: http.MethodGet, path: keysPath + "/" + made.ID.String(), token: admin})
	require.Contains(t, shown.Body.String(), `"last_used_at":"`)
	require.NotContains(t, shown.Body.String(), keySecret)

	rotate := call{method: http.MethodPost, path: keysPath + "/" + made.ID.String() + "/rotate", token: admin, retry: "rotate-1"}
	next := fetch[CreatedAPIKeyResponse](t, s, rotate, http.StatusCreated)
	require.Equal(t, made.ID, *next.RotatedFrom)
	require.Equal(t, next.Token, fetch[CreatedAPIKeyResponse](t, s, rotate, http.StatusCreated).Token)
	rotate.retry = "rotate-2"
	again := s.do(t, rotate)
	require.Equal(t, http.StatusConflict, again.Code)
	require.Contains(t, again.Body.String(), next.ID.String())
	require.Equal(t, 1, s.auditCount(t, s.a.app.AppID, actionKeyRotated))
	require.Len(t, s.keyEmails(t, s.a.app.AppID, KeyCreatedEmailTopic), 2)
	rotatedEmails := s.keyEmails(t, s.a.app.AppID, KeyRevokedEmailTopic)
	require.Len(t, rotatedEmails, 1)
	require.Equal(t, made.KeyID, rotatedEmails[0].KeyID)
	require.Equal(t, reasonRotated, rotatedEmails[0].Reason)
	require.Equal(t, http.StatusUnauthorized, s.probeStatus(t, made.Token, ""))
	require.Equal(t, http.StatusOK, s.probeStatus(t, next.Token, ""))

	revoke := call{method: http.MethodPost, path: keysPath + "/" + next.ID.String() + "/revoke", token: admin}
	for _, reason := range []string{"leaked", "again"} {
		revoke.body = RevokeAPIKeyRequest{Reason: reason}
		revoked := fetch[APIKeyResponse](t, s, revoke, http.StatusOK)
		require.Equal(t, KeyRevoked, revoked.Status)
		require.Equal(t, "leaked", *revoked.RevokedReason)
	}
	require.Equal(t, 1, s.auditCount(t, s.a.app.AppID, actionKeyRevoked))
	revokedEmails := s.keyEmails(t, s.a.app.AppID, KeyRevokedEmailTopic)
	require.Len(t, revokedEmails, 2)
	require.Equal(t, next.KeyID, revokedEmails[1].KeyID)
	require.Equal(t, "leaked", revokedEmails[1].Reason)
	require.Equal(t, http.StatusUnauthorized, s.probeStatus(t, next.Token, ""))
	rotate = call{method: http.MethodPost, path: keysPath + "/" + next.ID.String() + "/rotate", token: admin, retry: "rotate-3"}
	require.Equal(t, http.StatusConflict, s.do(t, rotate).Code)
	live := fetch[httpapi.List[APIKeyResponse]](t, s, call{method: http.MethodGet, path: keysPath, token: admin}, http.StatusOK)
	require.Empty(t, live.Items)
	all := fetch[httpapi.List[APIKeyResponse]](t, s, call{method: http.MethodGet, path: keysPath + "?include_revoked=true", token: admin}, http.StatusOK)
	require.Len(t, all.Items, 2)
	_, nextSecret, _ := strings.Cut(next.Token, ".")
	trail := s.auditText(t, s.a.app.AppID)
	for _, bad := range []string{keySecret, nextSecret, made.KeyID, next.KeyID, hex.EncodeToString(stored.SecretHash), base64.StdEncoding.EncodeToString(stored.SecretHash), "secret_hash"} {
		require.NotContains(t, trail, bad)
	}
	publishable := CreateAPIKeyRequest{Kind: apikey.KindPublishable, Mode: ModeTest, Label: "site", Scopes: []string{apikey.ScopeMarketsRead}, AllowedOrigins: []string{"https://app.example.com"}}
	s.mint(t, admin, publishable)
	require.Len(t, s.keyEmails(t, s.a.app.AppID, KeyCreatedEmailTopic), 2)
}

// TestKeyLimitsHoldAtTheRealGuard checks that a key's mode, networks, origins and expiry limit its use, and that a rotation grace time never extends its life.
func TestKeyLimitsHoldAtTheRealGuard(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := s.signIn(t, s.a, authn.RoleAdmin, true)
	keysPath := base(s.a) + "/api-keys"
	req := secretKey()
	req.Mode = ModeLive
	early := s.do(t, call{method: http.MethodPost, path: keysPath, token: admin, retry: uuid.NewString(), body: req})
	require.Equal(t, http.StatusConflict, early.Code, early.Body.String())
	require.Contains(t, early.Body.String(), CodeBusinessNotVerified)
	_, err := s.db.NewUpdate().Model((*model.App)(nil)).Set("status = ?", "live").Set("live_at = now()").Where("app_id = ?", s.a.app.AppID).Exec(context.Background())
	require.NoError(t, err)
	live := s.mint(t, admin, req)
	require.Equal(t, http.StatusOK, s.probeStatus(t, live.Token, ""))
	_, err = s.db.NewUpdate().Model((*model.App)(nil)).Set("status = ?", appStatusDraft).Where("app_id = ?", s.a.app.AppID).Exec(context.Background())
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, s.probeStatus(t, live.Token, ""))
	_, err = s.db.NewUpdate().Model((*model.App)(nil)).Set("status = ?", "live").Where("app_id = ?", s.a.app.AppID).Exec(context.Background())
	require.NoError(t, err)

	req = secretKey()
	req.AllowedIPs = []string{"192.0.2.0/24"}
	require.Equal(t, http.StatusOK, s.probeStatus(t, s.mint(t, admin, req).Token, ""))
	req.AllowedIPs = []string{"198.51.100.0/24"}
	require.Equal(t, http.StatusForbidden, s.probeStatus(t, s.mint(t, admin, req).Token, ""))
	req = secretKey()
	req.Kind, req.AllowedOrigins, req.Scopes = apikey.KindPublishable, []string{"https://app.example.com"}, []string{apikey.ScopeMarketsRead}
	web := s.mint(t, admin, req)
	require.Equal(t, web.KeyID, web.Token)
	require.Equal(t, http.StatusOK, s.probeStatus(t, web.Token, "https://app.example.com"))
	require.Equal(t, http.StatusForbidden, s.probeStatus(t, web.Token, "https://evil.example.com"))
	require.Equal(t, http.StatusUnauthorized, s.probeStatus(t, web.Token, ""))

	rotate := func(id uuid.UUID, grace string, status int) CreatedAPIKeyResponse {
		in := call{method: http.MethodPost, path: keysPath + "/" + id.String() + "/rotate", token: admin, retry: uuid.NewString(), body: RotateAPIKeyRequest{ExpireOldIn: &grace}}
		return fetch[CreatedAPIKeyResponse](t, s, in, status)
	}
	show := func(id uuid.UUID) APIKeyResponse {
		return fetch[APIKeyResponse](t, s, call{method: http.MethodGet, path: keysPath + "/" + id.String(), token: admin}, http.StatusOK)
	}
	soon := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	req = secretKey()
	req.ExpiresAt = &soon
	short := s.mint(t, admin, req)
	heir := rotate(short.ID, "48h", http.StatusCreated)
	require.True(t, soon.Equal(*heir.ExpiresAt))
	require.True(t, soon.Equal(*show(short.ID).ExpiresAt))
	require.Equal(t, http.StatusOK, s.probeStatus(t, short.Token, ""))
	open := s.mint(t, admin, secretKey())
	second := rotate(open.ID, "48h", http.StatusCreated)
	require.WithinDuration(t, time.Now().Add(48*time.Hour), *show(open.ID).ExpiresAt, time.Minute)
	require.Equal(t, http.StatusOK, s.probeStatus(t, open.Token, ""))
	rotate(second.ID, "1000h", http.StatusUnprocessableEntity)
	_, err = s.db.NewUpdate().Model((*model.APIKey)(nil)).Set("expires_at = ?", store.Now().Add(-time.Minute)).Where("id = ?", second.ID).Exec(context.Background())
	require.NoError(t, err)
	require.Equal(t, http.StatusUnauthorized, s.probeStatus(t, second.Token, ""))
	rotate(second.ID, "1h", http.StatusConflict)
}

// TestAppAccessAtTheRealGuard checks that an app's trusted networks and websites hold for every key at the real
// guard, that a new key can only narrow them, that tightening the app cuts existing keys at once, and that the
// websites browsers may call from are each key's list narrowed by its app's.
func TestAppAccessAtTheRealGuard(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	ctx := context.Background()
	admin := s.signIn(t, s.a, authn.RoleAdmin, true)
	setApp := func(ips, origins []string) {
		_, err := s.db.NewUpdate().Model((*model.App)(nil)).
			Set("allowed_ips = ?::cidr[]", listOrNil(ips)).Set("allowed_origins = ?::text[]", listOrNil(origins)).
			Where("app_id = ?", s.a.app.AppID).Exec(ctx)
		require.NoError(t, err)
	}
	refused := func(token, origin, code string) {
		rec := s.do(t, call{method: http.MethodGet, path: probePath, token: token, origin: origin})
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		require.Contains(t, rec.Body.String(), code)
	}

	plain := s.mint(t, admin, secretKey())
	setApp([]string{"192.0.2.0/24"}, []string{"https://shop.example"})
	require.Equal(t, http.StatusOK, s.probeStatus(t, plain.Token, ""))
	req := secretKey()
	req.AllowedIPs = []string{"198.51.100.0/24"}
	in := call{method: http.MethodPost, path: base(s.a) + "/api-keys", token: admin, retry: uuid.NewString(), body: req}
	require.Equal(t, http.StatusUnprocessableEntity, s.do(t, in).Code)
	req.AllowedIPs = []string{"192.0.2.0/25"}
	narrow := s.mint(t, admin, req)
	require.Equal(t, http.StatusOK, s.probeStatus(t, narrow.Token, ""))

	web := secretKey()
	web.Kind, web.AllowedOrigins, web.Scopes = apikey.KindPublishable, []string{"https://other.example"}, []string{apikey.ScopeMarketsRead}
	in = call{method: http.MethodPost, path: base(s.a) + "/api-keys", token: admin, retry: uuid.NewString(), body: web}
	require.Equal(t, http.StatusUnprocessableEntity, s.do(t, in).Code)
	web.AllowedOrigins = []string{"https://shop.example"}
	shop := s.mint(t, admin, web)
	require.Equal(t, http.StatusOK, s.probeStatus(t, shop.Token, "https://shop.example"))

	setApp([]string{"198.51.100.0/24"}, []string{"https://new.example"})
	refused(plain.Token, "", apikey.CodeIPNotAllowed)
	refused(narrow.Token, "", apikey.CodeIPNotAllowed)
	refused(shop.Token, "https://shop.example", apikey.CodeOriginNotAllowed)
	require.Equal(t, http.StatusUnauthorized, s.probeStatus(t, plain.KeyID+".wrong", ""))

	other := secretKey()
	other.Kind, other.AllowedOrigins, other.Scopes = apikey.KindPublishable, []string{"https://b.example"}, []string{apikey.ScopeMarketsRead}
	in = call{method: http.MethodPost, path: base(s.b) + "/api-keys", token: s.signIn(t, s.b, authn.RoleAdmin, true), retry: uuid.NewString(), body: other}
	require.Equal(t, http.StatusCreated, s.do(t, in).Code)
	origins := apikey.NewOrigins(s.db, 0)
	allowed := func(origin string) bool {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequestWithContext(ctx, http.MethodOptions, "/", nil)
		return origins.Allowed(c, origin)
	}
	require.True(t, allowed("https://b.example"))
	require.False(t, allowed("https://shop.example"))
	require.False(t, allowed("https://new.example"))
	setApp(nil, nil)
	require.True(t, allowed("https://shop.example"))
	require.Equal(t, http.StatusOK, s.probeStatus(t, plain.Token, ""))
}

// listOrNil returns a list for the database, or nil so an empty list is stored as no list at all.
func listOrNil(items []string) any {
	if len(items) == 0 {
		return nil
	}
	return pgdialect.Array(items)
}

// TestAgentLifecycle walks an agent through create, update, pause, resume and retire, and checks that retiring kills only its own keys.
func TestAgentLifecycle(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := s.signIn(t, s.a, authn.RoleAdmin, true)
	agentsPath := base(s.a) + "/agents"

	create := call{method: http.MethodPost, path: agentsPath, token: admin, retry: "agent-1", body: map[string]any{"name": " Rebalancer ", "spend_limit_usd_day": "250.50"}}
	agent := fetch[AgentResponse](t, s, create, http.StatusCreated)
	require.Equal(t, "Rebalancer", agent.Name)
	require.Equal(t, agent.ID, fetch[AgentResponse](t, s, create, http.StatusCreated).ID)
	require.Equal(t, 1, s.auditCount(t, s.a.app.AppID, actionAgentCreated))
	agentPath := agentsPath + "/" + agent.ID.String()
	step := func(action string, status int) AgentResponse {
		return fetch[AgentResponse](t, s, call{method: http.MethodPost, path: agentPath + "/" + action, token: admin}, status)
	}

	patch := call{method: http.MethodPatch, path: agentPath, token: admin, body: map[string]any{"allowed_tools": []string{"quote"}, "spend_limit_usd_day": nil}}
	for range 2 {
		updated := fetch[AgentResponse](t, s, patch, http.StatusOK)
		require.Equal(t, "Rebalancer", updated.Name)
		require.Equal(t, []string{"quote"}, updated.AllowedTools)
		require.Nil(t, updated.SpendLimitUSDDay)
	}
	require.Equal(t, 1, s.auditCount(t, s.a.app.AppID, actionAgentUpdated))
	botReq := CreateAPIKeyRequest{Kind: apikey.KindAgent, Mode: ModeTest, Label: "bot", Scopes: []string{apikey.ScopeCopyWrite}, AgentID: &agent.ID}
	bot, server := s.mint(t, admin, botReq), s.mint(t, admin, secretKey())
	require.Equal(t, http.StatusOK, s.probeStatus(t, bot.Token, ""))
	for range 2 {
		require.NotNil(t, step("pause", http.StatusOK).PausedAt)
	}
	require.Equal(t, http.StatusForbidden, s.probeStatus(t, bot.Token, ""))
	for range 2 {
		require.Nil(t, step("resume", http.StatusOK).PausedAt)
	}
	require.Equal(t, http.StatusOK, s.probeStatus(t, bot.Token, ""))
	for range 2 {
		require.Equal(t, AgentRetired, step("retire", http.StatusOK).Status)
	}
	for _, action := range []string{actionAgentPaused, actionAgentResumed, actionAgentRetired} {
		require.Equal(t, 1, s.auditCount(t, s.a.app.AppID, action), action)
	}
	require.Equal(t, http.StatusUnauthorized, s.probeStatus(t, bot.Token, ""))
	require.Equal(t, http.StatusOK, s.probeStatus(t, server.Token, ""))
	dead := fetch[APIKeyResponse](t, s, call{method: http.MethodGet, path: base(s.a) + "/api-keys/" + bot.ID.String(), token: admin}, http.StatusOK)
	require.Equal(t, reasonAgentRetired, *dead.RevokedReason)
	trail := s.auditText(t, s.a.app.AppID)
	require.Contains(t, trail, bot.ID.String())
	require.NotContains(t, trail, server.ID.String())

	step("pause", http.StatusConflict)
	step("resume", http.StatusConflict)
	require.Equal(t, http.StatusConflict, s.do(t, patch).Code)
	in := call{method: http.MethodPost, path: base(s.a) + "/api-keys", token: admin, retry: "late-bot", body: botReq}
	require.Equal(t, http.StatusUnprocessableEntity, s.do(t, in).Code)
}

// TestAgentLimits checks an agent's order limit, leverage cap, markets, channel and expiry round trip on create and update, each validation rule, that a repeat writes nothing, and what the agent spent today on reads.
func TestAgentLimits(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := s.signIn(t, s.a, authn.RoleAdmin, true)
	agentsPath := base(s.a) + "/agents"
	expires := store.Now().Add(48 * time.Hour).Truncate(time.Second)
	body := map[string]any{
		"name": "Trader", "order_limit_usd": "500.00", "max_leverage": "20", "allowed_markets": []string{" BTC-PERP ", "eth-perp", "BTC-PERP"},
		"access": "mcp", "expires_at": expires.Format(time.RFC3339),
	}
	create := call{method: http.MethodPost, path: agentsPath, token: admin, retry: "limits-1", body: body}
	raw := fetch[map[string]any](t, s, create, http.StatusCreated)
	require.Equal(t, []any{"500", "20", []any{"BTC-PERP", "eth-perp"}, "mcp", nil}, []any{raw["order_limit_usd"], raw["max_leverage"], raw["allowed_markets"], raw["access"], raw["spent_usd_today"]})
	agent := fetch[AgentResponse](t, s, create, http.StatusCreated)
	require.True(t, expires.Equal(*agent.ExpiresAt))
	require.Equal(t, 1, s.auditCount(t, s.a.app.AppID, actionAgentCreated))
	agentPath := agentsPath + "/" + agent.ID.String()

	plain := fetch[map[string]any](t, s, call{method: http.MethodPost, path: agentsPath, token: admin, retry: "limits-2", body: map[string]any{"name": "Plain"}}, http.StatusCreated)
	require.Equal(t, []any{nil, nil, nil, "both", nil}, []any{plain["order_limit_usd"], plain["max_leverage"], plain["allowed_markets"], plain["access"], plain["expires_at"]})

	long := strings.Repeat("m", 65)
	many := make([]string, 201)
	for i := range many {
		many[i] = "M" + strconv.Itoa(i)
	}
	for name, bad := range map[string]map[string]any{
		"zero order limit":         {"order_limit_usd": "0"},
		"order limit three places": {"order_limit_usd": "1.001"},
		"leverage below 1":         {"max_leverage": "0.9"},
		"leverage above 100":       {"max_leverage": "100.5"},
		"leverage two places":      {"max_leverage": "2.25"},
		"no markets":               {"allowed_markets": []string{}},
		"blank market":             {"allowed_markets": []string{" "}},
		"long market":              {"allowed_markets": []string{long}},
		"too many markets":         {"allowed_markets": many},
		"past expiry":              {"expires_at": store.Now().Add(-time.Hour).Format(time.RFC3339)},
	} {
		in := map[string]any{"name": "Bad"}
		maps.Copy(in, bad)
		require.Equal(t, http.StatusUnprocessableEntity, s.do(t, call{method: http.MethodPost, path: agentsPath, token: admin, retry: uuid.NewString(), body: in}).Code, name)
		require.Equal(t, http.StatusUnprocessableEntity, s.do(t, call{method: http.MethodPatch, path: agentPath, token: admin, body: bad}).Code, name)
	}
	require.Equal(t, http.StatusBadRequest, s.do(t, call{method: http.MethodPatch, path: agentPath, token: admin, body: map[string]any{"access": "web"}}).Code)
	require.Zero(t, s.auditCount(t, s.a.app.AppID, actionAgentUpdated))

	same := call{method: http.MethodPatch, path: agentPath, token: admin, body: body}
	require.Equal(t, "mcp", fetch[AgentResponse](t, s, same, http.StatusOK).Access)
	require.Zero(t, s.auditCount(t, s.a.app.AppID, actionAgentUpdated), "the same details write nothing")
	patch := call{method: http.MethodPatch, path: agentPath, token: admin, body: map[string]any{"order_limit_usd": "750.5", "max_leverage": nil, "allowed_markets": nil, "access": "api", "expires_at": nil}}
	for range 2 {
		updated := fetch[map[string]any](t, s, patch, http.StatusOK)
		require.Equal(t, []any{"750.5", nil, nil, "api", nil}, []any{updated["order_limit_usd"], updated["max_leverage"], updated["allowed_markets"], updated["access"], updated["expires_at"]})
	}
	require.Equal(t, 1, s.auditCount(t, s.a.app.AppID, actionAgentUpdated))
	kept := fetch[AgentResponse](t, s, call{method: http.MethodPatch, path: agentPath, token: admin, body: map[string]any{"name": "Renamed"}}, http.StatusOK)
	require.Equal(t, []any{"Renamed", "api", "750.5"}, []any{kept.Name, kept.Access, kept.OrderLimitUSD.String()}, "fields left out stay")
	trail := s.auditText(t, s.a.app.AppID)
	require.Contains(t, trail, `"order_limit_usd":"750.5"`)
	require.Contains(t, trail, `"access":"api"`)

	s.spend.set(map[string]string{agent.ID.String(): "12.50"}, false)
	one := fetch[map[string]any](t, s, call{method: http.MethodGet, path: agentPath, token: admin}, http.StatusOK)
	require.Equal(t, "12.50", one["spent_usd_today"])
	list := fetch[httpapi.List[AgentResponse]](t, s, call{method: http.MethodGet, path: agentsPath, token: admin}, http.StatusOK)
	require.Len(t, list.Items, 2)
	require.Equal(t, []string{"0.00", "12.50"}, []string{*list.Items[0].SpentUSDToday, *list.Items[1].SpentUSDToday})
	require.Len(t, s.spend.asked, 2)
	s.spend.set(nil, true)
	down := fetch[httpapi.List[AgentResponse]](t, s, call{method: http.MethodGet, path: agentsPath, token: admin}, http.StatusOK)
	require.Len(t, down.Items, 2)
	require.Nil(t, down.Items[0].SpentUSDToday, "routing failing leaves the spend out and the list still answers")
	off := []AgentResponse{{ID: agent.ID}}
	handler{routing: upstream.New("routing", "", nil)}.addSpend(context.Background(), off)
	require.Nil(t, off[0].SpentUSDToday, "routing not configured leaves the spend out")
}

// TestAgentChannelAndExpiry checks the internal key check returns an agent's limits, markets and channel, that the REST key guard refuses an MCP-only agent, and that an expired agent's key answers 401 agent_expired.
func TestAgentChannelAndExpiry(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := s.signIn(t, s.a, authn.RoleAdmin, true)
	service, err := s.service.ServiceTokenWithScopes(testAudience, httpapi.ScopeInternalRead)
	require.NoError(t, err)
	agentsPath := base(s.a) + "/agents"
	body := map[string]any{"name": "Trader", "order_limit_usd": "500", "max_leverage": "20", "allowed_markets": []string{"BTC-PERP", "ETH-PERP"}, "access": "mcp"}
	agent := fetch[AgentResponse](t, s, call{method: http.MethodPost, path: agentsPath, token: admin, retry: "channel-agent", body: body}, http.StatusCreated)
	bot := s.mint(t, admin, CreateAPIKeyRequest{Kind: apikey.KindAgent, Mode: ModeTest, Label: "bot", Scopes: []string{apikey.ScopeTradingWrite}, AgentID: &agent.ID})
	ask := VerifyAPIKeyRequest{Token: bot.Token, IP: "203.0.113.7"}

	got := fetch[map[string]any](t, s, call{method: http.MethodPost, path: verifyPath, token: service, body: ask}, http.StatusOK)
	require.Equal(t, []any{"500.00", "20.0", []any{"BTC-PERP", "ETH-PERP"}, "mcp"}, []any{got["agent_order_limit_usd"], got["agent_max_leverage"], got["agent_allowed_markets"], got["agent_access"]})
	require.NotContains(t, got, "agent_spend_limit_usd_day")
	probe := s.do(t, call{method: http.MethodGet, path: probePath, token: bot.Token})
	require.Equal(t, http.StatusForbidden, probe.Code)
	require.Equal(t, apikey.CodeAgentAccessDenied, errorCode(t, probe))

	clear := map[string]any{"order_limit_usd": nil, "max_leverage": nil, "allowed_markets": nil, "access": "both"}
	fetch[AgentResponse](t, s, call{method: http.MethodPatch, path: agentsPath + "/" + agent.ID.String(), token: admin, body: clear}, http.StatusOK)
	got = fetch[map[string]any](t, s, call{method: http.MethodPost, path: verifyPath, token: service, body: ask}, http.StatusOK)
	require.Equal(t, "both", got["agent_access"])
	for _, field := range []string{"agent_order_limit_usd", "agent_max_leverage", "agent_allowed_markets"} {
		require.NotContains(t, got, field)
	}
	require.Equal(t, http.StatusOK, s.probeStatus(t, bot.Token, ""))
	server := s.mint(t, admin, secretKey())
	plain := fetch[map[string]any](t, s, call{method: http.MethodPost, path: verifyPath, token: service, body: VerifyAPIKeyRequest{Token: server.Token, IP: "203.0.113.7"}}, http.StatusOK)
	require.NotContains(t, plain, "agent_access")

	_, err = s.db.NewUpdate().Model((*model.Agent)(nil)).Set("expires_at = ?", store.Now().Add(-time.Minute)).Where("id = ?", agent.ID).Exec(context.Background())
	require.NoError(t, err)
	expired := s.verify(t, service, ask)
	require.Equal(t, http.StatusUnauthorized, expired.Code)
	require.Equal(t, apikey.CodeAgentExpired, errorCode(t, expired))
	probe = s.do(t, call{method: http.MethodGet, path: probePath, token: bot.Token})
	require.Equal(t, http.StatusUnauthorized, probe.Code)
	require.Equal(t, apikey.CodeAgentExpired, errorCode(t, probe))
}

// TestWebhookLifecycle walks an endpoint through create, update, disable, enable and secret rotation, then lists its deliveries.
func TestWebhookLifecycle(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	ctx := context.Background()
	admin := s.signIn(t, s.a, authn.RoleAdmin, true)
	hooksPath := base(s.a) + "/webhooks"

	create := call{method: http.MethodPost, path: hooksPath, token: admin, retry: "hook-0", body: CreateWebhookRequest{URL: "https://169.254.169.254/in", Events: []string{EventAll}}}
	require.Equal(t, http.StatusUnprocessableEntity, s.do(t, create).Code)
	create.retry, create.body = "hook-1", CreateWebhookRequest{URL: "https://hooks.example.com/in", Events: []string{EventCustomerCreated}}
	first := s.do(t, create)
	require.Equal(t, "no-store", first.Header().Get("Cache-Control"))
	hook := fetch[WebhookSecretResponse](t, s, create, http.StatusCreated)
	require.Contains(t, first.Body.String(), hook.Secret)
	require.Regexp(t, `^whsec_[A-Za-z0-9]{40}$`, hook.Secret)
	require.Equal(t, 1, s.auditCount(t, s.a.app.AppID, actionWebhookCreated))
	hookPath := hooksPath + "/" + hook.ID.String()

	events := []string{EventAllocationCompleted, EventCustomerClosed}
	patch := call{method: http.MethodPatch, path: hookPath, token: admin, body: map[string]any{"events": events}}
	for range 2 {
		updated := fetch[WebhookResponse](t, s, patch, http.StatusOK)
		require.Equal(t, events, updated.Events)
		require.Equal(t, "https://hooks.example.com/in", updated.URL)
	}
	patch.body = map[string]any{"url": "https://10.0.0.8/in"}
	require.Equal(t, http.StatusUnprocessableEntity, s.do(t, patch).Code)
	_, err := s.db.NewUpdate().Model((*model.WebhookEndpoint)(nil)).Set("failure_streak = 7").Where("id = ?", hook.ID).Exec(ctx)
	require.NoError(t, err)
	for range 2 {
		disabled := fetch[WebhookResponse](t, s, call{method: http.MethodPost, path: hookPath + "/disable", token: admin}, http.StatusOK)
		require.Equal(t, WebhookDisabled, disabled.Status)
		require.Equal(t, 7, disabled.FailureStreak)
	}
	for range 2 {
		enabled := fetch[WebhookResponse](t, s, call{method: http.MethodPost, path: hookPath + "/enable", token: admin}, http.StatusOK)
		require.Equal(t, WebhookActive, enabled.Status)
		require.Nil(t, enabled.DisabledAt)
		require.Zero(t, enabled.FailureStreak)
	}
	for _, action := range []string{actionWebhookUpdated, actionWebhookDisabled, actionWebhookEnabled} {
		require.Equal(t, 1, s.auditCount(t, s.a.app.AppID, action), action)
	}

	rotate := call{method: http.MethodPost, path: hookPath + "/rotate-secret", token: admin, retry: "secret-1"}
	fresh := fetch[WebhookSecretResponse](t, s, rotate, http.StatusCreated)
	require.Equal(t, fresh.Secret, fetch[WebhookSecretResponse](t, s, rotate, http.StatusCreated).Secret)
	require.Equal(t, 1, s.auditCount(t, s.a.app.AppID, actionWebhookSecretRotated))
	var row model.WebhookEndpoint
	require.NoError(t, s.db.NewSelect().Model(&row).Where("id = ?", hook.ID).Scan(ctx))
	current, err := s.sealer.Open(row.SecretEnc, row.KMSKeyRef)
	require.NoError(t, err)
	require.Equal(t, fresh.Secret, string(current))
	previous, err := s.sealer.Open(row.SecretPrevEnc, row.KMSKeyRef)
	require.NoError(t, err)
	require.Equal(t, hook.Secret, string(previous))
	require.WithinDuration(t, time.Now().Add(testGrace), *row.SecretPrevExpiresAt, time.Minute)
	shown := s.do(t, call{method: http.MethodGet, path: hookPath, token: admin}).Body.String()
	trail := s.auditText(t, s.a.app.AppID)
	for _, bad := range []string{hook.Secret, fresh.Secret, base64.StdEncoding.EncodeToString(row.SecretEnc), "secret_enc"} {
		require.NotContains(t, shown, bad)
		require.NotContains(t, trail, bad)
	}
	other := fetch[WebhookSecretResponse](t, s, call{method: http.MethodPost, path: hooksPath, token: admin, retry: "hook-2", body: create.body}, http.StatusCreated)
	var ids []uuid.UUID
	for attempt, endpoint := range []uuid.UUID{hook.ID, hook.ID, other.ID} {
		delivery := model.WebhookDelivery{AppID: s.a.app.AppID, ID: store.NewID(), WebhookEndpointID: endpoint, EventID: uuid.New(), EventType: EventCustomerCreated, Attempt: attempt + 1}
		require.NoError(t, insertRow(ctx, s.db, &delivery))
		ids = append(ids, delivery.ID)
	}
	page := fetch[httpapi.List[DeliveryResponse]](t, s, call{method: http.MethodGet, path: hookPath + "/deliveries?limit=1", token: admin}, http.StatusOK)
	require.Len(t, page.Items, 1)
	require.Equal(t, ids[1], page.Items[0].ID)
	require.Equal(t, ids[1].String(), page.Next)
}

// TestWhoMayCall checks every write against no session, each role, a missing second factor and a missing retry key, then a closed organization.
func TestWhoMayCall(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := s.signIn(t, s.a, authn.RoleAdmin, true)
	noMFA := s.signIn(t, s.a, authn.RoleAdmin, false)
	operator := s.signIn(t, s.a, authn.RoleOperator, true)
	viewer := s.signIn(t, s.a, authn.RoleViewer, true)
	agentBody := CreateAgentRequest{Name: "Bot"}
	hookBody := CreateWebhookRequest{URL: "https://hooks.example.com/in", Events: []string{EventAll}}
	agentsPath, keysPath, hooksPath := base(s.a)+"/agents", base(s.a)+"/api-keys", base(s.a)+"/webhooks"
	agent := fetch[AgentResponse](t, s, call{method: http.MethodPost, path: agentsPath, token: admin, retry: "a1", body: agentBody}, http.StatusCreated)
	key := s.mint(t, admin, secretKey())
	hook := fetch[WebhookSecretResponse](t, s, call{method: http.MethodPost, path: hooksPath, token: admin, retry: "w1", body: hookBody}, http.StatusCreated)
	agentPath, keyPath, hookPath := agentsPath+"/"+agent.ID.String(), keysPath+"/"+key.ID.String(), hooksPath+"/"+hook.ID.String()
	before := s.auditCount(t, s.a.app.AppID, "")

	writes := []struct {
		name, method, path   string
		body                 any
		operator, mfa, retry bool
	}{
		{"create agent", http.MethodPost, agentsPath, agentBody, false, false, true},
		{"update agent", http.MethodPatch, agentPath, map[string]any{"name": "x"}, false, false, false},
		{"pause agent", http.MethodPost, agentPath + "/pause", nil, true, false, false},
		{"resume agent", http.MethodPost, agentPath + "/resume", nil, true, false, false},
		{"retire agent", http.MethodPost, agentPath + "/retire", nil, false, false, false},
		{"pause all agents", http.MethodPost, agentsPath + "/pause-all", nil, true, false, false},
		{"resume all agents", http.MethodPost, agentsPath + "/resume-all", nil, true, false, false},
		{"create key", http.MethodPost, keysPath, secretKey(), false, true, true},
		{"revoke key", http.MethodPost, keyPath + "/revoke", RevokeAPIKeyRequest{Reason: "leaked"}, false, false, false},
		{"rotate key", http.MethodPost, keyPath + "/rotate", nil, false, true, true},
		{"create webhook", http.MethodPost, hooksPath, hookBody, false, true, true},
		{"update webhook", http.MethodPatch, hookPath, map[string]any{"events": []string{EventAll}}, false, false, false},
		{"disable webhook", http.MethodPost, hookPath + "/disable", nil, true, false, false},
		{"enable webhook", http.MethodPost, hookPath + "/enable", nil, true, false, false},
		{"rotate webhook secret", http.MethodPost, hookPath + "/rotate-secret", nil, false, true, true},
		{"test webhook", http.MethodPost, hookPath + "/test", nil, true, false, true},
		{"delete webhook", http.MethodPost, hookPath + "/delete", nil, false, false, false},
	}
	for _, w := range writes {
		t.Run(w.name, func(t *testing.T) {
			refused := map[string]int{"": http.StatusUnauthorized, key.Token: http.StatusUnauthorized, viewer: http.StatusForbidden}
			if !w.operator {
				refused[operator] = http.StatusForbidden
			}
			if w.mfa {
				refused[noMFA] = http.StatusForbidden
			}
			for token, status := range refused {
				rec := s.do(t, call{method: w.method, path: w.path, token: token, retry: uuid.NewString(), body: w.body})
				require.Equal(t, status, rec.Code, rec.Body.String())
			}
			if w.retry {
				require.Equal(t, http.StatusBadRequest, s.do(t, call{method: w.method, path: w.path, token: admin, body: w.body}).Code)
			}
		})
	}
	require.Equal(t, before, s.auditCount(t, s.a.app.AppID, ""))
	for _, path := range []string{agentsPath, agentPath, keysPath, keyPath, hooksPath, hookPath, hookPath + "/deliveries", hooksPath + "/event-types"} {
		require.Equal(t, http.StatusUnauthorized, s.do(t, call{method: http.MethodGet, path: path}).Code, path)
		require.Equal(t, http.StatusOK, s.do(t, call{method: http.MethodGet, path: path, token: viewer}).Code, path)
	}
	for _, path := range []string{agentPath + "/pause", agentPath + "/resume", hookPath + "/disable", hookPath + "/enable"} {
		require.Equal(t, http.StatusOK, s.do(t, call{method: http.MethodPost, path: path, token: operator}).Code, path)
	}
	_, err := s.db.NewUpdate().Model((*model.Organization)(nil)).Set("status = ?", "closed").Where("id = ?", s.a.org.ID).Exec(context.Background())
	require.NoError(t, err)
	require.Equal(t, http.StatusConflict, s.do(t, call{method: http.MethodPost, path: agentPath + "/retire", token: admin}).Code)
	require.Equal(t, AgentActive, fetch[AgentResponse](t, s, call{method: http.MethodGet, path: agentPath, token: admin}, http.StatusOK).Status)
}

// TestOtherTenantsGetNotFound checks that another organization's admin gets 404 on every row of this app and changes nothing.
func TestOtherTenantsGetNotFound(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := s.signIn(t, s.a, authn.RoleAdmin, true)
	outsider := s.signIn(t, s.b, authn.RoleAdmin, true)
	hookBody := CreateWebhookRequest{URL: "https://hooks.example.com/in", Events: []string{EventAll}}
	agent := fetch[AgentResponse](t, s, call{method: http.MethodPost, path: base(s.a) + "/agents", token: admin, retry: "a1", body: CreateAgentRequest{Name: "Bot"}}, http.StatusCreated)
	key := s.mint(t, admin, secretKey())
	hook := fetch[WebhookSecretResponse](t, s, call{method: http.MethodPost, path: base(s.a) + "/webhooks", token: admin, retry: "w1", body: hookBody}, http.StatusCreated)
	before := s.auditCount(t, s.a.app.AppID, "")
	agentTail, keyTail, hookTail := "/agents/"+agent.ID.String(), "/api-keys/"+key.ID.String(), "/webhooks/"+hook.ID.String()
	prefixes := map[string]string{
		"through their own app":                base(s.b),
		"through the other app":                base(s.a),
		"their organization and the other app": "/console/v1/organizations/" + s.b.org.PublicID.String() + "/apps/" + s.a.app.PublicID.String(),
	}
	attempts := map[string][]string{
		http.MethodGet:   {agentTail, keyTail, hookTail, hookTail + "/deliveries"},
		http.MethodPatch: {agentTail, hookTail},
		http.MethodPost: {
			agentTail + "/pause", agentTail + "/resume", agentTail + "/retire", keyTail + "/revoke", keyTail + "/rotate",
			hookTail + "/disable", hookTail + "/enable", hookTail + "/rotate-secret",
		},
	}
	body := map[string]any{"name": "stolen", "url": "https://evil.example.com/in", "reason": "x"}
	for way, prefix := range prefixes {
		t.Run(way, func(t *testing.T) {
			for method, tails := range attempts {
				for _, tail := range tails {
					rec := s.do(t, call{method: method, path: prefix + tail, token: outsider, retry: uuid.NewString(), body: body})
					require.Equal(t, http.StatusNotFound, rec.Code, method+" "+tail)
				}
			}
		})
	}
	require.Equal(t, http.StatusNotFound, s.do(t, call{method: http.MethodGet, path: base(s.a) + "/api-keys", token: outsider}).Code)
	borrow := CreateAPIKeyRequest{Kind: apikey.KindAgent, Mode: ModeTest, Label: "bot", Scopes: []string{apikey.ScopeCopyRead}, AgentID: &agent.ID}
	in := call{method: http.MethodPost, path: base(s.b) + "/api-keys", token: outsider, retry: "borrow", body: borrow}
	require.Equal(t, http.StatusUnprocessableEntity, s.do(t, in).Code)
	for _, list := range []string{"/agents", "/api-keys?include_revoked=true", "/webhooks"} {
		seen := fetch[httpapi.List[map[string]any]](t, s, call{method: http.MethodGet, path: base(s.b) + list, token: outsider}, http.StatusOK)
		require.Empty(t, seen.Items, list)
	}
	same := fetch[AgentResponse](t, s, call{method: http.MethodGet, path: base(s.a) + agentTail, token: admin}, http.StatusOK)
	require.Equal(t, []string{AgentActive, "Bot"}, []string{same.Status, same.Name})
	require.Equal(t, http.StatusOK, s.probeStatus(t, key.Token, ""))
	kept := fetch[WebhookResponse](t, s, call{method: http.MethodGet, path: base(s.a) + hookTail, token: admin}, http.StatusOK)
	require.Equal(t, []string{WebhookActive, hookBody.URL}, []string{kept.Status, kept.URL})
	require.Nil(t, kept.PreviousSecretExpiresAt)
	require.Equal(t, before, s.auditCount(t, s.a.app.AppID, ""))
	require.Zero(t, s.auditCount(t, s.b.app.AppID, ""))
}

// TestPublicAddressRefusesHiddenInternalTargets checks internal IPv4 hidden in NAT64 or 6to4 and reserved ranges are refused.
func TestPublicAddressRefusesHiddenInternalTargets(t *testing.T) {
	for _, raw := range []string{
		"64:ff9b::a9fe:a9fe", "64:ff9b::a00:1", "2002:a9fe:a9fe::1", "2002:7f00:1::1", "64:ff9b:1::1",
		"fec0::1", "192.0.0.8", "198.18.0.1", "198.19.255.255", "240.0.0.1", "255.255.255.255",
		"10.0.0.1", "127.0.0.1", "169.254.169.254", "100.64.0.1", "0.1.2.3", "::ffff:10.0.0.1",
	} {
		require.False(t, PublicAddress(netip.MustParseAddr(raw)), raw)
	}
	for _, raw := range []string{"8.8.8.8", "64:ff9b::808:808", "2002:808:808::1", "2606:4700:4700::1111", "1.1.1.1"} {
		require.True(t, PublicAddress(netip.MustParseAddr(raw)), raw)
	}
}

// TestWebhooksAndAgentsWithAPIKey checks a live secret server key reads and manages webhooks and agents with a retry key and is recorded as the actor, and a console webhook change now needs a second factor.
func TestWebhooksAndAgentsWithAPIKey(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	_, err := s.db.NewUpdate().Model((*model.App)(nil)).Set("status = ?", "live").Where("app_id = ?", s.a.app.AppID).Exec(context.Background())
	require.NoError(t, err)
	s.a.app.Status = "live"
	admin := s.signIn(t, s.a, authn.RoleAdmin, true)
	adminNoMFA := s.signIn(t, s.a, authn.RoleAdmin, false)
	key, token := testdb.APIKey(t, s.db, s.a.app, apikey.KindSecret, ModeLive, nil, apikey.ScopeWebhooksRead, apikey.ScopeWebhooksWrite, apikey.ScopeAgentsRead, apikey.ScopeAgentsWrite)
	_, readOnly := testdb.APIKey(t, s.db, s.a.app, apikey.KindSecret, ModeLive, nil, apikey.ScopeWebhooksRead)
	hook := fetch[WebhookSecretResponse](t, s, call{method: http.MethodPost, path: base(s.a) + "/webhooks", token: admin, retry: "h1", body: CreateWebhookRequest{URL: "https://hooks.example.com/in", Events: []string{EventAll}}}, http.StatusCreated)
	agent := fetch[AgentResponse](t, s, call{method: http.MethodPost, path: base(s.a) + "/agents", token: admin, retry: "a1", body: map[string]any{"name": "Bot"}}, http.StatusCreated)
	hookPath, agentPath := "/v1/webhooks/"+hook.ID.String(), "/v1/agents/"+agent.ID.String()

	rec := s.do(t, call{method: http.MethodPatch, path: base(s.a) + "/webhooks/" + hook.ID.String(), token: adminNoMFA, body: map[string]any{"url": "https://evil.example.com/in"}})
	require.Equal(t, authn.CodeMFARequired, errorCode(t, rec))
	require.Len(t, fetch[httpapi.List[WebhookResponse]](t, s, call{method: http.MethodGet, path: "/v1/webhooks", token: readOnly}, http.StatusOK).Items, 1)
	require.Equal(t, http.StatusForbidden, s.do(t, call{method: http.MethodPost, path: hookPath + "/disable", token: readOnly, retry: "d0"}).Code)
	require.Equal(t, http.StatusBadRequest, s.do(t, call{method: http.MethodPost, path: hookPath + "/disable", token: token}).Code)

	patch := call{method: http.MethodPatch, path: hookPath, token: token, retry: "p1", body: map[string]any{"events": []string{EventCustomerCreated}}}
	require.Equal(t, []string{EventCustomerCreated}, fetch[WebhookResponse](t, s, patch, http.StatusOK).Events)
	require.Equal(t, WebhookDisabled, fetch[WebhookResponse](t, s, call{method: http.MethodPost, path: hookPath + "/disable", token: token, retry: "d1"}, http.StatusOK).Status)
	ping := call{method: http.MethodPost, path: hookPath + "/test", token: token, retry: "t1"}
	first := fetch[QueuedEventResponse](t, s, ping, http.StatusAccepted)
	require.Equal(t, first, fetch[QueuedEventResponse](t, s, ping, http.StatusAccepted))
	byKey, err := s.db.NewSelect().Table("audit_event").Where("scope_id = ?", s.a.app.AppID).Where("actor_type = ?", "api_key").Where("actor_id = ?", key.ID.String()).Count(context.Background())
	require.NoError(t, err)
	require.EqualValues(t, 3, byKey)

	require.Equal(t, AgentPaused, fetch[AgentResponse](t, s, call{method: http.MethodPost, path: agentPath + "/pause", token: token, retry: "a2"}, http.StatusOK).Status)
	require.Equal(t, AgentPaused, fetch[AgentResponse](t, s, call{method: http.MethodGet, path: agentPath, token: token}, http.StatusOK).Status)
	require.Equal(t, AgentRetired, fetch[AgentResponse](t, s, call{method: http.MethodPost, path: agentPath + "/retire", token: token, retry: "a3"}, http.StatusOK).Status)
	require.Equal(t, http.StatusNotFound, s.do(t, call{method: http.MethodPost, path: agentPath + "/resume", token: token, retry: "a4"}).Code, "resuming stays in the console")
}

// TestPauseAndResumeAllAgents checks the bulk routes move only agents in the old status, audit each one and change nothing when repeated.
func TestPauseAndResumeAllAgents(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := s.signIn(t, s.a, authn.RoleAdmin, true)
	agentsPath := base(s.a) + "/agents"
	var ids []uuid.UUID
	for i := range 3 {
		in := call{method: http.MethodPost, path: agentsPath, token: admin, retry: uuid.NewString(), body: CreateAgentRequest{Name: "bot " + string(rune('a'+i))}}
		ids = append(ids, fetch[AgentResponse](t, s, in, http.StatusCreated).ID)
	}
	fetch[AgentResponse](t, s, call{method: http.MethodPost, path: agentsPath + "/" + ids[2].String() + "/retire", token: admin}, http.StatusOK)
	other := fetch[AgentResponse](t, s, call{method: http.MethodPost, path: base(s.b) + "/agents", token: s.signIn(t, s.b, authn.RoleAdmin, true), retry: "b1", body: CreateAgentRequest{Name: "other"}}, http.StatusCreated)
	bulk := func(action string) AgentsMovedResponse {
		return fetch[AgentsMovedResponse](t, s, call{method: http.MethodPost, path: agentsPath + "/" + action, token: admin}, http.StatusOK)
	}

	paused := bulk("pause-all")
	require.Equal(t, 2, paused.Changed)
	for _, a := range paused.Items {
		require.Equal(t, AgentPaused, a.Status)
		require.NotNil(t, a.PausedAt)
	}
	again := bulk("pause-all")
	require.Zero(t, again.Changed)
	require.Empty(t, again.Items)
	require.Equal(t, 2, s.auditCount(t, s.a.app.AppID, actionAgentPaused))
	require.Equal(t, AgentActive, fetch[AgentResponse](t, s, call{method: http.MethodGet, path: base(s.b) + "/agents/" + other.ID.String(), token: s.signIn(t, s.b, authn.RoleAdmin, true)}, http.StatusOK).Status)

	resumed := bulk("resume-all")
	require.Equal(t, 2, resumed.Changed)
	require.Zero(t, bulk("resume-all").Changed)
	require.Equal(t, 2, s.auditCount(t, s.a.app.AppID, actionAgentResumed))
	retired := fetch[AgentResponse](t, s, call{method: http.MethodGet, path: agentsPath + "/" + ids[2].String(), token: admin}, http.StatusOK)
	require.Equal(t, AgentRetired, retired.Status)
}

// TestWebhookTestResendAndDelete checks a test ping and a resend are queued once per retry key and audited once, and a deleted endpoint is gone but answers delete the same.
func TestWebhookTestResendAndDelete(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	ctx := context.Background()
	admin := s.signIn(t, s.a, authn.RoleAdmin, true)
	hooksPath := base(s.a) + "/webhooks"
	create := call{method: http.MethodPost, path: hooksPath, token: admin, retry: "hook-1", body: CreateWebhookRequest{URL: "https://hooks.example.com/in", Events: []string{EventAll}}}
	hook := fetch[WebhookSecretResponse](t, s, create, http.StatusCreated)
	hookPath := hooksPath + "/" + hook.ID.String()
	queued := func(topic string) int {
		n, err := s.db.NewSelect().Model((*model.Outbox)(nil)).Where("app_id = ?", s.a.app.AppID).Where("topic = ?", topic).Count(ctx)
		require.NoError(t, err)
		return int(n)
	}

	ping := call{method: http.MethodPost, path: hookPath + "/test", token: admin, retry: "ping-1"}
	first := fetch[QueuedEventResponse](t, s, ping, http.StatusAccepted)
	require.Equal(t, TopicTestPing, first.EventType)
	require.Equal(t, hook.ID, first.EndpointID)
	require.Equal(t, first.EventID, fetch[QueuedEventResponse](t, s, ping, http.StatusAccepted).EventID)
	require.Equal(t, 1, queued(TopicTestPing))
	ping.retry = "ping-2"
	require.NotEqual(t, first.EventID, fetch[QueuedEventResponse](t, s, ping, http.StatusAccepted).EventID)
	require.Equal(t, 2, queued(TopicTestPing))
	require.Equal(t, 2, s.auditCount(t, s.a.app.AppID, actionWebhookTested))

	delivery := model.WebhookDelivery{AppID: s.a.app.AppID, ID: store.NewID(), WebhookEndpointID: hook.ID, EventID: first.EventID, EventType: TopicTestPing, Attempt: 1}
	require.NoError(t, insertRow(ctx, s.db, &delivery))
	resend := call{method: http.MethodPost, path: hookPath + "/deliveries/" + delivery.ID.String() + "/resend", token: admin, retry: "resend-1"}
	for range 2 {
		out := fetch[QueuedEventResponse](t, s, resend, http.StatusAccepted)
		require.Equal(t, first.EventID, out.EventID)
		require.Equal(t, TopicTestPing, out.EventType)
	}
	require.Equal(t, 1, queued(TopicDeliveryResend))
	require.Equal(t, 1, s.auditCount(t, s.a.app.AppID, actionDeliveryResent))
	stranger := call{method: http.MethodPost, path: hookPath + "/deliveries/" + uuid.NewString() + "/resend", token: admin, retry: "resend-2"}
	require.Equal(t, http.StatusNotFound, s.do(t, stranger).Code)

	del := call{method: http.MethodPost, path: hookPath + "/delete", token: admin}
	for range 2 {
		require.Equal(t, WebhookDeleted, fetch[WebhookResponse](t, s, del, http.StatusOK).Status)
	}
	require.Equal(t, 1, s.auditCount(t, s.a.app.AppID, actionWebhookDeleted))
	list := fetch[httpapi.List[WebhookResponse]](t, s, call{method: http.MethodGet, path: hooksPath, token: admin}, http.StatusOK)
	require.Empty(t, list.Items)
	for _, in := range []call{
		{method: http.MethodGet, path: hookPath, token: admin},
		{method: http.MethodPost, path: hookPath + "/enable", token: admin},
		{method: http.MethodPost, path: hookPath + "/disable", token: admin},
		{method: http.MethodPatch, path: hookPath, token: admin, body: map[string]any{"events": []string{EventAll}}},
		{method: http.MethodPost, path: hookPath + "/test", token: admin, retry: "ping-3"},
		{method: http.MethodPost, path: hookPath + "/deliveries/" + delivery.ID.String() + "/resend", token: admin, retry: "resend-3"},
	} {
		require.Equal(t, http.StatusNotFound, s.do(t, in).Code, in.path)
	}
}

// TestWebhookTestOfOneEventType checks a sample of a subscribed, testable event is queued once per retry key with its type, and other types are refused.
func TestWebhookTestOfOneEventType(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	ctx := context.Background()
	admin := s.signIn(t, s.a, authn.RoleAdmin, true)
	hooksPath := base(s.a) + "/webhooks"
	create := call{method: http.MethodPost, path: hooksPath, token: admin, retry: "hook-1", body: CreateWebhookRequest{URL: "https://hooks.example.com/in", Events: []string{EventCustomerCreated}}}
	hook := fetch[WebhookSecretResponse](t, s, create, http.StatusCreated)
	hookPath := hooksPath + "/" + hook.ID.String()

	types := fetch[EventTypesResponse](t, s, call{method: http.MethodGet, path: hooksPath + "/event-types", token: admin}, http.StatusOK)
	require.Equal(t, []string{EventCustomerCreated, EventAppSigningPaused}, types.Testable)

	send := call{method: http.MethodPost, path: hookPath + "/test", token: admin, retry: "sample-1", body: TestEventRequest{EventType: EventCustomerCreated}}
	first := fetch[QueuedEventResponse](t, s, send, http.StatusAccepted)
	require.Equal(t, EventCustomerCreated, first.EventType)
	require.Equal(t, first.EventID, fetch[QueuedEventResponse](t, s, send, http.StatusAccepted).EventID)
	var rows []model.Outbox
	require.NoError(t, s.db.NewSelect().Model(&rows).Where("app_id = ?", s.a.app.AppID).Where("topic = ?", TopicTestEvent).Scan(ctx))
	require.Len(t, rows, 1)
	var payload TestEvent
	require.NoError(t, json.Unmarshal(rows[0].Payload, &payload))
	require.Equal(t, EventCustomerCreated, payload.EventType)
	require.Equal(t, hook.ID, payload.EndpointID)
	require.JSONEq(t, `{"event":"customer.created","app":"`+s.a.app.PublicID.String()+`"}`, string(payload.Data))

	for retry, eventType := range map[string]string{"sample-2": EventAppSigningPaused, "sample-3": EventDepositCredited, "sample-4": "nope"} {
		refused := call{method: http.MethodPost, path: hookPath + "/test", token: admin, retry: retry, body: TestEventRequest{EventType: eventType}}
		require.Equal(t, http.StatusUnprocessableEntity, s.do(t, refused).Code, eventType)
	}
	ping := call{method: http.MethodPost, path: hookPath + "/test", token: admin, retry: "ping-1", body: TestEventRequest{EventType: TopicTestPing}}
	require.Equal(t, TopicTestPing, fetch[QueuedEventResponse](t, s, ping, http.StatusAccepted).EventType)
}

// TestNewAgentsMovedResponseNeverNull checks an empty bulk change is sent as an empty list, not null.
func TestNewAgentsMovedResponseNeverNull(t *testing.T) {
	out, err := json.Marshal(newAgentsMovedResponse(nil))
	require.NoError(t, err)
	require.JSONEq(t, `{"changed":0,"items":[]}`, string(out))
}

// verify asks the internal key check about a token as the routing service would, and returns the recorded answer.
func (s site) verify(t *testing.T, serviceToken string, body VerifyAPIKeyRequest) *httptest.ResponseRecorder {
	t.Helper()
	return s.do(t, call{method: http.MethodPost, path: verifyPath, token: serviceToken, body: body})
}

// errorCode returns the error code of a recorded error reply.
func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var reply httperror.Response
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &reply), rec.Body.String())
	return reply.Error.Code
}

// TestVerifyAPIKeyForAnotherService checks the internal key check answers exactly like the /v1 key guard, refuses callers without the service scope, and never locks the calling service out.
func TestVerifyAPIKeyForAnotherService(t *testing.T) {
	t.Parallel()
	s := newSiteWith(t, abuse.Settings{IPFailures: 2, Window: time.Minute})
	admin := s.signIn(t, s.a, authn.RoleAdmin, true)
	service, err := s.service.ServiceTokenWithScopes(testAudience, httpapi.ScopeInternalRead)
	require.NoError(t, err)

	req := secretKey()
	req.Scopes = []string{apikey.ScopeMarketsRead, apikey.ScopeTradingRead, apikey.ScopeTradingWrite}
	req.AllowedIPs = []string{"203.0.113.0/24"}
	made := s.mint(t, admin, req)
	got := fetch[VerifiedAPIKeyResponse](t, s, call{method: http.MethodPost, path: verifyPath, token: service, body: VerifyAPIKeyRequest{Token: made.Token, IP: "203.0.113.7"}}, http.StatusOK)
	require.Equal(t, VerifiedAPIKeyResponse{KeyID: made.KeyID, AppID: s.a.app.AppID, AppPublicID: s.a.app.PublicID, Kind: apikey.KindSecret, Mode: ModeTest, Scopes: req.Scopes}, got)
	var stored model.APIKey
	require.NoError(t, s.db.NewSelect().Model(&stored).Where("id = ?", made.ID).Scan(context.Background()))
	require.NotNil(t, stored.LastUsedAt, "a verified key records its last use")
	require.Equal(t, "203.0.113.7", *stored.LastUsedIP)

	far := s.verify(t, service, VerifyAPIKeyRequest{Token: made.Token, IP: "198.51.100.1"})
	require.Equal(t, http.StatusForbidden, far.Code)
	require.Equal(t, apikey.CodeIPNotAllowed, errorCode(t, far))
	denied, err := s.db.NewSelect().Model((*model.AuditEvent)(nil)).Where("action = ?", audit.ActionDenied).Where("target_id = ?", made.KeyID).Where("reason = ?", apikey.CodeIPNotAllowed).Count(context.Background())
	require.NoError(t, err)
	require.EqualValues(t, 1, denied, "an address refusal is recorded like at the guard")

	for range 5 {
		wrong := s.verify(t, service, VerifyAPIKeyRequest{Token: made.KeyID + ".wrong", IP: "203.0.113.7"})
		require.Equal(t, http.StatusUnauthorized, wrong.Code)
		require.Equal(t, CodeInvalidAPIKey, errorCode(t, wrong))
	}
	require.Equal(t, CodeInvalidAPIKey, errorCode(t, s.verify(t, service, VerifyAPIKeyRequest{Token: "uf_sk_test_unknown.x", IP: "203.0.113.7"})))
	require.Equal(t, CodeInvalidAPIKey, errorCode(t, s.verify(t, service, VerifyAPIKeyRequest{Token: "not-a-key", IP: "203.0.113.7"})))
	require.Equal(t, http.StatusOK, s.verify(t, service, VerifyAPIKeyRequest{Token: made.Token, IP: "203.0.113.7"}).Code, "refused keys never lock the calling service out")

	pub := CreateAPIKeyRequest{Kind: apikey.KindPublishable, Mode: ModeTest, Label: "web", Scopes: []string{apikey.ScopeMarketsRead}, AllowedOrigins: []string{"https://app.example"}}
	web := s.mint(t, admin, pub)
	seen := fetch[VerifiedAPIKeyResponse](t, s, call{method: http.MethodPost, path: verifyPath, token: service, body: VerifyAPIKeyRequest{Token: web.Token, IP: "198.51.100.1", Origin: "https://app.example"}}, http.StatusOK)
	require.Equal(t, apikey.KindPublishable, seen.Kind)
	other := s.verify(t, service, VerifyAPIKeyRequest{Token: web.Token, IP: "198.51.100.1", Origin: "https://evil.example"})
	require.Equal(t, http.StatusForbidden, other.Code)
	require.Equal(t, apikey.CodeOriginNotAllowed, errorCode(t, other))

	revoke := call{method: http.MethodPost, path: base(s.a) + "/api-keys/" + made.ID.String() + "/revoke", token: admin, body: RevokeAPIKeyRequest{Reason: "done"}}
	require.Equal(t, http.StatusOK, s.do(t, revoke).Code)
	require.Equal(t, CodeInvalidAPIKey, errorCode(t, s.verify(t, service, VerifyAPIKeyRequest{Token: made.Token, IP: "203.0.113.7"})))

	require.Equal(t, http.StatusUnauthorized, s.verify(t, "", VerifyAPIKeyRequest{Token: web.Token, IP: "198.51.100.1"}).Code)
	require.Equal(t, http.StatusUnauthorized, s.verify(t, made.Token, VerifyAPIKeyRequest{Token: web.Token, IP: "198.51.100.1"}).Code, "an API key is not a service token")
	noScope, err := s.service.ServiceTokenWithScopes(testAudience)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, s.verify(t, noScope, VerifyAPIKeyRequest{Token: web.Token, IP: "198.51.100.1"}).Code)
	require.Equal(t, http.StatusBadRequest, s.verify(t, service, VerifyAPIKeyRequest{Token: web.Token, IP: "nowhere"}).Code)
}

// TestVerifyAgentKeySpendLimit checks the internal key check returns an agent key's agent and its daily spend limit, follows limit changes, leaves both out for other keys and refuses a paused agent's key.
func TestVerifyAgentKeySpendLimit(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := s.signIn(t, s.a, authn.RoleAdmin, true)
	service, err := s.service.ServiceTokenWithScopes(testAudience, httpapi.ScopeInternalRead)
	require.NoError(t, err)
	agentsPath := base(s.a) + "/agents"
	agent := fetch[AgentResponse](t, s, call{method: http.MethodPost, path: agentsPath, token: admin, retry: "limit-agent", body: map[string]any{"name": "Trader", "spend_limit_usd_day": "250.50"}}, http.StatusCreated)
	agentPath := agentsPath + "/" + agent.ID.String()
	bot := s.mint(t, admin, CreateAPIKeyRequest{Kind: apikey.KindAgent, Mode: ModeTest, Label: "bot", Scopes: []string{apikey.ScopeTradingWrite}, AgentID: &agent.ID})
	check := func() VerifiedAPIKeyResponse {
		return fetch[VerifiedAPIKeyResponse](t, s, call{method: http.MethodPost, path: verifyPath, token: service, body: VerifyAPIKeyRequest{Token: bot.Token, IP: "203.0.113.7"}}, http.StatusOK)
	}

	got := check()
	require.Equal(t, apikey.KindAgent, got.Kind)
	require.Equal(t, &agent.ID, got.AgentID)
	require.NotNil(t, got.AgentSpendLimitUSDDay)
	require.Equal(t, "250.50", *got.AgentSpendLimitUSDDay)

	for _, limit := range []any{"0", nil} {
		fetch[AgentResponse](t, s, call{method: http.MethodPatch, path: agentPath, token: admin, body: map[string]any{"spend_limit_usd_day": limit}}, http.StatusOK)
		got = check()
		require.Equal(t, &agent.ID, got.AgentID)
		if limit == nil {
			require.Nil(t, got.AgentSpendLimitUSDDay, "no limit leaves the field out")
		} else {
			require.NotNil(t, got.AgentSpendLimitUSDDay)
			require.Equal(t, "0.00", *got.AgentSpendLimitUSDDay, "a zero limit is a limit, not its absence")
		}
	}

	server := s.mint(t, admin, secretKey())
	plain := fetch[VerifiedAPIKeyResponse](t, s, call{method: http.MethodPost, path: verifyPath, token: service, body: VerifyAPIKeyRequest{Token: server.Token, IP: "203.0.113.7"}}, http.StatusOK)
	require.Nil(t, plain.AgentID)
	require.Nil(t, plain.AgentSpendLimitUSDDay)

	fetch[AgentResponse](t, s, call{method: http.MethodPost, path: agentPath + "/pause", token: admin}, http.StatusOK)
	paused := s.verify(t, service, VerifyAPIKeyRequest{Token: bot.Token, IP: "203.0.113.7"})
	require.Equal(t, http.StatusUnauthorized, paused.Code)
	require.Equal(t, CodeInvalidAPIKey, errorCode(t, paused))
}

// TestTradingScopesOnNewKeys checks secret keys may hold the market and trading scopes while publishable keys may only hold markets:read.
func TestTradingScopesOnNewKeys(t *testing.T) {
	t.Parallel()
	now := time.Now()
	server := secretKey()
	server.Scopes = []string{apikey.ScopeMarketsRead, apikey.ScopeTradingRead, apikey.ScopeTradingWrite}
	spec, err := newKeySpec(server, now)
	require.NoError(t, err)
	require.Equal(t, server.Scopes, spec.scopes)
	pub := CreateAPIKeyRequest{Kind: apikey.KindPublishable, Mode: ModeTest, Label: "web", Scopes: []string{apikey.ScopeMarketsRead}, AllowedOrigins: []string{"https://app.example"}}
	_, err = newKeySpec(pub, now)
	require.NoError(t, err)
	for _, scope := range []string{apikey.ScopeTradingRead, apikey.ScopeTradingWrite} {
		pub.Scopes = []string{apikey.ScopeMarketsRead, scope}
		_, err = newKeySpec(pub, now)
		require.ErrorContains(t, err, "scopes", scope)
	}
}

// TestSecretKeyCanHoldEveryScope checks a secret key made through the console may hold every scope at once, as the console's full-access form sends.
func TestSecretKeyCanHoldEveryScope(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := s.signIn(t, s.a, authn.RoleAdmin, true)
	req := secretKey()
	req.Scopes = apikey.Scopes
	made := s.mint(t, admin, req)
	require.ElementsMatch(t, apikey.Scopes, made.Scopes)
}

// TestPublishableKeysHoldMarketsReadAlone checks a publishable key is made and rotated with markets:read alone, any other scope answers 422, and an older publishable key still holding customers:read cannot be rotated and stays as it was.
func TestPublishableKeysHoldMarketsReadAlone(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := s.signIn(t, s.a, authn.RoleAdmin, true)
	keys := base(s.a) + "/api-keys"
	pub := CreateAPIKeyRequest{Kind: apikey.KindPublishable, Mode: ModeTest, Label: "web", Scopes: []string{apikey.ScopeMarketsRead}, AllowedOrigins: []string{"https://app.example"}}
	for _, scope := range []string{apikey.ScopeCustomersRead, apikey.ScopeCopyRead, apikey.ScopeReferralRead} {
		pub.Scopes = []string{apikey.ScopeMarketsRead, scope}
		refused := s.do(t, call{method: http.MethodPost, path: keys, token: admin, retry: uuid.NewString(), body: pub})
		require.Equal(t, http.StatusUnprocessableEntity, refused.Code, scope)
		require.Contains(t, refused.Body.String(), "scopes", scope)
	}
	pub.Scopes = []string{apikey.ScopeMarketsRead}
	made := s.mint(t, admin, pub)
	require.Equal(t, []string{apikey.ScopeMarketsRead}, made.Scopes)
	rotated := fetch[CreatedAPIKeyResponse](t, s, call{method: http.MethodPost, path: keys + "/" + made.ID.String() + "/rotate", token: admin, retry: uuid.NewString()}, http.StatusCreated)
	require.Equal(t, []string{apikey.ScopeMarketsRead}, rotated.Scopes)

	old, _ := testdb.APIKey(t, s.db, s.a.app, apikey.KindPublishable, "test", nil, apikey.ScopeCustomersRead, apikey.ScopeMarketsRead)
	refused := s.do(t, call{method: http.MethodPost, path: keys + "/" + old.ID.String() + "/rotate", token: admin, retry: uuid.NewString()})
	require.Equal(t, http.StatusUnprocessableEntity, refused.Code, refused.Body.String())
	require.Contains(t, refused.Body.String(), "scopes")
	var stored model.APIKey
	require.NoError(t, s.db.NewSelect().Model(&stored).Where("id = ?", old.ID).Scan(context.Background()))
	require.Nil(t, stored.RevokedAt)
	require.Nil(t, stored.ExpiresAt)
}
