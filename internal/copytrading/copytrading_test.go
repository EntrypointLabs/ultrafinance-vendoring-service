// End-to-end tests: every step is a real HTTP request through the real router and sign-in checks against a
// real Postgres. They walk the life of settings, traders and follows, who may call what, that one app cannot
// reach another, that repeats and races change nothing, and that an app can wind down when switched off.

package copytrading

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/idempotency"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/require"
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

// These are the browser origin the publishable test key may be used from and the API paths the tests call.
const (
	testOrigin = "https://app.example"
	tradersAPI = "/v1/copy/traders"
	followsAPI = "/v1/copy/follows"
)

// world is one live app with copy trading switched on, the router in front of it, an admin session and a live secret API key.
type world struct {
	db         *postgres.DB
	h          http.Handler
	org        model.Organization
	user       model.ConsoleUser
	app        model.App
	admin, key string
}

// attempt is one request that a test expects to be refused.
type attempt struct {
	name, method, path, token string
	body                      any
}

// newWorld creates a fresh database, the real router on top of it and one app that has copy trading, perps and spot switched on, with no routing service configured.
func newWorld(t *testing.T) world {
	t.Helper()
	return newWorldWith(t, upstream.New("routing", "", nil))
}

// newWorldWith creates a world whose copy volume route reads from the given routing client.
func newWorldWith(t *testing.T, routing *upstream.Client) world {
	t.Helper()
	db := testdb.New(t)
	fetcher, err := auth.NewJWKSFetcher(auth.Issuer{Name: "staff", JWKSURL: "https://staff.example/jwks.json", Kind: auth.User})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, fetcher.Close()) })
	guards := authn.NewGuards(db.DB, auth.NewVerifier(fetcher), authn.Config{
		Audience: "vendoring-test", StaffIssuer: "staff", MFAWindow: 15 * time.Minute, LastUsedEvery: time.Minute,
		RateLimitRPS: 1000, RateLimitBurst: 1000, IdempotencyTTL: time.Hour,
		KeyStore: middleware.NewMemoryIdempotencyStore(100), AppStore: idempotency.New(db.DB, time.Minute, nil, authn.IdempotencyCaller),
	})
	var cfg config.Config
	cfg.Server.RequestTimeout = 10 * time.Second
	cfg.Server.MaxBodyBytes = 1 << 20
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	httpapi.Register(engine, httpapi.Deps{DB: db, Log: zap.NewNop(), Cfg: cfg, Errors: httpapi.NewErrorMapper()}, guards, "{}", Register(routing))
	return addWorld(t, db, engine)
}

// addWorld adds another organization and live app with copy trading, perps and spot switched on behind the same router.
func addWorld(t *testing.T, db *postgres.DB, h http.Handler) world {
	t.Helper()
	w := world{db: db, h: h, org: testdb.Organization(t, db), user: testdb.ConsoleUser(t, db)}
	testdb.Member(t, db, w.org, w.user, authn.RoleAdmin)
	w.app = testdb.LiveApp(t, db, w.org)
	staff := testdb.PlatformUser(t, db, "admin")
	now := store.Now()
	for _, product := range []string{productCopyTrading, productPerps, productSpot} {
		capability := model.AppCapability{AppID: w.app.AppID, Capability: product, PlatformStatus: "active", DecidedBy: &staff.ID, DecidedAt: &now}
		_, err := db.NewInsert().Model(&capability).Exec(context.Background())
		require.NoError(t, err)
		switched := model.AppProduct{AppID: w.app.AppID, Product: product, Enabled: true, EnabledAt: &now}
		_, err = db.NewInsert().Model(&switched).Exec(context.Background())
		require.NoError(t, err)
	}
	w.admin = signIn(t, w, authn.RoleAdmin, true)
	w.key = addKey(t, w, apikey.KindSecret, apikey.ScopeCopyRead, apikey.ScopeCopyWrite)
	return w
}

// console returns the console URL of the world's app followed by the given suffix.
func (w world) console(suffix string) string {
	return "/console/v1/organizations/" + w.org.PublicID.String() + "/apps/" + w.app.PublicID.String() + suffix
}

// signIn gives a new console user a seat with the given role in the world's organization and returns their session token.
func signIn(t *testing.T, w world, role string, mfa bool) string {
	t.Helper()
	user := testdb.ConsoleUser(t, w.db)
	testdb.Member(t, w.db, w.org, user, role)
	token := authn.SessionTokenPrefix + secret.Token(40)
	now := store.Now()
	session := model.ConsoleSession{ID: store.NewID(), ConsoleUserID: user.ID, TokenHash: secret.Hash(token), ExpiresAt: now.Add(time.Hour)}
	if mfa {
		session.MFASatisfiedAt = &now
	}
	_, err := w.db.NewInsert().Model(&session).Exec(context.Background())
	require.NoError(t, err)
	return token
}

// addKey creates a live secret key or a test publishable key with the given scopes for the world's app and returns the token a caller sends.
func addKey(t *testing.T, w world, kind string, scopes ...string) string {
	t.Helper()
	key := model.APIKey{AppID: w.app.AppID, ID: store.NewID(), Kind: kind, Label: "test", Scopes: scopes, CreatedBy: w.user.ID}
	keySecret := secret.Token(40)
	if kind == apikey.KindPublishable {
		key.KeyID, key.AllowedOrigins = "uf_pk_test_"+secret.Token(20), []string{testOrigin}
	} else {
		key.KeyID, key.SecretHash = "uf_sk_live_"+secret.Token(20), secret.Hash(keySecret)
	}
	_, err := w.db.NewInsert().Model(&key).Exec(context.Background())
	require.NoError(t, err)
	if kind == apikey.KindPublishable {
		return key.KeyID
	}
	return key.KeyID + "." + keySecret
}

// addCustomer inserts an active, risk-clear customer of the world's app that was first seen a year ago, after applying the change.
func addCustomer(t *testing.T, w world, change func(*model.Customer)) model.Customer {
	t.Helper()
	ref := make([]byte, 32)
	_, err := rand.Read(ref)
	require.NoError(t, err)
	c := model.Customer{AppID: w.app.AppID, ID: store.NewID(), RefHMAC: ref, HMACKeyVersion: 1, Tier: 3, FirstSeenAt: store.Now().AddDate(-1, 0, 0)}
	if change != nil {
		change(&c)
	}
	_, err = w.db.NewInsert().Model(&c).Returning("*").Exec(context.Background())
	require.NoError(t, err)
	return c
}

// call sends one JSON request with a bearer token and an optional Idempotency-Key and returns the recorded answer.
func call(t *testing.T, h http.Handler, method, path, token, idempotencyKey string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var payload bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&payload).Encode(body))
	}
	req := httptest.NewRequestWithContext(context.Background(), method, path, &payload)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", testOrigin)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if idempotencyKey != "" {
		req.Header.Set(middleware.IdempotencyKeyHeader, idempotencyKey)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// expect sends one request with a fresh Idempotency-Key and fails the test unless the answer has the wanted status.
func expect(t *testing.T, w world, method, path, token string, body any, want int) *httptest.ResponseRecorder {
	t.Helper()
	rec := call(t, w.h, method, path, token, uuid.NewString(), body)
	require.Equal(t, want, rec.Code, "%s %s: %s", method, path, rec.Body.String())
	return rec
}

// decode reads a JSON answer into the given shape.
func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	return out
}

// ask sends one request with a fresh Idempotency-Key, checks the status and returns the decoded answer.
func ask[T any](t *testing.T, w world, method, path, token string, body any, want int) T {
	t.Helper()
	return decode[T](t, expect(t, w, method, path, token, body, want))
}

// refuseAll sends every attempt as its own subtest and checks that each is refused with the wanted status and message.
func refuseAll(t *testing.T, w world, want int, message string, attempts []attempt) {
	t.Helper()
	for _, a := range attempts {
		t.Run(a.name, func(t *testing.T) {
			rec := expect(t, w, a.method, a.path, a.token, a.body, want)
			require.Contains(t, rec.Body.String(), message)
		})
	}
}

// dec returns a pointer to the decimal written as text.
func dec(s string) *decimal.Decimal {
	d := decimal.RequireFromString(s)
	return &d
}

// validSettings returns a settings request that passes every rule for a world's app.
func validSettings() settingsRequest {
	return settingsRequest{
		PerformanceFeePct: dec("20"), TraderSharePct: dec("50"), Settlement: "weekly", TradersSetFee: new(false), Approval: "manual",
		CopyPerps: new(true), CopySpot: new(true), CopyPredictions: new(false),
		ModeProportional: new(true), ModeRatio: new(true), ModeFixed: new(false),
		MinCopyUSD: decimal.NewFromInt(10), MaxLeverage: dec("10"), MaxSlippageBps: new(100), StopLossPct: dec("30"),
	}
}

// saveSettings saves the rules as a new version through the console and returns it.
func saveSettings(t *testing.T, w world, req settingsRequest) settingsResponse {
	t.Helper()
	return ask[settingsResponse](t, w, http.MethodPost, w.console("/copy/settings"), w.admin, req, http.StatusCreated)
}

// listTrader registers a new customer as a trader through the API and approves them in the console when they wait in review.
func listTrader(t *testing.T, w world, name string) traderResponse {
	t.Helper()
	req := traderRegisterRequest{CustomerID: addCustomer(t, w, nil).ID, PublicName: name}
	trader := ask[traderResponse](t, w, http.MethodPost, tradersAPI, w.key, req, http.StatusCreated)
	if trader.Status == traderInReview {
		trader = ask[traderResponse](t, w, http.MethodPost, w.console("/copy/traders/"+trader.ID.String()+"/approve"), w.admin, nil, http.StatusOK)
	}
	require.Equal(t, traderListed, trader.Status)
	return trader
}

// validFollow returns a follow request of one copier on one trader that passes the rules of validSettings.
func validFollow(copierID, traderID uuid.UUID) followRequest {
	accepted := time.Now().Add(-time.Minute)
	return followRequest{CopierCustomerID: copierID, CopyTraderID: traderID, Mode: modeProportional, AmountUSD: dec("100"), TermsVersion: "2026-11", RiskDisclosureAcceptedAt: &accepted}
}

// startFollow makes a new customer start copying the trader through the API and returns the follow.
func startFollow(t *testing.T, w world, traderID uuid.UUID) followResponse {
	t.Helper()
	return ask[followResponse](t, w, http.MethodPost, followsAPI, w.key, validFollow(addCustomer(t, w, nil).ID, traderID), http.StatusCreated)
}

// getFollow reads one follow through the API.
func getFollow(t *testing.T, w world, id uuid.UUID) followResponse {
	t.Helper()
	return ask[followResponse](t, w, http.MethodGet, followsAPI+"/"+id.String(), w.key, nil, http.StatusOK)
}

// countAudit returns how many audit events with the given action the world's app has.
func countAudit(t *testing.T, w world, action string) int {
	t.Helper()
	n, err := w.db.NewSelect().Model((*model.AuditEvent)(nil)).Where("scope_type = ?", audit.ScopeApp).Where("scope_id = ?", w.app.AppID).Where("action = ?", action).Count(context.Background())
	require.NoError(t, err)
	return int(n)
}

// countOutbox returns how many queued messages with the given topic the world's app has.
func countOutbox(t *testing.T, w world, topic string) int {
	t.Helper()
	n, err := w.db.NewSelect().Model((*model.Outbox)(nil)).Where("app_id = ?", w.app.AppID).Where("topic = ?", topic).Count(context.Background())
	require.NoError(t, err)
	return int(n)
}

// TestCopyVolume checks the volume route passes the app and days to routing, works out the copied share, refuses bad days and wrong callers, and answers 503 without routing and 502 when routing fails.
func TestCopyVolume(t *testing.T) {
	var asked url.Values
	reply := `{"days":7,"copied_volume_usd":"1250.50","copied_orders":7,"skipped_orders":1}`
	status := http.StatusOK
	routing := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != copyVolumePath {
			http.NotFound(rw, r)
			return
		}
		asked = r.URL.Query()
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(status)
		_, _ = rw.Write([]byte(reply))
	}))
	t.Cleanup(routing.Close)
	w := newWorldWith(t, upstream.New("routing", routing.URL, routing.Client()))
	viewer := signIn(t, w, authn.RoleViewer, false)

	got := ask[map[string]any](t, w, http.MethodGet, w.console("/copy/volume?days=7"), viewer, nil, http.StatusOK)
	require.Equal(t, map[string]any{"days": 7.0, "copied_volume_usd": "1250.50", "copied_orders": 7.0, "skipped_orders": 1.0, "copied_share_pct": "87.5"}, got)
	require.Equal(t, url.Values{"app_id": {strconv.Itoa(w.app.AppID)}, "days": {"7"}}, asked)

	reply = `{"days":30,"copied_volume_usd":"0.00","copied_orders":0,"skipped_orders":0}`
	none := ask[map[string]any](t, w, http.MethodGet, "/v1/copy/volume", w.key, nil, http.StatusOK)
	require.Equal(t, map[string]any{"days": 30.0, "copied_volume_usd": "0.00", "copied_orders": 0.0, "skipped_orders": 0.0, "copied_share_pct": nil}, none)
	require.Equal(t, "30", asked.Get("days"))
	reply = `{"days":90,"copied_volume_usd":"10.00","copied_orders":1,"skipped_orders":2}`
	require.Equal(t, "33.3", ask[map[string]any](t, w, http.MethodGet, "/v1/copy/volume?days=90", w.key, nil, http.StatusOK)["copied_share_pct"])

	for _, days := range []string{"0", "91", "-1", "week"} {
		expect(t, w, http.MethodGet, w.console("/copy/volume?days="+days), viewer, nil, http.StatusBadRequest)
	}
	expect(t, w, http.MethodGet, "/v1/copy/volume", addKey(t, w, apikey.KindSecret, apikey.ScopeCustomersRead), nil, http.StatusForbidden)
	expect(t, w, http.MethodGet, "/v1/copy/volume", addKey(t, w, apikey.KindPublishable, apikey.ScopeCopyRead), nil, http.StatusForbidden)
	expect(t, w, http.MethodGet, w.console("/copy/volume"), "", nil, http.StatusUnauthorized)
	status = http.StatusInternalServerError
	expect(t, w, http.MethodGet, w.console("/copy/volume"), viewer, nil, http.StatusBadGateway)

	off := newWorld(t)
	rec := expect(t, off, http.MethodGet, off.console("/copy/volume"), off.admin, nil, http.StatusServiceUnavailable)
	require.Contains(t, rec.Body.String(), "routing_not_configured")
}

// TestSettingsVersions walks saving settings: one version per real change, none for a repeat, which version is in force and the app's own limits.
func TestSettingsVersions(t *testing.T) {
	w := newWorld(t)
	other := addWorld(t, w.db, w.h)
	url := w.console("/copy/settings")

	first := call(t, w.h, http.MethodPost, url, w.admin, "save-1", validSettings())
	require.Equal(t, http.StatusCreated, first.Code, first.Body.String())
	require.Equal(t, 1, decode[settingsResponse](t, first).Version)
	replay := call(t, w.h, http.MethodPost, url, w.admin, "save-1", validSettings())
	require.Equal(t, "true", replay.Header().Get(middleware.IdempotencyReplayedHeader))
	require.Equal(t, 1, ask[settingsResponse](t, w, http.MethodPost, url, w.admin, validSettings(), http.StatusOK).Version)
	changed := validSettings()
	changed.MinCopyUSD = decimal.NewFromInt(25)
	require.Equal(t, 2, saveSettings(t, w, changed).Version)
	later := time.Now().Add(time.Hour).Truncate(time.Second)
	scheduled := validSettings()
	scheduled.EffectiveAt = &later
	require.Equal(t, 3, saveSettings(t, w, scheduled).Version)
	require.Equal(t, 3, ask[settingsResponse](t, w, http.MethodPost, url, w.admin, scheduled, http.StatusOK).Version)

	current := ask[settingsResponse](t, w, http.MethodGet, url, w.admin, nil, http.StatusOK)
	require.Equal(t, 2, current.Version)
	require.True(t, current.MinCopyUSD.Equal(decimal.NewFromInt(25)))
	page := ask[httpapi.List[settingsResponse]](t, w, http.MethodGet, url+"/versions?limit=1", w.admin, nil, http.StatusOK)
	require.Len(t, page.Items, 1)
	require.Equal(t, 3, page.Items[0].Version)
	require.Equal(t, "3", page.Next)
	_, err := w.db.NewUpdate().TableExpr("app_capability").Set("max_leverage_ceiling = 5").
		Where("app_id = ?", w.app.AppID).Where("capability = ?", productPerps).Exec(context.Background())
	require.NoError(t, err)
	expect(t, w, http.MethodPost, url, w.admin, changed, http.StatusUnprocessableEntity)
	changed.MaxLeverage = dec("5")
	require.Equal(t, 4, saveSettings(t, w, changed).Version)
	require.Equal(t, 4, countAudit(t, w, "copy_settings.saved"))

	expect(t, other, http.MethodGet, other.console("/copy/settings"), other.admin, nil, http.StatusNotFound)
	require.Equal(t, 1, saveSettings(t, other, validSettings()).Version)
}

// TestTraderLifecycle walks a trader from registered to delisted: repeats change nothing, wrong states are refused and the name stays out of the audit trail.
func TestTraderLifecycle(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	saveSettings(t, w, validSettings())
	register := traderRegisterRequest{CustomerID: addCustomer(t, w, nil).ID, PublicName: "  Alpha Wolf "}
	made := call(t, w.h, http.MethodPost, tradersAPI, w.key, "register-1", register)
	require.Equal(t, http.StatusCreated, made.Code, made.Body.String())
	trader := decode[traderResponse](t, made)
	require.Equal(t, traderInReview, trader.Status)
	require.Equal(t, "Alpha Wolf", *trader.PublicName)
	replay := call(t, w.h, http.MethodPost, tradersAPI, w.key, "register-1", register)
	require.Equal(t, "true", replay.Header().Get(middleware.IdempotencyReplayedHeader))
	require.JSONEq(t, made.Body.String(), replay.Body.String())
	require.Equal(t, trader.ID, ask[traderResponse](t, w, http.MethodPost, tradersAPI, w.key, register, http.StatusOK).ID)
	var event model.AuditEvent
	require.NoError(t, w.db.NewSelect().Model(&event).Where("scope_id = ?", w.app.AppID).Where("action = ?", "copy_trader.registered").Scan(ctx))
	require.Equal(t, audit.ActorAPIKey, event.ActorType)
	expect(t, w, http.MethodPost, tradersAPI, w.key, traderRegisterRequest{CustomerID: addCustomer(t, w, nil).ID, PublicName: "ALPHA wolf"}, http.StatusConflict)

	api := tradersAPI + "/" + trader.ID.String()
	console := w.console("/copy/traders/" + trader.ID.String())
	risk := reasonRequest{ReasonCode: "risk_review"}
	expect(t, w, http.MethodPost, console+"/pause", w.admin, risk, http.StatusConflict)
	for _, step := range []struct {
		action string
		body   any
		status string
	}{{"approve", nil, traderListed}, {"approve", nil, traderListed}, {"pause", risk, traderPaused}, {"pause", reasonRequest{ReasonCode: "other"}, traderPaused}} {
		trader = ask[traderResponse](t, w, http.MethodPost, console+"/"+step.action, w.admin, step.body, http.StatusOK)
		require.Equal(t, step.status, trader.Status)
	}
	require.Equal(t, "risk_review", *trader.PauseReasonCode)
	expect(t, w, http.MethodPost, console+"/approve", w.admin, nil, http.StatusConflict)
	expect(t, w, http.MethodPatch, api, w.key, traderUpdateRequest{PerformanceFeePct: dec("5")}, http.StatusUnprocessableEntity)
	for range 2 {
		trader = ask[traderResponse](t, w, http.MethodPost, console+"/resume", w.admin, nil, http.StatusOK)
		require.Equal(t, traderListed, trader.Status)
		require.Nil(t, trader.PauseReasonCode)
		require.Equal(t, 1, countOutbox(t, w, topicTraderListed))
		trader = ask[traderResponse](t, w, http.MethodPatch, api, w.key, traderUpdateRequest{PublicName: new("Wolf Prime")}, http.StatusOK)
		require.Equal(t, "Wolf Prime", *trader.PublicName)
	}
	for range 2 {
		trader = ask[traderResponse](t, w, http.MethodPost, console+"/delist", w.admin, nil, http.StatusOK)
		require.Equal(t, traderDelisted, trader.Status)
	}
	for _, action := range []string{"registered", "approved", "paused", "resumed", "updated", "delisted"} {
		require.Equal(t, 1, countAudit(t, w, "copy_trader."+action), action)
	}
	refuseAll(t, w, http.StatusConflict, "", []attempt{
		{"approve after delisting", http.MethodPost, console + "/approve", w.admin, nil},
		{"rename after delisting", http.MethodPatch, api, w.key, traderUpdateRequest{PublicName: new("delta")}},
		{"register again after delisting", http.MethodPost, tradersAPI, w.key, register},
	})
	var details []model.AuditEventDetail
	require.NoError(t, w.db.NewSelect().Model(&details).Where("scope_type = ?", audit.ScopeApp).Where("scope_id = ?", w.app.AppID).Scan(ctx))
	require.NotEmpty(t, details)
	for _, detail := range details {
		require.NotContains(t, string(detail.Before)+string(detail.After), "Wolf")
	}
}

// TestFollowLifecycle walks a follow from a racing start to stopped: refusals, inherited limits, repeats that change nothing, stopped being final and the cap on traders.
func TestFollowLifecycle(t *testing.T) {
	w := newWorld(t)
	saveSettings(t, w, validSettings())
	newer := validSettings()
	newer.MinCopyUSD = decimal.NewFromInt(50)
	saveSettings(t, w, newer)
	trader, sleeper := listTrader(t, w, "leader"), listTrader(t, w, "sleeper")
	expect(t, w, http.MethodPost, w.console("/copy/traders/"+sleeper.ID.String()+"/pause"), w.admin, reasonRequest{ReasonCode: "risk_review"}, http.StatusOK)
	copier := addCustomer(t, w, nil)
	blocked := addCustomer(t, w, func(c *model.Customer) { c.RiskState = "blocked" })
	with := func(change func(*followRequest)) followRequest {
		req := validFollow(copier.ID, trader.ID)
		change(&req)
		return req
	}
	refuseAll(t, w, http.StatusUnprocessableEntity, "", []attempt{
		{"copying yourself", http.MethodPost, followsAPI, w.key, with(func(r *followRequest) { r.CopierCustomerID = trader.CustomerID })},
		{"trader not listed", http.MethodPost, followsAPI, w.key, with(func(r *followRequest) { r.CopyTraderID = sleeper.ID })},
		{"blocked copier", http.MethodPost, followsAPI, w.key, with(func(r *followRequest) { r.CopierCustomerID = blocked.ID })},
		{"leverage looser than the app", http.MethodPost, followsAPI, w.key, with(func(r *followRequest) { r.MaxLeverage = dec("10.1") })},
	})

	answers := make([]*httptest.ResponseRecorder, 8)
	var wg sync.WaitGroup
	for i := range answers {
		wg.Go(func() {
			answers[i] = call(t, w.h, http.MethodPost, followsAPI, w.key, uuid.NewString(), validFollow(copier.ID, trader.ID))
		})
	}
	wg.Wait()
	follow := decode[followResponse](t, answers[0])
	wins := 0
	for _, rec := range answers {
		require.Contains(t, []int{http.StatusOK, http.StatusCreated}, rec.Code, rec.Body.String())
		require.Equal(t, follow.ID, decode[followResponse](t, rec).ID)
		if rec.Code == http.StatusCreated {
			wins++
		}
	}
	require.Equal(t, 1, wins)
	require.Equal(t, 2, follow.SettingsVersion)
	require.True(t, follow.MaxLeverage.Equal(decimal.NewFromInt(10)))
	require.True(t, follow.StopLossPct.Equal(decimal.NewFromInt(30)))
	repeat := ask[followResponse](t, w, http.MethodPost, followsAPI, w.key, with(func(r *followRequest) { r.AmountUSD = dec("75") }), http.StatusOK)
	require.Equal(t, follow.ID, repeat.ID)
	require.True(t, repeat.AmountUSD.Equal(decimal.NewFromInt(100)))
	require.Equal(t, 1, countOutbox(t, w, topicFollowStarted))
	require.Equal(t, 1, countAudit(t, w, "copy_follow.started"))
	tighter := validFollow(addCustomer(t, w, nil).ID, trader.ID)
	tighter.Mode, tighter.AmountUSD, tighter.Ratio, tighter.MaxLeverage = modeRatio, nil, dec("0.5"), dec("2.5")
	second := ask[followResponse](t, w, http.MethodPost, followsAPI, w.key, tighter, http.StatusCreated)
	require.True(t, second.MaxLeverage.Equal(decimal.RequireFromString("2.5")))
	url := followsAPI + "/" + follow.ID.String()
	for _, step := range []struct{ action, status string }{{"pause", followPaused}, {"pause", followPaused}, {"resume", followActive}, {"resume", followActive}} {
		require.Equal(t, step.status, ask[followResponse](t, w, http.MethodPost, url+"/"+step.action, w.key, nil, http.StatusOK).Status)
	}
	first := ask[followResponse](t, w, http.MethodPost, url+"/stop", w.key, reasonRequest{ReasonCode: "copier_request"}, http.StatusOK)
	stopped := ask[followResponse](t, w, http.MethodPost, url+"/stop", w.key, reasonRequest{ReasonCode: "another_reason"}, http.StatusOK)
	require.Equal(t, followStopped, stopped.Status)
	require.Equal(t, "copier_request", *stopped.StopReasonCode)
	require.True(t, first.StoppedAt.Equal(*stopped.StoppedAt))
	for _, action := range []string{"paused", "resumed", "stopped"} {
		require.Equal(t, 1, countAudit(t, w, "copy_follow."+action), action)
	}
	require.Equal(t, 1, countOutbox(t, w, topicFollowStopped))
	expect(t, w, http.MethodPost, url+"/pause", w.key, nil, http.StatusConflict)
	expect(t, w, http.MethodPost, url+"/resume", w.key, nil, http.StatusConflict)

	again := ask[followResponse](t, w, http.MethodPost, followsAPI, w.key, validFollow(copier.ID, trader.ID), http.StatusCreated)
	require.NotEqual(t, follow.ID, again.ID)
	expect(t, w, http.MethodGet, followsAPI, w.key, nil, http.StatusBadRequest)
	capped := validSettings()
	capped.MaxTraders = new(1)
	saveSettings(t, w, capped)
	third := listTrader(t, w, "third")
	expect(t, w, http.MethodPost, followsAPI, w.key, validFollow(copier.ID, third.ID), http.StatusUnprocessableEntity)
	expect(t, w, http.MethodPost, followsAPI+"/"+again.ID.String()+"/stop", w.key, reasonRequest{ReasonCode: "copier_request"}, http.StatusOK)
	expect(t, w, http.MethodPost, followsAPI, w.key, validFollow(copier.ID, third.ID), http.StatusCreated)
}

// TestDelistAndWindDown checks that a trader leaving stops every live follow once, and that pausing, stopping and delisting still work after copy trading is switched off while every step forward is refused.
func TestDelistAndWindDown(t *testing.T) {
	w := newWorld(t)
	saveSettings(t, w, validSettings())
	trader, bystander := listTrader(t, w, "omega"), listTrader(t, w, "sigma")
	waiting := ask[traderResponse](t, w, http.MethodPost, tradersAPI, w.key, traderRegisterRequest{CustomerID: addCustomer(t, w, nil).ID, PublicName: "waiting"}, http.StatusCreated)
	active, paused, early := startFollow(t, w, trader.ID), startFollow(t, w, trader.ID), startFollow(t, w, trader.ID)
	untouched := startFollow(t, w, bystander.ID)
	followURL := func(f followResponse, action string) string { return followsAPI + "/" + f.ID.String() + "/" + action }
	desk := w.console("/copy/traders/")
	reason := reasonRequest{ReasonCode: "copier_request"}
	expect(t, w, http.MethodPost, followURL(paused, "pause"), w.key, nil, http.StatusOK)
	early = ask[followResponse](t, w, http.MethodPost, followURL(early, "stop"), w.key, reason, http.StatusOK)
	_, err := w.db.NewUpdate().Model((*model.AppProduct)(nil)).Set("enabled = false").
		Where("app_id = ?", w.app.AppID).Where("product = ?", productCopyTrading).Exec(context.Background())
	require.NoError(t, err)

	for range 2 {
		gone := ask[traderResponse](t, w, http.MethodPost, tradersAPI+"/"+trader.ID.String()+"/withdraw", w.key, nil, http.StatusOK)
		require.Equal(t, traderDelisted, gone.Status)
	}
	require.Equal(t, 1, countAudit(t, w, "copy_trader.withdrawn"))
	require.Equal(t, 3, countOutbox(t, w, topicFollowStopped))
	for _, f := range []followResponse{active, paused} {
		got := getFollow(t, w, f.ID)
		require.Equal(t, followStopped, got.Status)
		require.Equal(t, reasonTraderDelisted, *got.StopReasonCode)
	}
	kept := getFollow(t, w, early.ID)
	require.Equal(t, "copier_request", *kept.StopReasonCode)
	require.True(t, early.StoppedAt.Equal(*kept.StoppedAt))
	require.Equal(t, followPaused, ask[followResponse](t, w, http.MethodPost, followURL(untouched, "pause"), w.key, nil, http.StatusOK).Status)
	require.Equal(t, traderPaused, ask[traderResponse](t, w, http.MethodPost, desk+bystander.ID.String()+"/pause", w.admin, reason, http.StatusOK).Status)
	refuseAll(t, w, http.StatusUnprocessableEntity, "not enabled", []attempt{
		{"resume a follow", http.MethodPost, followURL(untouched, "resume"), w.key, nil},
		{"resume a trader", http.MethodPost, desk + bystander.ID.String() + "/resume", w.admin, nil},
		{"approve a trader", http.MethodPost, desk + waiting.ID.String() + "/approve", w.admin, nil},
		{"rename a trader", http.MethodPatch, tradersAPI + "/" + bystander.ID.String(), w.key, traderUpdateRequest{PublicName: new("renamed")}},
		{"register a trader", http.MethodPost, tradersAPI, w.key, traderRegisterRequest{CustomerID: addCustomer(t, w, nil).ID, PublicName: "late"}},
		{"start a follow", http.MethodPost, followsAPI, w.key, validFollow(addCustomer(t, w, nil).ID, bystander.ID)},
		{"save settings", http.MethodPost, w.console("/copy/settings"), w.admin, validSettings()},
	})
	require.Zero(t, countAudit(t, w, "copy_follow.resumed")+countAudit(t, w, "copy_trader.resumed"))
	require.Equal(t, traderDelisted, ask[traderResponse](t, w, http.MethodPost, desk+bystander.ID.String()+"/delist", w.admin, nil, http.StatusOK).Status)
	require.Equal(t, followStopped, getFollow(t, w, untouched.ID).Status)
	require.Equal(t, 4, countOutbox(t, w, topicFollowStopped))
}

// TestWhoMayCall checks in one pass that missing credentials, low roles, a missing second factor, missing scopes and browser keys are refused and change nothing.
func TestWhoMayCall(t *testing.T) {
	w := newWorld(t)
	saveSettings(t, w, validSettings())
	trader := listTrader(t, w, "leader")
	follow := startFollow(t, w, trader.ID)
	viewer, operator := signIn(t, w, authn.RoleViewer, true), signIn(t, w, authn.RoleOperator, true)
	adminNoMFA := signIn(t, w, authn.RoleAdmin, false)
	readOnly, writeOnly := addKey(t, w, apikey.KindSecret, apikey.ScopeCopyRead), addKey(t, w, apikey.KindSecret, apikey.ScopeCopyWrite)
	browser := addKey(t, w, apikey.KindPublishable, apikey.ScopeCopyRead, apikey.ScopeCopyWrite)
	settingsURL := w.console("/copy/settings")
	traderConsole := w.console("/copy/traders/" + trader.ID.String())
	traderAPI := tradersAPI + "/" + trader.ID.String()
	followAPI := followsAPI + "/" + follow.ID.String()
	staff := "/admin/v1/apps/" + w.app.PublicID.String() + "/data/copy"
	register := traderRegisterRequest{CustomerID: addCustomer(t, w, nil).ID, PublicName: "newcomer"}
	reason := reasonRequest{ReasonCode: "risk_review"}
	changed := validSettings()
	changed.MinCopyUSD = decimal.NewFromInt(99)
	refuseAll(t, w, http.StatusUnauthorized, "", []attempt{
		{"console without a session", http.MethodGet, settingsURL, "", nil},
		{"API without a key", http.MethodGet, tradersAPI, "", nil},
		{"staff traders without a token", http.MethodGet, staff + "/traders", "", nil},
		{"staff follows with a console session", http.MethodGet, staff + "/follows", w.admin, nil},
		{"console with an API key", http.MethodGet, settingsURL, w.key, nil},
		{"API with a console session", http.MethodGet, tradersAPI, w.admin, nil},
	})
	refuseAll(t, w, http.StatusForbidden, "", []attempt{
		{"viewer pauses a trader", http.MethodPost, traderConsole + "/pause", viewer, reason},
		{"operator saves settings", http.MethodPost, settingsURL, operator, changed},
		{"admin without a second factor saves settings", http.MethodPost, settingsURL, adminNoMFA, changed},
		{"read key registers a trader", http.MethodPost, tradersAPI, readOnly, register},
		{"read key stops a follow", http.MethodPost, followAPI + "/stop", readOnly, reason},
		{"write key reads traders", http.MethodGet, tradersAPI, writeOnly, nil},
		{"browser key registers a trader", http.MethodPost, tradersAPI, browser, register},
		{"browser key lists follows", http.MethodGet, followsAPI + "?copier_customer_id=" + follow.CopierCustomerID.String(), browser, nil},
	})
	require.Equal(t, http.StatusBadRequest, call(t, w.h, http.MethodPost, settingsURL, w.admin, "", changed).Code)
	require.Equal(t, http.StatusBadRequest, call(t, w.h, http.MethodPost, tradersAPI, w.key, "", register).Code)
	require.Equal(t, 1, countAudit(t, w, "copy_settings.saved"))
	require.Equal(t, 1, countAudit(t, w, "copy_trader.registered"))
	require.Equal(t, followActive, getFollow(t, w, follow.ID).Status)

	expect(t, w, http.MethodGet, traderAPI, browser, nil, http.StatusForbidden)
	expect(t, w, http.MethodGet, tradersAPI, browser, nil, http.StatusForbidden)
	expect(t, w, http.MethodPost, traderConsole+"/pause", operator, reason, http.StatusOK)
	require.Equal(t, traderPaused, ask[traderResponse](t, w, http.MethodGet, traderAPI, readOnly, nil, http.StatusOK).Status)
}

// TestTenantIsolation checks that another organization's session and another app's key get 404 for this app's rows and change nothing.
func TestTenantIsolation(t *testing.T) {
	a := newWorld(t)
	b := addWorld(t, a.db, a.h)
	saveSettings(t, a, validSettings())
	saveSettings(t, b, validSettings())
	trader := listTrader(t, a, "theta")
	follow := startFollow(t, a, trader.ID)
	own := listTrader(t, b, "theta")
	traderAPI := tradersAPI + "/" + trader.ID.String()
	followAPI := followsAPI + "/" + follow.ID.String()
	traderPath := "/copy/traders/" + trader.ID.String()
	crossed := "/console/v1/organizations/" + b.org.PublicID.String() + "/apps/" + a.app.PublicID.String()
	refuseAll(t, b, http.StatusNotFound, "", []attempt{
		{"key reads their trader", http.MethodGet, traderAPI, b.key, nil},
		{"key renames their trader", http.MethodPatch, traderAPI, b.key, traderUpdateRequest{PublicName: new("stolen")}},
		{"key withdraws their trader", http.MethodPost, traderAPI + "/withdraw", b.key, nil},
		{"key reads their follow", http.MethodGet, followAPI, b.key, nil},
		{"key stops their follow", http.MethodPost, followAPI + "/stop", b.key, reasonRequest{ReasonCode: "copier_request"}},
		{"key follows their trader", http.MethodPost, followsAPI, b.key, validFollow(addCustomer(t, b, nil).ID, trader.ID)},
		{"key follows with their copier", http.MethodPost, followsAPI, b.key, validFollow(follow.CopierCustomerID, own.ID)},
		{"key registers their customer", http.MethodPost, tradersAPI, b.key, traderRegisterRequest{CustomerID: follow.CopierCustomerID, PublicName: "mine"}},
		{"session delists their trader through its own app", http.MethodPost, b.console(traderPath + "/delist"), b.admin, nil},
		{"session reads their app", http.MethodGet, a.console(traderPath), b.admin, nil},
		{"session delists in their app", http.MethodPost, a.console(traderPath + "/delist"), b.admin, nil},
		{"session names their app under its own organization", http.MethodPost, crossed + traderPath + "/delist", b.admin, nil},
	})
	seen := ask[httpapi.List[traderResponse]](t, b, http.MethodGet, b.console("/copy/traders"), b.admin, nil, http.StatusOK)
	require.Len(t, seen.Items, 1)
	require.Equal(t, own.ID, seen.Items[0].ID)
	theirs := followsAPI + "?copier_customer_id=" + follow.CopierCustomerID.String()
	require.Empty(t, ask[httpapi.List[followResponse]](t, b, http.MethodGet, theirs, b.key, nil, http.StatusOK).Items)

	got := ask[traderResponse](t, a, http.MethodGet, traderAPI, a.key, nil, http.StatusOK)
	require.Equal(t, traderListed, got.Status)
	require.Equal(t, "theta", *got.PublicName)
	require.Equal(t, followActive, getFollow(t, a, follow.ID).Status)
	require.Zero(t, countOutbox(t, a, topicFollowStopped))
	require.Zero(t, countAudit(t, b, "copy_follow.started"))
}

// TestRejectTrader checks only a trader in review can be rejected, that it is final and audited once, and that a repeat changes nothing.
func TestRejectTrader(t *testing.T) {
	w := newWorld(t)
	saveSettings(t, w, validSettings())
	register := traderRegisterRequest{CustomerID: addCustomer(t, w, nil).ID, PublicName: "Applicant"}
	trader := ask[traderResponse](t, w, http.MethodPost, tradersAPI, w.key, register, http.StatusCreated)
	require.Equal(t, traderInReview, trader.Status)
	console := w.console("/copy/traders/" + trader.ID.String())
	for range 2 {
		require.Equal(t, traderDelisted, ask[traderResponse](t, w, http.MethodPost, console+"/reject", w.admin, nil, http.StatusOK).Status)
	}
	require.Equal(t, 1, countAudit(t, w, "copy_trader.rejected"))
	expect(t, w, http.MethodPost, console+"/approve", w.admin, nil, http.StatusConflict)
	expect(t, w, http.MethodPost, tradersAPI, w.key, register, http.StatusConflict)

	listed := listTrader(t, w, "Listed One")
	expect(t, w, http.MethodPost, w.console("/copy/traders/"+listed.ID.String()+"/reject"), w.admin, nil, http.StatusConflict)
	require.Equal(t, 1, countAudit(t, w, "copy_trader.rejected"))
}

// TestSettingsAndTradersWithServerKey checks a live secret server key saves the copy rules and decides on traders with a retry key, recorded as the key, while a test key may only read.
func TestSettingsAndTradersWithServerKey(t *testing.T) {
	w := newWorld(t)
	server, token := testdb.APIKey(t, w.db, w.app, apikey.KindSecret, "live", nil, apikey.ScopeCopyRead, apikey.ScopeCopyWrite)
	_, testKey := testdb.APIKey(t, w.db, w.app, apikey.KindSecret, "test", nil, apikey.ScopeCopyRead, apikey.ScopeCopyWrite)

	key := uuid.NewString()
	first := call(t, w.h, http.MethodPost, "/v1/copy/settings", token, key, validSettings())
	require.Equal(t, http.StatusCreated, first.Code, first.Body.String())
	saved := decode[settingsResponse](t, first)
	require.Nil(t, saved.ChangedBy)
	require.Equal(t, "api_key:"+server.ID.String(), *saved.ChangedByActor)
	require.JSONEq(t, first.Body.String(), call(t, w.h, http.MethodPost, "/v1/copy/settings", token, key, validSettings()).Body.String())
	require.Equal(t, saved.Version, ask[settingsResponse](t, w, http.MethodGet, "/v1/copy/settings", token, nil, http.StatusOK).Version)
	expect(t, w, http.MethodPost, "/v1/copy/settings", testKey, validSettings(), http.StatusForbidden)

	register := traderRegisterRequest{CustomerID: addCustomer(t, w, nil).ID, PublicName: "Applicant"}
	trader := ask[traderResponse](t, w, http.MethodPost, tradersAPI, token, register, http.StatusCreated)
	path := "/v1/copy/traders/" + trader.ID.String()
	expect(t, w, http.MethodPost, path+"/approve", testKey, nil, http.StatusForbidden)
	for range 2 {
		require.Equal(t, traderListed, ask[traderResponse](t, w, http.MethodPost, path+"/approve", token, nil, http.StatusOK).Status)
	}
	require.Equal(t, 1, countAudit(t, w, "copy_trader.approved"))
}

// TestTestKeysMayOnlyRead checks test secret and agent keys read copy trading but every API key write refuses them with test_key_read_only and changes nothing, while a live key still writes; agents are kept off the settings routes by their own check.
func TestTestKeysMayOnlyRead(t *testing.T) {
	w := newWorld(t)
	saveSettings(t, w, validSettings())
	trader := listTrader(t, w, "leader")
	follow := startFollow(t, w, trader.ID)
	_, testKey := testdb.APIKey(t, w.db, w.app, apikey.KindSecret, "test", nil, apikey.ScopeCopyRead, apikey.ScopeCopyWrite)
	agent := testdb.Agent(t, w.db, w.app)
	_, testAgent := testdb.APIKey(t, w.db, w.app, apikey.KindAgent, "test", &agent.ID, apikey.ScopeCopyRead, apikey.ScopeCopyWrite)
	traderAPI := tradersAPI + "/" + trader.ID.String()
	followAPI := followsAPI + "/" + follow.ID.String()
	for _, token := range []string{testKey, testAgent} {
		expect(t, w, http.MethodGet, followAPI, token, nil, http.StatusOK)
		expect(t, w, http.MethodGet, traderAPI, token, nil, http.StatusOK)
		refuseAll(t, w, http.StatusForbidden, authn.CodeTestKeyReadOnly, []attempt{
			{"register a trader", http.MethodPost, tradersAPI, token, traderRegisterRequest{CustomerID: addCustomer(t, w, nil).ID, PublicName: "late"}},
			{"rename a trader", http.MethodPatch, traderAPI, token, traderUpdateRequest{PublicName: new("renamed")}},
			{"withdraw a trader", http.MethodPost, traderAPI + "/withdraw", token, nil},
			{"start a follow", http.MethodPost, followsAPI, token, validFollow(addCustomer(t, w, nil).ID, trader.ID)},
			{"pause a follow", http.MethodPost, followAPI + "/pause", token, nil},
			{"resume a follow", http.MethodPost, followAPI + "/resume", token, nil},
			{"stop a follow", http.MethodPost, followAPI + "/stop", token, nil},
		})
	}
	refuseAll(t, w, http.StatusForbidden, authn.CodeTestKeyReadOnly, []attempt{
		{"save settings", http.MethodPost, "/v1/copy/settings", testKey, validSettings()},
		{"pause a trader", http.MethodPost, traderAPI + "/pause", testKey, reasonRequest{ReasonCode: "risk_review"}},
	})
	require.Equal(t, followActive, getFollow(t, w, follow.ID).Status)
	require.Equal(t, trader.PublicName, ask[traderResponse](t, w, http.MethodGet, traderAPI, w.key, nil, http.StatusOK).PublicName)
	require.Equal(t, followPaused, ask[followResponse](t, w, http.MethodPost, followAPI+"/pause", w.key, nil, http.StatusOK).Status)
}
