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
	"strings"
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
	httpapi.Register(engine, httpapi.Deps{DB: db, Log: zap.NewNop(), Cfg: cfg, Errors: httpapi.NewErrorMapper()}, guards, "{}", Register(upstream.New("wallet", "", nil)))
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

// fakeOrder is one order the fake routing service received, keyed by its retry key.
type fakeOrder struct {
	key  string
	body placeRequest
}

// fakeAnswer is what the fake routing service answers one order with.
type fakeAnswer struct {
	status int
	code   string
	result placeResult
}

// fakeServices stands in for the wallet and routing: it serves fills, summaries and wallets, takes fee postings once per key and answers orders once per key, replaying the stored answer for a repeated key.
type fakeServices struct {
	mu          sync.Mutex
	fills       []leaderFill
	summaries   map[uuid.UUID]tradingSummary
	wallets     map[uuid.UUID]string
	answer      func(placeRequest) fakeAnswer
	orders      []fakeOrder
	stored      map[string]fakeAnswer
	accruals    map[string]accrualRequest
	settlements map[string]settlementRequest
	unfunded    map[uuid.UUID]bool
	hangUps     int
	stall       chan struct{}
}

// newFakeServices starts the fake services and returns them with an engine that calls them over HTTP.
func newFakeServices(t *testing.T, w world) (*fakeServices, *Engine) {
	t.Helper()
	f := &fakeServices{
		summaries: map[uuid.UUID]tradingSummary{}, wallets: map[uuid.UUID]string{}, stored: map[string]fakeAnswer{},
		accruals: map[string]accrualRequest{}, settlements: map[string]settlementRequest{}, unfunded: map[uuid.UUID]bool{},
	}
	f.answer = func(req placeRequest) fakeAnswer {
		return fakeAnswer{status: http.StatusOK, result: placeResult{OrderID: "1", Status: statusFilled, Filled: req.Size, FilledAvg: req.Price}}
	}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	client := func(name string) *upstream.Client { return upstream.Forwarding(name, srv.URL, srv.Client()) }
	e := NewEngine(w.db.DB, client("wallet"), client("wallet"), client("routing"), EngineConfig{StatsEvery: time.Hour}, zap.NewNop())
	return f, e
}

// serve answers one request to the fake wallet or routing service.
func (f *fakeServices) serve(rw http.ResponseWriter, r *http.Request) {
	if f.stall != nil {
		select {
		case <-f.stall:
		case <-r.Context().Done():
		}
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	path := r.URL.Path
	switch {
	case strings.HasSuffix(path, "/fills"):
		f.serveFills(rw, r)
	case strings.HasSuffix(path, "/trading-summary"):
		id := uuid.MustParse(strings.Split(path, "/")[6])
		s := f.summaries[id]
		writeJSON(rw, http.StatusOK, map[string]any{"equity": s.Equity.String(), "realised_pnl": s.RealisedPnl.String(), "realised_pnl_30d": s.RealisedPnl30d.String(), "volume_30d": s.Volume30d.String(), "products_30d": s.Products30d, "copy_fees_earned": "0"})
	case strings.HasSuffix(path, "/customer-wallets"):
		items := []map[string]string{}
		for _, id := range r.URL.Query()["customer_id"] {
			if a, ok := f.wallets[uuid.MustParse(id)]; ok {
				items = append(items, map[string]string{"customer_id": id, "chain_family": "evm", "address": a})
			}
		}
		writeJSON(rw, http.StatusOK, map[string]any{"items": items})
	case strings.HasSuffix(path, "/copy-fees/accruals"):
		var req accrualRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if f.unfunded[req.CustomerID] {
			writeJSON(rw, http.StatusPaymentRequired, map[string]any{"error": map[string]string{"code": "insufficient_funds", "message": "too little"}})
			return
		}
		f.accruals[req.Ref] = req
		writeJSON(rw, http.StatusOK, map[string]string{"transaction_id": uuid.NewString()})
	case strings.HasSuffix(path, "/copy-fees/settlements"):
		var req settlementRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.settlements[req.Ref] = req
		writeJSON(rw, http.StatusOK, map[string]string{"transaction_id": uuid.NewString()})
	case strings.Contains(path, "/markets/"):
		writeJSON(rw, http.StatusOK, map[string]string{"lotSize": "0.001", "tickSize": "1"})
	case strings.HasSuffix(path, "/orders"):
		f.serveOrder(rw, r)
	default:
		http.NotFound(rw, r)
	}
}

// serveFills answers one page of the fill feed after the given position.
func (f *fakeServices) serveFills(rw http.ResponseWriter, r *http.Request) {
	after, _ := time.Parse(time.RFC3339Nano, r.URL.Query().Get("after"))
	ref := r.URL.Query().Get("after_ref")
	items := []leaderFill{}
	for _, fill := range f.fills {
		if laterThan(fill.CreatedAt, fill.ExternalRef, after, ref) {
			items = append(items, fill)
		}
	}
	writeJSON(rw, http.StatusOK, map[string]any{"items": items})
}

// serveOrder answers an order once per key and replays the stored answer for a key it has seen; while hang-ups are left it stores the answer but closes the connection.
func (f *fakeServices) serveOrder(rw http.ResponseWriter, r *http.Request) {
	key := r.Header.Get(middleware.IdempotencyKeyHeader)
	var req placeRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	a, seen := f.stored[key]
	if !seen {
		f.orders = append(f.orders, fakeOrder{key: key, body: req})
		a = f.answer(req)
		if a.status < http.StatusInternalServerError {
			f.stored[key] = fakeAnswer{status: a.status, code: a.code, result: a.result}
		}
	}
	if f.hangUps > 0 {
		f.hangUps--
		conn, _, err := rw.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
		return
	}
	if a.status >= http.StatusBadRequest {
		writeJSON(rw, a.status, map[string]any{"error": map[string]string{"code": a.code, "message": a.code}})
		return
	}
	writeJSON(rw, a.status, a.result)
}

// writeJSON writes one JSON answer.
func writeJSON(rw http.ResponseWriter, status int, body any) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(body)
}

// addFill records one leader fill in the fake feed, a moment after the previous one.
func (f *fakeServices) addFill(customerID uuid.UUID, side, size, price string, start *string) leaderFill {
	f.mu.Lock()
	defer f.mu.Unlock()
	at := time.Now().UTC().Add(time.Duration(len(f.fills)) * time.Millisecond)
	fill := leaderFill{ExternalRef: "hl:fill:" + uuid.NewString(), CustomerID: customerID, Venue: venueHyperliquid, Symbol: "BTC", Side: &side, Size: size, Price: price, StartPosition: start, FilledAt: at, CreatedAt: at}
	f.fills = append(f.fills, fill)
	return fill
}

// setSummary sets a customer's figures in USDC base units from dollars.
func (f *fakeServices) setSummary(customerID uuid.UUID, equity, pnl string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	units := func(s string) decimal.Decimal { return decimal.RequireFromString(s).Shift(usdcDecimals) }
	f.summaries[customerID] = tradingSummary{Equity: units(equity), RealisedPnl: units(pnl), RealisedPnl30d: units(pnl), Volume30d: units("1000000"), Products30d: []string{productPerps}}
}

// orderCount returns how many distinct orders the fake routing service received.
func (f *fakeServices) orderCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.orders)
}

// engineSettings returns valid settings that switch the engine on with the given failure handling and settlement schedule.
func engineSettings(failure, settlement string) settingsRequest {
	req := validSettings()
	req.Settlement, req.FailureHandling, req.Approval = settlement, &failure, approvalAuto
	if failure == failureRetry {
		req.RetryWindowSeconds = new(30)
	}
	return req
}

// copyPair lists a trader and starts one follow of a fresh copier with the given amount, both with wallets and summaries in the fakes.
func copyPair(t *testing.T, w world, f *fakeServices, amount string) (traderResponse, followResponse) {
	t.Helper()
	trader := listTrader(t, w, "Trader"+secret.Token(6)[:6])
	copier := addCustomer(t, w, nil)
	req := validFollow(copier.ID, trader.ID)
	req.AmountUSD = dec(amount)
	follow := ask[followResponse](t, w, http.MethodPost, followsAPI, w.key, req, http.StatusCreated)
	f.mu.Lock()
	f.wallets[copier.ID] = "0x" + strings.Repeat("c", 40)
	f.mu.Unlock()
	f.setSummary(trader.CustomerID, "100000", "0")
	f.setSummary(copier.ID, "10000", "0")
	return trader, follow
}

// legs returns a follow's copy order legs, oldest first.
func legs(t *testing.T, w world, followID uuid.UUID) []model.CopyOrder {
	t.Helper()
	var rows []model.CopyOrder
	require.NoError(t, w.db.NewSelect().Model(&rows).Where("follow_id = ?", followID).Order("created_at", "leg").Scan(context.Background()))
	return rows
}

// reasons returns the status or skip reason of each leg, oldest first.
func reasons(rows []model.CopyOrder) []string {
	out := make([]string, 0, len(rows))
	for _, o := range rows {
		if o.ReasonCode != nil {
			out = append(out, o.Status+":"+*o.ReasonCode)
		} else {
			out = append(out, o.Status+":"+o.Action+":"+o.Size.String())
		}
	}
	return out
}

// followRow reads a follow straight from the database.
func followRow(t *testing.T, w world, id uuid.UUID) model.CopyFollow {
	t.Helper()
	var row model.CopyFollow
	require.NoError(t, w.db.NewSelect().Model(&row).Where("id = ?", id).Scan(context.Background()))
	return row
}

// fees returns a follow's fees, oldest first.
func fees(t *testing.T, w world, followID uuid.UUID) []model.CopyFee {
	t.Helper()
	var rows []model.CopyFee
	require.NoError(t, w.db.NewSelect().Model(&rows).Where("follow_id = ?", followID).Order("created_at", "kind", "period").Scan(context.Background()))
	return rows
}

// TestEngineStaysOffUntilChosen checks the engine copies nothing until the business picks failure handling, and that switching it on needs a slippage band, leverage and, for retries, a window.
func TestEngineStaysOffUntilChosen(t *testing.T) {
	w := newWorld(t)
	f, e := newFakeServices(t, w)
	saveSettings(t, w, validSettings())
	trader, follow := copyPair(t, w, f, "1000")
	f.addFill(trader.CustomerID, sideBuy, "1", "50000", new("0"))
	require.NoError(t, e.RunOnce(context.Background()))
	require.Empty(t, legs(t, w, follow.ID))
	require.Equal(t, 0, f.orderCount())
	n, err := w.db.NewSelect().Model((*model.CopyEngineCursor)(nil)).Where("app_id = ?", w.app.AppID).Count(context.Background())
	require.NoError(t, err)
	require.Zero(t, n)

	noBand := engineSettings(failureSkip, settlePerTrade)
	noBand.MaxSlippageBps = nil
	noWindow := engineSettings(failureRetry, settlePerTrade)
	noWindow.RetryWindowSeconds = nil
	stray := engineSettings(failureSkip, settlePerTrade)
	stray.RetryWindowSeconds = new(30)
	for name, req := range map[string]settingsRequest{"no band": noBand, "retry without window": noWindow, "window without retry": stray} {
		t.Run(name, func(t *testing.T) {
			expect(t, w, http.MethodPost, w.console("/copy/settings"), w.admin, req, http.StatusUnprocessableEntity)
		})
	}
	on := saveSettings(t, w, engineSettings(failureRetry, settlePerTrade))
	require.Equal(t, failureRetry, *on.FailureHandling)
	require.Equal(t, 30, *on.RetryWindowSeconds)
	stats := ask[statsResponse](t, w, http.MethodGet, w.console("/copy/stats"), w.admin, nil, http.StatusOK)
	require.True(t, stats.EngineOn)
}

// TestEngineMirrorsAPositionOnce walks a leader opening, adding to, reducing and closing a position: each leg is copied once at the follow's share, the result and fee are recorded once, and replays and a second engine change nothing.
func TestEngineMirrorsAPositionOnce(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	f, e := newFakeServices(t, w)
	saveSettings(t, w, engineSettings(failureSkip, settlePerTrade))
	trader, follow := copyPair(t, w, f, "1000")
	require.Equal(t, 1, countOutbox(t, w, topicTraderListed))
	require.NoError(t, e.RunOnce(ctx))

	fillAt := func(px string) func(placeRequest) fakeAnswer {
		return func(req placeRequest) fakeAnswer {
			return fakeAnswer{status: http.StatusOK, result: placeResult{OrderID: "2", Status: statusFilled, Filled: req.Size, FilledAvg: px}}
		}
	}
	f.answer = fillAt("50000")
	f.addFill(trader.CustomerID, sideBuy, "1", "50000", new("0"))
	f.addFill(trader.CustomerID, sideBuy, "1", "50000", new("1"))
	require.NoError(t, e.RunOnce(ctx))
	f.answer = fillAt("55000")
	f.addFill(trader.CustomerID, sideSell, "1", "55000", new("2"))
	f.addFill(trader.CustomerID, sideSell, "1", "55000", new("1"))
	require.NoError(t, e.RunOnce(ctx))

	require.Equal(t, []string{"filled:open:0.01", "filled:increase:0.01", "filled:reduce:0.01", "filled:close:0.01"}, reasons(legs(t, w, follow.ID)))
	got := followRow(t, w, follow.ID)
	require.Equal(t, 4, got.CopiedFills)
	require.Equal(t, "100", got.RealizedPnlUSD.String())
	require.Equal(t, "100", got.HighWaterMarkUSD.String())
	charged := fees(t, w, follow.ID)
	require.Len(t, charged, 1)
	require.Equal(t, feePerformance, charged[0].Kind)
	require.Equal(t, "20", charged[0].AmountUSD.String())
	require.Equal(t, "10", charged[0].TraderUSD.String())
	require.Equal(t, feeSettled, charged[0].Status)
	require.Len(t, f.accruals, 1)
	require.Len(t, f.settlements, 1)
	for _, s := range f.settlements {
		require.Equal(t, "10000000", s.TraderAmount)
		require.Equal(t, "10000000", s.BusinessAmount)
		require.Equal(t, trader.CustomerID, s.TraderCustomerID)
	}
	require.Equal(t, 4, countOutbox(t, w, topicOrderPlaced))

	again := NewEngine(w.db.DB, e.c.wallet, e.c.ledger, e.c.routing, EngineConfig{StatsEvery: time.Hour}, zap.NewNop())
	require.NoError(t, e.RunOnce(ctx))
	require.NoError(t, again.RunOnce(ctx))
	require.Len(t, legs(t, w, follow.ID), 4)
	require.Equal(t, 4, f.orderCount())
	require.Len(t, fees(t, w, follow.ID), 1)
	require.Len(t, f.settlements, 1)

	api := ask[httpapi.List[orderResponse]](t, w, http.MethodGet, "/v1/copy/orders?follow_id="+follow.ID.String(), w.key, nil, http.StatusOK)
	require.Len(t, api.Items, 4)
	stats := ask[statsResponse](t, w, http.MethodGet, w.console("/copy/stats"), w.admin, nil, http.StatusOK)
	require.Equal(t, 4, stats.CopiedFills30d)
	require.Equal(t, "2100", stats.CopiedVolume30dUSD.String())
	view := getFollow(t, w, follow.ID)
	require.Equal(t, "10", view.ReturnPct.String())
	checkCopyFigures(t, w, trader, stats)
}

// checkCopyFigures checks an API key reads the same app totals and per trader figures as the console, that a trader nobody copies shows zeros, and that keys without copy:read or a secret are refused.
func checkCopyFigures(t *testing.T, w world, trader traderResponse, stats statsResponse) {
	t.Helper()
	require.Equal(t, stats, ask[statsResponse](t, w, http.MethodGet, "/v1/copy/stats", w.key, nil, http.StatusOK))
	idle := listTrader(t, w, "idle")
	console := ask[httpapi.List[traderStatsResponse]](t, w, http.MethodGet, w.console("/copy/stats/traders"), w.admin, nil, http.StatusOK)
	api := ask[httpapi.List[traderStatsResponse]](t, w, http.MethodGet, "/v1/copy/stats/traders?status=listed", w.key, nil, http.StatusOK)
	require.Equal(t, console, api)
	require.Len(t, api.Items, 2)
	require.Equal(t, idle.ID, api.Items[0].TraderID)
	require.Zero(t, api.Items[0].Copiers)
	require.Zero(t, api.Items[0].CopiedFills30d)
	require.True(t, api.Items[0].CopiedVolume30dUSD.IsZero())
	got := api.Items[1]
	require.Equal(t, trader.ID, got.TraderID)
	require.Equal(t, 1, got.Copiers)
	require.Equal(t, "1000", got.CopiedAmountUSD.String())
	require.Equal(t, stats.CopiedFills30d, got.CopiedFills30d)
	require.Equal(t, stats.CopiedVolume30dUSD.String(), got.CopiedVolume30dUSD.String())
	page := ask[httpapi.List[traderStatsResponse]](t, w, http.MethodGet, "/v1/copy/stats/traders?limit=1", w.key, nil, http.StatusOK)
	require.Len(t, page.Items, 1)
	require.Equal(t, idle.ID.String(), page.Next)
	require.Empty(t, ask[httpapi.List[traderStatsResponse]](t, w, http.MethodGet, "/v1/copy/stats/traders?status=paused", w.key, nil, http.StatusOK).Items)
	expect(t, w, http.MethodGet, "/v1/copy/stats/traders?status=gone", w.key, nil, http.StatusBadRequest)
	writeOnly := addKey(t, w, apikey.KindSecret, apikey.ScopeCopyWrite)
	browser := addKey(t, w, apikey.KindPublishable, apikey.ScopeCopyRead)
	refuseAll(t, w, http.StatusForbidden, "", []attempt{
		{"write key reads copy totals", http.MethodGet, "/v1/copy/stats", writeOnly, nil},
		{"browser key reads copy totals", http.MethodGet, "/v1/copy/stats", browser, nil},
		{"browser key reads trader figures", http.MethodGet, "/v1/copy/stats/traders", browser, nil},
	})
	other := addWorld(t, w.db, w.h)
	require.Empty(t, ask[httpapi.List[traderStatsResponse]](t, other, http.MethodGet, "/v1/copy/stats/traders", other.key, nil, http.StatusOK).Items)
	require.Zero(t, ask[statsResponse](t, other, http.MethodGet, "/v1/copy/stats", other.key, nil, http.StatusOK).CopiedFills30d)
}

// TestEngineSurvivesALostAnswer checks that an order whose answer never arrived is asked about again under the same key and applied once.
func TestEngineSurvivesALostAnswer(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	f, e := newFakeServices(t, w)
	saveSettings(t, w, engineSettings(failureSkip, settlePerTrade))
	trader, follow := copyPair(t, w, f, "1000")
	require.NoError(t, e.RunOnce(ctx))
	f.mu.Lock()
	f.hangUps = 5
	f.mu.Unlock()
	f.addFill(trader.CustomerID, sideBuy, "1", "50000", new("0"))
	require.NoError(t, e.RunOnce(ctx))
	pending := legs(t, w, follow.ID)
	require.Equal(t, orderPending, pending[0].Status)
	require.Equal(t, 1, pending[0].Attempt)

	f.mu.Lock()
	f.hangUps = 0
	f.mu.Unlock()
	e.now = func() time.Time { return time.Now().Add(20 * time.Second) }
	require.NoError(t, e.RunOnce(ctx))
	done := legs(t, w, follow.ID)
	require.Equal(t, orderFilled, done[0].Status)
	require.Equal(t, 1, f.orderCount())
	require.Equal(t, 1, followRow(t, w, follow.ID).CopiedFills)
}

// TestEnginePassEndsWithItsLease checks a pass whose wallet never answers gives up when its lease runs out, so it never acts on an app another replica may hold.
func TestEnginePassEndsWithItsLease(t *testing.T) {
	w := newWorld(t)
	f, e := newFakeServices(t, w)
	saveSettings(t, w, engineSettings(failureSkip, settlePerTrade))
	e.cfg.Lease = time.Second
	f.stall = make(chan struct{})
	t.Cleanup(func() { close(f.stall) })
	start := time.Now()
	require.ErrorIs(t, e.RunOnce(context.Background()), context.DeadlineExceeded)
	require.Less(t, time.Since(start), 10*time.Second)
}

// TestEngineRefusalsAndRetries checks a refused order is skipped with routing's code and never sent again, skip mode gives up on an unfilled order at once, and retry mode tries again under new keys until it fills or the window ends.
func TestEngineRefusalsAndRetries(t *testing.T) {
	ctx := context.Background()
	t.Run("refused", func(t *testing.T) {
		w := newWorld(t)
		f, e := newFakeServices(t, w)
		saveSettings(t, w, engineSettings(failureRetry, settlePerTrade))
		trader, follow := copyPair(t, w, f, "1000")
		require.NoError(t, e.RunOnce(ctx))
		f.answer = func(placeRequest) fakeAnswer { return fakeAnswer{status: http.StatusLocked, code: "signing_paused"} }
		f.addFill(trader.CustomerID, sideBuy, "1", "50000", new("0"))
		require.NoError(t, e.RunOnce(ctx))
		e.now = func() time.Time { return time.Now().Add(10 * time.Second) }
		require.NoError(t, e.RunOnce(ctx))
		require.Equal(t, []string{"skipped:signing_paused"}, reasons(legs(t, w, follow.ID)))
		require.Equal(t, 1, f.orderCount())
		require.Equal(t, 1, countOutbox(t, w, topicOrderSkipped))
	})
	t.Run("skip mode", func(t *testing.T) {
		w := newWorld(t)
		f, e := newFakeServices(t, w)
		saveSettings(t, w, engineSettings(failureSkip, settlePerTrade))
		trader, follow := copyPair(t, w, f, "1000")
		require.NoError(t, e.RunOnce(ctx))
		f.answer = func(placeRequest) fakeAnswer {
			return fakeAnswer{status: http.StatusUnprocessableEntity, code: codeRejected}
		}
		f.addFill(trader.CustomerID, sideBuy, "1", "50000", new("0"))
		require.NoError(t, e.RunOnce(ctx))
		require.Equal(t, []string{"skipped:not_filled"}, reasons(legs(t, w, follow.ID)))
		require.Equal(t, 1, f.orderCount())
	})
	t.Run("retry mode", func(t *testing.T) {
		w := newWorld(t)
		f, e := newFakeServices(t, w)
		saveSettings(t, w, engineSettings(failureRetry, settlePerTrade))
		trader, follow := copyPair(t, w, f, "1000")
		require.NoError(t, e.RunOnce(ctx))
		tries := 0
		f.answer = func(req placeRequest) fakeAnswer {
			tries++
			if tries < 3 {
				return fakeAnswer{status: http.StatusOK, result: placeResult{Status: "cancelled"}}
			}
			return fakeAnswer{status: http.StatusOK, result: placeResult{OrderID: "4", Status: statusFilled, Filled: req.Size, FilledAvg: req.Price}}
		}
		start := time.Now()
		f.addFill(trader.CustomerID, sideBuy, "1", "50000", new("0"))
		for i := range 3 {
			e.now = func() time.Time { return start.Add(time.Duration(i*5) * time.Second) }
			require.NoError(t, e.RunOnce(ctx))
		}
		rows := legs(t, w, follow.ID)
		require.Equal(t, orderFilled, rows[0].Status)
		require.Equal(t, 3, rows[0].Attempt)
		require.Equal(t, "50500", rows[0].LimitPrice.String())
		seen := map[string]bool{}
		for _, o := range f.orders {
			require.False(t, seen[o.key])
			seen[o.key] = true
			require.Equal(t, "50500", o.body.Price)
			require.Equal(t, tifIOC, o.body.TIF)
		}
		require.Len(t, seen, 3)

		f.answer = func(placeRequest) fakeAnswer {
			return fakeAnswer{status: http.StatusOK, result: placeResult{Status: "cancelled"}}
		}
		f.addFill(trader.CustomerID, sideBuy, "1", "50000", new("1"))
		e.now = func() time.Time { return start.Add(20 * time.Second) }
		require.NoError(t, e.RunOnce(ctx))
		require.Equal(t, orderPending, legs(t, w, follow.ID)[1].Status)
		e.now = func() time.Time { return start.Add(2 * time.Minute) }
		require.NoError(t, e.RunOnce(ctx))
		require.Equal(t, []string{"filled:open:0.01", "skipped:not_filled"}, reasons(legs(t, w, follow.ID)))
		require.Equal(t, 5, f.orderCount())
	})
}

// TestEngineLimits checks the product switches, unsupported markets, missing positions, the leader's minimum balance, the follow's allocation and the trader's capacity each skip or cut a copy.
func TestEngineLimits(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	f, e := newFakeServices(t, w)
	settings := engineSettings(failureSkip, settlePerTrade)
	settings.TraderCapacityUSD = dec("1500")
	saveSettings(t, w, settings)
	trader, follow := copyPair(t, w, f, "100")
	settings.MinEquityUSD = decimal.NewFromInt(50)
	saveSettings(t, w, settings)
	require.NoError(t, e.RunOnce(ctx))

	f.addFill(trader.CustomerID, sideBuy, "1", "50000", nil)
	f.addFill(trader.CustomerID, sideBuy, "1", "50000", new("0"))
	f.mu.Lock()
	f.fills[len(f.fills)-1].Symbol = "PURR/USDC"
	f.mu.Unlock()
	f.addFill(trader.CustomerID, sideSell, "1", "50000", new("1"))
	f.addFill(trader.CustomerID, sideBuy, "10", "50000", new("0"))
	require.NoError(t, e.RunOnce(ctx))
	require.Equal(t, []string{"skipped:position_unknown", "skipped:market_not_supported", "skipped:no_copied_position", "filled:open:0.01"}, reasons(legs(t, w, follow.ID)))

	f.answer = func(req placeRequest) fakeAnswer {
		return fakeAnswer{status: http.StatusOK, result: placeResult{OrderID: "7", Status: statusFilled, Filled: req.Size, FilledAvg: "60000"}}
	}
	f.addFill(trader.CustomerID, sideBuy, "30", "50000", new("10"))
	require.NoError(t, e.RunOnce(ctx))
	require.Equal(t, "filled:increase:0.009", reasons(legs(t, w, follow.ID))[4])

	other := startFollow(t, w, trader.ID)
	otherCopier := followRow(t, w, other.ID).CopierCustomerID
	f.mu.Lock()
	f.wallets[otherCopier] = "0x" + strings.Repeat("d", 40)
	f.mu.Unlock()
	f.setSummary(otherCopier, "10000", "0")
	f.addFill(trader.CustomerID, sideBuy, "10", "50000", new("40"))
	require.NoError(t, e.RunOnce(ctx))
	f.addFill(trader.CustomerID, sideBuy, "10", "50000", new("50"))
	require.NoError(t, e.RunOnce(ctx))
	require.Equal(t, []string{"skipped:over_allocation", "skipped:over_allocation"}, reasons(legs(t, w, follow.ID))[5:])
	require.Equal(t, []string{"filled:increase:0.009", "skipped:trader_capacity"}, reasons(legs(t, w, other.ID)))

	f.setSummary(trader.CustomerID, "10", "0")
	f.addFill(trader.CustomerID, sideBuy, "1", "50000", new("60"))
	require.NoError(t, e.RunOnce(ctx))
	require.Equal(t, "skipped:leader_below_min_equity", reasons(legs(t, w, other.ID))[2])

	off := settings
	off.CopyPerps = new(false)
	saveSettings(t, w, off)
	f.addFill(trader.CustomerID, sideBuy, "1", "50000", new("61"))
	require.NoError(t, e.RunOnce(ctx))
	require.Equal(t, "skipped:product_off", reasons(legs(t, w, other.ID))[3])

	full := engineSettings(failureSkip, settlePerTrade)
	full.TraderCapacityUSD = dec("150")
	saveSettings(t, w, full)
	refused := validFollow(addCustomer(t, w, nil).ID, trader.ID)
	expect(t, w, http.MethodPost, followsAPI, w.key, refused, http.StatusUnprocessableEntity)
}

// TestEnginePausesAndStops checks a trader past the drawdown limit is paused so only shrinking legs are copied, and a follow past its stop loss is stopped and announced once.
func TestEnginePausesAndStops(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	f, e := newFakeServices(t, w)
	settings := engineSettings(failureSkip, settlePerTrade)
	settings.PauseDrawdownPct = dec("15")
	settings.StopLossPct = dec("5")
	saveSettings(t, w, settings)
	trader, follow := copyPair(t, w, f, "1000")
	f.setSummary(trader.CustomerID, "10000", "1000")
	require.NoError(t, e.RunOnce(ctx))
	f.answer = func(req placeRequest) fakeAnswer {
		return fakeAnswer{status: http.StatusOK, result: placeResult{OrderID: "5", Status: statusFilled, Filled: req.Size, FilledAvg: "50000"}}
	}
	f.addFill(trader.CustomerID, sideBuy, "1", "50000", new("0"))
	require.NoError(t, e.RunOnce(ctx))

	f.setSummary(trader.CustomerID, "8000", "-1000")
	e.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	require.NoError(t, e.RunOnce(ctx))
	paused := ask[traderResponse](t, w, http.MethodGet, tradersAPI+"/"+trader.ID.String(), w.key, nil, http.StatusOK)
	require.Equal(t, traderPaused, paused.Status)
	require.Equal(t, reasonDrawdown, *paused.PauseReasonCode)
	require.Equal(t, "20", paused.DrawdownPct.String())

	f.answer = func(req placeRequest) fakeAnswer {
		return fakeAnswer{status: http.StatusOK, result: placeResult{OrderID: "5", Status: statusFilled, Filled: req.Size, FilledAvg: "40000"}}
	}
	f.addFill(trader.CustomerID, sideBuy, "1", "40000", new("1"))
	f.addFill(trader.CustomerID, sideSell, "2", "40000", new("2"))
	require.NoError(t, e.RunOnce(ctx))
	require.Equal(t, []string{"filled:open:0.1", "skipped:trader_paused", "filled:close:0.1"}, reasons(legs(t, w, follow.ID)))
	stopped := followRow(t, w, follow.ID)
	require.Equal(t, followStopped, stopped.Status)
	require.Equal(t, reasonStopLoss, *stopped.StopReasonCode)
	require.Equal(t, "-1000", stopped.RealizedPnlUSD.String())
	require.Equal(t, "100", stopped.DrawdownPct.String())
	require.Equal(t, 1, countOutbox(t, w, topicFollowStopped))
	require.Empty(t, fees(t, w, follow.ID))
}

// TestEngineFeeSchedules advances the clock through weeks and months to check period performance fees over the high-water mark, monthly subscriptions, daily management fees, unfunded fees and when each is paid out.
func TestEngineFeeSchedules(t *testing.T) {
	ctx := context.Background()
	for _, schedule := range []string{settleWeekly, settleMonthly} {
		t.Run(schedule, func(t *testing.T) {
			w := newWorld(t)
			f, e := newFakeServices(t, w)
			settings := engineSettings(failureSkip, schedule)
			settings.SubscriptionUSD = decimal.NewFromInt(10)
			settings.ManagementFeePct = decimal.RequireFromString("3.65")
			saveSettings(t, w, settings)
			trader, follow := copyPair(t, w, f, "1000")
			require.NoError(t, e.RunOnce(ctx))
			f.answer = func(req placeRequest) fakeAnswer {
				return fakeAnswer{status: http.StatusOK, result: placeResult{OrderID: "6", Status: statusFilled, Filled: req.Size, FilledAvg: "50000"}}
			}
			f.addFill(trader.CustomerID, sideBuy, "1", "50000", new("0"))
			require.NoError(t, e.RunOnce(ctx))
			f.answer = func(req placeRequest) fakeAnswer {
				return fakeAnswer{status: http.StatusOK, result: placeResult{OrderID: "6", Status: statusFilled, Filled: req.Size, FilledAvg: "60000"}}
			}
			f.addFill(trader.CustomerID, sideSell, "1", "60000", new("1"))
			require.NoError(t, e.RunOnce(ctx))
			require.Equal(t, "100", followRow(t, w, follow.ID).RealizedPnlUSD.String())
			kinds := func() map[string]int {
				out := map[string]int{}
				for _, fee := range fees(t, w, follow.ID) {
					out[fee.Kind]++
				}
				return out
			}
			require.Equal(t, map[string]int{feeSubscription: 1}, kinds())

			start := time.Now().UTC()
			_, end := lastEndedPeriod(schedule, settleAfter(schedule, start).Add(time.Hour))
			e.now = func() time.Time { return end.Add(time.Hour) }
			require.NoError(t, e.RunOnce(ctx))
			require.NoError(t, e.RunOnce(ctx))
			days := int(end.Sub(start.Truncate(24*time.Hour)).Hours()/24) + 0
			got := kinds()
			require.Equal(t, 1, got[feePerformance])
			require.Equal(t, min(days, maxFeeDays), got[feeManagement])
			require.Equal(t, schedule == settleMonthly, got[feeSubscription] == 2)
			for _, fee := range fees(t, w, follow.ID) {
				if fee.Kind == feePerformance {
					require.Equal(t, "20", fee.AmountUSD.String())
				}
				if fee.Kind == feeManagement {
					require.Equal(t, "0.1", fee.AmountUSD.String())
				}
			}
			row := followRow(t, w, follow.ID)
			require.Equal(t, "100", row.HighWaterMarkUSD.String())
			require.True(t, row.FeesAccruedUSD.IsPositive())

			settled := 0
			for _, fee := range fees(t, w, follow.ID) {
				if fee.Status == feeSettled {
					settled++
				}
			}
			require.Equal(t, 1, len(f.settlements))
			require.Positive(t, settled)

			f.mu.Lock()
			f.unfunded[followRow(t, w, follow.ID).CopierCustomerID] = true
			f.mu.Unlock()
			later := end.AddDate(0, 0, 2).Add(time.Hour)
			e.now = func() time.Time { return later }
			require.NoError(t, e.RunOnce(ctx))
			unfunded := 0
			for _, fee := range fees(t, w, follow.ID) {
				if fee.Status == feeUnfunded {
					unfunded++
				}
			}
			require.Positive(t, unfunded)
		})
	}
}
