// End-to-end tests for the app routes: every request goes through the real router and sign-in checks to a
// real Postgres. Each test walks one full flow (app, signing kill switch, offering, tier limits) or one
// cross-cutting rule (who may call, tenant isolation, closed tenants) and checks rows, audit and queue.

package application

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/config"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/testdb"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// world is one organization with one app, the router serving them and the URL prefixes of both.
type world struct {
	db      *postgres.DB
	engine  *gin.Engine
	org     model.Organization
	app     model.App
	orgPath string
	appPath string
}

// newWorld creates a fresh database and router with one organization and one app.
func newWorld(t *testing.T) world {
	t.Helper()
	db := testdb.New(t)
	return addWorld(t, world{db: db, engine: newEngine(t, db)})
}

// addWorld adds another organization with its own app to the same database and router.
func addWorld(t *testing.T, w world) world {
	t.Helper()
	w.org = testdb.Organization(t, w.db)
	w.app = testdb.App(t, w.db, w.org)
	w.orgPath = "/console/v1/organizations/" + w.org.PublicID.String()
	w.appPath = w.orgPath + "/apps/" + w.app.PublicID.String()
	return w
}

// newEngine builds the real router with the real guards and only this package's routes, plus any extra modules given.
func newEngine(t *testing.T, db *postgres.DB, extra ...httpapi.Module) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	var cfg config.Config
	cfg.Server.RequestTimeout = 10 * time.Second
	cfg.Server.MaxBodyBytes = 1 << 20
	fetcher, err := auth.NewJWKSFetcher(auth.Issuer{Name: "staff", JWKSURL: "http://127.0.0.1:1/jwks", Kind: auth.User})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, fetcher.Close()) })
	guards := authn.NewGuards(db.DB, auth.NewVerifier(fetcher), authn.Config{
		Audience:       "vendoring-test",
		StaffIssuer:    "staff",
		MFAWindow:      15 * time.Minute,
		RateLimitRPS:   1000,
		RateLimitBurst: 1000,
		IdempotencyTTL: time.Hour,
		KeyStore:       middleware.NewMemoryIdempotencyStore(100),
	})
	engine := gin.New()
	deps := httpapi.Deps{DB: db, Log: zap.NewNop(), Cfg: cfg, Errors: httpapi.NewErrorMapper()}
	httpapi.Register(engine, deps, guards, "{}", append([]httpapi.Module{Register}, extra...)...)
	return engine
}

// signIn gives a new user a seat with the given role and a live session, and returns the session token.
func (w world) signIn(t *testing.T, role string, mfa bool) string {
	t.Helper()
	user := testdb.ConsoleUser(t, w.db)
	testdb.Member(t, w.db, w.org, user, role)
	token := authn.SessionTokenPrefix + secret.Token(32)
	session := model.ConsoleSession{ID: store.NewID(), ConsoleUserID: user.ID, TokenHash: secret.Hash(token), ExpiresAt: time.Now().Add(time.Hour)}
	if mfa {
		now := store.Now()
		session.MFASatisfiedAt = &now
	}
	_, err := w.db.NewInsert().Model(&session).Exec(context.Background())
	require.NoError(t, err)
	return token
}

// send puts one request through the router and returns the raw reply; it is safe to use from several goroutines.
func (w world) send(method, path, token, idempotencyKey string, body any) *httptest.ResponseRecorder {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if idempotencyKey != "" {
		req.Header.Set(middleware.IdempotencyKeyHeader, idempotencyKey)
	}
	rec := httptest.NewRecorder()
	w.engine.ServeHTTP(rec, req)
	return rec
}

// must sends one request, checks the status it answers with, and returns the decoded JSON reply.
func (w world) must(t *testing.T, want int, method, path, token, idempotencyKey string, body any) map[string]any {
	t.Helper()
	rec := w.send(method, path, token, idempotencyKey, body)
	require.Equal(t, want, rec.Code, method+" "+path+": "+rec.Body.String())
	out := map[string]any{}
	if rec.Body.Len() > 0 {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	}
	return out
}

// items returns the rows of a list reply.
func items(reply map[string]any) []map[string]any {
	list, _ := reply["items"].([]any)
	out := make([]map[string]any, 0, len(list))
	for _, row := range list {
		out = append(out, row.(map[string]any))
	}
	return out
}

// trail returns the actions on one audit trail, oldest first.
func trail(t *testing.T, db *postgres.DB, scope string, id int) []string {
	t.Helper()
	var events []model.AuditEvent
	err := db.NewSelect().Model(&events).Where("scope_type = ?", scope).Where("scope_id = ?", id).Order("seq").Scan(context.Background())
	require.NoError(t, err)
	out := make([]string, 0, len(events))
	for _, e := range events {
		out = append(out, e.Action)
	}
	return out
}

// outboxCount returns how many queue messages an app has on a topic.
func outboxCount(t *testing.T, db *postgres.DB, appID int, topic string) int {
	t.Helper()
	n, err := db.NewSelect().Model((*model.Outbox)(nil)).Where("app_id = ?", appID).Where("topic = ?", topic).Count(context.Background())
	require.NoError(t, err)
	return int(n)
}

// appRow reads an app straight from the database by its public id.
func appRow(t *testing.T, db *postgres.DB, publicID any) model.App {
	t.Helper()
	var row model.App
	require.NoError(t, db.NewSelect().Model(&row).Where("public_id = ?", publicID).Scan(context.Background()))
	return row
}

// decide sets the status and the leverage ceiling (text, or nil for none) of a capability the app already has, the way platform staff do elsewhere.
func decide(t *testing.T, db *postgres.DB, appID int, name, status string, ceiling any) {
	t.Helper()
	staff := testdb.PlatformUser(t, db, authn.StaffRisk)
	res, err := db.NewUpdate().Model((*model.AppCapability)(nil)).
		Set("platform_status = ?", status).
		Set("decided_by = ?", staff.ID).
		Set("decided_at = ?", store.Now()).
		Set("reason = ?", "decided in test").
		Set("max_leverage_ceiling = ?", ceiling).
		Where("app_id = ?", appID).
		Where("capability = ?", name).
		Exec(context.Background())
	require.NoError(t, err)
	n, err := res.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, 1, n, "the product must be switched through its route first")
}

// setStatus changes a row's status directly, the way platform staff would.
func setStatus(t *testing.T, db *postgres.DB, table, key string, id int, status string) {
	t.Helper()
	_, err := db.NewUpdate().Table(table).Set("status = ?", status).Where("? = ?", bun.Ident(key), id).Exec(context.Background())
	require.NoError(t, err)
}

// addMarket inserts a perps market into the catalog with a venue leverage limit of 50 and returns it.
func addMarket(t *testing.T, db *postgres.DB, status string) model.Market {
	t.Helper()
	limit := decimal.NewFromInt(50)
	m := model.Market{ID: store.NewID(), Venue: "hyperliquid", Product: capabilityPerps, Symbol: "SYM-" + uuid.NewString()[:8], VenueMaxLeverage: &limit, Status: status}
	_, err := db.NewInsert().Model(&m).Returning("*").Exec(context.Background())
	require.NoError(t, err)
	return m
}

// route is one app route with a body that would pass validation.
type route struct {
	method string
	suffix string
	body   any
}

// appRoutes lists every route under an app, reads and writes alike.
func appRoutes(market model.Market) []route {
	return []route{
		{http.MethodGet, "", nil},
		{http.MethodPatch, "", map[string]any{"name": "Taken"}},
		{http.MethodPost, "/signing/pause", map[string]any{"reason": "x"}},
		{http.MethodPost, "/signing/resume", nil},
		{http.MethodGet, "/access", nil},
		{http.MethodPut, "/access", map[string]any{"allowed_ips": []string{"203.0.113.0/24"}}},
		{http.MethodGet, "/capabilities", nil},
		{http.MethodGet, "/products", nil},
		{http.MethodPut, "/products/perps", map[string]any{"enabled": false}},
		{http.MethodGet, "/markets", nil},
		{http.MethodPut, "/markets/" + market.ID.String(), map[string]any{"enabled": false}},
		{http.MethodGet, "/tier-limits", nil},
		{http.MethodGet, "/tier-limits/1/versions", nil},
		{http.MethodPost, "/tier-limits/1", map[string]any{"name": "Theirs"}},
		{http.MethodGet, "/trading-fee/versions", nil},
		{http.MethodPost, "/trading-fee", map[string]any{"perp_fee_tenth_bps": 10, "spot_fee_tenth_bps": 20}},
		{http.MethodGet, "/trading-policy", nil},
		{http.MethodPut, "/trading-policy", map[string]any{"max_leverage": "5"}},
		{http.MethodGet, "/usage", nil},
		{http.MethodGet, "/access-grants", nil},
	}
}

// TestAppLifecycle creates an app with retries and a slug clash, renames it, and pages the list.
func TestAppLifecycle(t *testing.T) {
	w := newWorld(t)
	admin := w.signIn(t, authn.RoleAdmin, true)
	viewer := w.signIn(t, authn.RoleViewer, false)
	body := map[string]any{"name": "Web App", "slug": "web-app"}

	created := w.must(t, http.StatusCreated, http.MethodPost, w.orgPath+"/apps", admin, "k1", body)
	require.Equal(t, appStatusDraft, created["status"])
	require.NotContains(t, created, "default_settlement_mode")
	require.NotContains(t, created, "app_id")
	require.NotContains(t, created, "organization_id")
	replay := w.must(t, http.StatusCreated, http.MethodPost, w.orgPath+"/apps", admin, "k1", body)
	require.Equal(t, created["id"], replay["id"])
	same := w.must(t, http.StatusOK, http.MethodPost, w.orgPath+"/apps", admin, "k2", body)
	require.Equal(t, created["id"], same["id"])
	w.must(t, http.StatusConflict, http.MethodPost, w.orgPath+"/apps", admin, "k3", map[string]any{"name": "Other", "slug": "web-app"})
	row := appRow(t, w.db, created["id"])
	require.Equal(t, []string{actionAppCreated}, trail(t, w.db, audit.ScopeApp, row.AppID))
	require.Equal(t, []string{actionAppCreated}, trail(t, w.db, audit.ScopeOrg, w.org.ID))

	appPath := w.orgPath + "/apps/" + created["id"].(string)
	rename := map[string]any{"name": "New", "slug": "ignored", "status": "live"}
	for range 2 {
		got := w.must(t, http.StatusOK, http.MethodPatch, appPath, admin, "", rename)
		require.Equal(t, "New", got["name"])
		require.Equal(t, "web-app", got["slug"])
		require.Equal(t, appStatusDraft, got["status"])
	}
	w.must(t, http.StatusBadRequest, http.MethodPatch, appPath, admin, "", map[string]any{})
	w.must(t, http.StatusBadRequest, http.MethodPatch, appPath, admin, "", map[string]any{"name": "   "})
	got := w.must(t, http.StatusOK, http.MethodGet, appPath, viewer, "", nil)
	require.Equal(t, "New", got["name"])
	require.Equal(t, "New", appRow(t, w.db, created["id"]).Name)
	require.Equal(t, []string{actionAppCreated, actionAppUpdated}, trail(t, w.db, audit.ScopeApp, row.AppID))

	first := w.must(t, http.StatusOK, http.MethodGet, w.orgPath+"/apps?limit=1", viewer, "", nil)
	require.Len(t, items(first), 1)
	require.Equal(t, created["id"], items(first)[0]["id"])
	second := w.must(t, http.StatusOK, http.MethodGet, w.orgPath+"/apps?limit=1&after="+first["next"].(string), viewer, "", nil)
	require.Len(t, items(second), 1)
	require.Equal(t, w.app.PublicID.String(), items(second)[0]["id"])

	_, err := w.db.NewUpdate().Model((*model.Organization)(nil)).Set("kyb_status = ?", kybApproved).Where("id = ?", w.org.ID).Exec(context.Background())
	require.NoError(t, err)
	verified := w.must(t, http.StatusCreated, http.MethodPost, w.orgPath+"/apps", admin, "k4", map[string]any{"name": "Verified", "slug": "verified-app"})
	require.Equal(t, appStatusLive, verified["status"])
	require.NotNil(t, appRow(t, w.db, verified["id"]).LiveAt)
}

// TestSigningKillSwitch pauses and resumes signing with repeats, checks the queue messages, and shows a staff pause cannot be lifted.
func TestSigningKillSwitch(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	operator := w.signIn(t, authn.RoleOperator, false)
	admin := w.signIn(t, authn.RoleAdmin, true)
	pause, resume := w.appPath+"/signing/pause", w.appPath+"/signing/resume"

	w.must(t, http.StatusOK, http.MethodPost, resume, admin, "", nil)
	require.Empty(t, trail(t, w.db, audit.ScopeApp, w.app.AppID))

	paused := w.must(t, http.StatusOK, http.MethodPost, pause, operator, "", map[string]any{"reason": "leaked key"})
	require.Equal(t, true, paused["signing_paused"])
	require.Equal(t, audit.ActorConsoleUser, paused["signing_paused_actor_type"])
	again := w.must(t, http.StatusOK, http.MethodPost, pause, operator, "", map[string]any{"reason": "another reason"})
	require.Equal(t, "leaked key", again["signing_paused_reason"])
	require.Equal(t, paused["signing_paused_at"], again["signing_paused_at"])
	require.NotNil(t, appRow(t, w.db, w.app.PublicID).SigningPausedAt)
	require.Equal(t, 1, outboxCount(t, w.db, w.app.AppID, credential.EventAppSigningPaused))

	for range 2 {
		resumed := w.must(t, http.StatusOK, http.MethodPost, resume, admin, "", nil)
		require.Equal(t, false, resumed["signing_paused"])
	}
	row := appRow(t, w.db, w.app.PublicID)
	require.Nil(t, row.SigningPausedAt)
	require.Nil(t, row.SigningPausedActorType)
	require.Nil(t, row.SigningPausedActorID)
	require.Nil(t, row.SigningPausedReason)
	require.Equal(t, []string{actionSigningPaused, actionSigningResumed}, trail(t, w.db, audit.ScopeApp, w.app.AppID))
	require.Equal(t, 1, outboxCount(t, w.db, w.app.AppID, credential.EventAppSigningResumed))

	w.must(t, http.StatusOK, http.MethodPost, pause, operator, "", map[string]any{"reason": "second time"})
	w.must(t, http.StatusOK, http.MethodPost, resume, admin, "", nil)
	require.Equal(t, 2, outboxCount(t, w.db, w.app.AppID, credential.EventAppSigningPaused))
	require.Equal(t, 2, outboxCount(t, w.db, w.app.AppID, credential.EventAppSigningResumed))
	require.Equal(t, 2, outboxCount(t, w.db, w.app.AppID, credential.SigningPausedEmailTopic))
	require.Equal(t, 2, outboxCount(t, w.db, w.app.AppID, credential.SigningResumedEmailTopic))
	var resumedEmail model.Outbox
	require.NoError(t, w.db.NewSelect().Model(&resumedEmail).Where("topic = ?", credential.SigningResumedEmailTopic).Order("id").Limit(1).Scan(ctx))
	var change credential.AppChangeEmail
	require.NoError(t, json.Unmarshal(resumedEmail.Payload, &change))
	require.Equal(t, audit.ActorConsoleUser, change.ActorType)
	require.NotNil(t, change.PausedAt)
	require.False(t, change.At.Before(*change.PausedAt))

	for _, actorType := range []string{audit.ActorPlatformUser, audit.ActorSystem} {
		_, err := w.db.NewUpdate().Model((*model.App)(nil)).
			Set("signing_paused_at = now()").Set("signing_paused_actor_type = ?", actorType).Set("signing_paused_reason = ?", "risk review").
			Where("app_id = ?", w.app.AppID).Exec(ctx)
		require.NoError(t, err)
		w.must(t, http.StatusForbidden, http.MethodPost, resume, admin, "", nil)
	}
	require.NotNil(t, appRow(t, w.db, w.app.PublicID).SigningPausedAt)
	require.Len(t, trail(t, w.db, audit.ScopeApp, w.app.AppID), 4)
	require.Equal(t, 2, outboxCount(t, w.db, w.app.AppID, credential.EventAppSigningResumed))
}

// TestAppAccess sets an app's trusted networks and websites, repeats and races the same change, refuses bad
// entries and callers without the role or a second factor, clears the lists, and checks audit, webhook and email rows.
func TestAppAccess(t *testing.T) {
	w := newWorld(t)
	path := w.appPath + "/access"
	owner := w.signIn(t, authn.RoleOwner, true)
	ownerNoMFA := w.signIn(t, authn.RoleOwner, false)
	operator := w.signIn(t, authn.RoleOperator, true)
	viewer := w.signIn(t, authn.RoleViewer, false)
	body := map[string]any{
		"allowed_ips":     []string{"203.0.113.7/24", " 2001:db8::/48 "},
		"allowed_origins": []string{"https://Shop.Example:443", "http://localhost:3000"},
	}
	changes := func() int {
		return len(slices.DeleteFunc(trail(t, w.db, audit.ScopeApp, w.app.AppID), func(a string) bool { return a != actionAccessChanged }))
	}

	empty := w.must(t, http.StatusOK, http.MethodGet, path, viewer, "", nil)
	require.Equal(t, []any{}, empty["allowed_ips"])
	require.Equal(t, []any{}, empty["allowed_origins"])
	w.must(t, http.StatusForbidden, http.MethodPut, path, operator, "", body)
	reply := w.must(t, http.StatusForbidden, http.MethodPut, path, ownerNoMFA, "", body)
	require.Equal(t, authn.CodeMFARequired, reply["error"].(map[string]any)["code"])
	require.Zero(t, changes())

	set := w.must(t, http.StatusOK, http.MethodPut, path, owner, "", body)
	require.Equal(t, []any{"203.0.113.0/24", "2001:db8::/48"}, set["allowed_ips"])
	require.Equal(t, []any{"https://shop.example", "http://localhost:3000"}, set["allowed_origins"])
	row := appRow(t, w.db, w.app.PublicID)
	require.Equal(t, []string{"203.0.113.0/24", "2001:db8::/48"}, row.AllowedIPs)
	w.must(t, http.StatusOK, http.MethodPut, path, owner, "", body)
	require.Equal(t, 1, changes())
	require.Equal(t, 1, outboxCount(t, w.db, w.app.AppID, credential.EventAppAccessChanged))
	require.Equal(t, 1, outboxCount(t, w.db, w.app.AppID, credential.AccessEmailTopic))

	tighter := map[string]any{"allowed_ips": []string{"203.0.113.0/28"}, "allowed_origins": []string{"https://shop.example"}}
	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.send(http.MethodPut, path, owner, "", tighter)
		}()
	}
	wg.Wait()
	require.Equal(t, 2, changes())
	require.Equal(t, 2, outboxCount(t, w.db, w.app.AppID, credential.AccessEmailTopic))
	got := w.must(t, http.StatusOK, http.MethodGet, path, viewer, "", nil)
	require.Equal(t, []any{"203.0.113.0/28"}, got["allowed_ips"])

	for _, bad := range []map[string]any{
		{"allowed_ips": []string{"0.0.0.0/0"}},
		{"allowed_ips": []string{"::/0"}},
		{"allowed_ips": []string{"not-a-network"}},
		{"allowed_origins": []string{"http://shop.example"}},
		{"allowed_origins": []string{"https://*.shop.example"}},
		{"allowed_origins": []string{"https://shop.example/path"}},
	} {
		w.must(t, http.StatusUnprocessableEntity, http.MethodPut, path, owner, "", bad)
	}
	require.Equal(t, 2, changes())

	cleared := w.must(t, http.StatusOK, http.MethodPut, path, owner, "", map[string]any{})
	require.Equal(t, []any{}, cleared["allowed_ips"])
	row = appRow(t, w.db, w.app.PublicID)
	require.Nil(t, row.AllowedIPs)
	require.Nil(t, row.AllowedOrigins)
	require.Equal(t, 3, changes())
	require.Equal(t, 3, outboxCount(t, w.db, w.app.AppID, credential.EventAppAccessChanged))
}

// TestTradingFee saves the app's trading fee with repeats and a scheduled change, refuses fees above Hyperliquid's
// caps and callers without the role or a second factor, pages the versions, and reads the fee with an API key.
func TestTradingFee(t *testing.T) {
	w := newWorld(t)
	path := w.appPath + "/trading-fee"
	owner := w.signIn(t, authn.RoleOwner, true)
	admin := w.signIn(t, authn.RoleAdmin, true)
	adminNoMFA := w.signIn(t, authn.RoleAdmin, false)
	operator := w.signIn(t, authn.RoleOperator, true)
	viewer := w.signIn(t, authn.RoleViewer, false)
	fee := map[string]any{"perp_fee_tenth_bps": 25, "spot_fee_tenth_bps": 100}
	saves := func() int {
		return len(slices.DeleteFunc(trail(t, w.db, audit.ScopeApp, w.app.AppID), func(a string) bool { return a != actionTradingFeeSaved }))
	}

	w.must(t, http.StatusNotFound, http.MethodGet, path, viewer, "", nil)
	w.must(t, http.StatusForbidden, http.MethodPost, path, operator, "f0", fee)
	reply := w.must(t, http.StatusForbidden, http.MethodPost, path, adminNoMFA, "f0", fee)
	require.Equal(t, authn.CodeMFARequired, reply["error"].(map[string]any)["code"])
	for _, bad := range []map[string]any{
		{"perp_fee_tenth_bps": 101, "spot_fee_tenth_bps": 0},
		{"perp_fee_tenth_bps": 0, "spot_fee_tenth_bps": 1001},
		{"perp_fee_tenth_bps": -1, "spot_fee_tenth_bps": 0},
		{"spot_fee_tenth_bps": 5},
	} {
		w.must(t, http.StatusBadRequest, http.MethodPost, path, owner, uuid.NewString(), bad)
	}
	require.Zero(t, saves())

	first := w.must(t, http.StatusCreated, http.MethodPost, path, owner, "f1", fee)
	require.Equal(t, float64(1), first["version"])
	require.Equal(t, first, w.must(t, http.StatusCreated, http.MethodPost, path, owner, "f1", fee))
	w.must(t, http.StatusOK, http.MethodPost, path, admin, "f2", fee)
	require.Equal(t, 1, saves())
	require.Equal(t, 1, outboxCount(t, w.db, w.app.AppID, credential.EventAppTradingFeeChanged))
	require.Equal(t, 1, outboxCount(t, w.db, w.app.AppID, credential.TradingFeeEmailTopic))

	later := time.Now().Add(time.Hour).UTC()
	w.must(t, http.StatusCreated, http.MethodPost, path, admin, "f3", map[string]any{"perp_fee_tenth_bps": 100, "spot_fee_tenth_bps": 1000, "effective_at": later})
	w.must(t, http.StatusUnprocessableEntity, http.MethodPost, path, admin, "f4", map[string]any{"perp_fee_tenth_bps": 1, "spot_fee_tenth_bps": 1, "effective_at": time.Now().Add(-time.Hour)})
	current := w.must(t, http.StatusOK, http.MethodGet, path, viewer, "", nil)
	require.Equal(t, float64(1), current["version"])
	require.Equal(t, float64(25), current["perp_fee_tenth_bps"])
	require.Equal(t, 2, saves())

	page := w.must(t, http.StatusOK, http.MethodGet, path+"/versions?limit=1", viewer, "", nil)
	require.Len(t, items(page), 1)
	require.Equal(t, float64(2), items(page)[0]["version"])
	require.Equal(t, "2", page["next"])
	page = w.must(t, http.StatusOK, http.MethodGet, path+"/versions?before_version=2", viewer, "", nil)
	require.Len(t, items(page), 1)
	require.Equal(t, float64(1), items(page)[0]["version"])
	w.must(t, http.StatusBadRequest, http.MethodGet, path+"/versions?before_version=x", viewer, "", nil)

	_, readKey := testdb.APIKey(t, w.db, w.app, apikey.KindSecret, "test", nil, apikey.ScopeAppsRead)
	_, noScope := testdb.APIKey(t, w.db, w.app, apikey.KindSecret, "live", nil, apikey.ScopeReferralRead)
	viaAPI := w.must(t, http.StatusOK, http.MethodGet, "/v1/trading-fee", readKey, "", nil)
	require.Equal(t, float64(100), viaAPI["spot_fee_tenth_bps"])
	w.must(t, http.StatusForbidden, http.MethodGet, "/v1/trading-fee", noScope, "", nil)
}

// TestTradingPolicy saves a policy, checks each validation rule, that the same terms add no version or audit event, who may save, and the API key routes.
func TestTradingPolicy(t *testing.T) {
	w := newWorld(t)
	path := w.appPath + "/trading-policy"
	admin := w.signIn(t, authn.RoleAdmin, true)
	adminNoMFA := w.signIn(t, authn.RoleAdmin, false)
	operator := w.signIn(t, authn.RoleOperator, true)
	viewer := w.signIn(t, authn.RoleViewer, false)
	market := addMarket(t, w.db, "listed")
	saves := func() int {
		return len(slices.DeleteFunc(trail(t, w.db, audit.ScopeApp, w.app.AppID), func(a string) bool { return a != actionTradingPolicyUpdated }))
	}
	versions := func() int {
		n, err := w.db.NewSelect().Model((*model.AppTradingPolicy)(nil)).Where("app_id = ?", w.app.AppID).Count(context.Background())
		require.NoError(t, err)
		return int(n)
	}

	empty := w.must(t, http.StatusOK, http.MethodGet, path, viewer, "", nil)
	require.EqualValues(t, 0, empty["version"])
	require.Nil(t, empty["max_leverage"])
	require.Equal(t, map[string]any{"crypto": nil, "stocks": nil, "commodities": nil, "forex": nil}, empty["leverage_caps"])
	require.Equal(t, []any{}, empty["blocked_regions"])
	require.Equal(t, map[string]any{"perps": nil, "spot": nil}, empty["venue_pins"])
	require.Nil(t, empty["created_at"])
	require.Nil(t, empty["changed_by_actor"])

	policy := map[string]any{
		"max_leverage":    "50",
		"leverage_caps":   map[string]any{"crypto": "50", "stocks": "10", "commodities": "20", "forex": "25.5"},
		"blocked_regions": []map[string]any{{"country": "US", "scope": "perps"}, {"country": "IR", "scope": "all"}},
		"venue_pins":      map[string]any{"perps": market.Venue, "spot": nil},
	}
	w.must(t, http.StatusForbidden, http.MethodPut, path, operator, "p0", policy)
	reply := w.must(t, http.StatusForbidden, http.MethodPut, path, adminNoMFA, "p0", policy)
	require.Equal(t, authn.CodeMFARequired, reply["error"].(map[string]any)["code"])
	w.must(t, http.StatusBadRequest, http.MethodPut, path, admin, "", policy)
	for name, bad := range map[string]map[string]any{
		"leverage below 1":        {"max_leverage": "0.5"},
		"leverage above 100":      {"max_leverage": "101"},
		"leverage two decimals":   {"leverage_caps": map[string]any{"stocks": "2.55"}},
		"lower case country":      {"blocked_regions": []map[string]any{{"country": "us", "scope": "all"}}},
		"three letter country":    {"blocked_regions": []map[string]any{{"country": "USA", "scope": "all"}}},
		"country named twice":     {"blocked_regions": []map[string]any{{"country": "US", "scope": "all"}, {"country": "US", "scope": "perps"}}},
		"unknown scope":           {"blocked_regions": []map[string]any{{"country": "US", "scope": "spot"}}},
		"pin without a market":    {"venue_pins": map[string]any{"perps": "nowhere"}},
		"pin for another product": {"venue_pins": map[string]any{"spot": market.Venue}},
		"pin that is no venue":    {"venue_pins": map[string]any{"perps": "Not A Venue"}},
	} {
		w.must(t, http.StatusUnprocessableEntity, http.MethodPut, path, admin, uuid.NewString(), bad)
		require.Zero(t, versions(), name)
	}
	require.Zero(t, saves())

	first := w.must(t, http.StatusOK, http.MethodPut, path, admin, "p1", policy)
	require.EqualValues(t, 1, first["version"])
	require.Equal(t, "50", first["max_leverage"])
	require.Equal(t, map[string]any{"crypto": "50", "stocks": "10", "commodities": "20", "forex": "25.5"}, first["leverage_caps"])
	require.Equal(t, []any{map[string]any{"country": "IR", "scope": "all"}, map[string]any{"country": "US", "scope": "perps"}}, first["blocked_regions"])
	require.Equal(t, map[string]any{"perps": market.Venue, "spot": nil}, first["venue_pins"])
	require.NotNil(t, first["changed_by"])
	require.Contains(t, first["changed_by_actor"], "console_user:")
	require.NotNil(t, first["created_at"])
	require.Equal(t, first, w.must(t, http.StatusOK, http.MethodPut, path, admin, "p1", policy))
	again := w.must(t, http.StatusOK, http.MethodPut, path, w.signIn(t, authn.RoleOwner, true), "p2", policy)
	require.Equal(t, first, again)
	require.Equal(t, 1, versions())
	require.Equal(t, 1, saves())
	require.Equal(t, first, w.must(t, http.StatusOK, http.MethodGet, path, viewer, "", nil))

	second := w.must(t, http.StatusOK, http.MethodPut, path, admin, "p3", map[string]any{"max_leverage": "20"})
	require.EqualValues(t, 2, second["version"])
	require.Equal(t, []any{}, second["blocked_regions"])
	require.Equal(t, 2, saves())

	_, err := w.db.NewUpdate().Model((*model.App)(nil)).Set("status = ?", "live").Where("app_id = ?", w.app.AppID).Exec(context.Background())
	require.NoError(t, err)
	server, serverToken := testdb.APIKey(t, w.db, w.app, apikey.KindSecret, "live", nil, apikey.ScopeAppsRead, apikey.ScopeAppsWrite)
	_, readOnly := testdb.APIKey(t, w.db, w.app, apikey.KindSecret, "live", nil, apikey.ScopeAppsRead)
	_, noScope := testdb.APIKey(t, w.db, w.app, apikey.KindSecret, "live", nil, apikey.ScopeReferralRead)
	require.EqualValues(t, 2, w.must(t, http.StatusOK, http.MethodGet, "/v1/trading-policy", readOnly, "", nil)["version"])
	w.must(t, http.StatusForbidden, http.MethodGet, "/v1/trading-policy", noScope, "", nil)
	w.must(t, http.StatusForbidden, http.MethodPut, "/v1/trading-policy", readOnly, "k0", policy)
	w.must(t, http.StatusBadRequest, http.MethodPut, "/v1/trading-policy", serverToken, "", policy)
	third := w.must(t, http.StatusOK, http.MethodPut, "/v1/trading-policy", serverToken, "k1", policy)
	require.EqualValues(t, 3, third["version"])
	require.Nil(t, third["changed_by"])
	require.Equal(t, "api_key:"+server.ID.String(), third["changed_by_actor"])
	require.Equal(t, third, w.must(t, http.StatusOK, http.MethodPut, "/v1/trading-policy", serverToken, "k2", policy))
	require.Equal(t, 3, saves())
}

// TestSettingsWithAPIKey checks a live secret server key reads and changes the app's settings with a retry key and is recorded as the actor, while agent, publishable and test keys and keys without the scope are refused.
func TestSettingsWithAPIKey(t *testing.T) {
	w := newWorld(t)
	_, err := w.db.NewUpdate().Model((*model.App)(nil)).Set("status = ?", "live").Where("app_id = ?", w.app.AppID).Exec(context.Background())
	require.NoError(t, err)
	agent := testdb.Agent(t, w.db, w.app)
	server, serverToken := testdb.APIKey(t, w.db, w.app, apikey.KindSecret, "live", nil, apikey.ScopeAppsRead, apikey.ScopeAppsWrite)
	_, testToken := testdb.APIKey(t, w.db, w.app, apikey.KindSecret, "test", nil, apikey.ScopeAppsRead, apikey.ScopeAppsWrite)
	_, agentToken := testdb.APIKey(t, w.db, w.app, apikey.KindAgent, "live", &agent.ID, apikey.ScopeAppsRead, apikey.ScopeAppsWrite)
	_, readOnly := testdb.APIKey(t, w.db, w.app, apikey.KindSecret, "live", nil, apikey.ScopeAppsRead)
	_, publishable := testdb.APIKey(t, w.db, w.app, apikey.KindPublishable, "live", nil, apikey.ScopeMarketsRead)
	fee := map[string]any{"perp_fee_tenth_bps": 10, "spot_fee_tenth_bps": 20}
	code := func(reply map[string]any) string { return reply["error"].(map[string]any)["code"].(string) }

	require.Equal(t, w.app.PublicID.String(), w.must(t, http.StatusOK, http.MethodGet, "/v1/app", testToken, "", nil)["id"])
	w.must(t, http.StatusOK, http.MethodGet, "/v1/tier-limits", agentToken, "", nil)
	w.must(t, http.StatusUnauthorized, http.MethodGet, "/v1/app", publishable, "", nil)
	require.Equal(t, authn.CodeTestKeyReadOnly, code(w.must(t, http.StatusForbidden, http.MethodPost, "/v1/trading-fee", testToken, "k1", fee)))
	require.Equal(t, authn.CodeServerKeyRequired, code(w.must(t, http.StatusForbidden, http.MethodPost, "/v1/trading-fee", agentToken, "k1", fee)))
	w.must(t, http.StatusForbidden, http.MethodPost, "/v1/trading-fee", readOnly, "k1", fee)
	w.must(t, http.StatusBadRequest, http.MethodPost, "/v1/trading-fee", serverToken, "", fee)

	first := w.must(t, http.StatusCreated, http.MethodPost, "/v1/trading-fee", serverToken, "k1", fee)
	require.Nil(t, first["changed_by"])
	require.Equal(t, "api_key:"+server.ID.String(), first["changed_by_actor"])
	require.Equal(t, first, w.must(t, http.StatusCreated, http.MethodPost, "/v1/trading-fee", serverToken, "k1", fee))
	limits := w.must(t, http.StatusCreated, http.MethodPost, "/v1/tier-limits/1", serverToken, "k2", map[string]any{"name": "Basic"})
	require.Nil(t, limits["changed_by"])
	require.Equal(t, "api_key:"+server.ID.String(), limits["changed_by_actor"])

	paused := w.must(t, http.StatusOK, http.MethodPost, "/v1/app/signing/pause", serverToken, "k3", map[string]any{"reason": "incident"})
	require.NotNil(t, paused["signing_paused_at"])
	w.must(t, http.StatusOK, http.MethodPost, "/v1/app/signing/pause", serverToken, "k4", map[string]any{"reason": "again"})
	var app model.App
	require.NoError(t, w.db.NewSelect().Model(&app).Where("app_id = ?", w.app.AppID).Scan(context.Background()))
	require.Equal(t, audit.ActorAPIKey, *app.SigningPausedActorType)
	require.Equal(t, server.ID, *app.SigningPausedActorID)
	resumed := w.must(t, http.StatusOK, http.MethodPost, w.appPath+"/signing/resume", w.signIn(t, authn.RoleAdmin, true), "", nil)
	require.Nil(t, resumed["signing_paused_at"])

	console := w.must(t, http.StatusCreated, http.MethodPost, w.appPath+"/trading-fee", w.signIn(t, authn.RoleAdmin, true), "c1", map[string]any{"perp_fee_tenth_bps": 11, "spot_fee_tenth_bps": 20})
	require.NotNil(t, console["changed_by"])
	require.Contains(t, console["changed_by_actor"], "console_user:")
}

// TestOfferingLifecycle switches a product on with no approval, lists a market within both leverage limits, and checks that only a product staff restricted cannot be switched on.
func TestOfferingLifecycle(t *testing.T) {
	w := newWorld(t)
	admin := w.signIn(t, authn.RoleAdmin, true)
	viewer := w.signIn(t, authn.RoleViewer, false)
	market, delisted := addMarket(t, w.db, "listed"), addMarket(t, w.db, marketDelisted)
	product := w.appPath + "/products/perps"
	marketPath := w.appPath + "/markets/" + market.ID.String()
	on, off := map[string]any{"enabled": true}, map[string]any{"enabled": false}

	w.must(t, http.StatusUnprocessableEntity, http.MethodPut, marketPath, admin, "", on)
	require.Empty(t, items(w.must(t, http.StatusOK, http.MethodGet, w.appPath+"/capabilities", viewer, "", nil)))

	enabled := w.must(t, http.StatusOK, http.MethodPut, product, admin, "", on)
	require.Equal(t, true, enabled["enabled"])
	repeat := w.must(t, http.StatusOK, http.MethodPut, product, admin, "", on)
	require.Equal(t, enabled["enabled_at"], repeat["enabled_at"])
	capabilities := items(w.must(t, http.StatusOK, http.MethodGet, w.appPath+"/capabilities", viewer, "", nil))
	require.Len(t, capabilities, 1)
	require.Equal(t, statusActive, capabilities[0]["platform_status"])
	require.Nil(t, capabilities[0]["decided_at"])
	decide(t, w.db, w.app.AppID, capabilityPerps, statusActive, "20")

	w.must(t, http.StatusUnprocessableEntity, http.MethodPut, w.appPath+"/markets/"+delisted.ID.String(), admin, "", on)
	for _, aboveVenueThenCeiling := range []string{"51", "25"} {
		w.must(t, http.StatusUnprocessableEntity, http.MethodPut, marketPath, admin, "", map[string]any{"enabled": true, "max_leverage": aboveVenueThenCeiling})
	}
	for _, leverage := range []string{"15.5", "15.50"} {
		listed := w.must(t, http.StatusOK, http.MethodPut, marketPath, admin, "", map[string]any{"enabled": true, "max_leverage": leverage})
		require.Equal(t, "15.5", listed["max_leverage"])
	}
	list := w.must(t, http.StatusOK, http.MethodGet, w.appPath+"/markets", viewer, "", nil)
	require.Len(t, items(list), 1)
	require.Equal(t, market.Symbol, items(list)[0]["symbol"])
	require.Equal(t, "50", items(list)[0]["venue_max_leverage"])
	list = w.must(t, http.StatusOK, http.MethodGet, "/console/v1/markets?product=perps&venue=hyperliquid&status=listed", viewer, "", nil)
	require.Len(t, items(list), 1)
	require.Equal(t, market.ID.String(), items(list)[0]["id"])
	require.Nil(t, items(list)[0]["volume_24h_usd"])
	_, err := w.db.NewUpdate().Model((*model.Market)(nil)).Set("volume_24h_usd = ?", "1250000.5").Where("id = ?", market.ID).Exec(context.Background())
	require.NoError(t, err)
	list = w.must(t, http.StatusOK, http.MethodGet, "/console/v1/markets?product=perps&venue=hyperliquid&status=listed", viewer, "", nil)
	require.Equal(t, "1250000.5", items(list)[0]["volume_24h_usd"])

	unlisted := w.must(t, http.StatusOK, http.MethodPut, marketPath, admin, "", off)
	require.Equal(t, false, unlisted["enabled"])
	require.Equal(t, "15.5", unlisted["max_leverage"])
	relisted := w.must(t, http.StatusOK, http.MethodPut, marketPath, admin, "", on)
	require.Equal(t, "15.5", relisted["max_leverage"])
	uncapped := w.must(t, http.StatusOK, http.MethodPut, marketPath, admin, "", map[string]any{"enabled": false, "max_leverage": nil})
	require.Nil(t, uncapped["max_leverage"])
	w.must(t, http.StatusOK, http.MethodPut, product, admin, "", off)
	decide(t, w.db, w.app.AppID, capabilityPerps, "restricted", nil)
	refused := w.must(t, http.StatusUnprocessableEntity, http.MethodPut, product, admin, "", on)
	require.Contains(t, refused["error"].(map[string]any)["message"], "decided in test")
	w.must(t, http.StatusOK, http.MethodPut, product, admin, "", off)

	decide(t, w.db, w.app.AppID, capabilityPerps, statusActive, nil)
	w.must(t, http.StatusOK, http.MethodPut, product, admin, "", on)
	list = w.must(t, http.StatusOK, http.MethodGet, w.appPath+"/capabilities", viewer, "", nil)
	require.Len(t, items(list), 1)
	require.Equal(t, []string{
		actionProductEnabled, actionMarketUpdated, actionMarketUpdated, actionMarketUpdated, actionMarketUpdated, actionProductDisabled, actionProductEnabled,
	}, trail(t, w.db, audit.ScopeApp, w.app.AppID))
}

// TestJupiterSpotCatalog checks the Jupiter spot markets the initial schema seeds are listed with routing's exact symbols and can be enabled for an app at leverage 1.
func TestJupiterSpotCatalog(t *testing.T) {
	w := newWorld(t)
	admin := w.signIn(t, authn.RoleAdmin, true)
	viewer := w.signIn(t, authn.RoleViewer, false)
	const catalogPath = "/console/v1/markets?venue=jupiter&product=spot&status=listed&limit=200"
	rows := items(w.must(t, http.StatusOK, http.MethodGet, catalogPath, viewer, "", nil))
	require.Len(t, rows, 32)
	bySymbol := make(map[string]map[string]any, len(rows))
	for _, row := range rows {
		require.Equal(t, "1", row["venue_max_leverage"], row["symbol"])
		bySymbol[row["symbol"].(string)] = row
	}
	for _, symbol := range []string{"SOL/USDC", "cbBTC/USDC", "WIF/USDC", "NVDAx/USDC", "Vx/USDC", "GLDx/USDC"} {
		require.Contains(t, bySymbol, symbol)
	}
	marketPath := w.appPath + "/markets/" + bySymbol["NVDAx/USDC"]["id"].(string)

	w.must(t, http.StatusOK, http.MethodPut, w.appPath+"/products/spot", admin, "", map[string]any{"enabled": true})
	w.must(t, http.StatusUnprocessableEntity, http.MethodPut, marketPath, admin, "", map[string]any{"enabled": true, "max_leverage": "2"})
	listed := w.must(t, http.StatusOK, http.MethodPut, marketPath, admin, "", map[string]any{"enabled": true, "max_leverage": "1"})
	require.Equal(t, true, listed["enabled"])

	mine := items(w.must(t, http.StatusOK, http.MethodGet, w.appPath+"/markets", viewer, "", nil))
	require.Len(t, mine, 1)
	require.Equal(t, "jupiter", mine[0]["venue"])
	require.Equal(t, "spot", mine[0]["product"])
	require.Equal(t, "NVDAx/USDC", mine[0]["symbol"])
	require.Equal(t, true, mine[0]["enabled"])
}

// TestTierLimitVersions saves versions with a replayed key, checks which version is in force, applies the leverage ceiling, and saves two at the same moment.
func TestTierLimitVersions(t *testing.T) {
	w := newWorld(t)
	admin := w.signIn(t, authn.RoleAdmin, true)
	viewer := w.signIn(t, authn.RoleViewer, false)
	tier := w.appPath + "/tier-limits/1"
	basic := map[string]any{"name": "Basic", "deposit_limit_usd_day": "500.00", "max_leverage": "10"}

	v1 := w.must(t, http.StatusCreated, http.MethodPost, tier, admin, "t1", basic)
	require.EqualValues(t, 1, v1["version"])
	require.Equal(t, true, v1["spot_enabled"])
	require.Equal(t, true, v1["perps_enabled"])
	replay := w.must(t, http.StatusCreated, http.MethodPost, tier, admin, "t1", basic)
	require.Equal(t, v1["id"], replay["id"])
	v2 := w.must(t, http.StatusCreated, http.MethodPost, tier, admin, "t2", map[string]any{"name": "Basic v2", "withdrawal_cooldown_hours": 24})
	require.EqualValues(t, 2, v2["version"])
	v3 := w.must(t, http.StatusCreated, http.MethodPost, tier, admin, "t3", map[string]any{"name": "Basic v3", "effective_at": time.Now().Add(time.Hour)})
	require.EqualValues(t, 3, v3["version"])
	w.must(t, http.StatusCreated, http.MethodPost, w.appPath+"/tier-limits/2", admin, "t4", map[string]any{"name": "Plus"})

	current := w.must(t, http.StatusOK, http.MethodGet, w.appPath+"/tier-limits", viewer, "", nil)
	require.Len(t, items(current), 2)
	require.Equal(t, v2["id"], items(current)[0]["id"])
	require.Nil(t, items(current)[0]["deposit_limit_usd_day"])
	require.EqualValues(t, 2, items(current)[1]["tier"])
	spotOnly := w.must(t, http.StatusCreated, http.MethodPost, w.appPath+"/tier-limits/4", admin, "t4b", map[string]any{"name": "Spot only", "perps_enabled": false})
	require.Equal(t, true, spotOnly["spot_enabled"])
	require.Equal(t, false, spotOnly["perps_enabled"])
	require.Equal(t, false, items(w.must(t, http.StatusOK, http.MethodGet, w.appPath+"/tier-limits/4/versions", viewer, "", nil))[0]["perps_enabled"])
	versions := w.must(t, http.StatusOK, http.MethodGet, tier+"/versions", viewer, "", nil)
	require.Len(t, items(versions), 3)
	require.Equal(t, v3["id"], items(versions)[0]["id"])
	require.Equal(t, "500", items(versions)[2]["deposit_limit_usd_day"])

	w.must(t, http.StatusOK, http.MethodPut, w.appPath+"/products/perps", admin, "", map[string]any{"enabled": true})
	decide(t, w.db, w.app.AppID, capabilityPerps, statusActive, "10")
	w.must(t, http.StatusUnprocessableEntity, http.MethodPost, tier, admin, "t5", map[string]any{"name": "Too high", "max_leverage": "10.5"})
	v4 := w.must(t, http.StatusCreated, http.MethodPost, tier, admin, "t6", map[string]any{"name": "At the ceiling", "max_leverage": "10"})
	require.EqualValues(t, 4, v4["version"])
	require.Len(t, trail(t, w.db, audit.ScopeApp, w.app.AppID), 7)

	const rounds = 5
	for round := range rounds {
		var wg sync.WaitGroup
		codes := make([]int, 2)
		for i := range codes {
			wg.Go(func() {
				key := "race-" + strconv.Itoa(round) + "-" + strconv.Itoa(i)
				codes[i] = w.send(http.MethodPost, w.appPath+"/tier-limits/3", admin, key, map[string]any{"name": "Pro"}).Code
			})
		}
		wg.Wait()
		require.Equal(t, []int{http.StatusCreated, http.StatusCreated}, codes)
	}
	versions = w.must(t, http.StatusOK, http.MethodGet, w.appPath+"/tier-limits/3/versions", viewer, "", nil)
	seen := map[any]bool{}
	for _, v := range items(versions) {
		seen[v["version"]] = true
	}
	require.Len(t, seen, 2*rounds)
	require.True(t, seen[float64(1)] && seen[float64(2*rounds)])
}

// TestWhoMayCall checks that a missing sign-in, a weak role, a missing second factor and a missing Idempotency-Key are refused and change nothing.
func TestWhoMayCall(t *testing.T) {
	w := newWorld(t)
	market := addMarket(t, w.db, "listed")
	viewer := w.signIn(t, authn.RoleViewer, true)
	operator := w.signIn(t, authn.RoleOperator, true)
	admin := w.signIn(t, authn.RoleAdmin, false)
	adminMFA := w.signIn(t, authn.RoleAdmin, true)
	newApp := map[string]any{"name": "Web App", "slug": "web-app"}
	limits := map[string]any{"name": "Basic"}
	tests := []struct {
		name   string
		method string
		path   string
		token  string
		key    string
		body   any
		status int
		code   string
	}{
		{name: "no sign-in reads an app", method: http.MethodGet, path: w.appPath, status: http.StatusUnauthorized},
		{name: "no sign-in pauses", method: http.MethodPost, path: w.appPath + "/signing/pause", body: map[string]any{"reason": "x"}, status: http.StatusUnauthorized},
		{name: "no sign-in reads the catalog", method: http.MethodGet, path: "/console/v1/markets", status: http.StatusUnauthorized},
		{name: "viewer creates an app", method: http.MethodPost, path: w.orgPath + "/apps", token: viewer, key: "a1", body: newApp, status: http.StatusForbidden},
		{name: "viewer pauses", method: http.MethodPost, path: w.appPath + "/signing/pause", token: viewer, body: map[string]any{"reason": "x"}, status: http.StatusForbidden},
		{name: "operator renames", method: http.MethodPatch, path: w.appPath, token: operator, body: map[string]any{"name": "New"}, status: http.StatusForbidden},
		{name: "operator resumes", method: http.MethodPost, path: w.appPath + "/signing/resume", token: operator, status: http.StatusForbidden},
		{name: "operator sets a product", method: http.MethodPut, path: w.appPath + "/products/perps", token: operator, body: map[string]any{"enabled": true}, status: http.StatusForbidden},
		{name: "operator lists a market", method: http.MethodPut, path: w.appPath + "/markets/" + market.ID.String(), token: operator, body: map[string]any{"enabled": true}, status: http.StatusForbidden},
		{name: "operator saves limits", method: http.MethodPost, path: w.appPath + "/tier-limits/1", token: operator, key: "a2", body: limits, status: http.StatusForbidden},
		{name: "admin resumes without a second factor", method: http.MethodPost, path: w.appPath + "/signing/resume", token: admin, status: http.StatusForbidden, code: authn.CodeMFARequired},
		{name: "admin renames without a second factor", method: http.MethodPatch, path: w.appPath, token: admin, body: map[string]any{"name": "New"}, status: http.StatusForbidden, code: authn.CodeMFARequired},
		{name: "admin sets a product without a second factor", method: http.MethodPut, path: w.appPath + "/products/perps", token: admin, body: map[string]any{"enabled": true}, status: http.StatusForbidden, code: authn.CodeMFARequired},
		{name: "admin lists a market without a second factor", method: http.MethodPut, path: w.appPath + "/markets/" + market.ID.String(), token: admin, body: map[string]any{"enabled": true}, status: http.StatusForbidden, code: authn.CodeMFARequired},
		{name: "admin saves limits without a second factor", method: http.MethodPost, path: w.appPath + "/tier-limits/1", token: admin, key: "a3", body: limits, status: http.StatusForbidden, code: authn.CodeMFARequired},
		{name: "admin creates an app without a key", method: http.MethodPost, path: w.orgPath + "/apps", token: admin, body: newApp, status: http.StatusBadRequest},
		{name: "admin saves limits without a key", method: http.MethodPost, path: w.appPath + "/tier-limits/1", token: adminMFA, body: limits, status: http.StatusBadRequest},
		{name: "viewer reads an app", method: http.MethodGet, path: w.appPath, token: viewer, status: http.StatusOK},
		{name: "viewer reads the catalog", method: http.MethodGet, path: "/console/v1/markets", token: viewer, status: http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reply := w.must(t, tt.status, tt.method, tt.path, tt.token, tt.key, tt.body)
			if tt.code != "" {
				require.Equal(t, tt.code, reply["error"].(map[string]any)["code"])
			}
		})
	}
	require.Empty(t, trail(t, w.db, audit.ScopeApp, w.app.AppID))
	require.Empty(t, trail(t, w.db, audit.ScopeOrg, w.org.ID))
	list := w.must(t, http.StatusOK, http.MethodGet, w.orgPath+"/apps", viewer, "", nil)
	require.Len(t, items(list), 1)
}

// TestTenantIsolation checks that an owner of another organization gets 404 on every route of this app, changes nothing, and that lists show only the app's own rows.
func TestTenantIsolation(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	other := addWorld(t, w)
	outsider := other.signIn(t, authn.RoleOwner, true)
	viewer := w.signIn(t, authn.RoleViewer, false)
	market := addMarket(t, w.db, "listed")
	thisMonth := time.Now().UTC().Format(periodLayout)
	staff := testdb.PlatformUser(t, w.db, authn.StaffSupport)
	approver := testdb.PlatformUser(t, w.db, authn.StaffAdmin)
	for _, appID := range []int{w.app.AppID, other.app.AppID} {
		_, err := w.db.ExecContext(ctx, "insert into usage_meter (app_id, period_start, metric, quantity) values (?, ?, 'api_calls', ?)", appID, thisMonth+"-01", appID)
		require.NoError(t, err)
		grant := model.PlatformAccessGrant{ID: store.NewID(), PlatformUserID: staff.ID, AppID: appID, Scope: authn.GrantRead, Reason: "ticket follow-up", TicketRef: "SUP-" + strconv.Itoa(appID), ApprovedBy: approver.ID, ExpiresAt: time.Now().Add(time.Hour)}
		_, err = w.db.NewInsert().Model(&grant).Exec(ctx)
		require.NoError(t, err)
	}
	_, err := w.db.ExecContext(ctx, "insert into usage_meter (app_id, period_start, metric, quantity) values (?, '2020-01-01', 'api_calls', 7)", w.app.AppID)
	require.NoError(t, err)
	before := appRow(t, w.db, w.app.PublicID)

	for _, prefix := range []string{w.appPath, other.orgPath + "/apps/" + w.app.PublicID.String()} {
		for _, r := range appRoutes(market) {
			w.must(t, http.StatusNotFound, r.method, prefix+r.suffix, outsider, "iso", r.body)
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		w.must(t, http.StatusNotFound, method, w.orgPath+"/apps", outsider, "iso", map[string]any{"name": "Theirs", "slug": "theirs"})
	}
	require.Equal(t, before, appRow(t, w.db, w.app.PublicID))
	require.Empty(t, trail(t, w.db, audit.ScopeApp, w.app.AppID))
	require.Empty(t, trail(t, w.db, audit.ScopeOrg, w.org.ID))

	taken := w.must(t, http.StatusCreated, http.MethodPost, other.orgPath+"/apps", outsider, "same-slug", map[string]any{"name": "Theirs", "slug": w.app.Slug})
	require.NotEqual(t, w.app.PublicID.String(), taken["id"])
	list := w.must(t, http.StatusOK, http.MethodGet, w.orgPath+"/apps", viewer, "", nil)
	require.Len(t, items(list), 1)
	require.Equal(t, w.app.PublicID.String(), items(list)[0]["id"])
	list = w.must(t, http.StatusOK, http.MethodGet, w.appPath+"/usage", viewer, "", nil)
	require.Len(t, items(list), 1)
	require.Equal(t, strconv.Itoa(w.app.AppID), items(list)[0]["quantity"])
	list = w.must(t, http.StatusOK, http.MethodGet, w.appPath+"/usage?period=2020-01", viewer, "", nil)
	require.Len(t, items(list), 1)
	require.Equal(t, "7", items(list)[0]["quantity"])
	list = w.must(t, http.StatusOK, http.MethodGet, w.appPath+"/access-grants", viewer, "", nil)
	require.Len(t, items(list), 1)
	require.Equal(t, "SUP-"+strconv.Itoa(w.app.AppID), items(list)[0]["ticket_ref"])
	require.Equal(t, staff.Email, items(list)[0]["staff"].(map[string]any)["email"])
}

// TestClosedTenants checks that a suspended or closed organization cannot create apps, a suspended app can still be paused, and a closed app refuses every write but can be read.
func TestClosedTenants(t *testing.T) {
	w := newWorld(t)
	admin := w.signIn(t, authn.RoleAdmin, true)
	market := addMarket(t, w.db, "listed")
	newApp := map[string]any{"name": "Blocked", "slug": "blocked-app"}

	setStatus(t, w.db, "organization", "id", w.org.ID, statusSuspended)
	w.must(t, http.StatusConflict, http.MethodPost, w.orgPath+"/apps", admin, "c1", newApp)
	setStatus(t, w.db, "app", "app_id", w.app.AppID, statusSuspended)
	paused := w.must(t, http.StatusOK, http.MethodPost, w.appPath+"/signing/pause", admin, "", map[string]any{"reason": "incident"})
	require.Equal(t, true, paused["signing_paused"])

	setStatus(t, w.db, "app", "app_id", w.app.AppID, statusClosed)
	before := appRow(t, w.db, w.app.PublicID)
	for _, r := range appRoutes(market) {
		want := http.StatusConflict
		if r.method == http.MethodGet {
			want = http.StatusOK
		}
		w.must(t, want, r.method, w.appPath+r.suffix, admin, "closed", r.body)
	}
	require.Equal(t, before, appRow(t, w.db, w.app.PublicID))
	require.Equal(t, []string{actionSigningPaused}, trail(t, w.db, audit.ScopeApp, w.app.AppID))

	setStatus(t, w.db, "organization", "id", w.org.ID, statusClosed)
	w.must(t, http.StatusConflict, http.MethodPost, w.orgPath+"/apps", admin, "c2", newApp)
	list := w.must(t, http.StatusOK, http.MethodGet, w.orgPath+"/apps", admin, "", nil)
	require.Len(t, items(list), 1)
}

// TestCloseApp deletes an app only for an owner who confirms its name once the wallet holds nothing for it, and repeats safely.
func TestCloseApp(t *testing.T) {
	var mu sync.Mutex
	balance := "1500000"
	wallet := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(map[string]any{"balances": []map[string]string{{"unit": "usdc", "treasury": balance, "fee_revenue": "0", "held_for_payouts": "0"}}})
	}))
	t.Cleanup(wallet.Close)
	w := newWorld(t)
	w.engine = newEngine(t, w.db, RegisterClose(upstream.New("wallet", wallet.URL, wallet.Client())))
	owner := w.signIn(t, authn.RoleOwner, true)
	admin := w.signIn(t, authn.RoleAdmin, true)
	stale := w.signIn(t, authn.RoleOwner, false)
	path := w.appPath + "/close"
	confirm := map[string]any{"confirm": w.app.Name}

	w.must(t, http.StatusForbidden, http.MethodPost, path, admin, "c1", confirm)
	w.must(t, http.StatusForbidden, http.MethodPost, path, stale, "c2", confirm)
	w.must(t, http.StatusBadRequest, http.MethodPost, path, owner, "", confirm)
	w.must(t, http.StatusUnprocessableEntity, http.MethodPost, path, owner, "c3", map[string]any{"confirm": "Wrong name"})
	w.must(t, http.StatusConflict, http.MethodPost, path, owner, "c4", confirm)
	require.Equal(t, appStatusDraft, appRow(t, w.db, w.app.PublicID).Status)

	mu.Lock()
	balance = "0"
	mu.Unlock()
	closed := w.must(t, http.StatusOK, http.MethodPost, path, owner, "c5", confirm)
	require.Equal(t, statusClosed, closed["status"])
	require.Equal(t, statusClosed, appRow(t, w.db, w.app.PublicID).Status)
	again := w.must(t, http.StatusOK, http.MethodPost, path, owner, "c6", confirm)
	require.Equal(t, statusClosed, again["status"])
	require.Equal(t, []string{"app.closed"}, trail(t, w.db, audit.ScopeApp, w.app.AppID))
	require.Equal(t, 1, outboxCount(t, w.db, w.app.AppID, "app.status_changed"))
	w.must(t, http.StatusConflict, http.MethodPatch, w.appPath, owner, "", map[string]any{"name": "Back"})
}
