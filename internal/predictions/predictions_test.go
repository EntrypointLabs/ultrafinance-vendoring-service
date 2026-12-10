// Tests the prediction routes on the real router and a real Postgres: venue switches with their rules, the
// internal venue read for other services, and the routing pass-through against a fake routing service,
// including unknown venues, unchanged replies, the next page cursor, mapped errors and a missing ROUTING_URL.

package predictions

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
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

// testService is the name of the backend service whose tokens the tests sign.
const testService = "ultrafinance-wallet-service"

// server is the real router with the prediction routes on a fresh database, one organization and one app.
type server struct {
	db     *postgres.DB
	ctx    context.Context
	engine *gin.Engine
	org    model.Organization
	app    model.App
	path   string
	signer *auth.Signer
}

// newServer builds the router with routing reached through the given client.
func newServer(t *testing.T, routing *upstream.Client) server {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db := testdb.New(t)
	a, b := uuid.New(), uuid.New()
	signer, err := auth.NewSigner(testService, base64.StdEncoding.EncodeToString(append(a[:], b[:]...)), "k1")
	require.NoError(t, err)
	jwks := httptest.NewServer(signer.JWKSHandler())
	t.Cleanup(jwks.Close)
	fetcher, err := auth.NewJWKSFetcher(auth.Issuer{Name: testService, JWKSURL: jwks.URL + auth.JWKSPath, Kind: auth.Service})
	require.NoError(t, err)
	t.Cleanup(func() { _ = fetcher.Close() })
	require.NoError(t, fetcher.FetchOnStartup(context.Background()))
	guards := authn.NewGuards(db.DB, auth.NewVerifier(fetcher), authn.Config{
		Audience: "test", StaffIssuer: "test-staff", MFAWindow: time.Minute, RateLimitRPS: 10000, RateLimitBurst: 10000,
		IdempotencyTTL: time.Hour, KeyStore: middleware.NewMemoryIdempotencyStore(100),
	})
	cfg := config.Config{Server: config.Server{RequestTimeout: 30 * time.Second, MaxBodyBytes: 1 << 20}}
	deps := httpapi.Deps{DB: db, Log: zap.NewNop(), Cfg: cfg, Errors: httpapi.NewErrorMapper()}
	engine := gin.New()
	httpapi.Register(engine, deps, guards, "{}", Register(routing))
	org := testdb.Organization(t, db)
	app := testdb.App(t, db, org)
	path := "/console/v1/organizations/" + org.PublicID.String() + "/apps/" + app.PublicID.String()
	return server{db: db, ctx: context.Background(), engine: engine, org: org, app: app, path: path, signer: signer}
}

// session gives a new member the role and returns their session token, second factor checked when mfa is true.
func (s server) session(t *testing.T, role string, mfa bool) string {
	t.Helper()
	user := testdb.ConsoleUser(t, s.db)
	testdb.Member(t, s.db, s.org, user, role)
	token := authn.SessionTokenPrefix + secret.Token(32)
	row := model.ConsoleSession{ID: store.NewID(), ConsoleUserID: user.ID, TokenHash: secret.Hash(token), ExpiresAt: time.Now().Add(time.Hour)}
	if mfa {
		now := time.Now()
		row.MFASatisfiedAt = &now
	}
	_, err := s.db.NewInsert().Model(&row).Exec(s.ctx)
	require.NoError(t, err)
	return token
}

// call sends one request and returns the recorder.
func (s server) call(t *testing.T, token, method, path, body, key string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if key != "" {
		req.Header.Set(middleware.IdempotencyKeyHeader, key)
	}
	rec := httptest.NewRecorder()
	s.engine.ServeHTTP(rec, req)
	return rec
}

// trailCount counts an action on the app's audit trail.
func (s server) trailCount(t *testing.T, action string) int {
	t.Helper()
	n, err := s.db.NewSelect().Model((*model.AuditEvent)(nil)).Where("scope_type = 'app'").Where("scope_id = ?", s.app.AppID).Where("action = ?", action).Count(s.ctx)
	require.NoError(t, err)
	return int(n)
}

// errorCode reads the error code of a failed reply.
func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
	return body.Error.Code
}

// TestVenueSwitches checks the defaults, that a coming soon venue cannot be switched on, who may switch, the retry key, that the same value changes nothing, and that every change is audited once.
func TestVenueSwitches(t *testing.T) {
	s := newServer(t, upstream.New("routing", "", nil))
	viewer := s.session(t, authn.RoleViewer, true)
	adminNoMFA := s.session(t, authn.RoleAdmin, false)
	admin := s.session(t, authn.RoleAdmin, true)

	rec := s.call(t, viewer, http.MethodGet, s.path+"/prediction-venues", "", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var list httpapi.List[VenueView]
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	require.Equal(t, []VenueView{{Venue: "world", ComingSoon: true}, {Venue: "jupiter_pm"}}, list.Items)
	rec = s.call(t, admin, http.MethodPut, s.path+"/prediction-venues/world", `{"enabled":true}`, uuid.NewString())
	require.Equal(t, http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
	require.Equal(t, CodeVenueComingSoon, errorCode(t, rec))
	require.Zero(t, s.trailCount(t, actionVenueEnabled))

	url := s.path + "/prediction-venues/jupiter_pm"
	on := `{"enabled":true}`
	require.Equal(t, http.StatusForbidden, s.call(t, viewer, http.MethodPut, url, on, uuid.NewString()).Code)
	rec = s.call(t, adminNoMFA, http.MethodPut, url, on, uuid.NewString())
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Equal(t, authn.CodeMFARequired, errorCode(t, rec))
	require.Equal(t, http.StatusBadRequest, s.call(t, admin, http.MethodPut, url, on, "").Code, "a retry key is required")
	require.Equal(t, http.StatusNotFound, s.call(t, admin, http.MethodPut, s.path+"/prediction-venues/hyperliquid", on, uuid.NewString()).Code)
	require.Equal(t, http.StatusBadRequest, s.call(t, admin, http.MethodPut, url, `{}`, uuid.NewString()).Code)

	key := uuid.NewString()
	first := s.call(t, admin, http.MethodPut, url, on, key)
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())
	var saved VenueView
	require.NoError(t, json.Unmarshal(first.Body.Bytes(), &saved))
	require.Equal(t, "jupiter_pm", saved.Venue)
	require.True(t, saved.Enabled)
	require.NotNil(t, saved.UpdatedAt)
	again := s.call(t, admin, http.MethodPut, url, on, key)
	require.JSONEq(t, first.Body.String(), again.Body.String(), "a replay answers the first reply")
	require.Equal(t, http.StatusOK, s.call(t, admin, http.MethodPut, url, on, uuid.NewString()).Code)
	require.Equal(t, 1, s.trailCount(t, actionVenueEnabled), "the same value again changes nothing")

	rec = s.call(t, admin, http.MethodPut, url, `{"enabled":false}`, uuid.NewString())
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, 1, s.trailCount(t, actionVenueDisabled))

	rec = s.call(t, viewer, http.MethodGet, s.path+"/prediction-venues", "", "")
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	require.False(t, list.Items[1].Enabled)
	require.NotNil(t, list.Items[1].UpdatedAt)
	require.False(t, list.Items[0].Enabled)
	require.Nil(t, list.Items[0].UpdatedAt)
}

// TestInternalVenues checks a service token with the read scope sees every venue, off until switched on and always off while coming soon, by app number or public id.
func TestInternalVenues(t *testing.T) {
	s := newServer(t, upstream.New("routing", "", nil))
	admin := s.session(t, authn.RoleAdmin, true)
	token := func(scopes ...string) string {
		tok, err := s.signer.ServiceTokenWithScopes("test", scopes...)
		require.NoError(t, err)
		return tok
	}
	reader := token(httpapi.ScopeInternalRead)
	byNumber := "/internal/v1/apps/" + strconv.Itoa(s.app.AppID) + "/prediction-venues"
	byPublicID := "/internal/v1/apps/" + s.app.PublicID.String() + "/prediction-venues"

	require.Equal(t, http.StatusUnauthorized, s.call(t, "", http.MethodGet, byNumber, "", "").Code)
	require.Equal(t, http.StatusUnauthorized, s.call(t, admin, http.MethodGet, byNumber, "", "").Code, "a console session is not a service token")
	require.Equal(t, http.StatusForbidden, s.call(t, token(), http.MethodGet, byNumber, "", "").Code)
	require.Equal(t, http.StatusNotFound, s.call(t, reader, http.MethodGet, "/internal/v1/apps/999999/prediction-venues", "", "").Code)
	require.Equal(t, http.StatusNotFound, s.call(t, reader, http.MethodGet, "/internal/v1/apps/nope/prediction-venues", "", "").Code)

	rec := s.call(t, reader, http.MethodGet, byNumber, "", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.JSONEq(t, `{"items":[{"venue":"world","enabled":false},{"venue":"jupiter_pm","enabled":false}]}`, rec.Body.String())

	require.Equal(t, http.StatusOK, s.call(t, admin, http.MethodPut, s.path+"/prediction-venues/jupiter_pm", `{"enabled":true}`, uuid.NewString()).Code)
	saved := model.AppPredictionVenue{AppID: s.app.AppID, Venue: "world", Enabled: true}
	_, err := s.db.NewInsert().Model(&saved).Exec(context.Background())
	require.NoError(t, err)
	rec = s.call(t, reader, http.MethodGet, byPublicID, "", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.JSONEq(t, `{"items":[{"venue":"world","enabled":false},{"venue":"jupiter_pm","enabled":true}]}`, rec.Body.String(), "a coming soon venue stays off even when it was switched on before")
}

// TestRoutingPassThrough checks the markets and ticker replies come back unchanged, with the cursor, for known venues only, that a coming soon venue is refused, and that routing's failures are mapped.
func TestRoutingPassThrough(t *testing.T) {
	markets := `[{"venue":"jupiter_pm","symbol":"m1:YES","base":"m1","quote":"USDC","kind":"prediction","status":"active","title":"Will it rain?","closesAt":"2026-12-31T00:00:00Z","volume24hUsd":"10","openInterestUsd":null,"extra":{"outcome":"YES"}}]`
	ticker := `{"venue":"jupiter_pm","symbol":"m2:NO","mark":"0.42","time":"2026-12-07T00:00:00Z"}`
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.EscapedPath() {
		case "/v1/jupiter_pm/markets":
			require.Equal(t, "2", r.URL.Query().Get("limit"))
			require.Equal(t, "abc", r.URL.Query().Get("cursor"))
			w.Header().Set("X-Next-Cursor", "def")
			_, _ = w.Write([]byte(markets))
		case "/v1/jupiter_pm/markets/m2:NO/ticker", "/v1/jupiter_pm/markets/m2%3ANO/ticker", "/v1/hyperliquid/markets/BTC/ticker":
			_, _ = w.Write([]byte(ticker))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"market not found"}}`))
		}
	}))
	t.Cleanup(srv.Close)
	s := newServer(t, upstream.New("routing", srv.URL, srv.Client()))
	viewer := s.session(t, authn.RoleViewer, false)

	require.Equal(t, http.StatusUnauthorized, s.call(t, "", http.MethodGet, "/console/v1/routing/v1/jupiter_pm/markets", "", "").Code)
	require.Equal(t, http.StatusNotFound, s.call(t, viewer, http.MethodGet, "/console/v1/routing/v1/hyperliquid/markets", "", "").Code)
	require.Equal(t, http.StatusBadRequest, s.call(t, viewer, http.MethodGet, "/console/v1/routing/v1/jupiter_pm/markets?limit=0", "", "").Code)

	rec := s.call(t, viewer, http.MethodGet, "/console/v1/routing/v1/jupiter_pm/markets?limit=2&cursor=abc", "", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, markets, rec.Body.String())
	require.Equal(t, "def", rec.Header().Get("X-Next-Cursor"))

	rec = s.call(t, viewer, http.MethodGet, "/console/v1/routing/v1/jupiter_pm/markets/m2:NO/ticker", "", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, ticker, rec.Body.String())

	rec = s.call(t, viewer, http.MethodGet, "/console/v1/routing/v1/hyperliquid/markets/BTC/ticker", "", "")
	require.Equal(t, http.StatusOK, rec.Code, "a perps venue's ticker is passed on too")
	require.Equal(t, http.StatusNotFound, s.call(t, viewer, http.MethodGet, "/console/v1/routing/v1/hyperliquid/markets", "", "").Code)
	require.Equal(t, http.StatusNotFound, s.call(t, viewer, http.MethodGet, "/console/v1/routing/v1/nowhere/markets/BTC/ticker", "", "").Code)

	for _, path := range []string{"/console/v1/routing/v1/world/markets", "/console/v1/routing/v1/world/markets/m1:YES/ticker"} {
		rec = s.call(t, viewer, http.MethodGet, path, "", "")
		require.Equal(t, http.StatusUnprocessableEntity, rec.Code, path)
		require.Equal(t, CodeVenueComingSoon, errorCode(t, rec))
	}

	rec = s.call(t, viewer, http.MethodGet, "/console/v1/routing/v1/jupiter_pm/markets/nope/ticker", "", "")
	require.Equal(t, http.StatusNotFound, rec.Code)
	require.Equal(t, "not_found", errorCode(t, rec))

	fail = true
	rec = s.call(t, viewer, http.MethodGet, "/console/v1/routing/v1/jupiter_pm/markets", "", "")
	require.Equal(t, http.StatusBadGateway, rec.Code, "routing refusing our token is never a console 401")
	require.Equal(t, upstream.CodeUpstreamError, errorCode(t, rec))
}

// TestRoutingNotConfigured checks the pass-through answers 503 routing_not_configured without ROUTING_URL.
func TestRoutingNotConfigured(t *testing.T) {
	s := newServer(t, upstream.New("routing", "", nil))
	viewer := s.session(t, authn.RoleViewer, false)
	rec := s.call(t, viewer, http.MethodGet, "/console/v1/routing/v1/jupiter_pm/markets", "", "")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Equal(t, "routing_not_configured", errorCode(t, rec))
}
