// Tests the Overview and trading Analytics routes on the real router and a real Postgres against a fake wallet: the
// windows asked of the wallet, every day of a chart filled in, API health and failed webhooks read from the database,
// a bad range refused and no WALLET_URL answered with 503.

package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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

// fakeWallet records the windows asked of it and answers trading activity with one traded day, today.
type fakeWallet struct {
	mu      sync.Mutex
	windows [][2]string
}

// ServeHTTP answers the treasury and trading activity routes like the wallet would.
func (f *fakeWallet) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if strings.HasSuffix(r.URL.Path, "/treasury") {
		_, _ = w.Write([]byte(`{"balances":[{"unit":"USDC","treasury":"10","fee_revenue":"2","held_for_payouts":"0"}]}`))
		return
	}
	from, to := r.URL.Query().Get("from"), r.URL.Query().Get("to")
	f.mu.Lock()
	f.windows = append(f.windows, [2]string{from, to})
	f.mu.Unlock()
	today := time.Now().UTC().Format(time.DateOnly)
	product := `{"product":"perps","trades":5,"traders":3,"volume":null,"fees":"10","venue_fees":"2"}`
	_, _ = w.Write([]byte(`{"from":"` + from + `","to":"` + to + `","traders":3,"products":[` + product + `],` +
		`"venues":[{"venue":"hyperliquid","product":"perps","trades":5,"traders":3,"volume":null,"fees":"10","venue_fees":"2"}],` +
		`"days":[{"date":"` + today + `","traders":3,"products":[` + product + `]}]}`))
}

// setup builds the router with the dashboard routes on a fresh database, one organization, one app and a viewer's session.
func setup(t *testing.T, wallet *upstream.Client) (*gin.Engine, *postgres.DB, model.App, string, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db := testdb.New(t)
	fetcher, err := auth.NewJWKSFetcher(auth.Issuer{Name: "test-staff", JWKSURL: "https://issuer.invalid/jwks.json", Kind: auth.User})
	require.NoError(t, err)
	guards := authn.NewGuards(db.DB, auth.NewVerifier(fetcher), authn.Config{
		Audience: "test", StaffIssuer: "test-staff", MFAWindow: time.Minute, RateLimitRPS: 10000, RateLimitBurst: 10000,
		IdempotencyTTL: time.Hour, KeyStore: middleware.NewMemoryIdempotencyStore(100),
	})
	cfg := config.Config{Server: config.Server{RequestTimeout: 30 * time.Second, MaxBodyBytes: 1 << 20}}
	engine := gin.New()
	httpapi.Register(engine, httpapi.Deps{DB: db, Log: zap.NewNop(), Cfg: cfg, Errors: httpapi.NewErrorMapper()}, guards, "{}", Register(wallet))
	org := testdb.Organization(t, db)
	app := testdb.App(t, db, org)
	user := testdb.ConsoleUser(t, db)
	testdb.Member(t, db, org, user, authn.RoleViewer)
	token := authn.SessionTokenPrefix + secret.Token(32)
	row := model.ConsoleSession{ID: store.NewID(), ConsoleUserID: user.ID, TokenHash: secret.Hash(token), ExpiresAt: time.Now().Add(time.Hour)}
	_, err = db.NewInsert().Model(&row).Exec(context.Background())
	require.NoError(t, err)
	return engine, db, app, token, "/console/v1/organizations/" + org.PublicID.String() + "/apps/" + app.PublicID.String()
}

// get sends a GET with the session token and returns the recorder.
func get(engine *gin.Engine, token, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	return rec
}

// TestOverview checks the overview asks the wallet for the last 24 hours, the 24 before and 30 days, fills every day, and reads API health and failed webhooks.
func TestOverview(t *testing.T) {
	fake := &fakeWallet{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	engine, db, app, token, path := setup(t, upstream.New("wallet", srv.URL, srv.Client()))
	ctx := context.Background()
	for i, status := range []int{200, 200, 500} {
		row := model.APIRequestLog{AppID: app.AppID, ID: store.NewID(), RequestID: uuid.NewString(), APIKeyID: uuid.New(), KeyID: "k", Method: "GET", Path: "/v1/x", Route: "/v1/x", Status: status, LatencyUS: int64(1000 * (i + 1)), CreatedAt: time.Now()}
		_, err := db.NewInsert().Model(&row).Exec(ctx)
		require.NoError(t, err)
	}
	creator := testdb.ConsoleUser(t, db)
	endpoint := uuid.New()
	_, err := db.NewRaw(`insert into webhook_endpoint (app_id, id, url, events, secret_enc, kms_key_ref, created_by) values (?, ?, 'https://hooks.example.com', '{customer.created}', '\x00', 'k', ?)`, app.AppID, endpoint, creator.ID).Exec(ctx)
	require.NoError(t, err)
	for attempt, code := range []any{500, nil, 200} {
		_, err := db.NewRaw(`insert into webhook_delivery (app_id, webhook_endpoint_id, event_id, event_type, attempt, response_code) values (?, ?, ?, 'customer.created', ?, ?)`, app.AppID, endpoint, uuid.New(), attempt+1, code).Exec(ctx)
		require.NoError(t, err)
	}

	rec := get(engine, token, path+"/overview")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out OverviewView
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.Len(t, fake.windows, 3)
	for _, w := range fake.windows {
		from, err := time.Parse(time.RFC3339, w[0])
		require.NoError(t, err)
		to, err := time.Parse(time.RFC3339, w[1])
		require.NoError(t, err)
		require.True(t, to.After(from))
	}
	require.Equal(t, 3, out.Last24h.Traders)
	require.Nil(t, out.Last24h.Products[0].Volume)
	require.Len(t, out.Days, overviewDays)
	require.Equal(t, time.Now().UTC().Format(time.DateOnly), out.Days[overviewDays-1].Date)
	require.Equal(t, 3, out.Days[overviewDays-1].Traders)
	require.Empty(t, out.Days[0].Products)
	require.Equal(t, "hyperliquid", out.Venues[0].Venue)
	require.Equal(t, "10", out.Treasury.Balances[0].Treasury)
	require.EqualValues(t, 3, out.Health.API.Requests)
	require.EqualValues(t, 1, out.Health.API.ServerErrors)
	require.InDelta(t, 2.0, out.Health.API.P50LatencyMS, 0.001)
	require.EqualValues(t, 2, out.Health.FailedWebhooks)
}

// TestTradingAnalytics checks the range and the same length before it are asked of the wallet, every day is filled and a bad range is refused.
func TestTradingAnalytics(t *testing.T) {
	fake := &fakeWallet{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	engine, _, _, token, path := setup(t, upstream.New("wallet", srv.URL, srv.Client()))

	rec := get(engine, token, path+"/trading-analytics?range=7d")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out TradingAnalyticsView
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.Equal(t, "7d", out.Range)
	require.Len(t, out.Days, 7)
	require.Len(t, fake.windows, 2)
	require.Equal(t, fake.windows[0][0], fake.windows[1][1], "the previous window ends where the range starts")
	from, err := time.Parse(time.RFC3339, fake.windows[1][0])
	require.NoError(t, err)
	start, err := time.Parse(time.RFC3339, fake.windows[0][0])
	require.NoError(t, err)
	require.Equal(t, 7*24*time.Hour, start.Sub(from))
	require.Equal(t, 3, out.Current.Traders)

	require.Equal(t, http.StatusBadRequest, get(engine, token, path+"/trading-analytics?range=2d").Code)
	var month TradingAnalyticsView
	require.NoError(t, json.Unmarshal(get(engine, token, path+"/trading-analytics").Body.Bytes(), &month))
	require.Equal(t, defaultRange, month.Range)
	require.Len(t, month.Days, 30)
}

// TestWalletNotConfigured checks both routes answer 503 wallet_not_configured without WALLET_URL.
func TestWalletNotConfigured(t *testing.T) {
	engine, _, _, token, path := setup(t, upstream.New("wallet", "", nil))
	for _, route := range []string{"/overview", "/trading-analytics"} {
		rec := get(engine, token, path+route)
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		require.Contains(t, rec.Body.String(), "wallet_not_configured")
	}
}
