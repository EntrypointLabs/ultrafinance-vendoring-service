// End-to-end tests for the customer routes. Each test builds the real router with the real sign-in checks on
// a fresh Postgres and walks one full flow over HTTP: the API key lifecycle with a reference key rotation, racing
// creates, wrong callers and other tenants, console and staff controls, test keys that may only read, customer
// wallets on API key reads and MCP tools served by a fake wallet service, and publishable keys kept off customers.
// Database rows, audit events and queued messages are read back directly to prove what was written.

package customer

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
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
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/config"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/mcp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/testdb"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/walletapi"
)

// These are the token audience and issuer names the test server trusts.
const (
	testAudience    = "vendoring-test"
	testStaffIssuer = "staff-test"
	testService     = "wallet-test"
)

// env is a real server on a fresh database, with signers for staff and service tokens and a fake wallet service.
type env struct {
	db      *postgres.DB
	guards  *authn.Guards
	engine  *gin.Engine
	secrets config.Secrets
	staff   *auth.Signer
	service *auth.Signer
	wallet  *fakeWallet
}

// fakeWallet stands in for the wallet service's customer wallet and figures lookups, answering from fixed lists or failing.
type fakeWallet struct {
	mu      sync.Mutex
	wallets []walletapi.CustomerWalletView
	figures []walletapi.CustomerFiguresView
	status  int
	srv     *httptest.Server
}

// newFakeWallet starts a fake wallet service that answers the customer wallet lookup.
func newFakeWallet(t *testing.T) *fakeWallet {
	t.Helper()
	f := &fakeWallet{status: http.StatusOK}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

// serve answers a lookup with the known wallets or figures of the customers named in the query, or with the set failure status.
func (f *fakeWallet) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	named := r.URL.Query()["customer_id"]
	if strings.HasSuffix(r.URL.Path, "/customer-figures") && f.status == http.StatusOK {
		items := []walletapi.CustomerFiguresView{}
		for _, figures := range f.figures {
			if slices.Contains(named, figures.CustomerID.String()) {
				items = append(items, figures)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
		return
	}
	if !strings.HasSuffix(r.URL.Path, "/customer-wallets") || f.status != http.StatusOK {
		w.WriteHeader(cmp.Or(f.status, http.StatusNotFound))
		_, _ = w.Write([]byte(`{"error":{"code":"broken","message":"wallet down"}}`))
		return
	}
	items := []walletapi.CustomerWalletView{}
	for _, wallet := range f.wallets {
		if slices.Contains(named, wallet.CustomerID.String()) {
			items = append(items, wallet)
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
}

// add gives a customer a wallet on a chain family.
func (f *fakeWallet) add(customerID, family, address string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.wallets = append(f.wallets, walletapi.CustomerWalletView{CustomerID: uuid.MustParse(customerID), ChainFamily: family, Address: address})
}

// addFigures gives a customer their balances and 30-day volume.
func (f *fakeWallet) addFigures(customerID, allocated, venue string, volume *string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.figures = append(f.figures, walletapi.CustomerFiguresView{CustomerID: uuid.MustParse(customerID), Allocated: allocated, Venue: venue, Volume30d: volume})
}

// fail makes every later lookup answer the given status.
func (f *fakeWallet) fail(status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = status
}

// tenant is one organization with one app, its owner, a secret API key holding every scope and the app's URL on each surface.
type tenant struct {
	org                           model.Organization
	app                           model.App
	user                          model.ConsoleUser
	key, console, admin, internal string
}

// callers is one kind of wrong caller, the status they must get and the "METHOD path" routes they try.
type callers struct {
	name, token string
	want        int
	routes      []string
}

// TestMain turns off gin's debug output before the tests run.
func TestMain(m *testing.M) {
	gin.SetMode(gin.TestMode)
	os.Exit(m.Run())
}

// randomKey returns 32 random bytes in base64.
func randomKey() string {
	a, b := uuid.New(), uuid.New()
	return base64.StdEncoding.EncodeToString(append(a[:], b[:]...))
}

// newSigner returns a token signer with a fresh key and the address of a local server publishing its public key.
func newSigner(t *testing.T, name string, opts ...auth.SignerOption) (*auth.Signer, string) {
	t.Helper()
	signer, err := auth.NewSigner(name, randomKey(), name+"-1", opts...)
	require.NoError(t, err)
	srv := httptest.NewServer(signer.JWKSHandler())
	t.Cleanup(srv.Close)
	return signer, srv.URL + auth.JWKSPath
}

// newEnv builds the whole service on a fresh database, as main does, with only this package's routes.
func newEnv(t *testing.T) *env {
	t.Helper()
	db := testdb.New(t)
	staff, staffURL := newSigner(t, "staff-idp", auth.WithUserTokens(testStaffIssuer, time.Hour, testAudience))
	service, serviceURL := newSigner(t, testService)
	fetcher, err := auth.NewJWKSFetcher(
		auth.Issuer{Name: testStaffIssuer, JWKSURL: staffURL, Kind: auth.User},
		auth.Issuer{Name: testService, JWKSURL: serviceURL, Kind: auth.Service},
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = fetcher.Close() })
	require.NoError(t, fetcher.FetchOnStartup(context.Background()))
	e := &env{db: db, staff: staff, service: service, wallet: newFakeWallet(t)}
	e.secrets = config.Secrets{CustomerRefKeys: map[int16]string{1: randomKey()}, CustomerRefVersion: 1}
	e.guards = authn.NewGuards(db.DB, auth.NewVerifier(fetcher), authn.Config{
		Audience: testAudience, StaffIssuer: testStaffIssuer, MFAWindow: 15 * time.Minute, LastUsedEvery: time.Minute,
		RateLimitRPS: 10000, RateLimitBurst: 10000, IdempotencyTTL: time.Hour,
		KeyStore: middleware.NewMemoryIdempotencyStore(1000), AppStore: idempotency.New(db.DB, time.Minute, nil, authn.IdempotencyCaller),
	})
	e.engine = e.serve(t, e.secrets)
	return e
}

// serve returns a router on the env's database and sign-in checks that uses the given reference keys.
func (e *env) serve(t *testing.T, secrets config.Secrets) *gin.Engine {
	t.Helper()
	cfg := config.Config{Secrets: secrets}
	cfg.Server.RequestTimeout = 30 * time.Second
	cfg.Server.MaxBodyBytes = 1 << 20
	engine, err := httpapi.NewEngine(zap.NewNop(), httpapi.EngineConfig{})
	require.NoError(t, err)
	deps := httpapi.Deps{DB: e.db, Log: zap.NewNop(), Cfg: cfg, Errors: httpapi.NewErrorMapper()}
	wallets := upstream.New("wallet", e.wallet.srv.URL, e.wallet.srv.Client())
	httpapi.Register(engine, deps, e.guards, "{}", Register(wallets), mcp.Register(Tools(wallets)))
	return engine
}

// newTenant creates an organization with a live app, an owner and a live secret key holding every scope.
func (e *env) newTenant(t *testing.T) tenant {
	t.Helper()
	org := testdb.Organization(t, e.db)
	user := testdb.ConsoleUser(t, e.db)
	testdb.Member(t, e.db, org, user, authn.RoleOwner)
	tn := tenant{org: org, app: testdb.LiveApp(t, e.db, org), user: user}
	tn.console = "/console/v1/organizations/" + org.PublicID.String() + "/apps/" + tn.app.PublicID.String()
	tn.admin, tn.internal = "/admin/v1/apps/"+tn.app.PublicID.String()+"/data", "/internal/v1/apps/"+tn.app.PublicID.String()
	tn.key = e.apiKey(t, tn, apikey.Scopes...)
	return tn
}

// apiKey stores a live secret key with the given scopes for the tenant's app and returns its bearer token.
func (e *env) apiKey(t *testing.T, tn tenant, scopes ...string) string {
	t.Helper()
	keySecret := secret.Token(32)
	key := model.APIKey{
		AppID: tn.app.AppID, ID: store.NewID(), Kind: apikey.KindSecret, KeyID: "uf_sk_live_" + secret.Token(20),
		SecretHash: secret.Hash(keySecret), Label: "test key", Scopes: scopes, CreatedBy: tn.user.ID,
	}
	_, err := e.db.NewInsert().Model(&key).Exec(context.Background())
	require.NoError(t, err)
	return key.KeyID + "." + keySecret
}

// session signs a console user in with a checked second factor and returns the session's bearer token.
func (e *env) session(t *testing.T, user model.ConsoleUser) string {
	t.Helper()
	token := authn.SessionTokenPrefix + secret.Token(32)
	now := store.Now()
	row := model.ConsoleSession{ID: store.NewID(), ConsoleUserID: user.ID, TokenHash: secret.Hash(token), ExpiresAt: now.Add(time.Hour), MFASatisfiedAt: &now}
	_, err := e.db.NewInsert().Model(&row).Exec(context.Background())
	require.NoError(t, err)
	return token
}

// member adds a new console user to the tenant's organization with the given role and returns their session token.
func (e *env) member(t *testing.T, tn tenant, role string) string {
	t.Helper()
	user := testdb.ConsoleUser(t, e.db)
	testdb.Member(t, e.db, tn.org, user, role)
	return e.session(t, user)
}

// staffToken creates a staff member with the given role and, unless scope is empty, a live grant on the tenant's app.
func (e *env) staffToken(t *testing.T, role string, tn tenant, scope string) (model.PlatformUser, string) {
	t.Helper()
	user := testdb.PlatformUser(t, e.db, role)
	token, err := e.staff.UserToken(user.ID.String(), nil)
	require.NoError(t, err)
	if scope == "" {
		return user, token
	}
	row := model.PlatformAccessGrant{
		ID: store.NewID(), PlatformUserID: user.ID, AppID: tn.app.AppID, Scope: scope, Reason: "test", TicketRef: "TICKET-1",
		ApprovedBy: testdb.PlatformUser(t, e.db, authn.StaffAdmin).ID, ExpiresAt: store.Now().Add(time.Hour),
	}
	_, err = e.db.NewInsert().Model(&row).Exec(context.Background())
	require.NoError(t, err)
	return user, token
}

// serviceToken returns a wallet service token holding the given scopes.
func (e *env) serviceToken(t *testing.T, scopes ...string) string {
	t.Helper()
	token, err := e.service.ServiceTokenWithScopes(testAudience, scopes...)
	require.NoError(t, err)
	return token
}

// do sends one request to the server and returns the status, the decoded JSON object and the response headers.
func (e *env) do(t *testing.T, method, path, token, retryKey string, body any) (int, map[string]any, http.Header) {
	t.Helper()
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		require.NoError(t, err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if retryKey != "" {
		req.Header.Set(middleware.IdempotencyKeyHeader, retryKey)
	}
	rec := httptest.NewRecorder()
	e.engine.ServeHTTP(rec, req)
	out := map[string]any{}
	if rec.Body.Len() > 0 {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	}
	return rec.Code, out, rec.Header()
}

// want sends one request with a fresh Idempotency-Key, checks the status and returns the decoded reply.
func (e *env) want(t *testing.T, status int, method, path, token string, body any) map[string]any {
	t.Helper()
	got, out, _ := e.do(t, method, path, token, uuid.NewString(), body)
	require.Equal(t, status, got, "%s %s: %v", method, path, out)
	return out
}

// refuse sends every route of every group as its own subtest, with a body every write route accepts, and checks the status.
func (e *env) refuse(t *testing.T, groups []callers) {
	t.Helper()
	body := map[string]any{"ref": "user-9", "tier": 5, "reason_code": "x", "risk_state": "blocked", "reason": "x"}
	for _, g := range groups {
		for _, route := range g.routes {
			t.Run(g.name+" "+route, func(t *testing.T) {
				method, path, _ := strings.Cut(route, " ")
				e.want(t, g.want, method, path, g.token, body)
			})
		}
	}
}

// customer registers a customer for the tenant with its API key and returns the customer's id.
func (e *env) customer(t *testing.T, tn tenant, ref string) string {
	t.Helper()
	return fmt.Sprint(e.want(t, http.StatusCreated, http.MethodPost, "/v1/customers", tn.key, map[string]any{"ref": ref})["id"])
}

// count returns how many rows of a table match the given condition.
func (e *env) count(t *testing.T, table any, where string, args ...any) int {
	t.Helper()
	n, err := e.db.NewSelect().Model(table).Where(where, args...).Count(context.Background())
	require.NoError(t, err)
	return int(n)
}

// auditActions returns the actions recorded in an app's audit trail, oldest first.
func (e *env) auditActions(t *testing.T, tn tenant) []string {
	t.Helper()
	var events []model.AuditEvent
	err := e.db.NewSelect().Model(&events).Where("scope_type = ?", audit.ScopeApp).Where("scope_id = ?", tn.app.AppID).Order("seq").Scan(context.Background())
	require.NoError(t, err)
	return convert(events, func(ev model.AuditEvent) string { return ev.Action })
}

// topics returns the topics queued for an app, oldest first.
func (e *env) topics(t *testing.T, tn tenant) []string {
	t.Helper()
	var rows []model.Outbox
	require.NoError(t, e.db.NewSelect().Model(&rows).Where("app_id = ?", tn.app.AppID).Order("id").Scan(context.Background()))
	return convert(rows, func(o model.Outbox) string { return o.Topic })
}

// recorded returns everything kept in an app's audit details and queued messages as one text to search.
func (e *env) recorded(t *testing.T, tn tenant) string {
	t.Helper()
	var details []model.AuditEventDetail
	var queued []model.Outbox
	require.NoError(t, e.db.NewSelect().Model(&details).Where("scope_id = ?", tn.app.AppID).Scan(context.Background()))
	require.NoError(t, e.db.NewSelect().Model(&queued).Where("app_id = ?", tn.app.AppID).Scan(context.Background()))
	require.NotEmpty(t, details)
	raw, err := json.Marshal([]any{details, queued})
	require.NoError(t, err)
	return string(raw)
}

// items returns the objects under a list field of a reply.
func items(t *testing.T, body map[string]any, field string) []map[string]any {
	t.Helper()
	raw, err := json.Marshal(body[field])
	require.NoError(t, err)
	var out []map[string]any
	require.NoError(t, json.Unmarshal(raw, &out), "reply has no list %q: %v", field, body)
	return out
}

// addReferral records that the referrer referred the referee, with sign-up fingerprints, under fresh referral settings.
func addReferral(t *testing.T, db *postgres.DB, appID int, referrerID, refereeID uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	user := testdb.ConsoleUser(t, db)
	settings := model.ReferralSettings{AppID: appID, Version: 1, ChangedBy: &user.ID, Enabled: true, PayoutMode: "auto", BonusRecipient: "referrer"}
	_, err := db.NewInsert().Model(&settings).Exec(ctx)
	require.NoError(t, err)
	code := model.ReferralCode{AppID: appID, ID: store.NewID(), Code: "ERASE123", CustomerID: referrerID, Kind: "auto", Status: "active"}
	_, err = db.NewInsert().Model(&code).Exec(ctx)
	require.NoError(t, err)
	hash := secret.Hash("203.0.113.1")
	link := model.Referral{
		AppID: appID, ID: store.NewID(), ReferrerCustomerID: referrerID, RefereeCustomerID: refereeID, CodeID: code.ID,
		SettingsVersion: 1, Status: "active", SignupIPHash: hash, DeviceIDHash: hash,
	}
	_, err = db.NewInsert().Model(&link).Exec(ctx)
	require.NoError(t, err)
}

// TestCustomerLifecycleByAPIKey walks a customer from create to erase with a business's key, with retries, repeats and a reference key rotation.
func TestCustomerLifecycleByAPIKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tn := e.newTenant(t)
	const ref = "very-identifying-reference-7781"
	body := map[string]any{"ref": ref, "tier": 2}
	status, first, headers := e.do(t, http.MethodPost, "/v1/customers", tn.key, "retry-1", body)
	require.Equal(t, http.StatusCreated, status, first)
	require.Empty(t, headers.Get(middleware.IdempotencyReplayedHeader))
	require.Equal(t, "active", first["status"])
	require.EqualValues(t, 2, first["tier"])
	require.NotContains(t, first, "ref")
	status, replay, headers := e.do(t, http.MethodPost, "/v1/customers", tn.key, "retry-1", body)
	require.Equal(t, http.StatusCreated, status)
	require.Equal(t, "true", headers.Get(middleware.IdempotencyReplayedHeader))
	require.Equal(t, first, replay)
	status, _, _ = e.do(t, http.MethodPost, "/v1/customers", tn.key, "retry-1", map[string]any{"ref": "someone-else"})
	require.Equal(t, http.StatusUnprocessableEntity, status)
	status, _, _ = e.do(t, http.MethodPost, "/v1/customers", tn.key, "", body)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, first["id"], e.want(t, http.StatusOK, http.MethodPost, "/v1/customers", tn.key, body)["id"])
	require.Equal(t, 1, e.count(t, (*model.Customer)(nil), "app_id = ?", tn.app.AppID))

	id := fmt.Sprint(first["id"])
	base := "/v1/customers/" + id
	e.want(t, http.StatusBadRequest, http.MethodPatch, base, tn.key, map[string]any{})
	require.EqualValues(t, 7, e.want(t, http.StatusOK, http.MethodPatch, base, tn.key, map[string]any{"tier": 7})["tier"])
	for _, reason := range []string{"chargeback", "another_reason"} {
		frozen := e.want(t, http.StatusOK, http.MethodPost, base+"/freeze", tn.key, map[string]any{"reason_code": reason})
		require.Equal(t, "frozen", frozen["status"])
		require.Equal(t, "chargeback", frozen["frozen_reason_code"])
	}
	require.Equal(t, "active", e.want(t, http.StatusOK, http.MethodPost, base+"/unfreeze", tn.key, nil)["status"])
	for range 2 {
		require.Equal(t, "closed", e.want(t, http.StatusOK, http.MethodPost, base+"/close", tn.key, nil)["status"])
	}
	e.want(t, http.StatusConflict, http.MethodPost, base+"/freeze", tn.key, map[string]any{"reason_code": "late"})
	e.want(t, http.StatusConflict, http.MethodPost, base+"/unfreeze", tn.key, nil)
	e.want(t, http.StatusConflict, http.MethodPatch, base, tn.key, map[string]any{"tier": 1})

	reopened := e.customer(t, tn, ref)
	require.NotEqual(t, id, reopened)
	page := e.want(t, http.StatusOK, http.MethodGet, "/v1/customers?limit=1", tn.key, nil)
	require.Equal(t, reopened, items(t, page, "items")[0]["id"])
	rest := e.want(t, http.StatusOK, http.MethodGet, "/v1/customers?limit=1&after="+fmt.Sprint(page["next"]), tn.key, nil)
	require.Equal(t, id, items(t, rest, "items")[0]["id"])
	require.NotContains(t, rest, "next")
	for customerID, name := range map[string]string{id: "alpha_trader", reopened: "beta_trader"} {
		trader := model.CopyTrader{AppID: tn.app.AppID, ID: store.NewID(), CustomerID: uuid.MustParse(customerID), PublicName: &name}
		_, err := e.db.NewInsert().Model(&trader).Exec(context.Background())
		require.NoError(t, err)
	}
	addReferral(t, e.db, tn.app.AppID, uuid.MustParse(reopened), uuid.MustParse(id))
	erased := e.want(t, http.StatusOK, http.MethodPost, base+"/erase", tn.key, nil)
	require.NotNil(t, erased["erased_at"])
	require.Equal(t, 1, e.count(t, (*model.Referral)(nil), "referee_customer_id = ? and signup_ip_hash is null and device_id_hash is null", id))
	require.Equal(t, erased, e.want(t, http.StatusOK, http.MethodPost, base+"/erase", tn.key, nil))
	require.Equal(t, 1, e.count(t, (*model.Customer)(nil), "id = ? and ref_hmac is null", id))
	require.Equal(t, 1, e.count(t, (*model.CopyTrader)(nil), "customer_id = ? and public_name is null", id))
	require.Equal(t, 1, e.count(t, (*model.CopyTrader)(nil), "customer_id = ? and public_name = 'beta_trader'", reopened))
	found := items(t, e.want(t, http.StatusOK, http.MethodGet, "/v1/customers?ref="+ref, tn.key, nil), "items")
	require.Len(t, found, 1)
	require.Equal(t, reopened, found[0]["id"])

	rotated := *e
	keys := map[int16]string{1: e.secrets.CustomerRefKeys[1], 2: randomKey()}
	rotated.engine = e.serve(t, config.Secrets{CustomerRefKeys: keys, CustomerRefVersion: 2})
	require.Equal(t, reopened, rotated.want(t, http.StatusOK, http.MethodPost, "/v1/customers", tn.key, body)["id"])
	require.Equal(t, 1, e.count(t, (*model.Customer)(nil), "id = ? and hmac_key_version = 2", rotated.customer(t, tn, "user-2")))
	want := []string{actionCreated, actionUpdated, actionFrozen, actionUnfrozen, actionClosed, actionCreated, actionErased, actionCreated}
	require.Equal(t, want, e.auditActions(t, tn))
	require.Equal(t, len(want), e.count(t, (*model.AuditEvent)(nil), "scope_id = ? and actor_type = ?", tn.app.AppID, audit.ActorAPIKey))
	require.Equal(t, []string{actionCreated, actionUpdated, actionFrozen, actionUnfrozen, actionClosed, actionCreated, actionCreated}, e.topics(t, tn))
	require.NotContains(t, e.recorded(t, tn), ref)
}

// TestCustomerCountry sets, changes and clears a customer's country on create, update and the country route, checks a blocked country is refused everywhere and that erasing clears it.
func TestCustomerCountry(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tn := e.newTenant(t)
	code := func(status int, method, path, token string, body any) any {
		return e.want(t, status, method, path, token, body)["error"].(map[string]any)["code"]
	}
	policy := model.AppTradingPolicy{AppID: tn.app.AppID, Version: 1, BlockedCountries: []string{"IR"}, BlockedPerpsCountries: []string{"US"}, ChangedByActor: "system", CreatedAt: store.Now()}
	_, err := e.db.NewInsert().Model(&policy).Exec(context.Background())
	require.NoError(t, err)

	plain := e.want(t, http.StatusCreated, http.MethodPost, "/v1/customers", tn.key, map[string]any{"ref": "no-country"})
	require.Contains(t, plain, "country")
	require.Nil(t, plain["country"])
	made := e.want(t, http.StatusCreated, http.MethodPost, "/v1/customers", tn.key, map[string]any{"ref": "with-country", "country": "us"})
	require.Equal(t, "US", made["country"], "a country blocked from perps alone may still be a customer")
	id := fmt.Sprint(made["id"])
	base := "/v1/customers/" + id
	require.Equal(t, "US", e.want(t, http.StatusOK, http.MethodGet, base, tn.key, nil)["country"])
	require.Equal(t, "US", e.want(t, http.StatusOK, http.MethodPost, "/v1/customers", tn.key, map[string]any{"ref": "with-country", "country": "GB"})["country"], "an existing customer is returned unchanged")
	for _, bad := range []string{"USA", "U", "1A", ""} {
		e.want(t, http.StatusBadRequest, http.MethodPost, "/v1/customers", tn.key, map[string]any{"ref": "bad", "country": bad})
		e.want(t, http.StatusBadRequest, http.MethodPatch, base, tn.key, map[string]any{"country": bad})
	}
	require.Equal(t, CodeRegionBlocked, code(http.StatusForbidden, http.MethodPost, "/v1/customers", tn.key, map[string]any{"ref": "blocked", "country": "ir"}))
	require.Equal(t, CodeRegionBlocked, code(http.StatusForbidden, http.MethodPatch, base, tn.key, map[string]any{"country": "IR"}))
	require.Equal(t, CodeRegionBlocked, code(http.StatusForbidden, http.MethodPut, base+"/country", tn.key, map[string]any{"country": "IR"}))
	require.Equal(t, 2, e.count(t, (*model.Customer)(nil), "app_id = ?", tn.app.AppID))

	for range 2 {
		patched := e.want(t, http.StatusOK, http.MethodPatch, base, tn.key, map[string]any{"country": "gb", "tier": 3})
		require.Equal(t, []any{"GB", 3.0}, []any{patched["country"], patched["tier"]})
	}
	require.Equal(t, "GB", e.want(t, http.StatusOK, http.MethodPatch, base, tn.key, map[string]any{"tier": 4})["country"], "a country left out stays")
	require.Nil(t, e.want(t, http.StatusOK, http.MethodPatch, base, tn.key, map[string]any{"country": nil})["country"])

	operator, viewer := e.member(t, tn, authn.RoleOperator), e.member(t, tn, authn.RoleViewer)
	console := tn.console + "/customers/" + id + "/country"
	e.want(t, http.StatusForbidden, http.MethodPut, console, viewer, map[string]any{"country": "NG"})
	status, _, _ := e.do(t, http.MethodPut, console, operator, "", map[string]any{"country": "NG"})
	require.Equal(t, http.StatusBadRequest, status, "the console route needs an Idempotency-Key")
	require.Equal(t, CodeRegionBlocked, code(http.StatusForbidden, http.MethodPut, console, operator, map[string]any{"country": "IR"}))
	for range 2 {
		require.Equal(t, "NG", e.want(t, http.StatusOK, http.MethodPut, console, operator, map[string]any{"country": "ng"})["country"])
	}
	require.Equal(t, "NG", e.want(t, http.StatusOK, http.MethodGet, tn.console+"/customers/"+id, viewer, nil)["country"])
	require.Equal(t, "ZA", e.want(t, http.StatusOK, http.MethodPut, base+"/country", tn.key, map[string]any{"country": "ZA"})["country"])
	updates := slices.DeleteFunc(e.auditActions(t, tn), func(action string) bool { return action != actionUpdated })
	require.Len(t, updates, 5, "a repeated change writes no second audit event")

	require.Nil(t, e.want(t, http.StatusOK, http.MethodPost, base+"/erase", tn.key, nil)["country"])
	require.Equal(t, 1, e.count(t, (*model.Customer)(nil), "id = ? and country is null", id))
}

// TestRacingCreatesMakeOneCustomer checks that creates of one reference at the same moment leave one customer, one audit event and one message.
func TestRacingCreatesMakeOneCustomer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tn := e.newTenant(t)
	const racers = 8
	statuses, ids := make([]int, racers), make([]any, racers)
	var wg sync.WaitGroup
	for i := range racers {
		wg.Go(func() {
			var body map[string]any
			statuses[i], body, _ = e.do(t, http.MethodPost, "/v1/customers", tn.key, uuid.NewString(), map[string]any{"ref": "racing-ref"})
			ids[i] = body["id"]
		})
	}
	wg.Wait()
	slices.Sort(statuses)
	require.Equal(t, http.StatusOK, statuses[0])
	require.Equal(t, []int{http.StatusOK, http.StatusCreated}, statuses[racers-2:])
	require.Len(t, slices.Compact(ids), 1)
	require.Equal(t, 1, e.count(t, (*model.Customer)(nil), "app_id = ?", tn.app.AppID))
	require.Equal(t, []string{actionCreated}, e.auditActions(t, tn))
	require.Equal(t, []string{actionCreated}, e.topics(t, tn))
}

// TestWrongCallersAreRefusedAndChangeNothing checks that a missing credential, scope, role or grant gets 401 or 403 and another tenant gets 404.
func TestWrongCallersAreRefusedAndChangeNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, b := e.newTenant(t), e.newTenant(t)
	one := "/customers/" + e.customer(t, a, "user-1")
	service := e.serviceToken(t, httpapi.ScopeInternalRead)
	controls := func(base string) []string {
		return []string{"POST " + base + "/freeze", "POST " + base + "/unfreeze", "PUT " + base + "/risk-state"}
	}
	country := "PUT " + a.console + one + "/country"
	reads := []string{"GET /v1" + one, "GET " + a.console + one, "GET " + a.admin + one, "GET " + a.internal + one}
	writes := []string{"PATCH /v1" + one, "PUT /v1" + one + "/country", "POST /v1" + one + "/freeze", "POST /v1" + one + "/unfreeze", "POST /v1" + one + "/close", "POST /v1" + one + "/erase"}
	crossed := strings.Replace(a.console, a.org.PublicID.String(), b.org.PublicID.String(), 1) + one
	owner, viewer, outsider := e.session(t, a.user), e.member(t, a, authn.RoleViewer), e.session(t, b.user)
	_, noGrant := e.staffToken(t, authn.StaffRisk, a, "")
	_, readGrant := e.staffToken(t, authn.StaffRisk, a, authn.GrantRead)
	_, support := e.staffToken(t, authn.StaffSupport, a, authn.GrantWrite)
	_, elsewhere := e.staffToken(t, authn.StaffRisk, b, authn.GrantWrite)
	unauthorized, forbidden, notFound := http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound
	e.refuse(t, []callers{
		{"no credential", "", unauthorized, reads},
		{"wrong key secret", strings.SplitN(a.key, ".", 2)[0] + ".wrong", unauthorized, reads[:1]},
		{"api key off the api", a.key, unauthorized, reads[1:]},
		{"console session off the console", owner, unauthorized, []string{reads[0], reads[2], reads[3]}},
		{"key without the scope", e.apiKey(t, a, apikey.ScopeCustomersRead), forbidden, slices.Concat(writes, []string{"POST /v1/customers"})},
		{"console viewer", viewer, forbidden, append(controls(a.console+one), country)},
		{"staff without a grant", noGrant, forbidden, reads[2:3]},
		{"staff with a read grant", readGrant, forbidden, controls(a.admin + one)},
		{"staff with the wrong role", support, forbidden, controls(a.admin + one)},
		{"staff granted on another app", elsewhere, forbidden, controls(a.admin + one)},
		{"service without the read scope", e.serviceToken(t), forbidden, reads[3:]},
		{"another app's key", b.key, notFound, slices.Concat(reads[:1], writes)},
		{"another organization's owner", outsider, notFound, slices.Concat(reads[1:2], controls(crossed), controls(b.console+one))},
		{"staff through their own app", elsewhere, notFound, controls(b.admin + one)},
		{"service naming another app", service, notFound, []string{"GET " + b.internal + one, "GET /internal/v1/apps/" + uuid.NewString() + one}},
	})

	for path, token := range map[string]string{"/v1/customers": b.key, "/v1/customers?ref=user-1": b.key, b.console + "/customers": outsider} {
		require.Empty(t, items(t, e.want(t, http.StatusOK, http.MethodGet, path, token, nil), "items"))
	}
	detail := e.want(t, http.StatusOK, http.MethodGet, a.internal+one, service, nil)
	require.Equal(t, []any{"active", "clear", 0.0, nil}, []any{detail["status"], detail["risk_state"], detail["tier"], detail["erased_at"]})
	require.NotContains(t, detail, "wallets")
	require.Equal(t, 1, e.count(t, (*model.Customer)(nil), "app_id = ?", a.app.AppID))
	require.Equal(t, []string{actionCreated}, e.auditActions(t, a))
	require.Empty(t, e.auditActions(t, b))
}

// TestConsoleAndStaffFreezeAndSetRisk walks what console operators and granted staff may see and do to a customer, repeats included.
func TestConsoleAndStaffFreezeAndSetRisk(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tn := e.newTenant(t)
	one := "/customers/" + e.customer(t, tn, "user-1")
	_, readGrant := e.staffToken(t, authn.StaffSupport, tn, authn.GrantRead)
	risk, riskToken := e.staffToken(t, authn.StaffRisk, tn, authn.GrantWrite)
	sides := []struct {
		base                          string
		reader, writer, state, reason string
	}{
		{tn.console, e.member(t, tn, authn.RoleViewer), e.member(t, tn, authn.RoleOperator), "blocked", "sanctions hit"},
		{tn.admin, readGrant, riskToken, "review", "pattern match"},
	}
	for _, s := range sides {
		list := e.want(t, http.StatusOK, http.MethodGet, s.base+"/customers?status=active", s.reader, nil)
		require.Len(t, items(t, list, "items"), 1)
		require.Equal(t, "active", e.want(t, http.StatusOK, http.MethodGet, s.base+one, s.reader, nil)["status"])
		for range 2 {
			frozen := e.want(t, http.StatusOK, http.MethodPost, s.base+one+"/freeze", s.writer, map[string]any{"reason_code": "manual_review"})
			require.Equal(t, "frozen", frozen["status"])
		}
		for range 2 {
			require.Equal(t, "active", e.want(t, http.StatusOK, http.MethodPost, s.base+one+"/unfreeze", s.writer, nil)["status"])
		}
		for range 2 {
			risky := e.want(t, http.StatusOK, http.MethodPut, s.base+one+"/risk-state", s.writer, map[string]any{"risk_state": s.state, "reason": s.reason})
			require.Equal(t, s.state, risky["risk_state"])
		}
	}
	round := []string{actionFrozen, actionUnfrozen, actionRiskStateSet}
	require.Equal(t, slices.Concat([]string{actionCreated}, round, round), e.auditActions(t, tn))
	require.Equal(t, []string{actionCreated, actionFrozen, actionUnfrozen, actionFrozen, actionUnfrozen}, e.topics(t, tn))
	require.Equal(t, 3, e.count(t, (*model.AuditEvent)(nil), "scope_id = ? and actor_type = ?", tn.app.AppID, audit.ActorConsoleUser))
	require.Equal(t, 3, e.count(t, (*model.AuditEvent)(nil), "scope_id = ? and actor_type = ? and actor_id = ?", tn.app.AppID, audit.ActorPlatformUser, risk.ID.String()))
	require.Equal(t, 1, e.count(t, (*model.AuditEvent)(nil), "scope_id = ? and action = ? and reason = ?", tn.app.AppID, actionRiskStateSet, "sanctions hit"))
}

// TestConsoleChangesTier checks only an admin with a reason and an Idempotency-Key may change a customer's tier or country from the console, once each, and that it is audited with the reason.
func TestConsoleChangesTier(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tn := e.newTenant(t)
	one := tn.console + "/customers/" + e.customer(t, tn, "user-1")
	admin, operator := e.member(t, tn, authn.RoleAdmin), e.member(t, tn, authn.RoleOperator)
	change := map[string]any{"tier": 2, "reason": "passed enhanced checks"}
	e.want(t, http.StatusForbidden, http.MethodPatch, one, operator, change)
	e.want(t, http.StatusBadRequest, http.MethodPatch, one, admin, map[string]any{"tier": 2, "reason": "  "})
	e.want(t, http.StatusBadRequest, http.MethodPatch, one, admin, map[string]any{"tier": 12, "reason": "too high"})
	status, _, _ := e.do(t, http.MethodPatch, one, admin, "", change)
	require.Equal(t, http.StatusBadRequest, status, "the console route needs an Idempotency-Key")
	for range 2 {
		require.EqualValues(t, 2, e.want(t, http.StatusOK, http.MethodPatch, one, admin, change)["tier"])
	}
	require.Equal(t, []string{actionCreated, actionUpdated}, e.auditActions(t, tn))
	require.Equal(t, 1, e.count(t, (*model.AuditEvent)(nil), "scope_id = ? and action = ? and reason = ?", tn.app.AppID, actionUpdated, "passed enhanced checks"))
	require.Equal(t, 1, e.count(t, (*model.Customer)(nil), "app_id = ? and tier = 2", tn.app.AppID))

	moved := map[string]any{"country": "ng", "reason": "moved home"}
	e.want(t, http.StatusBadRequest, http.MethodPatch, one, admin, map[string]any{"country": "NG"})
	e.want(t, http.StatusBadRequest, http.MethodPatch, one, admin, map[string]any{"reason": "nothing to change"})
	for range 2 {
		patched := e.want(t, http.StatusOK, http.MethodPatch, one, admin, moved)
		require.Equal(t, "NG", patched["country"])
		require.EqualValues(t, 2, patched["tier"], "a tier left out stays")
	}
	require.Equal(t, []string{actionCreated, actionUpdated, actionUpdated}, e.auditActions(t, tn))
	require.Equal(t, 1, e.count(t, (*model.AuditEvent)(nil), "scope_id = ? and action = ? and reason = ?", tn.app.AppID, actionUpdated, "moved home"))
	require.Equal(t, 2, e.count(t, (*model.Outbox)(nil), "app_id = ? and topic = ? and payload->>'tier' = '2'", tn.app.AppID, actionUpdated))
	require.Equal(t, 1, e.count(t, (*model.Outbox)(nil), "app_id = ? and topic = ? and payload->>'country' = 'NG'", tn.app.AppID, actionUpdated))
}

// convert turns every row into another shape, keeping the order.
func convert[R, T any](rows []R, to func(R) T) []T {
	out := make([]T, 0, len(rows))
	for _, row := range rows {
		out = append(out, to(row))
	}
	return out
}

// TestTestKeysMayOnlyRead checks test secret and agent keys read customers but every API key write refuses them with test_key_read_only and changes nothing, while a live key still writes.
func TestTestKeysMayOnlyRead(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tn := e.newTenant(t)
	one := "/v1/customers/" + e.customer(t, tn, "user-1")
	_, testKey := testdb.APIKey(t, e.db, tn.app, apikey.KindSecret, "test", nil, apikey.Scopes...)
	agent := testdb.Agent(t, e.db, tn.app)
	_, testAgent := testdb.APIKey(t, e.db, tn.app, apikey.KindAgent, "test", &agent.ID, apikey.Scopes...)
	writes := []string{"POST /v1/customers", "PATCH " + one, "POST " + one + "/freeze", "POST " + one + "/unfreeze", "POST " + one + "/close", "POST " + one + "/erase"}
	body := map[string]any{"ref": "user-9", "tier": 5, "reason_code": "x"}
	for _, token := range []string{testKey, testAgent} {
		e.want(t, http.StatusOK, http.MethodGet, one, token, nil)
		for _, route := range writes {
			method, path, _ := strings.Cut(route, " ")
			out := e.want(t, http.StatusForbidden, method, path, token, body)
			require.Equal(t, authn.CodeTestKeyReadOnly, out["error"].(map[string]any)["code"], route)
		}
	}
	out := e.want(t, http.StatusForbidden, http.MethodPut, one+"/risk-state", testKey, map[string]any{"risk_state": "blocked", "reason": "x"})
	require.Equal(t, authn.CodeTestKeyReadOnly, out["error"].(map[string]any)["code"])
	require.Equal(t, 1, e.count(t, (*model.Customer)(nil), "app_id = ?", tn.app.AppID))
	require.Equal(t, []string{actionCreated}, e.auditActions(t, tn))
	e.want(t, http.StatusOK, http.MethodPost, one+"/freeze", tn.key, map[string]any{"reason_code": "x"})
}

// callTool calls one MCP tool over HTTP with the given headers and returns its text and whether it is an error.
func (e *env) callTool(t *testing.T, header http.Header, name string, args map[string]any) (string, bool) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/v1/mcp", bytes.NewReader(body))
	req.Header = header.Clone()
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.engine.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var reply struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &reply), rec.Body.String())
	require.Len(t, reply.Result.Content, 1)
	return reply.Result.Content[0].Text, reply.Result.IsError
}

// TestWalletsOnAPIKeyReads checks API key reads and the MCP customer tools list each customer's wallets for trading, console reads leave them out, and a wallet failure is not hidden.
func TestWalletsOnAPIKeyReads(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tn := e.newTenant(t)
	ann, bob := e.customer(t, tn, "user-1"), e.customer(t, tn, "user-2")
	e.wallet.add(ann, "evm", "0x52908400098527886e0f7030069857d2e4169ee7")
	e.wallet.add(ann, "solana", "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T")
	want := []any{
		map[string]any{"chain_family": "evm", "address": "0x52908400098527886e0f7030069857d2e4169ee7"},
		map[string]any{"chain_family": "solana", "address": "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T"},
	}

	require.Equal(t, want, e.want(t, http.StatusOK, http.MethodGet, "/v1/customers/"+ann, tn.key, nil)["wallets"])
	items := e.want(t, http.StatusOK, http.MethodGet, "/v1/customers", tn.key, nil)["items"].([]any)
	require.Len(t, items, 2)
	for _, item := range items {
		view := item.(map[string]any)
		if view["id"] == ann {
			require.Equal(t, want, view["wallets"])
		} else {
			require.Equal(t, bob, view["id"])
			require.Equal(t, []any{}, view["wallets"], "a customer without wallets lists an empty list")
		}
	}
	require.NotContains(t, e.want(t, http.StatusOK, http.MethodGet, tn.console+"/customers/"+ann, e.session(t, tn.user), nil), "wallets")

	header := http.Header{"Authorization": {"Bearer " + tn.key}}
	text, isError := e.callTool(t, header, "get_customer", map[string]any{"customer_id": ann})
	require.False(t, isError, text)
	var one CustomerView
	require.NoError(t, json.Unmarshal([]byte(text), &one))
	require.Equal(t, []WalletView{{ChainFamily: "evm", Address: "0x52908400098527886e0f7030069857d2e4169ee7"}, {ChainFamily: "solana", Address: "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T"}}, *one.Wallets)
	text, isError = e.callTool(t, header, "list_customers", map[string]any{"ref": "user-1"})
	require.False(t, isError, text)
	var page httpapi.List[CustomerView]
	require.NoError(t, json.Unmarshal([]byte(text), &page))
	require.Len(t, page.Items, 1)
	require.Equal(t, one.Wallets, page.Items[0].Wallets)

	e.wallet.fail(http.StatusInternalServerError)
	e.want(t, http.StatusBadGateway, http.MethodGet, "/v1/customers", tn.key, nil)
	e.want(t, http.StatusBadGateway, http.MethodGet, "/v1/customers/"+ann, tn.key, nil)
	e.want(t, http.StatusOK, http.MethodGet, tn.console+"/customers/"+ann, e.session(t, tn.user), nil)
}

// TestFiguresOnConsoleReads checks console reads show each customer's balances and 30-day volume from one wallet call per page, API key reads leave them out, and a wallet failure only leaves them out.
func TestFiguresOnConsoleReads(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tn := e.newTenant(t)
	ann, bob := e.customer(t, tn, "user-1"), e.customer(t, tn, "user-2")
	volume := "1250000000"
	e.wallet.addFigures(ann, "500000000", "480000000", &volume)
	e.wallet.addFigures(bob, "0", "0", nil)
	session := e.session(t, tn.user)

	annFigures := map[string]any{"allocated": "500000000", "venue": "480000000", "volume_30d": "1250000000"}
	require.Equal(t, annFigures, e.want(t, http.StatusOK, http.MethodGet, tn.console+"/customers/"+ann, session, nil)["figures"])
	items := e.want(t, http.StatusOK, http.MethodGet, tn.console+"/customers", session, nil)["items"].([]any)
	require.Len(t, items, 2)
	for _, item := range items {
		view := item.(map[string]any)
		if view["id"] == ann {
			require.Equal(t, annFigures, view["figures"])
		} else {
			require.Equal(t, map[string]any{"allocated": "0", "venue": "0", "volume_30d": nil}, view["figures"], "a volume the wallet could not count stays null")
		}
	}
	require.NotContains(t, e.want(t, http.StatusOK, http.MethodGet, "/v1/customers/"+ann, tn.key, nil), "figures")

	e.wallet.fail(http.StatusInternalServerError)
	require.NotContains(t, e.want(t, http.StatusOK, http.MethodGet, tn.console+"/customers/"+ann, session, nil), "figures")
	e.want(t, http.StatusOK, http.MethodGet, tn.console+"/customers", session, nil)
}

// TestPublishableKeysCannotReadCustomers checks a publishable key is refused on the customer reads and the MCP customer tools even when an old key still carries customers:read.
func TestPublishableKeysCannotReadCustomers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tn := e.newTenant(t)
	ann := e.customer(t, tn, "user-1")
	key := model.APIKey{
		AppID: tn.app.AppID, ID: store.NewID(), Kind: apikey.KindPublishable, KeyID: "uf_pk_live_" + secret.Token(20), Label: "old browser key",
		Scopes: []string{apikey.ScopeCustomersRead, apikey.ScopeCopyRead, apikey.ScopeMarketsRead}, AllowedBundleIDs: []string{"com.example.app"}, CreatedBy: tn.user.ID,
	}
	_, err := e.db.NewInsert().Model(&key).Exec(context.Background())
	require.NoError(t, err)
	header := http.Header{"Authorization": {"Bearer " + key.KeyID}}
	header.Set(apikey.BundleIDHeader, "com.example.app")
	for _, path := range []string{"/v1/customers", "/v1/customers/" + ann} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header = header.Clone()
		rec := httptest.NewRecorder()
		e.engine.ServeHTTP(rec, req)
		require.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", path, rec.Body.String())
	}
	for name, args := range map[string]map[string]any{"list_customers": {}, "get_customer": {"customer_id": ann}} {
		text, isError := e.callTool(t, header, name, args)
		require.True(t, isError, name)
		require.Contains(t, text, "customers:read", name)
	}
}
