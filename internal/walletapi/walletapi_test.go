// Tests the wallet-backed routes on the real router and a real Postgres against a fake wallet: reads reach the
// app's internal wallet routes with checked filters, reward writes need an operator with a second factor and a
// retry key, send a derived key, are audited once and replay, and no WALLET_URL is 503.

package walletapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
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

// busyDestination is a destination id the fake wallet refuses to remove because a payout to it is open.
const busyDestination = "0b0e7a8e-0000-4000-8000-000000000409"

// fakeWallet records what reached it and answers with canned replies.
type fakeWallet struct {
	mu        sync.Mutex
	calls     []*http.Request
	keys      []string
	body      string
	requester string
	adminsMay bool
	noWallets bool
}

// ServeHTTP records the call and answers like the wallet's internal routes would.
func (f *fakeWallet) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.calls = append(f.calls, r)
	f.keys = append(f.keys, r.Header.Get(middleware.IdempotencyKeyHeader))
	f.body = string(raw)
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case strings.HasSuffix(r.URL.Path, policyPath):
		_, _ = w.Write([]byte(`{"threshold_usd":"25000","approvals_required":1,"admins_may_approve":` + strconv.FormatBool(f.adminsMay) + `,"updated_by":null,"updated_at":null,"secret_field":"x"}`))
	case strings.HasSuffix(r.URL.Path, "/approve"), strings.HasSuffix(r.URL.Path, "/reject"):
		_, _ = w.Write([]byte(`{"id":"p1","amount":"2000","status":"requested","requested_by":"` + f.requester + `","approvals_required":1,"awaiting_approval":true,"decisions":[{"decided_by":"` + f.requester + `","decision":"approved","created_at":"2026-12-09T00:00:00Z"}],"internal_only":"x"}`))
	case strings.HasSuffix(r.URL.Path, "/networks"):
		_, _ = w.Write([]byte(`{"networks":[{"chain_id":"hypercore","unit":"USDC","decimals":6,"held":"4999010","secret_field":"x"}]}`))
	case strings.HasSuffix(r.URL.Path, "/payout-approvals"):
		_, _ = w.Write([]byte(`{"items":[{"id":"p1","amount":"2000","status":"held","requested_by":"` + f.requester + `","proposal_status":"prepared","signatures":1,"threshold":2}]}`))
	case strings.HasSuffix(r.URL.Path, "/treasury"):
		_, _ = w.Write([]byte(`{"balances":[{"unit":"usdc","treasury":"10","fee_revenue":"2","held_for_payouts":"1","secret_field":"x"}]}`))
	case strings.HasSuffix(r.URL.Path, "/deposit-addresses") && f.noWallets:
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"code":"not_configured","message":"platform wallets are not set up yet"}}`))
	case strings.HasSuffix(r.URL.Path, "/deposit-addresses"):
		_, _ = w.Write([]byte(`{"items":[{"id":"a1","chain_id":"8453","address":"0xabc","created_at":"2026-12-09T00:00:00Z","secret_field":"x"}]}`))
	case strings.HasSuffix(r.URL.Path, "/payout-destinations") && r.Method == http.MethodPost:
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"d1","kind":"usdc","label":"Main","status":"active","internal_only":"x"}`))
	case strings.HasSuffix(r.URL.Path, busyDestination):
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":{"code":"conflict","message":"a payout to this destination is still open"}}`))
	case r.Method == http.MethodDelete:
		_, _ = w.Write([]byte(`{"id":"d1","kind":"usdc","label":"Main","status":"removed"}`))
	case r.Method == http.MethodPost:
		_, _ = w.Write([]byte(`{"id":"r1","status":"paid","amount":"5000000","internal_only":"x"}`))
	default:
		_, _ = w.Write([]byte(`{"items":[{"id":"p1","amount":"10","status":"completed","secret_field":"x"}],"next":"p1"}`))
	}
}

// last returns the newest call the fake wallet saw.
func (f *fakeWallet) last() *http.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[len(f.calls)-1]
}

// server is the real router with the wallet-backed routes on a fresh database, one organization and one app.
type server struct {
	db     *postgres.DB
	ctx    context.Context
	engine *gin.Engine
	org    model.Organization
	app    model.App
	path   string
}

// newServer builds the router with the wallet reached through the given client.
func newServer(t *testing.T, wallet *upstream.Client) server {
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
	deps := httpapi.Deps{DB: db, Log: zap.NewNop(), Cfg: cfg, Errors: httpapi.NewErrorMapper()}
	engine := gin.New()
	httpapi.Register(engine, deps, guards, "{}", Register(wallet, wallet))
	org := testdb.Organization(t, db)
	app := testdb.App(t, db, org)
	path := "/console/v1/organizations/" + org.PublicID.String() + "/apps/" + app.PublicID.String()
	return server{db: db, ctx: context.Background(), engine: engine, org: org, app: app, path: path}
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

// TestReads checks each list and the treasury reach the app's internal wallet route with checked paging and filters, and unknown wallet fields are dropped.
func TestReads(t *testing.T) {
	fake := &fakeWallet{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	s := newServer(t, upstream.New("wallet", srv.URL, srv.Client()))
	viewer := s.session(t, authn.RoleViewer, false)
	prefix := "/internal/v1/apps/" + strconv.Itoa(s.app.AppID)

	for route, upstreamPath := range map[string]string{"/payouts": "/payouts", "/payout-destinations": "/payout-destinations", "/referral-rewards": "/referral-rewards"} {
		rec := s.call(t, viewer, http.MethodGet, s.path+route+"?limit=20", "", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.NotContains(t, rec.Body.String(), "secret_field")
		require.Contains(t, rec.Body.String(), `"next":"p1"`)
		require.Equal(t, prefix+upstreamPath, fake.last().URL.Path)
		require.Equal(t, "20", fake.last().URL.Query().Get("limit"))
	}

	customer := uuid.New()
	rec := s.call(t, viewer, http.MethodGet, s.path+"/referral-rewards?status=payable&customer_id="+customer.String(), "", "")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "payable", fake.last().URL.Query().Get("status"))
	require.Equal(t, customer.String(), fake.last().URL.Query().Get("customer_id"))
	require.Equal(t, http.StatusBadRequest, s.call(t, viewer, http.MethodGet, s.path+"/referral-rewards?status=lost", "", "").Code)
	require.Equal(t, http.StatusBadRequest, s.call(t, viewer, http.MethodGet, s.path+"/referral-rewards?customer_id=nope", "", "").Code)
	require.Equal(t, http.StatusBadRequest, s.call(t, viewer, http.MethodGet, s.path+"/payouts?limit=500", "", "").Code)

	rec = s.call(t, viewer, http.MethodGet, s.path+"/treasury", "", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, prefix+"/treasury", fake.last().URL.Path)
	require.JSONEq(t, `{"balances":[{"unit":"usdc","treasury":"10","fee_revenue":"2","held_for_payouts":"1"}]}`, rec.Body.String())

	rec = s.call(t, viewer, http.MethodGet, s.path+"/treasury/networks", "", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, prefix+"/networks", fake.last().URL.Path)
	require.JSONEq(t, `{"networks":[{"chain_id":"hypercore","unit":"USDC","decimals":6,"held":"4999010"}]}`, rec.Body.String())
}

// TestApprovals checks the open payouts reach the app's internal wallet route and name the console user who asked for each.
func TestApprovals(t *testing.T) {
	fake := &fakeWallet{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	s := newServer(t, upstream.New("wallet", srv.URL, srv.Client()))
	viewer := s.session(t, authn.RoleViewer, false)
	requester := testdb.ConsoleUser(t, s.db)
	fake.requester = requester.ID.String()

	rec := s.call(t, viewer, http.MethodGet, s.path+"/payout-approvals", "", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, "/internal/v1/apps/"+strconv.Itoa(s.app.AppID)+"/payout-approvals", fake.last().URL.Path)
	var out httpapi.List[ApprovalView]
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.Len(t, out.Items, 1)
	require.Equal(t, requester.FullName, out.Items[0].RequestedByName)
	require.Equal(t, "prepared", *out.Items[0].ProposalStatus)
	require.Equal(t, 1, out.Items[0].Signatures)
	require.Equal(t, 2, *out.Items[0].Threshold)
}

// TestApprovalPolicyAndDecisions checks who may save the approval rule and decide on a payout, that too few approvers is refused before the wallet is asked, and that each write reaches the wallet once and is audited.
func TestApprovalPolicyAndDecisions(t *testing.T) {
	fake := &fakeWallet{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	s := newServer(t, upstream.New("wallet", srv.URL, srv.Client()))
	viewer, admin, owner := s.session(t, authn.RoleViewer, true), s.session(t, authn.RoleAdmin, true), s.session(t, authn.RoleOwner, true)
	requester := testdb.ConsoleUser(t, s.db)
	fake.requester = requester.ID.String()
	policy := s.path + policyPath
	rule := `{"threshold_usd":"25000","approvals_required":1,"admins_may_approve":true}`

	read := s.call(t, viewer, http.MethodGet, policy, "", "")
	require.Equal(t, http.StatusOK, read.Code, read.Body.String())
	require.NotContains(t, read.Body.String(), "secret_field")
	require.Equal(t, http.StatusForbidden, s.call(t, admin, http.MethodPut, policy, rule, uuid.NewString()).Code)
	require.Equal(t, http.StatusBadRequest, s.call(t, owner, http.MethodPut, policy, rule, "").Code)
	require.Equal(t, http.StatusBadRequest, s.call(t, owner, http.MethodPut, policy, `{"threshold_usd":"1","approvals_required":4,"admins_may_approve":true}`, uuid.NewString()).Code)
	alone := s.call(t, owner, http.MethodPut, policy, `{"threshold_usd":"25000","approvals_required":1,"admins_may_approve":false}`, uuid.NewString())
	require.Equal(t, http.StatusUnprocessableEntity, alone.Code, alone.Body.String())
	require.Len(t, fake.calls, 1, "only the read reached the wallet")

	key := uuid.NewString()
	saved := s.call(t, owner, http.MethodPut, policy, rule, key)
	require.Equal(t, http.StatusOK, saved.Code, saved.Body.String())
	require.Equal(t, http.MethodPut, fake.last().Method)
	var sent map[string]any
	require.NoError(t, json.Unmarshal([]byte(fake.body), &sent))
	require.Equal(t, "25000", sent["threshold_usd"])
	require.NotEmpty(t, sent["requested_by"])
	require.JSONEq(t, saved.Body.String(), s.call(t, owner, http.MethodPut, policy, rule, key).Body.String())
	require.Len(t, fake.calls, 2, "a replay is answered here")
	require.Equal(t, 1, s.trailCount(t, actionPolicyUpdated))

	payout := s.path + "/payouts/" + uuid.NewString()
	require.Equal(t, http.StatusForbidden, s.call(t, viewer, http.MethodPost, payout+"/approve", "", uuid.NewString()).Code)
	require.Equal(t, CodeApproverRole, errorCode(t, s.call(t, admin, http.MethodPost, payout+"/approve", "", uuid.NewString())))
	require.Equal(t, 0, s.trailCount(t, actionPayoutApproved))
	fake.adminsMay = true
	approved := s.call(t, admin, http.MethodPost, payout+"/approve", "", uuid.NewString())
	require.Equal(t, http.StatusOK, approved.Code, approved.Body.String())
	require.NotContains(t, approved.Body.String(), "internal_only")
	var view ApprovalView
	require.NoError(t, json.Unmarshal(approved.Body.Bytes(), &view))
	require.Equal(t, requester.FullName, view.RequestedByName)
	require.Equal(t, requester.FullName, view.Decisions[0].DecidedByName)
	require.Equal(t, 1, s.trailCount(t, actionPayoutApproved))

	rejected := s.call(t, owner, http.MethodPost, payout+"/reject", `{"reason":" wrong destination "}`, uuid.NewString())
	require.Equal(t, http.StatusOK, rejected.Code, rejected.Body.String())
	require.True(t, strings.HasSuffix(fake.last().URL.Path, "/reject"))
	require.NoError(t, json.Unmarshal([]byte(fake.body), &sent))
	require.Equal(t, "wrong destination", sent["reason"])
	require.Equal(t, 1, s.trailCount(t, actionPayoutRejected))
}

// TestRewardWrites checks the role, second factor and retry key, the derived key sent upstream, one audit event per write and an unchanged replay.
func TestRewardWrites(t *testing.T) {
	fake := &fakeWallet{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	s := newServer(t, upstream.New("wallet", srv.URL, srv.Client()))
	viewer := s.session(t, authn.RoleViewer, true)
	operatorNoMFA := s.session(t, authn.RoleOperator, false)
	operator := s.session(t, authn.RoleOperator, true)
	reward := uuid.NewString()
	paid := s.path + "/referral-rewards/" + reward + "/paid"

	require.Equal(t, http.StatusForbidden, s.call(t, viewer, http.MethodPost, paid, `{}`, uuid.NewString()).Code)
	rec := s.call(t, operatorNoMFA, http.MethodPost, paid, `{}`, uuid.NewString())
	require.Equal(t, authn.CodeMFARequired, errorCode(t, rec))
	require.Equal(t, http.StatusBadRequest, s.call(t, operator, http.MethodPost, paid, `{}`, "").Code)
	require.Equal(t, http.StatusNotFound, s.call(t, operator, http.MethodPost, s.path+"/referral-rewards/nope/paid", `{}`, uuid.NewString()).Code)
	require.Empty(t, fake.calls, "nothing reached the wallet yet")

	key := uuid.NewString()
	first := s.call(t, operator, http.MethodPost, paid, `{"reference":"bank-123"}`, key)
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())
	require.NotContains(t, first.Body.String(), "internal_only")
	require.Equal(t, "/internal/v1/apps/"+strconv.Itoa(s.app.AppID)+"/referral-rewards/"+reward+"/paid", fake.last().URL.Path)
	require.JSONEq(t, `{"reference":"bank-123"}`, fake.body)
	require.Len(t, fake.keys[0], 64)
	require.NotEqual(t, key, fake.keys[0], "the console's own key is never sent as is")
	again := s.call(t, operator, http.MethodPost, paid, `{"reference":"bank-123"}`, key)
	require.JSONEq(t, first.Body.String(), again.Body.String())
	require.Len(t, fake.calls, 1, "a replay is answered here")
	require.Equal(t, 1, s.trailCount(t, actionRewardPaid))

	rec = s.call(t, operator, http.MethodPost, s.path+"/referral-rewards/"+reward+"/cancel", "", uuid.NewString())
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, 1, s.trailCount(t, actionRewardCancelled))
}

// TestDestinationWrites checks only an admin with a second factor and a retry key can add or remove a payout destination, the wallet gets the user and a derived key, and a retry reaches the wallet once.
func TestDestinationWrites(t *testing.T) {
	fake := &fakeWallet{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	s := newServer(t, upstream.New("wallet", srv.URL, srv.Client()))
	operator := s.session(t, authn.RoleOperator, true)
	adminNoMFA := s.session(t, authn.RoleAdmin, false)
	admin := s.session(t, authn.RoleAdmin, true)
	add := s.path + "/payout-destinations"
	body := `{"kind":"usdc","label":"Main","chain_id":"8453","address":"0xabc"}`

	require.Equal(t, http.StatusForbidden, s.call(t, operator, http.MethodPost, add, body, uuid.NewString()).Code)
	require.Equal(t, authn.CodeMFARequired, errorCode(t, s.call(t, adminNoMFA, http.MethodPost, add, body, uuid.NewString())))
	require.Equal(t, http.StatusBadRequest, s.call(t, admin, http.MethodPost, add, body, "").Code)
	require.Equal(t, http.StatusBadRequest, s.call(t, admin, http.MethodPost, add, `{"kind":"cash","label":"x"}`, uuid.NewString()).Code)
	require.Empty(t, fake.calls, "nothing reached the wallet yet")

	key := uuid.NewString()
	first := s.call(t, admin, http.MethodPost, add, body, key)
	require.Equal(t, http.StatusCreated, first.Code, first.Body.String())
	require.NotContains(t, first.Body.String(), "internal_only")
	require.Equal(t, "/internal/v1/apps/"+strconv.Itoa(s.app.AppID)+"/payout-destinations", fake.last().URL.Path)
	var sent map[string]any
	require.NoError(t, json.Unmarshal([]byte(fake.body), &sent))
	require.Equal(t, "0xabc", sent["address"])
	require.NotEmpty(t, sent["requested_by"])
	require.Len(t, fake.keys[0], 64)
	require.NotEqual(t, key, fake.keys[0])
	again := s.call(t, admin, http.MethodPost, add, body, key)
	require.JSONEq(t, first.Body.String(), again.Body.String())
	require.Len(t, fake.calls, 1, "a replay is answered here")
	require.Equal(t, 1, s.trailCount(t, actionDestinationAdded))

	destination := uuid.NewString()
	rec := s.call(t, admin, http.MethodDelete, add+"/"+destination, "", uuid.NewString())
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, http.MethodDelete, fake.last().Method)
	require.Equal(t, "/internal/v1/apps/"+strconv.Itoa(s.app.AppID)+"/payout-destinations/"+destination, fake.last().URL.Path)
	require.Equal(t, 1, s.trailCount(t, actionDestinationRemoved))
	require.Equal(t, http.StatusNotFound, s.call(t, admin, http.MethodDelete, add+"/nope", "", uuid.NewString()).Code)
	rec = s.call(t, admin, http.MethodDelete, add+"/"+busyDestination, "", uuid.NewString())
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	require.Equal(t, 1, s.trailCount(t, actionDestinationRemoved), "a refused removal is not audited")
}

// TestTreasuryActivityAndDeposits checks any member reads treasury activity with checked filters, unattributed deposits and deposit addresses, and only an admin with a second factor and a retry key makes addresses, once, with a missing platform wallet passed through as not_configured.
func TestTreasuryActivityAndDeposits(t *testing.T) {
	fake := &fakeWallet{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	s := newServer(t, upstream.New("wallet", srv.URL, srv.Client()))
	viewer, operator, admin := s.session(t, authn.RoleViewer, false), s.session(t, authn.RoleOperator, true), s.session(t, authn.RoleAdmin, true)
	prefix := "/internal/v1/apps/" + strconv.Itoa(s.app.AppID)

	rec := s.call(t, viewer, http.MethodGet, s.path+"/treasury/activity?type=deposit&from=2026-12-01T00:00:00Z&to=2026-12-09T00:00:00Z&limit=10", "", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, prefix+"/treasury/activity", fake.last().URL.Path)
	query := fake.last().URL.Query()
	require.Equal(t, "deposit", query.Get("type"))
	require.Equal(t, "2026-12-01T00:00:00Z", query.Get("from"))
	require.Equal(t, "2026-12-09T00:00:00Z", query.Get("to"))
	require.Equal(t, "10", query.Get("limit"))
	require.NotContains(t, rec.Body.String(), "secret_field")
	for _, bad := range []string{"?type=gas", "?from=yesterday", "?to=2026-13-01"} {
		require.Equal(t, http.StatusBadRequest, s.call(t, viewer, http.MethodGet, s.path+"/treasury/activity"+bad, "", "").Code, bad)
	}

	rec = s.call(t, viewer, http.MethodGet, s.path+"/treasury/unattributed?limit=5", "", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, prefix+"/unattributed", fake.last().URL.Path)

	addresses := s.path + "/treasury/deposit-addresses"
	rec = s.call(t, viewer, http.MethodGet, addresses, "", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, prefix+"/deposit-addresses", fake.last().URL.Path)
	require.JSONEq(t, `{"items":[{"id":"a1","chain_id":"8453","address":"0xabc","created_at":"2026-12-09T00:00:00Z"}]}`, rec.Body.String())

	calls := len(fake.calls)
	require.Equal(t, http.StatusForbidden, s.call(t, operator, http.MethodPost, addresses, "", uuid.NewString()).Code)
	require.Equal(t, http.StatusBadRequest, s.call(t, admin, http.MethodPost, addresses, "", "").Code)
	require.Len(t, fake.calls, calls, "refused writes never reach the wallet")
	key := uuid.NewString()
	first := s.call(t, admin, http.MethodPost, addresses, "", key)
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())
	require.Equal(t, http.MethodPost, fake.last().Method)
	require.Equal(t, prefix+"/deposit-addresses", fake.last().URL.Path)
	require.JSONEq(t, first.Body.String(), s.call(t, admin, http.MethodPost, addresses, "", key).Body.String())
	require.Len(t, fake.calls, calls+1, "a replay is answered here")
	require.Equal(t, 1, s.trailCount(t, actionDepositAddresses))

	fake.noWallets = true
	rec = s.call(t, admin, http.MethodPost, addresses, "", uuid.NewString())
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	require.Equal(t, "not_configured", errorCode(t, rec))
	require.Equal(t, 1, s.trailCount(t, actionDepositAddresses))
}

// TestPayoutRequest checks only an admin with a second factor and a retry key asks the wallet for a payout, once, for themselves, and a bad body never reaches the wallet.
func TestPayoutRequest(t *testing.T) {
	fake := &fakeWallet{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	s := newServer(t, upstream.New("wallet", srv.URL, srv.Client()))
	viewer, operator := s.session(t, authn.RoleViewer, true), s.session(t, authn.RoleOperator, true)
	adminNoMFA, admin := s.session(t, authn.RoleAdmin, false), s.session(t, authn.RoleAdmin, true)
	pay := s.path + "/payouts"
	destination := uuid.NewString()
	body := `{"destination_id":"` + destination + `","source":"treasury","amount":"25000000"}`

	require.Equal(t, http.StatusForbidden, s.call(t, viewer, http.MethodPost, pay, body, uuid.NewString()).Code)
	require.Equal(t, http.StatusForbidden, s.call(t, operator, http.MethodPost, pay, body, uuid.NewString()).Code)
	require.Equal(t, authn.CodeMFARequired, errorCode(t, s.call(t, adminNoMFA, http.MethodPost, pay, body, uuid.NewString())))
	require.Equal(t, http.StatusBadRequest, s.call(t, admin, http.MethodPost, pay, body, "").Code)
	for _, bad := range []string{`{"source":"treasury","amount":"1"}`, `{"destination_id":"` + destination + `","source":"elsewhere","amount":"1"}`, `{"destination_id":"` + destination + `","source":"treasury","amount":"ten"}`} {
		require.Equal(t, http.StatusBadRequest, s.call(t, admin, http.MethodPost, pay, bad, uuid.NewString()).Code, bad)
	}
	require.Empty(t, fake.calls, "nothing reached the wallet yet")

	key := uuid.NewString()
	first := s.call(t, admin, http.MethodPost, pay, body, key)
	require.Equal(t, http.StatusCreated, first.Code, first.Body.String())
	require.Equal(t, "/internal/v1/apps/"+strconv.Itoa(s.app.AppID)+"/payouts", fake.last().URL.Path)
	var sent map[string]any
	require.NoError(t, json.Unmarshal([]byte(fake.body), &sent))
	require.Equal(t, destination, sent["destination_id"])
	require.Equal(t, "25000000", sent["amount"])
	require.NotEmpty(t, sent["requested_by"])
	require.NotEqual(t, key, fake.keys[0])
	require.JSONEq(t, first.Body.String(), s.call(t, admin, http.MethodPost, pay, body, key).Body.String())
	require.Len(t, fake.calls, 1, "a replay is answered here")
	require.Equal(t, 1, s.trailCount(t, actionPayoutRequested))
}

// TestWalletNotConfigured checks every wallet route answers 503 wallet_not_configured without WALLET_URL.
func TestWalletNotConfigured(t *testing.T) {
	s := newServer(t, upstream.New("wallet", "", nil))
	viewer := s.session(t, authn.RoleViewer, false)
	operator := s.session(t, authn.RoleOperator, true)
	for _, path := range []string{"/payouts", "/payout-destinations", "/referral-rewards", "/treasury", "/treasury/networks", "/treasury/activity", "/treasury/unattributed", "/treasury/deposit-addresses", "/payout-approvals", policyPath} {
		rec := s.call(t, viewer, http.MethodGet, s.path+path, "", "")
		require.Equal(t, http.StatusServiceUnavailable, rec.Code)
		require.Equal(t, "wallet_not_configured", errorCode(t, rec))
	}
	rec := s.call(t, operator, http.MethodPost, s.path+"/referral-rewards/"+uuid.NewString()+"/cancel", "", uuid.NewString())
	require.Equal(t, "wallet_not_configured", errorCode(t, rec))
	require.Zero(t, s.trailCount(t, actionRewardCancelled))
}
