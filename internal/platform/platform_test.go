// End-to-end tests for the staff routes: real HTTP requests through the real router and sign-in checks against
// a real Postgres, with tokens signed by a test staff identity provider. Each test walks one flow (staff,
// organizations and apps, capabilities, markets, access grants, audit chains, emails) and checks the stored rows, the
// audit trails and the queued messages; one table checks who is let through every write.

package platform

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/email"
	"github.com/EntrypointLabs/ultrafinance-kit/filestore"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/businesscheck"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/config"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/notice"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/testdb"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/webhook"
)

// These are the token settings of the test staff identity provider and the start of every staff route.
const (
	testIssuer   = "staff-idp"
	testAudience = "vendoring-test"
	basePath     = "/admin/v1"
)

// allRoles lists every staff role, for checking who is let through a route.
var allRoles = []string{authn.StaffSupport, authn.StaffRisk, authn.StaffCompliance, authn.StaffEngineer, authn.StaffAdmin}

// api is the real router in front of a fresh database, with a signer that plays the staff identity provider.
type api struct {
	db     *postgres.DB
	ctx    context.Context
	engine *gin.Engine
	signer *auth.Signer
	files  *filestore.MemoryPrivateStore
}

// reply is a recorded HTTP answer.
type reply struct {
	Status int
	Body   []byte
}

// newAPI builds the real router with real sign-in checks on a fresh database.
func newAPI(t *testing.T) api {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db := testdb.New(t)
	ctx := context.Background()
	seed := make([]byte, ed25519.SeedSize)
	_, err := rand.Read(seed)
	require.NoError(t, err)
	signer, err := auth.NewSigner(testIssuer, base64.StdEncoding.EncodeToString(seed), "k1", auth.WithUserTokens(testIssuer, time.Hour, testAudience))
	require.NoError(t, err)
	keys := httptest.NewServer(signer.JWKSHandler())
	t.Cleanup(keys.Close)
	fetcher, err := auth.NewJWKSFetcher(auth.Issuer{Name: testIssuer, JWKSURL: keys.URL + auth.JWKSPath, Kind: auth.User})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, fetcher.Close()) })
	require.NoError(t, fetcher.FetchOnStartup(ctx))

	limits := authn.Config{Audience: testAudience, StaffIssuer: testIssuer, RateLimitRPS: 10000, RateLimitBurst: 10000, IdempotencyTTL: time.Hour, KeyStore: middleware.NewMemoryIdempotencyStore(1000)}
	guards := authn.NewGuards(db.DB, auth.NewVerifier(fetcher), limits)
	cfg := config.Config{Server: config.Server{RequestTimeout: 30 * time.Second, MaxBodyBytes: 1 << 20}}
	sealer, err := secret.NewLocalSealer(base64.StdEncoding.EncodeToString(seed))
	require.NoError(t, err)
	files := filestore.NewMemoryPrivateStore()
	deps := httpapi.Deps{DB: db, Log: zap.NewNop(), Cfg: cfg, Errors: httpapi.NewErrorMapper(), Sealer: sealer, Documents: files}
	engine := gin.New()
	httpapi.Register(engine, deps, guards, "{}", Register)
	return api{db: db, ctx: ctx, engine: engine, signer: signer, files: files}
}

// staff inserts an active staff member with the given role and returns them with a token of theirs.
func (a api) staff(t *testing.T, role string) (model.PlatformUser, string) {
	t.Helper()
	user := testdb.PlatformUser(t, a.db, role)
	return user, a.token(t, user.ID)
}

// token returns a staff token for the given staff id, with extra role claims that must be ignored.
func (a api) token(t *testing.T, id uuid.UUID, claimedRoles ...string) string {
	t.Helper()
	token, err := a.signer.UserToken(id.String(), nil, claimedRoles...)
	require.NoError(t, err)
	return token
}

// call sends one request to a staff route with the given token; writes carry the given idempotency key or else a fresh one.
func (a api) call(t *testing.T, token, method, path string, body any, key ...string) reply {
	t.Helper()
	key = append(key, uuid.NewString())
	var payload bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&payload).Encode(body))
	}
	req := httptest.NewRequest(method, basePath+path, &payload)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if method != http.MethodGet {
		req.Header.Set(middleware.IdempotencyKeyHeader, key[0])
	}
	rec := httptest.NewRecorder()
	a.engine.ServeHTTP(rec, req)
	return reply{Status: rec.Code, Body: rec.Body.Bytes()}
}

// post sends one POST with a fresh idempotency key and checks the status of the answer.
func (a api) post(t *testing.T, token, path string, body any, status int) reply {
	t.Helper()
	got := a.call(t, token, http.MethodPost, path, body)
	require.Equal(t, status, got.Status, path+" "+string(got.Body))
	return got
}

// get reads a staff route that must answer 200 into a value of the given type.
func get[T any](t *testing.T, a api, token, path string) T {
	t.Helper()
	return want[T](t, a.call(t, token, http.MethodGet, path, nil), http.StatusOK)
}

// want checks the status of an answer and reads its JSON body into a value of the given type.
func want[T any](t *testing.T, r reply, status int) T {
	t.Helper()
	require.Equal(t, status, r.Status, string(r.Body))
	var v T
	require.NoError(t, json.Unmarshal(r.Body, &v), string(r.Body))
	return v
}

// org inserts an organization with the given status and business check status.
func (a api) org(t *testing.T, status, kyb string) model.Organization {
	t.Helper()
	org := testdb.Organization(t, a.db)
	a.exec(t, "update organization set status = ?, kyb_status = ? where id = ?", status, kyb, org.ID)
	return org
}

// draftApp inserts a draft app in a new active organization that has passed its business check.
func (a api) draftApp(t *testing.T) model.App {
	t.Helper()
	return testdb.App(t, a.db, a.org(t, statusActive, kybApproved))
}

// exec runs one statement straight on the database and checks that it changed exactly one row.
func (a api) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	res, err := a.db.ExecContext(a.ctx, query, args...)
	require.NoError(t, err)
	n, err := res.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, 1, n, query)
}

// actions returns the actions recorded in one audit trail, oldest first.
func (a api) actions(t *testing.T, scopeType string, scopeID int) []string {
	t.Helper()
	var out []string
	err := a.db.NewSelect().Model((*model.AuditEvent)(nil)).Column("action").Where("scope_type = ?", scopeType).Where("scope_id = ?", scopeID).Order("seq").Scan(a.ctx, &out)
	require.NoError(t, err)
	return out
}

// queued returns the topics of the messages queued for one app, oldest first.
func (a api) queued(t *testing.T, appID int) []string {
	t.Helper()
	var out []string
	err := a.db.NewSelect().Model((*model.Outbox)(nil)).Column("topic").Where("app_id = ?", appID).Order("id").Scan(a.ctx, &out)
	require.NoError(t, err)
	return out
}

// payload reads the payload of the app's one queued message with the given topic into out.
func (a api) payload(t *testing.T, appID int, topic string, out any) {
	t.Helper()
	var raw []byte
	err := a.db.NewSelect().Model((*model.Outbox)(nil)).Column("payload").Where("app_id = ?", appID).Where("topic = ?", topic).Scan(a.ctx, &raw)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, out))
}

// grantRequest returns a valid one hour read grant request for a staff member on an app.
func grantRequest(grantee uuid.UUID, app model.App) CreateGrantRequest {
	return CreateGrantRequest{PlatformUserID: grantee, AppID: app.PublicID, Scope: authn.GrantRead, Reason: "customer escalation", TicketRef: "SUP-42", ExpiresIn: 3600}
}

// ptr returns a pointer to a value.
func ptr[T any](v T) *T {
	return &v
}

// TestStaffLifecycle walks from the first admin made at startup to adding, promoting and disabling staff, with sign-in decided by the stored row.
func TestStaffLifecycle(t *testing.T) {
	a := newAPI(t)
	rootID := store.NewID()
	for range 2 {
		require.NoError(t, Bootstrap(a.ctx, a.db.DB, config.Bootstrap{AdminID: rootID.String(), AdminEmail: " Root@Example.com ", AdminName: "Root Admin"}))
	}
	root := a.token(t, rootID)
	me := get[StaffView](t, a, root, "/me")
	require.Equal(t, "root@example.com", me.Email)
	require.Equal(t, authn.StaffAdmin, me.Role)
	require.Equal(t, rootID.String(), me.Subject)
	for _, bad := range []string{"", "not-a-token"} {
		require.Equal(t, http.StatusUnauthorized, a.call(t, bad, http.MethodGet, "/me", nil).Status)
	}
	require.Equal(t, http.StatusForbidden, a.call(t, a.token(t, store.NewID(), authn.StaffAdmin), http.MethodGet, "/me", nil).Status)

	hire := CreateStaffRequest{ID: store.NewID(), Email: "Ops@Example.com", FullName: "Ops Person", Role: authn.StaffSupport}
	key := uuid.NewString()
	created := want[StaffView](t, a.call(t, root, http.MethodPost, "/platform-users", hire, key), http.StatusCreated)
	require.Equal(t, "ops@example.com", created.Email)
	replayed := a.call(t, root, http.MethodPost, "/platform-users", hire, key)
	require.Equal(t, hire.ID, want[StaffView](t, replayed, replayed.Status).ID)
	require.Equal(t, hire.ID, want[StaffView](t, a.post(t, root, "/platform-users", hire, http.StatusOK), http.StatusOK).ID)
	clash := hire
	clash.ID = store.NewID()
	a.post(t, root, "/platform-users", clash, http.StatusConflict)
	count, err := a.db.NewSelect().Model((*model.PlatformUser)(nil)).Count(a.ctx)
	require.NoError(t, err)
	require.EqualValues(t, 2, count)

	stytchHire := CreateStaffRequest{ID: store.NewID(), Subject: "member-live-fde03dd1-fff7-4b3c-9b31-ead3fbc224de", Email: "sso@example.com", FullName: "SSO Person", Role: authn.StaffSupport}
	require.Equal(t, stytchHire.Subject, want[StaffView](t, a.post(t, root, "/platform-users", stytchHire, http.StatusCreated), http.StatusCreated).Subject)
	a.post(t, root, "/platform-users", stytchHire, http.StatusOK)
	subjectClash := stytchHire
	subjectClash.ID, subjectClash.Email = store.NewID(), "other@example.com"
	a.post(t, root, "/platform-users", subjectClash, http.StatusConflict)
	signedIn, err := a.signer.UserToken(stytchHire.Subject, nil, authn.StaffAdmin)
	require.NoError(t, err)
	require.Equal(t, authn.StaffSupport, get[StaffView](t, a, signedIn, "/me").Role)
	require.Equal(t, http.StatusForbidden, a.call(t, a.token(t, stytchHire.ID), http.MethodGet, "/me", nil).Status)

	ops := a.token(t, hire.ID, authn.StaffAdmin)
	clash.Email = "forged@example.com"
	a.post(t, ops, "/platform-users", clash, http.StatusForbidden)
	patch := func(token string, id uuid.UUID, body UpdateStaffRequest, status int) {
		got := a.call(t, token, http.MethodPatch, "/platform-users/"+id.String(), body)
		require.Equal(t, status, got.Status, string(got.Body))
	}
	patch(root, rootID, UpdateStaffRequest{Role: ptr(authn.StaffRisk)}, http.StatusUnprocessableEntity)
	patch(root, rootID, UpdateStaffRequest{Status: ptr(statusDisabled)}, http.StatusUnprocessableEntity)
	for range 2 {
		patch(root, hire.ID, UpdateStaffRequest{Role: ptr(authn.StaffAdmin)}, http.StatusOK)
	}
	patch(ops, rootID, UpdateStaffRequest{Status: ptr(statusDisabled)}, http.StatusOK)
	require.Equal(t, http.StatusForbidden, a.call(t, root, http.MethodGet, "/me", nil).Status)
	require.Equal(t, []string{"platform_user.bootstrapped", "platform_user.created", "platform_user.created", "platform_user.updated", "platform_user.updated"}, a.actions(t, audit.ScopePlatform, 0))
}

// TestBootstrapSubject checks the first admin made at startup signs in with the configured Stytch member id and not with their row id.
func TestBootstrapSubject(t *testing.T) {
	a := newAPI(t)
	rootID := store.NewID()
	subject := "member-live-00000000-0000-0000-0000-000000000001"
	for range 2 {
		require.NoError(t, Bootstrap(a.ctx, a.db.DB, config.Bootstrap{AdminID: rootID.String(), AdminSubject: subject, AdminEmail: "root@example.com", AdminName: "Root Admin"}))
	}
	root, err := a.signer.UserToken(subject, nil)
	require.NoError(t, err)
	me := get[StaffView](t, a, root, "/me")
	require.Equal(t, rootID, me.ID)
	require.Equal(t, subject, me.Subject)
	require.Equal(t, http.StatusForbidden, a.call(t, a.token(t, rootID), http.MethodGet, "/me", nil).Status)
}

// TestOrganizationAndAppLifecycle walks an organization and its app from first review to closed, with every repeat and refused move changing nothing.
func TestOrganizationAndAppLifecycle(t *testing.T) {
	a := newAPI(t)
	_, compliance := a.staff(t, authn.StaffCompliance)
	risk, riskToken := a.staff(t, authn.StaffRisk)
	_, engineer := a.staff(t, authn.StaffEngineer)
	org := a.org(t, statusPending, "not_started")
	app := testdb.App(t, a.db, org)
	other := a.draftApp(t)
	orgPath := "/organizations/" + org.PublicID.String()
	appPath := "/apps/" + app.PublicID.String()
	because := ReasonRequest{Reason: "fraud review"}
	orgStatus := func(status string, code int) {
		a.post(t, compliance, orgPath+"/status", OrgStatusRequest{Status: status, Reason: "review"}, code)
	}

	orgStatus(statusActive, http.StatusConflict)
	a.post(t, compliance, appPath+"/go-live", nil, http.StatusConflict)
	a.post(t, compliance, appPath+"/suspend", because, http.StatusConflict)
	require.Empty(t, a.actions(t, audit.ScopePlatform, 0))
	require.Empty(t, a.queued(t, app.AppID))
	for range 2 {
		a.post(t, compliance, orgPath+"/kyb", OrgKYBRequest{KYBStatus: kybApproved, KYBCaseRef: ptr("case-1")}, http.StatusOK)
		orgStatus(statusActive, http.StatusOK)
	}

	live := want[AppView](t, a.post(t, riskToken, appPath+"/go-live", nil, http.StatusOK), http.StatusOK)
	require.Equal(t, statusLive, live.Status)
	require.Equal(t, app.AppID, live.WalletAppID)
	again := want[AppView](t, a.post(t, compliance, appPath+"/go-live", nil, http.StatusOK), http.StatusOK)
	require.Equal(t, live.LiveAt, again.LiveAt)
	for range 2 {
		a.post(t, riskToken, appPath+"/suspend", because, http.StatusOK)
	}
	a.post(t, riskToken, appPath+"/go-live", nil, http.StatusConflict)
	for range 2 {
		a.post(t, riskToken, appPath+"/unsuspend", nil, http.StatusOK)
	}
	a.post(t, riskToken, appPath+"/signing/pause", ReasonRequest{Reason: "incident"}, http.StatusOK)
	paused := want[AppView](t, a.post(t, engineer, appPath+"/signing/pause", ReasonRequest{Reason: "another"}, http.StatusOK), http.StatusOK)
	require.Equal(t, risk.ID, *paused.SigningPausedActorID)
	require.Equal(t, "incident", *paused.SigningPausedReason)
	for range 2 {
		resumed := want[AppView](t, a.post(t, engineer, appPath+"/signing/resume", nil, http.StatusOK), http.StatusOK)
		require.Nil(t, resumed.SigningPausedAt)
	}
	for range 2 {
		a.post(t, compliance, appPath+"/close", ReasonRequest{Reason: "offboarded"}, http.StatusOK)
	}
	a.post(t, compliance, appPath+"/unsuspend", nil, http.StatusConflict)
	a.post(t, compliance, appPath+"/go-live", nil, http.StatusConflict)
	orgStatus(statusSuspended, http.StatusOK)
	orgStatus(statusActive, http.StatusOK)
	for range 2 {
		orgStatus(statusClosed, http.StatusOK)
	}
	orgStatus(statusActive, http.StatusConflict)

	orgEvents := []string{"organization.kyb_updated", "organization.status_changed"}
	appEvents := []string{"app.went_live", "app.suspended", "app.unsuspended", "app.signing_paused", "app.signing_resumed", "app.closed"}
	orgTail := []string{"organization.status_changed", "organization.status_changed", "organization.status_changed"}
	require.Equal(t, appEvents, a.actions(t, audit.ScopeApp, app.AppID))
	require.Equal(t, slices.Concat(orgEvents, orgTail), a.actions(t, audit.ScopeOrg, org.ID))
	require.Equal(t, slices.Concat(orgEvents, appEvents, orgTail), a.actions(t, audit.ScopePlatform, 0))
	queued := []string{
		credential.EventBusinessCheckChanged,
		topicStatusChanged, topicStatusChanged, credential.SuspendedEmailTopic, topicStatusChanged,
		credential.EventAppSigningPaused, credential.SigningPausedEmailTopic, credential.EventAppSigningResumed, credential.SigningResumedEmailTopic, topicStatusChanged,
	}
	require.Equal(t, queued, a.queued(t, app.AppID))
	var moves []model.Outbox
	require.NoError(t, a.db.NewSelect().Model(&moves).Where("app_id = ?", app.AppID).Where("topic = ?", topicStatusChanged).Order("id").Scan(a.ctx))
	statuses := make([]string, 0, len(moves))
	for _, row := range moves {
		var sent appStatusEvent
		require.NoError(t, json.Unmarshal(row.Payload, &sent))
		require.Equal(t, app.PublicID, sent.AppID)
		statuses = append(statuses, sent.PreviousStatus+">"+sent.Status)
	}
	require.Equal(t, []string{"draft>live", "live>suspended", "suspended>live", "live>closed"}, statuses)
	var signing []model.Outbox
	require.NoError(t, a.db.NewSelect().Model(&signing).Where("app_id = ?", app.AppID).
		Where("topic in (?)", bun.In([]string{credential.EventAppSigningPaused, credential.EventAppSigningResumed})).Order("id").Scan(a.ctx))
	require.Len(t, signing, 2)
	for _, row := range signing {
		var fields map[string]any
		require.NoError(t, json.Unmarshal(row.Payload, &fields))
		require.Subset(t, []string{"app_id", "paused_at", "actor_type", "actor_id", "reason"}, slices.Collect(maps.Keys(fields)), row.Topic)
		require.Equal(t, audit.ActorPlatformUser, fields["actor_type"], row.Topic)
		require.Equal(t, app.PublicID.String(), fields["app_id"], row.Topic)
	}
	require.Equal(t, signing[0].DedupeKey, signing[1].DedupeKey)
	require.Empty(t, a.actions(t, audit.ScopeApp, other.AppID))
	require.Empty(t, a.queued(t, other.AppID))
	shown := get[AppView](t, a, compliance, "/apps/"+other.PublicID.String())
	require.Equal(t, statusDraft, shown.Status)
	require.Equal(t, other.AppID, shown.WalletAppID)

	detail := get[OrgDetailView](t, a, compliance, orgPath)
	require.Equal(t, statusClosed, detail.Status)
	require.Len(t, detail.Apps, 1)
	require.Equal(t, app.PublicID, detail.Apps[0].ID)
	first := a.call(t, compliance, http.MethodGet, "/organizations?limit=1", nil)
	require.NotContains(t, string(first.Body), `"id":1`)
	page := want[httpapi.List[OrgView]](t, first, http.StatusOK)
	require.Len(t, page.Items, 1)
	rest := get[httpapi.List[OrgView]](t, a, compliance, "/organizations?limit=1&after="+page.Next)
	require.Equal(t, org.PublicID, rest.Items[0].ID)
	for _, missing := range []string{"/organizations/" + uuid.NewString(), "/organizations/1", "/apps/" + uuid.NewString(), "/apps/1"} {
		require.Equal(t, http.StatusNotFound, a.call(t, compliance, http.MethodGet, missing, nil).Status, missing)
	}
	a.post(t, compliance, "/apps/"+uuid.NewString()+"/close", because, http.StatusNotFound)
}

// TestCapabilityRestriction checks staff can set limits without a status change, restrict a capability, which switches its product off and lists it, and lift the restriction.
func TestCapabilityRestriction(t *testing.T) {
	a := newAPI(t)
	risk, riskToken := a.staff(t, authn.StaffRisk)
	_, compliance := a.staff(t, authn.StaffCompliance)
	app, other := a.draftApp(t), a.draftApp(t)
	restricted := func() []string {
		seen := []string{}
		for _, item := range get[httpapi.List[CapabilityView]](t, a, riskToken, "/capabilities").Items {
			seen = append(seen, item.AppID.String()+"/"+item.Capability)
		}
		return seen
	}
	appID := app.PublicID.String()
	require.Empty(t, restricted())

	decide := func(token string, target model.App, capability string, body any, status int) CapabilityView {
		got := a.call(t, token, http.MethodPut, "/apps/"+target.PublicID.String()+"/capabilities/"+capability+"/decision", body)
		return want[CapabilityView](t, got, status)
	}
	enabled := func(target model.App) bool {
		var row model.AppProduct
		require.NoError(t, a.db.NewSelect().Model(&row).Where("app_id = ?", target.AppID).Where("product = ?", "perps").Scan(a.ctx))
		return row.Enabled
	}
	ceiling := decimal.NewFromInt(20)
	limit := DecisionRequest{PlatformStatus: statusActive, MaxLeverageCeiling: &ceiling, Jurisdictions: []string{"NG", "US-NY"}}
	limited := decide(riskToken, app, "perps", limit, http.StatusOK)
	require.Equal(t, statusActive, limited.PlatformStatus)
	require.Equal(t, risk.ID, *limited.DecidedBy)
	repeat := decide(compliance, app, "perps", limit, http.StatusOK)
	require.Equal(t, risk.ID, *repeat.DecidedBy)
	require.Equal(t, limited.DecidedAt, repeat.DecidedAt)
	decide(riskToken, other, "perps", limit, http.StatusOK)
	now := store.Now()
	products := []model.AppProduct{{AppID: app.AppID, Product: "perps", Enabled: true, EnabledAt: &now}, {AppID: other.AppID, Product: "perps", Enabled: true, EnabledAt: &now}}
	_, err := a.db.NewInsert().Model(&products).Exec(a.ctx)
	require.NoError(t, err)

	decide(riskToken, app, "perps", DecisionRequest{PlatformStatus: capabilityRestricted}, http.StatusUnprocessableEntity)
	decide(riskToken, app, "perps", map[string]any{"platform_status": "rejected", "reason": "no"}, http.StatusBadRequest)
	decide(riskToken, app, "options", limit, http.StatusNotFound)
	require.True(t, enabled(app))
	for range 2 {
		blocked := decide(riskToken, app, "perps", DecisionRequest{PlatformStatus: capabilityRestricted, Reason: ptr("licence under review")}, http.StatusOK)
		require.Equal(t, capabilityRestricted, blocked.PlatformStatus)
	}
	require.False(t, enabled(app))
	require.True(t, enabled(other))
	require.Equal(t, []string{appID + "/perps"}, restricted())
	decide(riskToken, app, "perps", limit, http.StatusOK)
	require.False(t, enabled(app))
	require.Empty(t, restricted())

	require.Equal(t, []string{"app.capability_decided", "app.capability_decided", "app.product_disabled", "app.capability_decided"}, a.actions(t, audit.ScopeApp, app.AppID))
	decided := []string{
		topicCapabilityDecided,
		topicCapabilityDecided, credential.EventAppProductRestricted, credential.CapabilityEmailTopic,
		topicCapabilityDecided, credential.EventAppProductRestored, credential.CapabilityEmailTopic,
	}
	require.Equal(t, decided, a.queued(t, app.AppID))
	var blocked credential.ProductEvent
	a.payload(t, app.AppID, credential.EventAppProductRestricted, &blocked)
	require.Equal(t, credential.ProductEvent{AppID: app.PublicID, Product: "perps", Status: capabilityRestricted, Reason: "licence under review", ChangedAt: blocked.ChangedAt}, blocked)
	var restored credential.ProductEvent
	a.payload(t, app.AppID, credential.EventAppProductRestored, &restored)
	require.Equal(t, statusActive, restored.Status)
	require.True(t, ceiling.Equal(*restored.MaxLeverage))
	require.Equal(t, []string{"NG", "US-NY"}, restored.Jurisdictions)
	require.Equal(t, []string{"app.capability_decided"}, a.actions(t, audit.ScopeApp, other.AppID))
}

// TestMarketCatalog checks that a market is added once however often it is sent, a different repeat is refused, its product cannot change and the listing shows the estimated mark.
func TestMarketCatalog(t *testing.T) {
	a := newAPI(t)
	_, engineer := a.staff(t, authn.StaffEngineer)
	body := map[string]string{"venue": "hyperliquid", "product": "perps", "symbol": "BTC-USD", "venue_max_leverage": "50"}
	first := want[MarketView](t, a.post(t, engineer, "/markets", body, http.StatusCreated), http.StatusCreated)
	require.Equal(t, first.ID, want[MarketView](t, a.post(t, engineer, "/markets", body, http.StatusOK), http.StatusOK).ID)
	body["venue_max_leverage"] = "40"
	a.post(t, engineer, "/markets", body, http.StatusConflict)

	patch := func(id uuid.UUID, change map[string]string, status int) MarketView {
		return want[MarketView](t, a.call(t, engineer, http.MethodPatch, "/markets/"+id.String(), change), status)
	}
	patch(first.ID, map[string]string{"product": "spot"}, http.StatusUnprocessableEntity)
	patch(store.NewID(), map[string]string{"status": "delisted"}, http.StatusNotFound)
	for range 2 {
		updated := patch(first.ID, map[string]string{"status": "reduce_only", "venue_max_leverage": "25"}, http.StatusOK)
		require.Equal(t, "reduce_only", updated.Status)
		require.True(t, decimal.NewFromInt(25).Equal(*updated.VenueMaxLeverage))
	}
	require.Equal(t, []string{"market.created", "market.updated"}, a.actions(t, audit.ScopePlatform, 0))
	require.Len(t, get[httpapi.List[MarketView]](t, a, engineer, "/markets?venue=hyperliquid&status=reduce_only").Items, 1)

	require.False(t, first.MetricsEstimated)
	_, err := a.db.NewUpdate().Model((*model.Market)(nil)).Set("metrics_estimated = true").Where("id = ?", first.ID).Exec(context.Background())
	require.NoError(t, err)
	listed := get[httpapi.List[MarketView]](t, a, engineer, "/markets?venue=hyperliquid").Items
	require.Len(t, listed, 1)
	require.True(t, listed[0].MetricsEstimated, "the catalog listing shows the estimated mark")
}

// TestStaffWritesOwnMarkets checks staff adds and changes take a market from the sync, and a change can hand it back.
func TestStaffWritesOwnMarkets(t *testing.T) {
	a := newAPI(t)
	_, engineer := a.staff(t, authn.StaffEngineer)
	created := want[MarketView](t, a.post(t, engineer, "/markets", map[string]string{"venue": "phoenix", "product": "perps", "symbol": "ETH"}, http.StatusCreated), http.StatusCreated)
	require.Equal(t, model.MarketSourceStaff, created.StatusSource)

	var seeded model.Market
	require.NoError(t, a.db.NewSelect().Model(&seeded).Where("venue = 'jupiter'").Where("symbol = 'SOL/USDC'").Scan(a.ctx))
	require.Equal(t, model.MarketSourceSync, seeded.StatusSource)
	body := map[string]string{"venue": "jupiter", "product": "spot", "symbol": "SOL/USDC"}
	for range 2 {
		taken := want[MarketView](t, a.post(t, engineer, "/markets", body, http.StatusOK), http.StatusOK)
		require.Equal(t, seeded.ID, taken.ID)
		require.Equal(t, model.MarketSourceStaff, taken.StatusSource)
	}

	a.exec(t, "update market set status_source = 'sync', missing_count = 2 where id = ?", seeded.ID)
	patch := func(change map[string]string) MarketView {
		return want[MarketView](t, a.call(t, engineer, http.MethodPatch, "/markets/"+seeded.ID.String(), change), http.StatusOK)
	}
	locked := patch(map[string]string{"status": "listed"})
	require.Equal(t, model.MarketSourceStaff, locked.StatusSource, "an unchanged status still takes the market")
	handed := patch(map[string]string{"status_source": "sync"})
	require.Equal(t, model.MarketSourceSync, handed.StatusSource)
	require.Zero(t, handed.MissingCount)
	require.Equal(t, http.StatusBadRequest, a.call(t, engineer, http.MethodPatch, "/markets/"+seeded.ID.String(), map[string]string{"status_source": "robot"}).Status)
	require.Equal(t, []string{"market.created", "market.updated", "market.updated", "market.updated"}, a.actions(t, audit.ScopePlatform, 0))
}

// TestSpotMarketLeverage checks that a spot market, such as a jupiter stock, always keeps a venue leverage limit of 1.
func TestSpotMarketLeverage(t *testing.T) {
	a := newAPI(t)
	_, engineer := a.staff(t, authn.StaffEngineer)
	body := map[string]string{"venue": "jupiter", "product": "spot", "symbol": "AAPLX-USDC"}
	first := want[MarketView](t, a.post(t, engineer, "/markets", body, http.StatusCreated), http.StatusCreated)
	require.True(t, decimal.NewFromInt(1).Equal(*first.VenueMaxLeverage))
	body["venue_max_leverage"] = "1"
	require.Equal(t, first.ID, want[MarketView](t, a.post(t, engineer, "/markets", body, http.StatusOK), http.StatusOK).ID)
	body["symbol"], body["venue_max_leverage"] = "SOL-USDC", "2"
	a.post(t, engineer, "/markets", body, http.StatusUnprocessableEntity)

	patch := func(change map[string]string, status int) MarketView {
		return want[MarketView](t, a.call(t, engineer, http.MethodPatch, "/markets/"+first.ID.String(), change), status)
	}
	patch(map[string]string{"venue_max_leverage": "3"}, http.StatusUnprocessableEntity)
	updated := patch(map[string]string{"status": "reduce_only", "venue_max_leverage": "1"}, http.StatusOK)
	require.True(t, decimal.NewFromInt(1).Equal(*updated.VenueMaxLeverage))
	require.Len(t, get[httpapi.List[MarketView]](t, a, engineer, "/markets?venue=jupiter&product=spot&status=reduce_only").Items, 1)
}

// TestAccessGrants walks a break-glass grant from approval to revocation and expiry, and checks that an app's audit detail opens only for its live holder.
func TestAccessGrants(t *testing.T) {
	a := newAPI(t)
	admin, adminToken := a.staff(t, authn.StaffAdmin)
	support, supportToken := a.staff(t, authn.StaffSupport)
	_, riskToken := a.staff(t, authn.StaffRisk)
	app, other := a.draftApp(t), a.draftApp(t)
	dataStatus := func(token string, target model.App) int {
		return a.call(t, token, http.MethodGet, "/apps/"+target.PublicID.String()+"/data/audit-events", nil).Status
	}
	require.Equal(t, http.StatusForbidden, dataStatus(adminToken, app))
	require.Equal(t, http.StatusForbidden, dataStatus(supportToken, app))

	tooLong := grantRequest(support.ID, app)
	tooLong.ExpiresIn = 8*3600 + 1
	write := grantRequest(admin.ID, app)
	write.Scope = authn.GrantWrite
	a.post(t, adminToken, "/access-grants", grantRequest(admin.ID, app), http.StatusUnprocessableEntity)
	a.post(t, adminToken, "/access-grants", tooLong, http.StatusUnprocessableEntity)
	a.post(t, supportToken, "/access-grants", write, http.StatusForbidden)
	noKey := a.call(t, adminToken, http.MethodPost, "/access-grants", grantRequest(support.ID, app), "")
	require.Equal(t, http.StatusBadRequest, noKey.Status)
	require.Empty(t, a.actions(t, audit.ScopeApp, app.AppID))

	key := uuid.NewString()
	grant := want[GrantView](t, a.call(t, adminToken, http.MethodPost, "/access-grants", grantRequest(support.ID, app), key), http.StatusCreated)
	require.Equal(t, admin.ID, grant.ApprovedBy)
	require.Equal(t, time.Hour, grant.ExpiresAt.Sub(grant.CreatedAt))
	replayed := want[GrantView](t, a.call(t, adminToken, http.MethodPost, "/access-grants", grantRequest(support.ID, app), key), http.StatusCreated)
	require.Equal(t, grant.ID, replayed.ID)
	require.Equal(t, []string{"access_grant.approved"}, a.actions(t, audit.ScopeApp, app.AppID))
	require.Len(t, get[httpapi.List[GrantView]](t, a, riskToken, "/access-grants?live=true&app_id="+app.PublicID.String()).Items, 1)

	events := get[httpapi.List[AuditEventView]](t, a, supportToken, "/apps/"+app.PublicID.String()+"/data/audit-events").Items
	require.Len(t, events, 1)
	require.NotNil(t, events[0].Detail)
	require.Equal(t, http.StatusForbidden, dataStatus(supportToken, other))
	require.Equal(t, http.StatusForbidden, dataStatus(adminToken, app))
	for _, e := range get[httpapi.List[AuditEventView]](t, a, riskToken, "/audit-events?scope_type=app&scope_id="+app.PublicID.String()).Items {
		require.Nil(t, e.Detail)
	}

	revoke := "/access-grants/" + grant.ID.String() + "/revoke"
	a.post(t, riskToken, revoke, nil, http.StatusForbidden)
	a.post(t, adminToken, "/access-grants/"+uuid.NewString()+"/revoke", nil, http.StatusNotFound)
	revoked := want[GrantView](t, a.post(t, supportToken, revoke, nil, http.StatusOK), http.StatusOK)
	again := want[GrantView](t, a.post(t, adminToken, revoke, nil, http.StatusOK), http.StatusOK)
	require.Equal(t, revoked.RevokedAt, again.RevokedAt)
	require.Equal(t, http.StatusForbidden, dataStatus(supportToken, app))
	require.Equal(t, []string{"access_grant.approved", "access_grant.revoked"}, a.actions(t, audit.ScopeApp, app.AppID))

	second := want[GrantView](t, a.post(t, adminToken, "/access-grants", grantRequest(support.ID, app), http.StatusCreated), http.StatusCreated)
	require.Equal(t, http.StatusOK, dataStatus(supportToken, app))
	a.exec(t, "update platform_access_grant set created_at = created_at - interval '2 hours', approved_at = approved_at - interval '2 hours', expires_at = expires_at - interval '2 hours' where id = ?", second.ID)
	require.Equal(t, http.StatusForbidden, dataStatus(supportToken, app))
	require.Empty(t, get[httpapi.List[GrantView]](t, a, riskToken, "/access-grants?live=true").Items)
}

// TestStaffActionsEmail checks each staff action that concerns a business emails the right people once through the real workers and the kit's in-memory sender, however often the action or the workers run again.
func TestStaffActionsEmail(t *testing.T) {
	a := newAPI(t)
	_, compliance := a.staff(t, authn.StaffCompliance)
	_, riskToken := a.staff(t, authn.StaffRisk)
	support, _ := a.staff(t, authn.StaffSupport)
	_, adminToken := a.staff(t, authn.StaffAdmin)
	org := a.org(t, statusPending, "in_review")
	owner, admin := testdb.ConsoleUser(t, a.db), testdb.ConsoleUser(t, a.db)
	testdb.Member(t, a.db, org, owner, authn.RoleOwner)
	testdb.Member(t, a.db, org, admin, authn.RoleAdmin)
	app := testdb.App(t, a.db, org)
	orgPath, appPath := "/organizations/"+org.PublicID.String(), "/apps/"+app.PublicID.String()

	sender := email.NewMemorySender()
	mailer, err := email.NewMailer(sender, email.Config{AppURL: "https://platform.ultrafinance.xyz"})
	require.NoError(t, err)
	sent := func() map[string][]string {
		for range 2 {
			_, err := notice.NewMailer(a.db.DB, mailer, zap.NewNop()).RunOnce(a.ctx)
			require.NoError(t, err)
			_, err = webhook.New(a.db.DB, nil, mailer, zap.NewNop(), webhook.Config{Batch: 50}).RunOnce(a.ctx)
			require.NoError(t, err)
		}
		out := map[string][]string{}
		for _, msg := range sender.Messages() {
			out[msg.Subject] = append(out[msg.Subject], msg.To)
		}
		return out
	}
	both := []string{owner.Email, admin.Email}

	a.post(t, compliance, orgPath+"/kyb", OrgKYBRequest{KYBStatus: kybRejected}, http.StatusUnprocessableEntity)
	for range 2 {
		a.post(t, compliance, orgPath+"/kyb", OrgKYBRequest{KYBStatus: kybRejected, Reason: "the registration document is unreadable"}, http.StatusOK)
	}
	a.post(t, compliance, orgPath+"/kyb", OrgKYBRequest{KYBStatus: "in_review"}, http.StatusOK)
	for range 2 {
		a.post(t, compliance, orgPath+"/kyb", OrgKYBRequest{KYBStatus: kybApproved}, http.StatusOK)
	}
	var checks []string
	require.NoError(t, a.db.NewSelect().Model((*model.Outbox)(nil)).ColumnExpr("payload->>'previous_status' || '>' || (payload->>'status')").
		Where("app_id = ?", app.AppID).Where("topic = ?", credential.EventBusinessCheckChanged).Order("id").Scan(a.ctx, &checks))
	require.Equal(t, []string{"in_review>rejected", "rejected>in_review", "in_review>approved"}, checks)
	a.post(t, compliance, orgPath+"/status", OrgStatusRequest{Status: statusActive, Reason: "verified"}, http.StatusOK)
	a.post(t, riskToken, appPath+"/go-live", nil, http.StatusOK)
	for range 2 {
		a.post(t, riskToken, appPath+"/suspend", ReasonRequest{Reason: "fraud review"}, http.StatusOK)
	}
	a.post(t, riskToken, appPath+"/unsuspend", nil, http.StatusOK)
	for range 2 {
		a.post(t, riskToken, appPath+"/signing/pause", ReasonRequest{Reason: "incident"}, http.StatusOK)
	}
	for range 2 {
		a.post(t, riskToken, appPath+"/signing/resume", nil, http.StatusOK)
	}
	decide := func(capability string, body DecisionRequest) {
		for range 2 {
			got := a.call(t, riskToken, http.MethodPut, appPath+"/capabilities/"+capability+"/decision", body)
			require.Equal(t, http.StatusOK, got.Status, string(got.Body))
		}
	}
	ceiling := decimal.NewFromInt(10)
	decide("perps", DecisionRequest{PlatformStatus: statusActive})
	decide("perps", DecisionRequest{PlatformStatus: statusActive, MaxLeverageCeiling: &ceiling})
	decide("perps", DecisionRequest{PlatformStatus: capabilityRestricted, Reason: ptr("licence under review")})
	decide("perps", DecisionRequest{PlatformStatus: statusActive, MaxLeverageCeiling: &ceiling})
	decide("copy_trading", DecisionRequest{PlatformStatus: statusActive})
	decide("copy_trading", DecisionRequest{PlatformStatus: capabilityRestricted, Reason: ptr("no licence on file")})
	decide("copy_trading", DecisionRequest{PlatformStatus: statusActive})
	key := uuid.NewString()
	for range 2 {
		got := a.call(t, adminToken, http.MethodPost, "/access-grants", grantRequest(support.ID, app), key)
		require.Equal(t, http.StatusCreated, got.Status, string(got.Body))
	}

	want := map[string][]string{
		"We could not verify " + org.DisplayName:          {owner.Email},
		org.DisplayName + " is verified":                  {owner.Email},
		app.Name + " has been suspended":                  both,
		"Signing is paused for " + app.Name:               both,
		"Signing has resumed for " + app.Name:             both,
		"Perps is restricted for " + app.Name:             both,
		"Perps is available again for " + app.Name:        both,
		"Copy trading is restricted for " + app.Name:      both,
		"Copy trading is available again for " + app.Name: both,
		"UltraFinance staff opened access to " + app.Name: {owner.Email},
	}
	got := sent()
	require.Len(t, got, len(want))
	for subject, to := range want {
		require.ElementsMatch(t, to, got[subject], subject)
	}
	require.Equal(t, got, sent())
	for _, msg := range sender.Messages() {
		switch msg.Subject {
		case "We could not verify " + org.DisplayName:
			require.Contains(t, msg.Text, "the registration document is unreadable")
			require.Contains(t, msg.HTML, "https://platform.ultrafinance.xyz/verification")
		case app.Name + " has been suspended":
			require.Contains(t, msg.Text, "fraud review")
		case "UltraFinance staff opened access to " + app.Name:
			require.Contains(t, msg.Text, "SUP-42")
			require.Contains(t, msg.Text, "Read only")
		}
	}
}

// sentCheck has an owner of the organization fill in a business check with both required documents and send it, and returns the check.
func (a api) sentCheck(t *testing.T, org model.Organization) businesscheck.Response {
	t.Helper()
	owner := testdb.ConsoleUser(t, a.db)
	testdb.Member(t, a.db, org, owner, authn.RoleOwner)
	by := businesscheck.Caller{UserID: owner.ID, Organization: org, Actor: audit.Actor{Type: audit.ActorConsoleUser, ID: owner.ID.String()}}
	svc := businesscheck.NewService(a.db.DB, a.files, zap.NewNop())
	people := []businesscheck.Person{{FullName: "Ada Obi", Role: "owner"}}
	_, err := svc.Save(a.ctx, by, businesscheck.SaveRequest{LegalName: "Kora Markets Ltd", CountryOfRegistration: "PT", People: people})
	require.NoError(t, err)
	for kind, file := range map[string]string{businesscheck.KindCertificate: "%PDF-1.7 certificate", businesscheck.KindProofOfAddress: "%PDF-1.7 address"} {
		_, _, err = svc.AddDocument(a.ctx, by, businesscheck.UploadRequest{Kind: kind, FileName: kind + ".pdf", ContentBase64: base64.StdEncoding.EncodeToString([]byte(file))})
		require.NoError(t, err)
	}
	out, err := svc.Submit(a.ctx, by)
	require.NoError(t, err)
	return out
}

// download follows a document link and returns the recorded answer.
func (a api) download(t *testing.T, link string) *httptest.ResponseRecorder {
	t.Helper()
	parsed, err := url.Parse(link)
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	a.engine.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, parsed.Path, nil))
	return rec
}

// TestBusinessCheckReview walks staff through a sent business check: the queue, a document link, asking for more documents, a rejection, and an approval that verifies the organization and takes its apps live, each refused from the wrong state and unchanged when repeated.
func TestBusinessCheckReview(t *testing.T) {
	a := newAPI(t)
	_, compliance := a.staff(t, authn.StaffCompliance)
	_, support := a.staff(t, authn.StaffSupport)
	org := a.org(t, statusPending, "not_started")
	app, second := testdb.App(t, a.db, org), testdb.App(t, a.db, org)
	path := "/organizations/" + org.PublicID.String() + "/business-check"

	unstarted := get[CheckView](t, a, support, path)
	require.Equal(t, businesscheck.StatusNotStarted, unstarted.Status)
	a.post(t, compliance, path+"/approve", nil, http.StatusNotFound)
	sent := a.sentCheck(t, org)
	require.Len(t, sent.Documents, 2)

	queue := get[httpapi.List[CheckView]](t, a, support, "/business-checks?status=submitted")
	require.Len(t, queue.Items, 1)
	require.Equal(t, org.PublicID, queue.Items[0].Organization.ID)
	require.Equal(t, "Kora Markets Ltd", queue.Items[0].LegalName)
	require.Len(t, queue.Items[0].Documents, 2)
	require.Empty(t, get[httpapi.List[CheckView]](t, a, support, "/business-checks?status=approved").Items)
	require.Equal(t, http.StatusBadRequest, a.call(t, support, http.MethodGet, "/business-checks?status=nope", nil).Status)

	linkPath := path + "/documents/" + sent.Documents[0].ID.String() + "/link"
	a.post(t, support, linkPath, nil, http.StatusForbidden)
	a.post(t, compliance, path+"/documents/"+uuid.NewString()+"/link", nil, http.StatusNotFound)
	link := want[DocumentLinkView](t, a.post(t, compliance, linkPath, nil, http.StatusOK), http.StatusOK)
	require.WithinDuration(t, time.Now().Add(documentLinkTTL), link.ExpiresAt, time.Minute)
	file := a.download(t, link.URL)
	require.Equal(t, http.StatusOK, file.Code)
	require.Equal(t, "application/pdf", file.Header().Get("Content-Type"))
	require.Contains(t, file.Header().Get(headerDisposition), "attachment")
	require.Equal(t, "nosniff", file.Header().Get(headerNoSniff))
	require.True(t, bytes.HasPrefix(file.Body.Bytes(), []byte("%PDF-1.7")))
	require.Equal(t, http.StatusNotFound, a.download(t, link.URL+"x").Code)
	a.exec(t, "update business_check_document set removed_at = now() where id = ?", sent.Documents[0].ID)
	require.Equal(t, http.StatusNotFound, a.download(t, link.URL).Code)
	a.exec(t, "update business_check_document set removed_at = null where id = ?", sent.Documents[0].ID)

	a.post(t, compliance, path+"/request-documents", RequestDocumentsRequest{Needed: " "}, http.StatusUnprocessableEntity)
	a.post(t, compliance, path+"/request-documents", RequestDocumentsRequest{Needed: "x", UploadBy: "soon"}, http.StatusBadRequest)
	ask := RequestDocumentsRequest{Needed: "A bank statement from the last three months", UploadBy: "2026-12-31"}
	for range 2 {
		asked := want[CheckView](t, a.post(t, compliance, path+"/request-documents", ask, http.StatusOK), http.StatusOK)
		require.Equal(t, businesscheck.StatusDocumentsNeeded, asked.Status)
		require.Equal(t, ask.Needed, *asked.DocumentsNeeded)
		require.Equal(t, ask.UploadBy, *asked.UploadBy)
	}
	a.post(t, compliance, path+"/approve", nil, http.StatusConflict)
	a.post(t, compliance, path+"/reject", ReasonRequest{}, http.StatusBadRequest)
	for range 2 {
		rejected := want[CheckView](t, a.post(t, compliance, path+"/reject", ReasonRequest{Reason: "the certificate is unreadable"}, http.StatusOK), http.StatusOK)
		require.Equal(t, businesscheck.StatusRejected, rejected.Status)
		require.Equal(t, "the certificate is unreadable", *rejected.RejectionReason)
		require.Equal(t, kybRejected, rejected.Organization.KYBStatus)
	}
	a.post(t, compliance, path+"/request-documents", ask, http.StatusConflict)
	a.post(t, compliance, path+"/approve", nil, http.StatusConflict)

	require.Equal(t, businesscheck.StatusSubmitted, a.sentCheck(t, org).Status)
	a.post(t, support, path+"/approve", nil, http.StatusForbidden)
	for range 2 {
		approved := want[CheckView](t, a.post(t, compliance, path+"/approve", nil, http.StatusOK), http.StatusOK)
		require.Equal(t, businesscheck.StatusApproved, approved.Status)
		require.False(t, approved.Editable)
		require.Equal(t, kybApproved, approved.Organization.KYBStatus)
		require.Equal(t, statusActive, approved.Organization.Status)
	}
	a.post(t, compliance, path+"/reject", ReasonRequest{Reason: "changed our mind"}, http.StatusConflict)
	for _, live := range []model.App{app, second} {
		got := get[AppView](t, a, support, "/apps/"+live.PublicID.String())
		require.Equal(t, statusLive, got.Status)
		require.NotNil(t, got.LiveAt)
		require.Equal(t, []string{"app.went_live"}, a.actions(t, audit.ScopeApp, live.AppID))
		checkChanged := credential.EventBusinessCheckChanged
		require.Equal(t, []string{checkChanged, checkChanged, checkChanged, checkChanged, topicStatusChanged}, a.queued(t, live.AppID))
	}
	orgTrail := []string{
		"business_check.updated", "business_check.document_added", "business_check.document_added", "business_check.submitted",
		"business_check.document_opened", "business_check.documents_requested", "organization.kyb_updated",
		"business_check.submitted", "organization.kyb_updated", "organization.status_changed",
	}
	require.Equal(t, orgTrail, a.actions(t, audit.ScopeOrg, org.ID))
	var names []string
	require.NoError(t, a.db.NewRaw("select name from console_email where organization_id = ? order by created_at, name", org.ID).Scan(a.ctx, &names))
	require.ElementsMatch(t, []string{email.BusinessSubmitted, email.BusinessDocumentsNeeded, email.BusinessRejected, email.BusinessSubmitted, email.BusinessVerified}, names)
}

// TestAuditChains checks that each trail holds only its own events and verifies clean, and that a changed, removed or re-headed chain is reported at the right place.
func TestAuditChains(t *testing.T) {
	a := newAPI(t)
	_, compliance := a.staff(t, authn.StaffCompliance)
	org := a.org(t, statusActive, "in_review")
	app := testdb.App(t, a.db, org)
	other := a.draftApp(t)
	orgPath, appPath := "/organizations/"+org.PublicID.String(), "/apps/"+app.PublicID.String()
	a.post(t, compliance, orgPath+"/kyb", OrgKYBRequest{KYBStatus: kybApproved}, http.StatusOK)
	a.post(t, compliance, orgPath+"/status", OrgStatusRequest{Status: statusSuspended, Reason: "review"}, http.StatusOK)
	a.post(t, compliance, orgPath+"/status", OrgStatusRequest{Status: statusActive, Reason: "cleared"}, http.StatusOK)
	a.post(t, compliance, appPath+"/go-live", nil, http.StatusOK)
	a.post(t, compliance, appPath+"/suspend", ReasonRequest{Reason: "review"}, http.StatusOK)
	a.post(t, compliance, appPath+"/unsuspend", nil, http.StatusOK)
	a.post(t, compliance, "/apps/"+other.PublicID.String()+"/go-live", nil, http.StatusOK)

	platformTrail := "scope_type=platform"
	orgTrail := "scope_type=org&scope_id=" + org.PublicID.String()
	appTrail := "scope_type=app&scope_id=" + app.PublicID.String()
	otherTrail := "scope_type=app&scope_id=" + other.PublicID.String()
	verify := func(trail string) VerifyView {
		return get[VerifyView](t, a, compliance, "/audit/verify?"+trail)
	}
	for trail, events := range map[string]int{platformTrail: 7, orgTrail: 3, appTrail: 3, otherTrail: 1} {
		got := verify(trail)
		require.True(t, got.OK, got.Problem)
		require.True(t, got.ReachedHead)
		require.Equal(t, events, got.Checked, trail)
	}
	step := verify(platformTrail + "&from_seq=3&limit=2")
	require.True(t, step.OK, step.Problem)
	require.False(t, step.ReachedHead)
	require.EqualValues(t, 4, step.ToSeq)
	listed := get[httpapi.List[AuditEventView]](t, a, compliance, "/audit-events?"+appTrail).Items
	require.Len(t, listed, 3)
	require.Equal(t, "app.unsuspended", listed[0].Action)

	a.exec(t, "update audit_event set reason = 'edited' where scope_type = 'platform' and seq = 2")
	a.exec(t, "delete from audit_event_detail where scope_type = 'app' and scope_id = ? and seq = 2", app.AppID)
	a.exec(t, "delete from audit_event where scope_type = 'app' and scope_id = ? and seq = 2", app.AppID)
	a.exec(t, "update audit_chain_head set hash = '\\xdeadbeef' where scope_type = 'org' and scope_id = ?", org.ID)
	for trail, broken := range map[string]int64{platformTrail: 2, appTrail: 2, orgTrail: 3} {
		got := verify(trail)
		require.False(t, got.OK, trail)
		require.NotNil(t, got.FirstBrokenSeq, trail)
		require.Equal(t, broken, *got.FirstBrokenSeq, got.Problem)
		require.NotEmpty(t, got.Problem)
	}
	require.True(t, verify(otherTrail).OK)
}

// TestWhoMayCall checks, for every write and tenant trail, that no token is refused and exactly the allowed roles are let through, while reads stay open to all staff.
func TestWhoMayCall(t *testing.T) {
	a := newAPI(t)
	org := a.org(t, statusActive, kybApproved)
	app := testdb.App(t, a.db, org)
	target := testdb.PlatformUser(t, a.db, authn.StaffSupport)
	tokens := map[string]string{}
	for _, role := range allRoles {
		_, tokens[role] = a.staff(t, role)
	}
	market := want[MarketView](t, a.post(t, tokens[authn.StaffEngineer], "/markets", CreateMarketRequest{Venue: "venue", Product: "spot", Symbol: "ETH"}, http.StatusCreated), http.StatusCreated)
	appPath := "/apps/" + app.PublicID.String()
	orgPath := "/organizations/" + org.PublicID.String()
	reason := ReasonRequest{Reason: "role matrix"}
	checked := a.org(t, statusPending, "not_started")
	check := a.sentCheck(t, checked)
	checkPath := "/organizations/" + checked.PublicID.String() + "/business-check"
	review := []string{authn.StaffCompliance, authn.StaffRisk}
	killSwitch := []string{authn.StaffRisk, authn.StaffEngineer}

	routes := []struct {
		name, method, path string
		body               any
		allowed            []string
	}{
		{"create staff", http.MethodPost, "/platform-users", CreateStaffRequest{ID: store.NewID(), Email: "someone@example.com", FullName: "Someone", Role: authn.StaffSupport}, nil},
		{"update staff", http.MethodPatch, "/platform-users/" + target.ID.String(), UpdateStaffRequest{FullName: ptr("Renamed")}, nil},
		{"organization status", http.MethodPost, orgPath + "/status", OrgStatusRequest{Status: statusActive, Reason: "check"}, []string{authn.StaffCompliance}},
		{"organization kyb", http.MethodPost, orgPath + "/kyb", OrgKYBRequest{KYBStatus: kybApproved}, []string{authn.StaffCompliance}},
		{"ask for documents", http.MethodPost, checkPath + "/request-documents", RequestDocumentsRequest{Needed: "a bank statement"}, []string{authn.StaffCompliance}},
		{"open a document", http.MethodPost, checkPath + "/documents/" + check.Documents[0].ID.String() + "/link", nil, []string{authn.StaffCompliance}},
		{"reject business check", http.MethodPost, checkPath + "/reject", reason, []string{authn.StaffCompliance}},
		{"go live", http.MethodPost, appPath + "/go-live", nil, review},
		{"suspend", http.MethodPost, appPath + "/suspend", reason, review},
		{"unsuspend", http.MethodPost, appPath + "/unsuspend", nil, review},
		{"pause signing", http.MethodPost, appPath + "/signing/pause", reason, killSwitch},
		{"resume signing", http.MethodPost, appPath + "/signing/resume", nil, killSwitch},
		{"decide capability", http.MethodPut, appPath + "/capabilities/spot/decision", DecisionRequest{PlatformStatus: statusActive}, review},
		{"create market", http.MethodPost, "/markets", CreateMarketRequest{Venue: "venue", Product: "spot", Symbol: "BTC"}, []string{authn.StaffEngineer}},
		{"update market", http.MethodPatch, "/markets/" + market.ID.String(), UpdateMarketRequest{Status: ptr("listed")}, []string{authn.StaffEngineer, authn.StaffRisk}},
		{"organization audit trail", http.MethodGet, "/audit-events?scope_type=org&scope_id=" + org.PublicID.String(), nil, review},
		{"app audit trail", http.MethodGet, "/audit-events?scope_type=app&scope_id=" + app.PublicID.String(), nil, review},
		{"app chain check", http.MethodGet, "/audit/verify?scope_type=app&scope_id=" + app.PublicID.String(), nil, review},
		{"close app", http.MethodPost, appPath + "/close", reason, review},
	}
	for _, route := range routes {
		t.Run(route.name, func(t *testing.T) {
			require.Equal(t, http.StatusUnauthorized, a.call(t, "", route.method, route.path, route.body).Status)
			for _, role := range allRoles {
				got := a.call(t, tokens[role], route.method, route.path, route.body)
				if role == authn.StaffAdmin || slices.Contains(route.allowed, role) {
					require.Contains(t, []int{http.StatusOK, http.StatusCreated}, got.Status, role+" "+string(got.Body))
					continue
				}
				require.Equal(t, http.StatusForbidden, got.Status, role+" "+string(got.Body))
			}
		})
	}
	reads := []string{"/me", "/platform-users", "/organizations", orgPath, "/business-checks", checkPath, "/apps", appPath, appPath + "/usage", appPath + "/capabilities", "/capabilities", "/markets", "/access-grants", "/audit-events?scope_type=platform", "/audit/verify?scope_type=platform"}
	for _, path := range reads {
		require.Equal(t, http.StatusUnauthorized, a.call(t, "", http.MethodGet, path, nil).Status, path)
		require.Equal(t, http.StatusOK, a.call(t, tokens[authn.StaffSupport], http.MethodGet, path, nil).Status, path)
	}
}
