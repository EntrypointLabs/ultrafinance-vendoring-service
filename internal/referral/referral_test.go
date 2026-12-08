// End-to-end tests: every step is a real HTTP request through the real router and sign-in checks against a real
// Postgres. They walk settings versions, codes and referrals, check self-referral, reverse links and shared
// signals, who may call what, that one app cannot reach another, and that repeats change nothing.

package referral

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
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/testdb"
)

// These are the API paths the tests call.
const (
	codesAPI     = "/v1/referral-codes"
	referralsAPI = "/v1/referrals"
)

// world is one live app behind the router, with an admin session and a live secret API key that can read and write referrals.
type world struct {
	db         *postgres.DB
	h          http.Handler
	org        model.Organization
	app        model.App
	admin, key string
}

// newWorld creates a fresh database, the real router with this package's routes and one app on it.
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
	httpapi.Register(engine, httpapi.Deps{DB: db, Log: zap.NewNop(), Cfg: cfg, Errors: httpapi.NewErrorMapper()}, guards, "{}", Register)
	return addWorld(t, db, engine)
}

// addWorld adds another organization and live app behind the same router.
func addWorld(t *testing.T, db *postgres.DB, h http.Handler) world {
	t.Helper()
	w := world{db: db, h: h, org: testdb.Organization(t, db)}
	w.app = testdb.LiveApp(t, db, w.org)
	w.admin = signIn(t, w, authn.RoleAdmin, true)
	w.key = addKey(t, w, apikey.KindSecret, apikey.ScopeReferralRead, apikey.ScopeReferralWrite)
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
	user := testdb.ConsoleUser(t, w.db)
	key := model.APIKey{AppID: w.app.AppID, ID: store.NewID(), Kind: kind, Label: "test", Scopes: scopes, CreatedBy: user.ID}
	keySecret := secret.Token(40)
	if kind == apikey.KindPublishable {
		key.KeyID, key.AllowedOrigins = "uf_pk_test_"+secret.Token(20), []string{"https://app.example"}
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

// addCustomer inserts an active, risk-clear customer of the world's app after applying the change.
func addCustomer(t *testing.T, w world, change func(*model.Customer)) model.Customer {
	t.Helper()
	ref := make([]byte, 32)
	_, err := rand.Read(ref)
	require.NoError(t, err)
	c := model.Customer{AppID: w.app.AppID, ID: store.NewID(), RefHMAC: ref, HMACKeyVersion: 1}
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
	req.Header.Set("Origin", "https://app.example")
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

// ask sends one request with a fresh Idempotency-Key, checks the status and returns the decoded answer.
func ask[T any](t *testing.T, w world, method, path, token string, body any, want int) T {
	t.Helper()
	rec := call(t, w.h, method, path, token, uuid.NewString(), body)
	require.Equal(t, want, rec.Code, "%s %s: %s", method, path, rec.Body.String())
	var out T
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	return out
}

// expect sends one request with a fresh Idempotency-Key and fails the test unless the answer has the wanted status and message.
func expect(t *testing.T, w world, method, path, token string, body any, want int, message string) {
	t.Helper()
	rec := call(t, w.h, method, path, token, uuid.NewString(), body)
	require.Equal(t, want, rec.Code, "%s %s: %s", method, path, rec.Body.String())
	require.Contains(t, rec.Body.String(), message)
}

// dec returns a pointer to the decimal written as text.
func dec(s string) *decimal.Decimal {
	d := decimal.RequireFromString(s)
	return &d
}

// validSettings returns referral settings with every reward switched on.
func validSettings() settingsRequest {
	return settingsRequest{
		Enabled: new(true), PayoutMode: payoutAuto, HoldDays: 7,
		FeeSharePct: dec("20"), FeeShareDays: new(365), RefereeDiscountPct: dec("10"), RefereeDiscountDays: new(30),
		SignupBonusUSD: dec("1.5"), DepositBonusUSD: dec("10"), DepositBonusMinUSD: dec("100"), TradeBonusUSD: dec("5"),
		ReferrerCapUSD: dec("500"), AppMonthlyCapUSD: dec("10000"),
	}
}

// switchOn saves the valid settings for the world's app.
func switchOn(t *testing.T, w world) settingsResponse {
	t.Helper()
	return ask[settingsResponse](t, w, http.MethodPost, w.console("/referral-settings"), w.admin, validSettings(), http.StatusCreated)
}

// autoCodeOf returns the customer's auto code through the API, whether it was just made or not.
func autoCodeOf(t *testing.T, w world, customerID uuid.UUID) codeResponse {
	t.Helper()
	rec := call(t, w.h, http.MethodPost, codesAPI+"/auto", w.key, uuid.NewString(), autoCodeRequest{CustomerID: customerID})
	require.Contains(t, []int{http.StatusCreated, http.StatusOK}, rec.Code, rec.Body.String())
	var out codeResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out
}

// outboxCount returns how many queue messages the world's app has on a topic.
func outboxCount(t *testing.T, w world, topic string) int {
	t.Helper()
	n, err := w.db.NewSelect().Model((*model.Outbox)(nil)).Where("app_id = ?", w.app.AppID).Where("topic = ?", topic).Count(context.Background())
	require.NoError(t, err)
	return int(n)
}

// auditCount returns how many audit events with the given action the world's app has.
func auditCount(t *testing.T, w world, action string) int {
	t.Helper()
	n, err := w.db.NewSelect().Model((*model.AuditEvent)(nil)).
		Where("scope_type = ?", audit.ScopeApp).Where("scope_id = ?", w.app.AppID).Where("action = ?", action).
		Count(context.Background())
	require.NoError(t, err)
	return int(n)
}

// TestSettingsVersions saves, repeats, changes and schedules settings, refuses broken rules and pages the versions.
func TestSettingsVersions(t *testing.T) {
	w := newWorld(t)
	path := w.console("/referral-settings")
	expect(t, w, http.MethodGet, path, w.admin, nil, http.StatusNotFound, "no referral settings")

	first := switchOn(t, w)
	require.Equal(t, 1, first.Version)
	require.Equal(t, recipientReferrer, first.BonusRecipient)
	again := ask[settingsResponse](t, w, http.MethodPost, path, w.admin, validSettings(), http.StatusOK)
	require.Equal(t, first.Version, again.Version)
	require.Equal(t, 1, auditCount(t, w, "referral_settings.saved"))

	changed := validSettings()
	changed.PayoutMode, changed.BonusRecipient, changed.FeeShareDays = payoutBusiness, "both", nil
	second := ask[settingsResponse](t, w, http.MethodPost, path, w.admin, changed, http.StatusCreated)
	require.Equal(t, 2, second.Version)
	require.Nil(t, second.FeeShareDays)

	later := time.Now().Add(time.Hour)
	scheduled := validSettings()
	scheduled.EffectiveAt = &later
	ask[settingsResponse](t, w, http.MethodPost, path, w.admin, scheduled, http.StatusCreated)
	current := ask[settingsResponse](t, w, http.MethodGet, path, w.admin, nil, http.StatusOK)
	require.Equal(t, 2, current.Version)
	viaAPI := ask[settingsResponse](t, w, http.MethodGet, "/v1/referral-settings", w.key, nil, http.StatusOK)
	require.Equal(t, current, viaAPI)

	page := ask[httpapi.List[settingsResponse]](t, w, http.MethodGet, path+"/versions?limit=2", w.admin, nil, http.StatusOK)
	require.Len(t, page.Items, 2)
	require.Equal(t, "2", page.Next)
	rest := ask[httpapi.List[settingsResponse]](t, w, http.MethodGet, path+"/versions?before_version=2", w.admin, nil, http.StatusOK)
	require.Len(t, rest.Items, 1)
	require.Equal(t, 1, rest.Items[0].Version)

	broken := map[string]func(*settingsRequest){
		"discount without days":   func(r *settingsRequest) { r.RefereeDiscountDays = nil },
		"share days without pct":  func(r *settingsRequest) { r.FeeSharePct = nil },
		"deposit without minimum": func(r *settingsRequest) { r.DepositBonusMinUSD = nil },
		"minimum without deposit": func(r *settingsRequest) { r.DepositBonusUSD = nil },
		"share over 100":          func(r *settingsRequest) { r.FeeSharePct = dec("100.01") },
		"zero bonus":              func(r *settingsRequest) { r.SignupBonusUSD = dec("0") },
		"seven decimals":          func(r *settingsRequest) { r.TradeBonusUSD = dec("0.0000001") },
		"past start":              func(r *settingsRequest) { past := time.Now().Add(-time.Hour); r.EffectiveAt = &past },
	}
	for name, change := range broken {
		t.Run(name, func(t *testing.T) {
			req := validSettings()
			change(&req)
			expect(t, w, http.MethodPost, path, w.admin, req, http.StatusUnprocessableEntity, "")
		})
	}
	badMode := validSettings()
	badMode.PayoutMode = "cash"
	expect(t, w, http.MethodPost, path, w.admin, badMode, http.StatusBadRequest, "")
	longHold := validSettings()
	longHold.HoldDays = 91
	expect(t, w, http.MethodPost, path, w.admin, longHold, http.StatusBadRequest, "")
	require.Equal(t, 3, auditCount(t, w, "referral_settings.saved"))
}

// TestCodes makes auto codes once, adds custom codes with their own rates, refuses a code taken ignoring case,
// and disables and enables a code with repeats.
func TestCodes(t *testing.T) {
	w := newWorld(t)
	ann := addCustomer(t, w, nil)
	bob := addCustomer(t, w, nil)
	expect(t, w, http.MethodPost, codesAPI+"/auto", w.key, autoCodeRequest{CustomerID: ann.ID}, http.StatusUnprocessableEntity, "switched off")
	switchOn(t, w)

	made := ask[codeResponse](t, w, http.MethodPost, codesAPI+"/auto", w.key, autoCodeRequest{CustomerID: ann.ID}, http.StatusCreated)
	require.Len(t, made.Code, autoLength)
	require.Equal(t, codeAuto, made.Kind)
	require.Equal(t, strings.ToUpper(made.Code), made.Code)
	same := ask[codeResponse](t, w, http.MethodPost, codesAPI+"/auto", w.key, autoCodeRequest{CustomerID: ann.ID}, http.StatusOK)
	require.Equal(t, made.ID, same.ID)
	expect(t, w, http.MethodPost, codesAPI+"/auto", w.key, autoCodeRequest{CustomerID: uuid.New()}, http.StatusNotFound, "customer not found")
	closed := addCustomer(t, w, func(c *model.Customer) {
		now := store.Now()
		c.Status, c.ClosedAt = "closed", &now
	})
	expect(t, w, http.MethodPost, codesAPI+"/auto", w.key, autoCodeRequest{CustomerID: closed.ID}, http.StatusUnprocessableEntity, "not active")

	vip := customCodeRequest{CustomerID: ann.ID, Code: "Ann-VIP", MaxUses: new(2), Rates: codeRates{FeeSharePct: dec("35"), SignupBonusUSD: dec("0")}}
	custom := ask[codeResponse](t, w, http.MethodPost, codesAPI, w.key, vip, http.StatusCreated)
	require.True(t, custom.Rates.FeeSharePct.Equal(decimal.NewFromInt(35)))
	require.True(t, custom.Rates.SignupBonusUSD.IsZero())
	require.Nil(t, custom.Rates.TradeBonusUSD)
	repeat := ask[codeResponse](t, w, http.MethodPost, codesAPI, w.key, vip, http.StatusOK)
	require.Equal(t, custom.ID, repeat.ID)
	expect(t, w, http.MethodPost, codesAPI, w.key, customCodeRequest{CustomerID: bob.ID, Code: "ann-vip"}, http.StatusConflict, "taken")
	expect(t, w, http.MethodPost, codesAPI, w.key, customCodeRequest{CustomerID: ann.ID, Code: strings.ToLower(made.Code)}, http.StatusConflict, "taken")
	expect(t, w, http.MethodPost, codesAPI, w.key, customCodeRequest{CustomerID: ann.ID, Code: "a b"}, http.StatusUnprocessableEntity, "letters")
	expect(t, w, http.MethodPost, codesAPI, w.key, customCodeRequest{CustomerID: ann.ID, Code: "RATE", Rates: codeRates{RefereeDiscountPct: dec("101")}}, http.StatusUnprocessableEntity, "referee_discount_pct")
	require.Equal(t, 2, auditCount(t, w, "referral_code.created"))

	disabled := ask[codeResponse](t, w, http.MethodPost, codesAPI+"/"+custom.ID.String()+"/disable", w.key, nil, http.StatusOK)
	require.Equal(t, codeDisabled, disabled.Status)
	require.NotNil(t, disabled.DisabledAt)
	ask[codeResponse](t, w, http.MethodPost, codesAPI+"/"+custom.ID.String()+"/disable", w.key, nil, http.StatusOK)
	require.Equal(t, 1, auditCount(t, w, "referral_code.disabled"))
	enabled := ask[codeResponse](t, w, http.MethodPost, codesAPI+"/"+custom.ID.String()+"/enable", w.key, nil, http.StatusOK)
	require.Equal(t, codeActive, enabled.Status)
	require.Nil(t, enabled.DisabledAt)

	list := ask[httpapi.List[codeResponse]](t, w, http.MethodGet, codesAPI+"?customer_id="+ann.ID.String()+"&kind=custom", w.key, nil, http.StatusOK)
	require.Len(t, list.Items, 1)
	expect(t, w, http.MethodGet, codesAPI+"?kind=other", w.key, nil, http.StatusBadRequest, "kind")
	ask[codeResponse](t, w, http.MethodGet, codesAPI+"/"+made.ID.String(), w.key, nil, http.StatusOK)

	var wg sync.WaitGroup
	carl := addCustomer(t, w, nil)
	for range 5 {
		wg.Go(func() { autoCodeOf(t, w, carl.ID) })
	}
	wg.Wait()
	n, err := w.db.NewSelect().Model((*model.ReferralCode)(nil)).Where("customer_id = ?", carl.ID).Count(context.Background())
	require.NoError(t, err)
	require.Equal(t, int64(1), n)
}

// TestReferrals links referees with repeats, refuses self-referral, reverse links, a second code and a used up
// code, flags shared signals for review, and approves and voids with their webhooks.
func TestReferrals(t *testing.T) {
	w := newWorld(t)
	settings := switchOn(t, w)
	ann, bob, cat, dan := addCustomer(t, w, nil), addCustomer(t, w, nil), addCustomer(t, w, nil), addCustomer(t, w, nil)
	annCode := autoCodeOf(t, w, ann.ID)
	bobCode := autoCodeOf(t, w, bob.ID)

	link := linkRequest{Code: strings.ToLower(annCode.Code), RefereeCustomerID: bob.ID, SignupIP: "203.0.113.9", DeviceID: "device-b"}
	made := ask[referralResponse](t, w, http.MethodPost, referralsAPI, w.key, link, http.StatusCreated)
	require.Equal(t, referralActive, made.Status)
	require.Equal(t, ann.ID, made.ReferrerCustomerID)
	require.Equal(t, settings.Version, made.SettingsVersion)
	again := ask[referralResponse](t, w, http.MethodPost, referralsAPI, w.key, link, http.StatusOK)
	require.Equal(t, made.ID, again.ID)
	require.Equal(t, 1, outboxCount(t, w, credential.EventReferralLinked))

	expect(t, w, http.MethodPost, referralsAPI, w.key, linkRequest{Code: bobCode.Code, RefereeCustomerID: ann.ID}, http.StatusUnprocessableEntity, "refer each other")
	expect(t, w, http.MethodPost, referralsAPI, w.key, linkRequest{Code: annCode.Code, RefereeCustomerID: ann.ID}, http.StatusUnprocessableEntity, "own referral code")
	catCode := autoCodeOf(t, w, cat.ID)
	expect(t, w, http.MethodPost, referralsAPI, w.key, linkRequest{Code: catCode.Code, RefereeCustomerID: bob.ID}, http.StatusConflict, "already referred")
	expect(t, w, http.MethodPost, referralsAPI, w.key, linkRequest{Code: "NOPE1234", RefereeCustomerID: dan.ID}, http.StatusNotFound, "code not found")
	expect(t, w, http.MethodPost, referralsAPI, w.key, linkRequest{Code: annCode.Code, RefereeCustomerID: dan.ID, SignupIP: "not-an-ip"}, http.StatusUnprocessableEntity, "signup_ip")

	flagged := ask[referralResponse](t, w, http.MethodPost, referralsAPI, w.key, linkRequest{Code: annCode.Code, RefereeCustomerID: cat.ID, DeviceID: "device-b"}, http.StatusCreated)
	require.Equal(t, referralReview, flagged.Status)
	require.Equal(t, reasonShared, *flagged.ReviewReason)
	require.Equal(t, 1, outboxCount(t, w, credential.EventReferralFlagged))

	operator := signIn(t, w, authn.RoleOperator, false)
	viewer := signIn(t, w, authn.RoleViewer, false)
	approvePath := w.console("/referrals/" + flagged.ID.String() + "/approve")
	expect(t, w, http.MethodPost, approvePath, viewer, nil, http.StatusForbidden, "")
	approved := ask[referralResponse](t, w, http.MethodPost, approvePath, operator, nil, http.StatusOK)
	require.Equal(t, referralActive, approved.Status)
	ask[referralResponse](t, w, http.MethodPost, approvePath, operator, nil, http.StatusOK)
	require.Equal(t, 2, outboxCount(t, w, credential.EventReferralLinked))
	require.Equal(t, 1, auditCount(t, w, "referral.approved"))

	voidPath := w.console("/referrals/" + made.ID.String() + "/void")
	expect(t, w, http.MethodPost, voidPath, operator, reasonRequest{ReasonCode: "Bad Reason"}, http.StatusUnprocessableEntity, "reason_code")
	voided := ask[referralResponse](t, w, http.MethodPost, voidPath, operator, reasonRequest{ReasonCode: "fraud"}, http.StatusOK)
	require.Equal(t, referralVoid, voided.Status)
	require.Equal(t, "fraud", *voided.VoidReason)
	ask[referralResponse](t, w, http.MethodPost, referralsAPI+"/"+made.ID.String()+"/void", w.key, reasonRequest{ReasonCode: "fraud"}, http.StatusOK)
	require.Equal(t, 1, outboxCount(t, w, credential.EventReferralVoided))
	expect(t, w, http.MethodPost, w.console("/referrals/"+made.ID.String()+"/approve"), operator, nil, http.StatusConflict, "void")

	limited := ask[codeResponse](t, w, http.MethodPost, codesAPI, w.key, customCodeRequest{CustomerID: dan.ID, Code: "DAN1", MaxUses: new(1)}, http.StatusCreated)
	eve, fay := addCustomer(t, w, nil), addCustomer(t, w, nil)
	ask[referralResponse](t, w, http.MethodPost, referralsAPI, w.key, linkRequest{Code: limited.Code, RefereeCustomerID: eve.ID}, http.StatusCreated)
	expect(t, w, http.MethodPost, referralsAPI, w.key, linkRequest{Code: limited.Code, RefereeCustomerID: fay.ID}, http.StatusUnprocessableEntity, "used as many times")
	ask[codeResponse](t, w, http.MethodPost, codesAPI+"/"+catCode.ID.String()+"/disable", w.key, nil, http.StatusOK)
	expect(t, w, http.MethodPost, referralsAPI, w.key, linkRequest{Code: catCode.Code, RefereeCustomerID: fay.ID}, http.StatusUnprocessableEntity, "disabled")

	list := ask[httpapi.List[referralResponse]](t, w, http.MethodGet, referralsAPI+"?referrer_customer_id="+ann.ID.String(), w.key, nil, http.StatusOK)
	require.Len(t, list.Items, 2)
	reviews := ask[httpapi.List[referralResponse]](t, w, http.MethodGet, w.console("/referrals?status=void"), viewer, nil, http.StatusOK)
	require.Len(t, reviews.Items, 1)
	ask[referralResponse](t, w, http.MethodGet, referralsAPI+"/"+flagged.ID.String(), w.key, nil, http.StatusOK)
}

// TestRacingLinks sends the same referee with two codes at once and checks exactly one link and one use are kept.
func TestRacingLinks(t *testing.T) {
	w := newWorld(t)
	switchOn(t, w)
	ann, bob, cat := addCustomer(t, w, nil), addCustomer(t, w, nil), addCustomer(t, w, nil)
	codes := []string{autoCodeOf(t, w, ann.ID).Code, autoCodeOf(t, w, bob.ID).Code}
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			call(t, w.h, http.MethodPost, referralsAPI, w.key, uuid.NewString(), linkRequest{Code: codes[i%2], RefereeCustomerID: cat.ID})
		})
	}
	wg.Wait()
	n, err := w.db.NewSelect().Model((*model.Referral)(nil)).Where("referee_customer_id = ?", cat.ID).Count(context.Background())
	require.NoError(t, err)
	require.Equal(t, int64(1), n)
	var uses int
	require.NoError(t, w.db.NewSelect().Model((*model.ReferralCode)(nil)).ColumnExpr("sum(uses)").Where("app_id = ?", w.app.AppID).Scan(context.Background(), &uses))
	require.Equal(t, 1, uses)
	require.Equal(t, 1, auditCount(t, w, "referral.linked"))
}

// TestConsoleCodes makes and switches codes from the console with the right role, second factor and retry key, each audited once.
func TestConsoleCodes(t *testing.T) {
	w := newWorld(t)
	switchOn(t, w)
	ann := addCustomer(t, w, nil)
	viewer := signIn(t, w, authn.RoleViewer, true)
	operatorNoMFA := signIn(t, w, authn.RoleOperator, false)
	operator := signIn(t, w, authn.RoleOperator, true)
	custom := customCodeRequest{CustomerID: ann.ID, Code: "ANN_VIP", Rates: codeRates{FeeSharePct: dec("30")}}

	expect(t, w, http.MethodPost, w.console("/referral-codes/auto"), viewer, autoCodeRequest{CustomerID: ann.ID}, http.StatusForbidden, "")
	expect(t, w, http.MethodPost, w.console("/referral-codes/auto"), operatorNoMFA, autoCodeRequest{CustomerID: ann.ID}, http.StatusForbidden, authn.CodeMFARequired)
	rec := call(t, w.h, http.MethodPost, w.console("/referral-codes/auto"), operator, "", autoCodeRequest{CustomerID: ann.ID})
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	expect(t, w, http.MethodPost, w.console("/referral-codes"), operator, custom, http.StatusForbidden, "")

	key := uuid.NewString()
	first := call(t, w.h, http.MethodPost, w.console("/referral-codes/auto"), operator, key, autoCodeRequest{CustomerID: ann.ID})
	require.Equal(t, http.StatusCreated, first.Code, first.Body.String())
	again := call(t, w.h, http.MethodPost, w.console("/referral-codes/auto"), operator, key, autoCodeRequest{CustomerID: ann.ID})
	require.JSONEq(t, first.Body.String(), again.Body.String())
	ask[codeResponse](t, w, http.MethodPost, w.console("/referral-codes/auto"), operator, autoCodeRequest{CustomerID: ann.ID}, http.StatusOK)

	vip := ask[codeResponse](t, w, http.MethodPost, w.console("/referral-codes"), w.admin, custom, http.StatusCreated)
	require.Equal(t, "ANN_VIP", vip.Code)
	ask[codeResponse](t, w, http.MethodPost, w.console("/referral-codes"), w.admin, custom, http.StatusOK)
	require.Equal(t, 2, auditCount(t, w, "referral_code.created"))

	off := ask[codeResponse](t, w, http.MethodPost, w.console("/referral-codes/"+vip.ID.String()+"/disable"), operator, nil, http.StatusOK)
	require.Equal(t, codeDisabled, off.Status)
	ask[codeResponse](t, w, http.MethodPost, w.console("/referral-codes/"+vip.ID.String()+"/disable"), operator, nil, http.StatusOK)
	on := ask[codeResponse](t, w, http.MethodPost, w.console("/referral-codes/"+vip.ID.String()+"/enable"), operator, nil, http.StatusOK)
	require.Equal(t, codeActive, on.Status)
	require.Equal(t, 1, auditCount(t, w, "referral_code.disabled"))
	require.Equal(t, 1, auditCount(t, w, "referral_code.enabled"))

	other := addWorld(t, w.db, w.h)
	expect(t, w, http.MethodPost, other.console("/referral-codes/"+vip.ID.String()+"/disable"), other.admin, nil, http.StatusNotFound, "")
}

// TestWhoMayCall checks that publishable keys, keys without the scope, weak console roles and missing second factors are refused.
func TestWhoMayCall(t *testing.T) {
	w := newWorld(t)
	switchOn(t, w)
	ann := addCustomer(t, w, nil)
	readOnly := addKey(t, w, apikey.KindSecret, apikey.ScopeReferralRead)
	otherScope := addKey(t, w, apikey.KindSecret, apikey.ScopeCopyRead, apikey.ScopeCopyWrite)
	publishable := addKey(t, w, apikey.KindPublishable, apikey.ScopeCopyRead)
	noMFA := signIn(t, w, authn.RoleAdmin, false)
	operator := signIn(t, w, authn.RoleOperator, true)

	expect(t, w, http.MethodPost, codesAPI+"/auto", readOnly, autoCodeRequest{CustomerID: ann.ID}, http.StatusForbidden, "")
	expect(t, w, http.MethodGet, codesAPI, otherScope, nil, http.StatusForbidden, "")
	expect(t, w, http.MethodGet, referralsAPI, publishable, nil, http.StatusForbidden, "")
	expect(t, w, http.MethodPost, w.console("/referral-settings"), noMFA, validSettings(), http.StatusForbidden, "")
	expect(t, w, http.MethodPost, w.console("/referral-settings"), operator, validSettings(), http.StatusForbidden, "")
	rec := call(t, w.h, http.MethodPost, codesAPI+"/auto", w.key, "", autoCodeRequest{CustomerID: ann.ID})
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	ask[httpapi.List[referralResponse]](t, w, http.MethodGet, referralsAPI, readOnly, nil, http.StatusOK)
}

// TestTenantIsolation checks that one app's key and console cannot read or change another app's codes and referrals.
func TestTenantIsolation(t *testing.T) {
	w := newWorld(t)
	other := addWorld(t, w.db, w.h)
	switchOn(t, w)
	switchOn(t, other)
	ann, bob := addCustomer(t, w, nil), addCustomer(t, w, nil)
	code := autoCodeOf(t, w, ann.ID)
	link := ask[referralResponse](t, w, http.MethodPost, referralsAPI, w.key, linkRequest{Code: code.Code, RefereeCustomerID: bob.ID}, http.StatusCreated)

	expect(t, w, http.MethodGet, codesAPI+"/"+code.ID.String(), other.key, nil, http.StatusNotFound, "")
	expect(t, w, http.MethodGet, referralsAPI+"/"+link.ID.String(), other.key, nil, http.StatusNotFound, "")
	expect(t, w, http.MethodPost, codesAPI+"/"+code.ID.String()+"/disable", other.key, nil, http.StatusNotFound, "")
	expect(t, w, http.MethodPost, referralsAPI+"/"+link.ID.String()+"/void", other.key, reasonRequest{ReasonCode: "fraud"}, http.StatusNotFound, "")
	expect(t, w, http.MethodPost, codesAPI+"/auto", other.key, autoCodeRequest{CustomerID: ann.ID}, http.StatusNotFound, "customer not found")
	carl := addCustomer(t, other, nil)
	expect(t, w, http.MethodPost, referralsAPI, other.key, linkRequest{Code: code.Code, RefereeCustomerID: carl.ID}, http.StatusNotFound, "code not found")
	expect(t, w, http.MethodGet, other.console("/referrals/"+link.ID.String()), other.admin, nil, http.StatusNotFound, "")
	list := ask[httpapi.List[referralResponse]](t, w, http.MethodGet, referralsAPI, other.key, nil, http.StatusOK)
	require.Empty(t, list.Items)
}

// TestTestKeysMayOnlyRead checks test secret and agent keys read referrals but every API key write refuses them with test_key_read_only and changes nothing, while a live key still writes.
func TestTestKeysMayOnlyRead(t *testing.T) {
	w := newWorld(t)
	switchOn(t, w)
	ann, bob, cat := addCustomer(t, w, nil), addCustomer(t, w, nil), addCustomer(t, w, nil)
	code := autoCodeOf(t, w, ann.ID)
	made := ask[referralResponse](t, w, http.MethodPost, referralsAPI, w.key, linkRequest{Code: code.Code, RefereeCustomerID: bob.ID}, http.StatusCreated)
	_, testKey := testdb.APIKey(t, w.db, w.app, apikey.KindSecret, "test", nil, apikey.ScopeReferralRead, apikey.ScopeReferralWrite)
	agent := testdb.Agent(t, w.db, w.app)
	_, testAgent := testdb.APIKey(t, w.db, w.app, apikey.KindAgent, "test", &agent.ID, apikey.ScopeReferralRead, apikey.ScopeReferralWrite)
	codePath := codesAPI + "/" + code.ID.String()
	referralPath := referralsAPI + "/" + made.ID.String()
	for _, token := range []string{testKey, testAgent} {
		ask[codeResponse](t, w, http.MethodGet, codePath, token, nil, http.StatusOK)
		ask[referralResponse](t, w, http.MethodGet, referralPath, token, nil, http.StatusOK)
		for _, a := range []struct {
			method, path string
			body         any
		}{
			{http.MethodPost, codesAPI + "/auto", autoCodeRequest{CustomerID: cat.ID}},
			{http.MethodPost, codesAPI, customCodeRequest{CustomerID: cat.ID, Code: "CAT-VIP"}},
			{http.MethodPost, codePath + "/disable", nil},
			{http.MethodPost, codePath + "/enable", nil},
			{http.MethodPost, referralsAPI, linkRequest{Code: code.Code, RefereeCustomerID: cat.ID}},
			{http.MethodPost, referralPath + "/void", reasonRequest{ReasonCode: "fraud"}},
		} {
			expect(t, w, a.method, a.path, token, a.body, http.StatusForbidden, authn.CodeTestKeyReadOnly)
		}
	}
	expect(t, w, http.MethodPost, "/v1/referral-settings", testKey, validSettings(), http.StatusForbidden, authn.CodeTestKeyReadOnly)
	expect(t, w, http.MethodPost, referralPath+"/approve", testKey, nil, http.StatusForbidden, authn.CodeTestKeyReadOnly)
	require.Equal(t, codeActive, ask[codeResponse](t, w, http.MethodGet, codePath, w.key, nil, http.StatusOK).Status)
	require.Equal(t, referralActive, ask[referralResponse](t, w, http.MethodGet, referralPath, w.key, nil, http.StatusOK).Status)
	require.Equal(t, 1, auditCount(t, w, "referral_code.created"))
	require.Equal(t, codeDisabled, ask[codeResponse](t, w, http.MethodPost, codePath+"/disable", w.key, nil, http.StatusOK).Status)
}
