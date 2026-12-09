// End-to-end tests of this package's console routes through the real router and sign-in checks on a fresh Postgres,
// with a fake identity provider. They walk organizations, seats, invites and sign-on settings and check who may call
// what, that one organization cannot reach another's rows, that repeated writes change nothing, and that every invite
// and resend emails its link exactly once.

package organization

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/email"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/idempotency"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/config"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/identity"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp/idptest"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/testdb"
)

// These are the token names, the invite lifetime, the connection limit and the fixed paths the tests use.
const (
	testAudience  = "vendoring"
	testIssuer    = "staff-idp"
	testInviteTTL = 72 * time.Hour
	testSSOLimit  = 2
	orgsPath      = "/console/v1/organizations"
	invitesPath   = "/console/v1/invites"
	lookupPath    = invitesPath + "/lookup?token="
	acceptPath    = invitesPath + "/accept"
	ssoBeginPath  = "/console/v1/auth/sso/begin"
	ssoFinishPath = "/console/v1/auth/sso/finish"
)

// testVerifier is the code verifier the tests keep, as a browser would, between beginning and finishing a single sign-on.
var testVerifier = strings.Repeat("v", 43)

// server holds a fresh database and a web server with this package's routes behind the real guards.
type server struct {
	db     *postgres.DB
	engine http.Handler
	idp    *idptest.Fake
	sealer secret.Sealer
}

// person is a console user with a seat and two sessions, one plain and one with the second factor just passed.
type person struct {
	user       model.ConsoleUser
	seat       model.OrgMember
	token, mfa string
}

// newServer builds the real route tree over a fresh database with only this package registered.
func newServer(t *testing.T) server {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db := testdb.New(t)
	seed := make([]byte, 32)
	_, err := rand.Read(seed)
	require.NoError(t, err)
	signer, err := auth.NewSigner("staff-signer", base64.StdEncoding.EncodeToString(seed), "staff-1", auth.WithUserTokens(testIssuer, time.Hour, testAudience))
	require.NoError(t, err)
	keys := httptest.NewServer(signer.JWKSHandler())
	t.Cleanup(keys.Close)
	fetcher, err := auth.NewJWKSFetcher(auth.Issuer{Name: testIssuer, JWKSURL: keys.URL + auth.JWKSPath, Kind: auth.User})
	require.NoError(t, err)
	t.Cleanup(func() { _ = fetcher.Close() })
	require.NoError(t, fetcher.FetchOnStartup(context.Background()))
	guards := authn.NewGuards(db.DB, auth.NewVerifier(fetcher), authn.Config{
		Audience:       testAudience,
		StaffIssuer:    testIssuer,
		MFAWindow:      time.Minute,
		LastUsedEvery:  time.Minute,
		RateLimitRPS:   1000,
		RateLimitBurst: 1000,
		IdempotencyTTL: time.Hour,
		KeyStore:       middleware.NewMemoryIdempotencyStore(100),
		AppStore:       idempotency.New(db.DB, time.Minute, nil, authn.IdempotencyCaller),
	})
	var cfg config.Config
	cfg.Server.RequestTimeout = 30 * time.Second
	cfg.Server.MaxBodyBytes = 1 << 20
	cfg.Console.InviteTTL = testInviteTTL
	cfg.Console.SessionTTL = time.Hour
	cfg.Stytch.SSOConnectionLimit = testSSOLimit
	engine, err := httpapi.NewEngine(zap.NewNop(), httpapi.EngineConfig{})
	require.NoError(t, err)
	provider := idptest.New()
	sealKey := make([]byte, 32)
	_, err = rand.Read(sealKey)
	require.NoError(t, err)
	sealer, err := secret.NewLocalSealer(base64.StdEncoding.EncodeToString(sealKey))
	require.NoError(t, err)
	deps := httpapi.Deps{DB: db, Log: zap.NewNop(), Sealer: sealer, Cfg: cfg, Errors: httpapi.NewErrorMapper(), IDP: provider}
	httpapi.Register(engine, deps, guards, "{}", Register)
	return server{db: db, engine: engine, idp: provider, sealer: sealer}
}

// signIn stores a live session for the user and returns its token; mfa marks the second factor as passed and orgID ties it to one organization.
func (s server) signIn(t *testing.T, user model.ConsoleUser, mfa bool, orgID *int) string {
	t.Helper()
	token := authn.SessionTokenPrefix + secret.Token(32)
	session := model.ConsoleSession{
		ID:             store.NewID(),
		ConsoleUserID:  user.ID,
		OrganizationID: orgID,
		TokenHash:      secret.Hash(token),
		ExpiresAt:      store.Now().Add(time.Hour),
	}
	if mfa {
		now := store.Now()
		session.MFASatisfiedAt = &now
	}
	_, err := s.db.NewInsert().Model(&session).Exec(context.Background())
	require.NoError(t, err)
	return token
}

// verified marks a console user's email as proven, first moving it to the given domain when one is named, and returns the user.
func (s server) verified(t *testing.T, user model.ConsoleUser, domain string) model.ConsoleUser {
	t.Helper()
	now := store.Now()
	user.EmailVerifiedAt = &now
	if domain != "" {
		user.Email = "user-" + user.ID.String() + "@" + domain
	}
	_, err := s.db.NewUpdate().Model(&user).Column("email", "email_verified_at").WherePK().Exec(context.Background())
	require.NoError(t, err)
	return user
}

// seat creates a new console user with a verified example.com email and a live seat of the given role and signs them in with and without the second factor.
func (s server) seat(t *testing.T, org model.Organization, role string) person {
	t.Helper()
	return s.seatAt(t, org, role, "")
}

// seatAt does what seat does for a user whose verified email is on the given domain.
func (s server) seatAt(t *testing.T, org model.Organization, role, domain string) person {
	t.Helper()
	user := s.verified(t, testdb.ConsoleUser(t, s.db), domain)
	return person{user: user, seat: testdb.Member(t, s.db, org, user, role), token: s.signIn(t, user, false, nil), mfa: s.signIn(t, user, true, nil)}
}

// call sends one JSON request through the server and returns the reply; key, when set, is sent as the Idempotency-Key.
func (s server) call(t *testing.T, method, path, token, key string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var raw bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&raw).Encode(body))
	}
	req := httptest.NewRequest(method, path, &raw)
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

// do sends one JSON request with a fresh Idempotency-Key and returns the reply.
func (s server) do(t *testing.T, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	return s.call(t, method, path, token, uuid.NewString(), body)
}

// decode checks a reply's status and reads its JSON body into a value of the given type.
func decode[T any](t *testing.T, rec *httptest.ResponseRecorder, status int) T {
	t.Helper()
	require.Equal(t, status, rec.Code, rec.Body.String())
	var out T
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out
}

// orgPath returns the console URL of an organization followed by the given parts.
func orgPath(org model.Organization, parts ...string) string {
	return orgsPath + "/" + org.PublicID.String() + strings.Join(parts, "")
}

// actions returns the actions in an organization's audit trail, oldest first.
func (s server) actions(t *testing.T, org model.Organization) []string {
	t.Helper()
	var events []model.AuditEvent
	err := s.db.NewSelect().Model(&events).Where("scope_type = ?", audit.ScopeOrg).Where("scope_id = ?", org.ID).Order("seq").Scan(context.Background())
	require.NoError(t, err)
	out := make([]string, 0, len(events))
	for _, e := range events {
		out = append(out, e.Action)
	}
	return out
}

// details returns every before and after value stored in an organization's audit trail as one text.
func (s server) details(t *testing.T, org model.Organization) string {
	t.Helper()
	var rows []model.AuditEventDetail
	err := s.db.NewSelect().Model(&rows).Where("scope_type = ?", audit.ScopeOrg).Where("scope_id = ?", org.ID).Scan(context.Background())
	require.NoError(t, err)
	var out strings.Builder
	for _, row := range rows {
		out.Write(row.Before)
		out.Write(row.After)
	}
	return out.String()
}

// invite creates an invite over HTTP as the given member and returns it with its token.
func (s server) invite(t *testing.T, org model.Organization, token, email, role string) CreatedInviteResponse {
	t.Helper()
	rec := s.do(t, http.MethodPost, orgPath(org, "/invites"), token, CreateInviteRequest{Email: email, Role: role})
	return decode[CreatedInviteResponse](t, rec, http.StatusCreated)
}

// standing sets an organization's status and the result of its business check, and returns it.
func (s server) standing(t *testing.T, org model.Organization, status, kyb string) model.Organization {
	t.Helper()
	org.Status, org.KYBStatus = status, kyb
	_, err := s.db.NewUpdate().Model(&org).Column("status", "kyb_status").Where("id = ?", org.ID).Exec(context.Background())
	require.NoError(t, err)
	return org
}

// business inserts an organization that is a verified business, active with its business check approved, so it may use single sign-on.
func (s server) business(t *testing.T) model.Organization {
	t.Helper()
	return s.standing(t, testdb.Organization(t, s.db), organizationStatusActive, kybStatusApproved)
}

// validSSO returns a sign-on configuration that passes every rule, with a fresh self-signed certificate.
func validSSO(t *testing.T) CreateSSOConnectionRequest {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "idp.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return CreateSSOConnectionRequest{
		Protocol:    idp.ProtocolSAML,
		EntityID:    "https://idp.example.com/metadata",
		SSOURL:      "https://idp.example.com/sso",
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: pemCertificateBlock, Bytes: der})),
		Domains:     []string{"example.com"},
	}
}

// liveSSO creates a single sign-on connection over HTTP as the given owner for the given domains and returns it once it is live.
func (s server) liveSSO(t *testing.T, org model.Organization, owner person, domains ...string) SSOConnectionResponse {
	t.Helper()
	body := validSSO(t)
	body.Domains = domains
	conn := decode[SSOConnectionResponse](t, s.do(t, http.MethodPost, orgPath(org, "/sso-connections"), owner.mfa, body), http.StatusCreated)
	require.True(t, conn.Live)
	return conn
}

// vouch returns what the identity provider would say after the email signed in through the organization's live connection.
func (s server) vouch(t *testing.T, org model.Organization, email string) idp.SSOIdentity {
	t.Helper()
	ctx := context.Background()
	var conn model.SSOConnection
	require.NoError(t, s.db.NewSelect().Model(&org).WherePK().Scan(ctx))
	require.NoError(t, s.db.NewSelect().Model(&conn).Where("organization_id = ?", org.ID).Where("stytch_connection_id is not null").Scan(ctx))
	return idp.SSOIdentity{Identity: idp.Identity{Email: email}, OrganizationID: *org.StytchOrganizationID, ConnectionID: *conn.StytchConnectionID}
}

// finishSSO plays the browser coming back from the identity provider with a token for the given person and the given code verifier.
func (s server) finishSSO(t *testing.T, who idp.SSOIdentity, verifier string) *httptest.ResponseRecorder {
	t.Helper()
	token := s.idp.SSOToken(who, idp.ChallengeFor(testVerifier))
	return s.do(t, http.MethodPost, ssoFinishPath, "", SSOFinishRequest{Token: token, CodeVerifier: verifier})
}

// ssoSessions counts the sessions that were ever started through single sign-on.
func (s server) ssoSessions(t *testing.T) int {
	t.Helper()
	n, err := s.db.NewSelect().Model((*model.ConsoleSession)(nil)).Where("auth_method = ?", authn.MethodSSO).Count(context.Background())
	require.NoError(t, err)
	return int(n)
}

// TestOrganizationLifecycle creates an organization once, renames it, accepts a legal document and pages its audit trail.
func TestOrganizationLifecycle(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	user := testdb.ConsoleUser(t, s.db)
	token := s.signIn(t, user, false, nil)
	body := CreateOrganizationRequest{Slug: "acme-pay", LegalName: "Acme Pay Ltd", DisplayName: "Acme Pay", CountryOfRegistration: "NG"}

	require.Equal(t, http.StatusBadRequest, s.call(t, http.MethodPost, orgsPath, token, "", body).Code)
	key := uuid.NewString()
	created := decode[OrganizationResponse](t, s.call(t, http.MethodPost, orgsPath, token, key, body), http.StatusCreated)
	require.Equal(t, authn.RoleOwner, created.Role)
	require.Equal(t, organizationStatusPending, created.Status)
	replay := decode[OrganizationResponse](t, s.call(t, http.MethodPost, orgsPath, token, key, body), http.StatusCreated)
	require.Equal(t, created.ID, replay.ID)
	require.Equal(t, http.StatusConflict, s.do(t, http.MethodPost, orgsPath, token, body).Code)

	var org model.Organization
	require.NoError(t, s.db.NewSelect().Model(&org).Where("public_id = ?", created.ID).Scan(context.Background()))
	require.Equal(t, []string{actionOrganizationCreated}, s.actions(t, org))
	mine := decode[httpapi.List[OrganizationResponse]](t, s.do(t, http.MethodGet, orgsPath, token, nil), http.StatusOK)
	require.Len(t, mine.Items, 1)
	require.Equal(t, created.ID, mine.Items[0].ID)

	for range 2 {
		renamed := decode[OrganizationResponse](t, s.do(t, http.MethodPatch, orgPath(org), token, UpdateOrganizationRequest{DisplayName: " Acme Global "}), http.StatusOK)
		require.Equal(t, "Acme Global", renamed.DisplayName)
	}
	legal := AcceptLegalRequest{Document: "terms", Version: "2026-12"}
	first := decode[LegalAcceptanceResponse](t, s.do(t, http.MethodPost, orgPath(org, "/legal-acceptances"), token, legal), http.StatusCreated)
	again := decode[LegalAcceptanceResponse](t, s.do(t, http.MethodPost, orgPath(org, "/legal-acceptances"), token, legal), http.StatusOK)
	require.Equal(t, first.ID, again.ID)
	require.Equal(t, user.ID, again.AcceptedBy)
	require.Equal(t, []string{actionOrganizationCreated, actionOrganizationUpdated, actionLegalAccepted}, s.actions(t, org))

	page := decode[httpapi.List[AuditEventResponse]](t, s.do(t, http.MethodGet, orgPath(org, "/audit-events?limit=2"), token, nil), http.StatusOK)
	require.Len(t, page.Items, 2)
	require.Equal(t, actionLegalAccepted, page.Items[0].Action)
	require.Equal(t, "2", page.Next)
	rest := decode[httpapi.List[AuditEventResponse]](t, s.do(t, http.MethodGet, orgPath(org, "/audit-events?before=", page.Next), token, nil), http.StatusOK)
	require.Len(t, rest.Items, 1)
	require.Equal(t, actionOrganizationCreated, rest.Items[0].Action)
	require.Empty(t, rest.Next)
}

// TestCreateOrganizationCountry checks that the country is tidied before it is checked and that bad bodies get plain messages.
func TestCreateOrganizationCountry(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	token := s.signIn(t, testdb.ConsoleUser(t, s.db), false, nil)
	body := CreateOrganizationRequest{Slug: "acme-gb", LegalName: "Acme GB Ltd", DisplayName: "Acme GB"}

	for _, country := range []string{"", "XX", "GBR"} {
		body.CountryOfRegistration = country
		bad := decode[httperror.Response](t, s.do(t, http.MethodPost, orgsPath, token, body), http.StatusUnprocessableEntity)
		require.Equal(t, "Choose a valid country.", bad.Error.Message)
	}
	missing := decode[httperror.Response](t, s.do(t, http.MethodPost, orgsPath, token, CreateOrganizationRequest{Slug: "acme-gb", DisplayName: "Acme GB", CountryOfRegistration: "GB"}), http.StatusBadRequest)
	require.Equal(t, "legal_name is required", missing.Error.Message)

	body.CountryOfRegistration = " gb "
	key := uuid.NewString()
	created := decode[OrganizationResponse](t, s.call(t, http.MethodPost, orgsPath, token, key, body), http.StatusCreated)
	require.Equal(t, "GB", created.CountryOfRegistration)
	replay := decode[OrganizationResponse](t, s.call(t, http.MethodPost, orgsPath, token, key, body), http.StatusCreated)
	require.Equal(t, created.ID, replay.ID)
}

// TestMemberLifecycle walks role changes, removal and leaving, checking the role rules, ended sessions and that repeats write nothing.
func TestMemberLifecycle(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	org, other := testdb.Organization(t, s.db), testdb.Organization(t, s.db)
	owner, admin, target, viewer := s.seat(t, org, authn.RoleOwner), s.seat(t, org, authn.RoleAdmin), s.seat(t, org, authn.RoleOperator), s.seat(t, org, authn.RoleViewer)
	testdb.Member(t, s.db, other, target.user, authn.RoleViewer)
	pinned, elsewhere := s.signIn(t, target.user, false, &org.ID), s.signIn(t, target.user, false, &other.ID)
	targetPath := orgPath(org, "/members/", target.seat.ID.String())
	role := func(r string) ChangeRoleRequest { return ChangeRoleRequest{Role: r} }

	require.Equal(t, http.StatusForbidden, s.do(t, http.MethodPatch, targetPath, admin.mfa, role(authn.RoleAdmin)).Code)
	require.Equal(t, http.StatusOK, s.do(t, http.MethodPatch, targetPath, admin.mfa, role(authn.RoleViewer)).Code)
	for range 2 {
		changed := decode[MemberResponse](t, s.do(t, http.MethodPatch, targetPath, owner.mfa, role(authn.RoleAdmin)), http.StatusOK)
		require.Equal(t, authn.RoleAdmin, changed.Role)
		require.Equal(t, target.user.Email, changed.Email)
	}
	require.Equal(t, http.StatusForbidden, s.do(t, http.MethodPatch, orgPath(org, "/members/", owner.seat.ID.String()), owner.mfa, role(authn.RoleAdmin)).Code)
	require.Equal(t, http.StatusForbidden, s.do(t, http.MethodPost, targetPath+"/remove", admin.mfa, nil).Code)
	require.Equal(t, http.StatusForbidden, s.do(t, http.MethodPost, orgPath(org, "/members/", owner.seat.ID.String(), "/remove"), admin.mfa, nil).Code)
	require.Equal(t, []string{actionMemberRoleChanged, actionMemberRoleChanged}, s.actions(t, org))

	for range 2 {
		removed := decode[MemberResponse](t, s.do(t, http.MethodPost, targetPath+"/remove", owner.mfa, nil), http.StatusOK)
		require.Equal(t, memberStatusRemoved, removed.Status)
		require.NotNil(t, removed.RemovedAt)
	}
	require.Equal(t, []string{actionMemberRoleChanged, actionMemberRoleChanged, actionMemberRemoved}, s.actions(t, org))
	require.Equal(t, http.StatusUnauthorized, s.do(t, http.MethodGet, orgPath(org), pinned, nil).Code)
	require.Equal(t, http.StatusNotFound, s.do(t, http.MethodGet, orgPath(org), target.token, nil).Code)
	require.Equal(t, http.StatusOK, s.do(t, http.MethodGet, orgPath(other), elsewhere, nil).Code)
	require.Equal(t, http.StatusNotFound, s.do(t, http.MethodPatch, targetPath, owner.mfa, role(authn.RoleViewer)).Code)
	members := decode[httpapi.List[MemberResponse]](t, s.do(t, http.MethodGet, orgPath(org, "/members"), viewer.token, nil), http.StatusOK)
	require.Len(t, members.Items, 3)

	require.Equal(t, http.StatusConflict, s.do(t, http.MethodPost, orgPath(org, "/members/leave"), owner.token, nil).Code)
	require.Equal(t, http.StatusNoContent, s.do(t, http.MethodPost, orgPath(org, "/members/leave"), viewer.token, nil).Code)
	require.Equal(t, http.StatusNotFound, s.do(t, http.MethodPost, orgPath(org, "/members/leave"), viewer.token, nil).Code)
	require.Equal(t, http.StatusNotFound, s.do(t, http.MethodGet, orgPath(org), viewer.token, nil).Code)
	require.Equal(t, []string{actionMemberRoleChanged, actionMemberRoleChanged, actionMemberRemoved, actionMemberLeft}, s.actions(t, org))
}

// TestMembersShowSecondFactorAndLastActive checks the member list says who has a live passkey and when each person last used a session.
func TestMembersShowSecondFactorAndLastActive(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	org := testdb.Organization(t, s.db)
	owner, viewer := s.seat(t, org, authn.RoleOwner), s.seat(t, org, authn.RoleViewer)
	passkey := model.ConsolePasskey{ConsoleUserID: owner.user.ID, CredentialID: []byte(uuid.NewString()), PublicKey: []byte("key"), Label: "laptop"}
	_, err := s.db.NewInsert().Model(&passkey).Exec(context.Background())
	require.NoError(t, err)

	members := decode[httpapi.List[MemberResponse]](t, s.do(t, http.MethodGet, orgPath(org, "/members"), owner.token, nil), http.StatusOK)
	byUser := map[uuid.UUID]MemberResponse{}
	for _, m := range members.Items {
		byUser[m.UserID] = m
	}
	require.True(t, byUser[owner.user.ID].TwoFactor, "a live passkey is a second factor")
	require.NotNil(t, byUser[owner.user.ID].LastActiveAt, "the request itself marks the owner's session as used")
	require.False(t, byUser[viewer.user.ID].TwoFactor)
	require.Nil(t, byUser[viewer.user.ID].LastActiveAt, "a person who never used a session has no last active time")
}

// TestOwnersDemotingEachOtherKeepOneOwner checks that two owners acting at the same moment cannot leave the organization ownerless.
func TestOwnersDemotingEachOtherKeepOneOwner(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	org := testdb.Organization(t, s.db)
	a, b := s.seat(t, org, authn.RoleOwner), s.seat(t, org, authn.RoleOwner)

	codes := make([]int, 2)
	var wg sync.WaitGroup
	for i, pair := range [][2]person{{a, b}, {b, a}} {
		wg.Go(func() {
			path := orgPath(org, "/members/", pair[1].seat.ID.String())
			codes[i] = s.do(t, http.MethodPatch, path, pair[0].mfa, ChangeRoleRequest{Role: authn.RoleViewer}).Code
		})
	}
	wg.Wait()
	require.ElementsMatch(t, []int{http.StatusOK, http.StatusForbidden}, codes)
	members := decode[httpapi.List[MemberResponse]](t, s.do(t, http.MethodGet, orgPath(org, "/members"), a.token, nil), http.StatusOK)
	owners := 0
	for _, m := range members.Items {
		if m.Role == authn.RoleOwner {
			owners++
		}
	}
	require.Equal(t, 1, owners)
	require.Equal(t, []string{actionMemberRoleChanged}, s.actions(t, org))
}

// TestInviteLifecycle walks an invite from create to accept, then revoking and expiry, checking the token is shown once and never stored.
func TestInviteLifecycle(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	ctx := context.Background()
	org, second := testdb.Organization(t, s.db), testdb.Organization(t, s.db)
	owner, admin, boss := s.seat(t, org, authn.RoleOwner), s.seat(t, org, authn.RoleAdmin), s.seat(t, second, authn.RoleOwner)
	invitee, late := s.verified(t, testdb.ConsoleUser(t, s.db), ""), s.verified(t, testdb.ConsoleUser(t, s.db), "")
	inviteeToken, lateToken := s.signIn(t, invitee, false, nil), s.signIn(t, late, false, nil)
	invites, body := orgPath(org, "/invites"), CreateInviteRequest{Email: invitee.Email, Role: authn.RoleOperator}

	require.Equal(t, http.StatusForbidden, s.do(t, http.MethodPost, invites, admin.token, CreateInviteRequest{Email: invitee.Email, Role: authn.RoleAdmin}).Code)
	require.Equal(t, http.StatusConflict, s.do(t, http.MethodPost, invites, admin.token, CreateInviteRequest{Email: owner.user.Email, Role: authn.RoleViewer}).Code)
	require.Equal(t, http.StatusBadRequest, s.call(t, http.MethodPost, invites, admin.token, "", body).Code)
	key := uuid.NewString()
	created := decode[CreatedInviteResponse](t, s.call(t, http.MethodPost, invites, admin.token, key, body), http.StatusCreated)
	require.Len(t, created.Token, inviteTokenLength)
	require.Equal(t, created.ID, decode[CreatedInviteResponse](t, s.call(t, http.MethodPost, invites, admin.token, key, body), http.StatusCreated).ID)
	require.Equal(t, http.StatusConflict, s.do(t, http.MethodPost, invites, owner.token, body).Code)

	var stored model.OrgInvite
	require.NoError(t, s.db.NewSelect().Model(&stored).Where("organization_id = ?", org.ID).Where("id = ?", created.ID).Scan(ctx))
	require.Equal(t, secret.Hash(created.Token), stored.TokenHash)
	trail := s.details(t, org)
	require.Contains(t, trail, invitee.Email)
	require.NotContains(t, trail, created.Token)
	require.NotContains(t, trail, hex.EncodeToString(stored.TokenHash))
	listed := s.do(t, http.MethodGet, invites, admin.token, nil)
	require.Len(t, decode[httpapi.List[InviteResponse]](t, listed, http.StatusOK).Items, 1)
	require.NotContains(t, listed.Body.String(), "token")
	shown := decode[InviteLookupResponse](t, s.do(t, http.MethodGet, lookupPath+created.Token, "", nil), http.StatusOK)
	require.Equal(t, org.DisplayName, shown.OrganizationDisplayName)
	require.Equal(t, invitee.Email, shown.Email)

	accept := AcceptInviteRequest{Token: created.Token}
	require.Equal(t, http.StatusForbidden, s.do(t, http.MethodPost, acceptPath, lateToken, accept).Code)
	first := decode[AcceptInviteResponse](t, s.do(t, http.MethodPost, acceptPath, inviteeToken, accept), http.StatusOK)
	again := decode[AcceptInviteResponse](t, s.do(t, http.MethodPost, acceptPath, inviteeToken, accept), http.StatusOK)
	require.Equal(t, org.PublicID, first.Organization.ID)
	require.Equal(t, authn.RoleOperator, first.Member.Role)
	require.Equal(t, first.Member.ID, again.Member.ID)
	require.Equal(t, []string{actionInviteCreated, actionInviteAccepted}, s.actions(t, org))
	require.Equal(t, http.StatusOK, s.do(t, http.MethodGet, orgPath(org), inviteeToken, nil).Code)
	require.Equal(t, http.StatusNotFound, s.do(t, http.MethodGet, lookupPath+created.Token, "", nil).Code)
	require.Equal(t, http.StatusConflict, s.do(t, http.MethodPost, orgPath(org, "/invites/", created.ID.String(), "/revoke"), owner.token, nil).Code)
	require.Equal(t, http.StatusOK, s.do(t, http.MethodPost, orgPath(org, "/members/", first.Member.ID.String(), "/remove"), owner.mfa, nil).Code)
	require.Equal(t, http.StatusConflict, s.do(t, http.MethodPost, acceptPath, inviteeToken, accept).Code)

	revoked := s.invite(t, second, boss.token, late.Email, authn.RoleViewer)
	for range 2 {
		closed := decode[InviteResponse](t, s.do(t, http.MethodPost, orgPath(second, "/invites/", revoked.ID.String(), "/revoke"), boss.token, nil), http.StatusOK)
		require.Equal(t, inviteStatusRevoked, closed.Status)
	}
	require.Equal(t, http.StatusNotFound, s.do(t, http.MethodGet, lookupPath+revoked.Token, "", nil).Code)
	require.Equal(t, http.StatusNotFound, s.do(t, http.MethodPost, acceptPath, lateToken, AcceptInviteRequest{Token: revoked.Token}).Code)

	expired := s.invite(t, second, boss.token, late.Email, authn.RoleViewer)
	_, err := s.db.NewUpdate().Model((*model.OrgInvite)(nil)).Set("expires_at = ?", store.Now().Add(-time.Minute)).
		Where("organization_id = ?", second.ID).Where("id = ?", expired.ID).Exec(ctx)
	require.NoError(t, err)
	require.Equal(t, http.StatusNotFound, s.do(t, http.MethodGet, lookupPath+expired.Token, "", nil).Code)
	require.Equal(t, http.StatusNotFound, s.do(t, http.MethodPost, acceptPath, lateToken, AcceptInviteRequest{Token: expired.Token}).Code)
	require.Len(t, decode[httpapi.List[MemberResponse]](t, s.do(t, http.MethodGet, orgPath(second, "/members"), boss.token, nil), http.StatusOK).Items, 1)
	fresh := s.invite(t, second, boss.token, late.Email, authn.RoleViewer)
	require.NotEqual(t, expired.ID, fresh.ID)
	decode[AcceptInviteResponse](t, s.do(t, http.MethodPost, acceptPath, lateToken, AcceptInviteRequest{Token: fresh.Token}), http.StatusOK)
	want := []string{actionInviteCreated, actionInviteRevoked, actionInviteCreated, actionInviteRevoked, actionInviteCreated, actionInviteAccepted}
	require.Equal(t, want, s.actions(t, second))
}

// TestMyInvites checks that a person sees and accepts by id only the open invites sent to their own verified email.
func TestMyInvites(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	org, second := testdb.Organization(t, s.db), testdb.Organization(t, s.db)
	admin, boss := s.seat(t, org, authn.RoleAdmin), s.seat(t, second, authn.RoleAdmin)
	alice, bob, carol := s.verified(t, testdb.ConsoleUser(t, s.db), ""), s.verified(t, testdb.ConsoleUser(t, s.db), ""), testdb.ConsoleUser(t, s.db)
	aliceToken, bobToken, carolToken := s.signIn(t, alice, false, nil), s.signIn(t, bob, false, nil), s.signIn(t, carol, false, nil)
	mine := s.invite(t, org, admin.token, alice.Email, authn.RoleOperator)
	s.invite(t, second, boss.token, alice.Email, authn.RoleViewer)
	s.invite(t, org, admin.token, bob.Email, authn.RoleViewer)
	stale := s.invite(t, second, boss.token, bob.Email, authn.RoleViewer)
	unproven := s.invite(t, org, admin.token, carol.Email, authn.RoleViewer)
	_, err := s.db.NewUpdate().Model((*model.OrgInvite)(nil)).Set("expires_at = ?", store.Now().Add(-time.Minute)).
		Where("organization_id = ?", second.ID).Where("id = ?", stale.ID).Exec(context.Background())
	require.NoError(t, err)
	byID := func(id uuid.UUID) string { return invitesPath + "/" + id.String() + "/accept" }

	listed := s.do(t, http.MethodGet, invitesPath, aliceToken, nil)
	items := decode[httpapi.List[MyInviteResponse]](t, listed, http.StatusOK).Items
	require.Len(t, items, 2)
	require.Equal(t, mine.ID, items[1].ID)
	require.Equal(t, org.DisplayName, items[1].OrganizationDisplayName)
	require.NotContains(t, listed.Body.String(), "token")
	theirs := decode[httpapi.List[MyInviteResponse]](t, s.do(t, http.MethodGet, invitesPath, bobToken, nil), http.StatusOK).Items
	require.Len(t, theirs, 1)
	require.NotEqual(t, stale.ID, theirs[0].ID)

	for _, rec := range []*httptest.ResponseRecorder{
		s.do(t, http.MethodGet, invitesPath, carolToken, nil),
		s.do(t, http.MethodPost, byID(unproven.ID), carolToken, nil),
		s.do(t, http.MethodPost, acceptPath, carolToken, AcceptInviteRequest{Token: unproven.Token}),
	} {
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		require.Contains(t, rec.Body.String(), CodeEmailNotVerified)
	}
	require.Equal(t, http.StatusNotFound, s.do(t, http.MethodPost, byID(mine.ID), bobToken, nil).Code)
	require.Equal(t, http.StatusNotFound, s.do(t, http.MethodPost, byID(stale.ID), bobToken, nil).Code)
	require.Len(t, decode[httpapi.List[MemberResponse]](t, s.do(t, http.MethodGet, orgPath(org, "/members"), admin.token, nil), http.StatusOK).Items, 1)

	first := decode[AcceptInviteResponse](t, s.do(t, http.MethodPost, byID(mine.ID), aliceToken, nil), http.StatusOK)
	again := decode[AcceptInviteResponse](t, s.do(t, http.MethodPost, byID(mine.ID), aliceToken, nil), http.StatusOK)
	require.Equal(t, org.PublicID, first.Organization.ID)
	require.Equal(t, authn.RoleOperator, first.Member.Role)
	require.Equal(t, first.Member.ID, again.Member.ID)
	require.Equal(t, []string{actionInviteCreated, actionInviteCreated, actionInviteCreated, actionInviteAccepted}, s.actions(t, org))
	require.Len(t, decode[httpapi.List[MyInviteResponse]](t, s.do(t, http.MethodGet, invitesPath, aliceToken, nil), http.StatusOK).Items, 1)
	s.verified(t, carol, "")
	decode[AcceptInviteResponse](t, s.do(t, http.MethodPost, byID(unproven.ID), carolToken, nil), http.StatusOK)
}

// TestSSOConnectionLifecycle creates, reads, syncs, updates and disables sign-on settings, refusing public mailbox domains and reading without touching the provider, checking each step reaches the identity provider, a failed step is finished by a retry and repeats write nothing.
func TestSSOConnectionLifecycle(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	org := s.business(t)
	owner := s.seat(t, org, authn.RoleOwner)
	admin := s.seat(t, org, authn.RoleAdmin)
	path, body := orgPath(org, "/sso-connections"), validSSO(t)
	require.Equal(t, http.StatusForbidden, s.do(t, http.MethodGet, path, admin.mfa, nil).Code, "only owners list connections")
	require.Equal(t, http.StatusOK, s.do(t, http.MethodGet, path, owner.token, nil).Code)

	plain, forged, oidc, eager, foreign, public := body, body, body, body, body, body
	plain.SSOURL, forged.Certificate, oidc.Protocol, eager.Enforced = "http://idp.example.com/sso", "not a certificate", idp.ProtocolOIDC, true
	foreign.Domains, public.Domains = []string{"example.com", "elsewhere.test"}, []string{"example.com", "gmail.com"}
	for _, bad := range []CreateSSOConnectionRequest{plain, forged, oidc, eager, foreign, public} {
		require.Equal(t, http.StatusUnprocessableEntity, s.do(t, http.MethodPost, path, owner.mfa, bad).Code)
	}
	require.Equal(t, http.StatusBadRequest, s.call(t, http.MethodPost, path, owner.mfa, "", body).Code)
	require.Empty(t, s.actions(t, org))
	require.Empty(t, s.idp.Organizations())

	key := uuid.NewString()
	s.idp.FailWith(idp.ErrUnavailable)
	require.Equal(t, http.StatusServiceUnavailable, s.call(t, http.MethodPost, path, owner.mfa, key, body).Code)
	pending := decode[httpapi.List[SSOConnectionResponse]](t, s.do(t, http.MethodGet, path, owner.token, nil), http.StatusOK).Items
	require.Len(t, pending, 1)
	require.False(t, pending[0].Live)
	require.Empty(t, s.idp.Connections())
	s.idp.FailWith(nil)
	conn := decode[SSOConnectionResponse](t, s.call(t, http.MethodPost, path, owner.mfa, key, body), http.StatusCreated)
	require.Equal(t, pending[0].ID, conn.ID)
	require.True(t, conn.Live)
	require.False(t, conn.Enforced)
	require.NotEmpty(t, conn.Setup.ACSURL)
	require.NotEmpty(t, conn.Setup.AudienceURI)
	require.Equal(t, idp.SAMLAttributes(), conn.Setup.Attributes)
	require.Equal(t, conn.ID, decode[SSOConnectionResponse](t, s.call(t, http.MethodPost, path, owner.mfa, key, body), http.StatusCreated).ID)
	require.Equal(t, conn.ID, decode[SSOConnectionResponse](t, s.do(t, http.MethodPost, path, owner.mfa, body), http.StatusCreated).ID)
	require.Equal(t, http.StatusConflict, s.do(t, http.MethodPost, path, owner.mfa, validSSO(t)).Code)
	who := s.vouch(t, org, owner.user.Email)
	require.Equal(t, map[string]string{org.PublicID.String(): who.OrganizationID}, s.idp.Organizations())
	require.Len(t, s.idp.Connections(), 1)
	require.Equal(t, conn.ID.String(), s.idp.Connections()[who.ConnectionID].Reference)
	require.Equal(t, body.Certificate, s.idp.Connections()[who.ConnectionID].Certificate)
	require.Equal(t, []string{actionSSOCreated, actionSSOActivated}, s.actions(t, org))
	require.Contains(t, s.details(t, org), "certificate_sha256")
	require.NotContains(t, s.details(t, org), "BEGIN CERTIFICATE")
	s.idp.FailWith(idp.ErrUnavailable)
	read := decode[SSOConnectionResponse](t, s.do(t, http.MethodGet, path+"/"+conn.ID.String(), owner.token, nil), http.StatusOK)
	require.Nil(t, read.Setup)
	require.True(t, read.Live)
	require.Equal(t, http.StatusServiceUnavailable, s.do(t, http.MethodPost, path+"/"+conn.ID.String()+"/sync", owner.mfa, nil).Code)
	s.idp.FailWith(nil)
	for range 2 {
		synced := decode[SSOConnectionResponse](t, s.do(t, http.MethodPost, path+"/"+conn.ID.String()+"/sync", owner.mfa, nil), http.StatusOK)
		require.Equal(t, conn.Setup, synced.Setup)
	}
	require.Len(t, s.idp.Connections(), 1)
	require.Equal(t, []string{actionSSOCreated, actionSSOActivated}, s.actions(t, org))

	enforced, url := true, "https://login.example.com/sso"
	for range 2 {
		changed := decode[SSOConnectionResponse](t, s.do(t, http.MethodPatch, path+"/"+conn.ID.String(), owner.mfa, UpdateSSOConnectionRequest{SSOURL: &url}), http.StatusOK)
		require.Equal(t, url, changed.SSOURL)
		require.Equal(t, conn.Certificate, changed.Certificate)
		require.Equal(t, conn.Setup, changed.Setup)
	}
	require.Equal(t, url, s.idp.Connections()[who.ConnectionID].SSOURL)
	require.Equal(t, http.StatusUnprocessableEntity, s.do(t, http.MethodPatch, path+"/"+conn.ID.String(), owner.mfa, UpdateSSOConnectionRequest{Domains: []string{"example.com", "outlook.com"}}).Code)
	require.Equal(t, http.StatusUnprocessableEntity, s.do(t, http.MethodPatch, path+"/"+conn.ID.String(), owner.mfa, UpdateSSOConnectionRequest{Enforced: &enforced}).Code)

	s.idp.FailWith(idp.ErrUnavailable)
	require.Equal(t, http.StatusServiceUnavailable, s.do(t, http.MethodPost, path+"/"+conn.ID.String()+"/disable", owner.mfa, nil).Code)
	require.Equal(t, http.StatusNotFound, s.do(t, http.MethodPost, ssoBeginPath, "", SSOBeginRequest{OrganizationSlug: org.Slug, CodeChallenge: idp.ChallengeFor(testVerifier)}).Code)
	s.idp.FailWith(nil)
	require.Equal(t, http.StatusUnauthorized, s.finishSSO(t, who, testVerifier).Code)
	for range 2 {
		disabled := decode[SSOConnectionResponse](t, s.do(t, http.MethodPost, path+"/"+conn.ID.String()+"/disable", owner.mfa, nil), http.StatusOK)
		require.NotNil(t, disabled.DisabledAt)
		require.False(t, disabled.Live)
	}
	require.Empty(t, s.idp.Connections())
	require.Equal(t, http.StatusUnprocessableEntity, s.do(t, http.MethodPatch, path+"/"+conn.ID.String(), owner.mfa, UpdateSSOConnectionRequest{Enforced: &enforced}).Code)
	require.Equal(t, []string{actionSSOCreated, actionSSOActivated, actionSSOUpdated, actionSSODisabled}, s.actions(t, org))
	require.NotEqual(t, conn.ID, s.liveSSO(t, org, owner, "example.com").ID)
	require.Len(t, decode[httpapi.List[SSOConnectionResponse]](t, s.do(t, http.MethodGet, path, owner.token, nil), http.StatusOK).Items, 2)
}

// TestSSOConnectionLimitAndDomains checks the service-wide connection limit, that disabling frees a place, and that a domain cannot be taken from another organization or claimed without a member on it.
func TestSSOConnectionLimitAndDomains(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	alpha, beta, gamma := s.business(t), s.business(t), s.business(t)
	a, b, c := s.seatAt(t, alpha, authn.RoleOwner, "alpha.test"), s.seatAt(t, beta, authn.RoleOwner, "beta.test"), s.seatAt(t, gamma, authn.RoleOwner, "gamma.test")
	first := s.liveSSO(t, alpha, a, "alpha.test")
	second := s.liveSSO(t, beta, b, "beta.test")
	third := validSSO(t)
	third.Domains = []string{"gamma.test"}

	require.Equal(t, http.StatusConflict, s.do(t, http.MethodPost, orgPath(gamma, "/sso-connections"), c.mfa, third).Code)
	require.Empty(t, decode[httpapi.List[SSOConnectionResponse]](t, s.do(t, http.MethodGet, orgPath(gamma, "/sso-connections"), c.token, nil), http.StatusOK).Items)
	require.Len(t, s.idp.Connections(), testSSOLimit)
	require.Equal(t, http.StatusOK, s.do(t, http.MethodPost, orgPath(alpha, "/sso-connections/", first.ID.String(), "/disable"), a.mfa, nil).Code)
	decode[SSOConnectionResponse](t, s.do(t, http.MethodPost, orgPath(gamma, "/sso-connections"), c.mfa, third), http.StatusCreated)
	require.Len(t, s.idp.Connections(), testSSOLimit)

	grab := UpdateSSOConnectionRequest{Domains: []string{"beta.test", "gamma.test"}}
	require.Equal(t, http.StatusUnprocessableEntity, s.do(t, http.MethodPatch, orgPath(beta, "/sso-connections/", second.ID.String()), b.mfa, grab).Code)
	s.seatAt(t, beta, authn.RoleViewer, "gamma.test")
	require.Equal(t, http.StatusConflict, s.do(t, http.MethodPatch, orgPath(beta, "/sso-connections/", second.ID.String()), b.mfa, grab).Code)
	begun := decode[SSOBeginResponse](t, s.do(t, http.MethodPost, ssoBeginPath, "", SSOBeginRequest{Email: "anyone@gamma.test", CodeChallenge: idp.ChallengeFor(testVerifier)}), http.StatusOK)
	require.Contains(t, begun.URL, s.vouch(t, gamma, c.user.Email).ConnectionID)
	require.Equal(t, []string{actionSSOCreated, actionSSOActivated}, s.actions(t, beta))
}

// TestSSOOnlyForVerifiedBusinesses checks that only an active organization with an approved business check can create, update or sync a connection at the identity provider, and that a refusal stores and sends nothing.
func TestSSOOnlyForVerifiedBusinesses(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	org := testdb.Organization(t, s.db)
	owner := s.seat(t, org, authn.RoleOwner)
	path, body := orgPath(org, "/sso-connections"), validSSO(t)
	unverified := [][2]string{{organizationStatusActive, kybStatusNotStarted}, {organizationStatusActive, "in_review"}, {organizationStatusActive, "rejected"}, {organizationStatusPending, kybStatusApproved}, {"suspended", kybStatusApproved}}
	for _, state := range unverified {
		s.standing(t, org, state[0], state[1])
		rec := s.do(t, http.MethodPost, path, owner.mfa, body)
		require.Equal(t, http.StatusUnprocessableEntity, rec.Code, state)
		require.Contains(t, rec.Body.String(), errNotVerifiedBusiness.Message)
	}
	require.Empty(t, decode[httpapi.List[SSOConnectionResponse]](t, s.do(t, http.MethodGet, path, owner.token, nil), http.StatusOK).Items)
	require.Empty(t, s.idp.Organizations())
	require.Empty(t, s.actions(t, org))

	s.standing(t, org, organizationStatusActive, kybStatusApproved)
	conn := decode[SSOConnectionResponse](t, s.do(t, http.MethodPost, path, owner.mfa, body), http.StatusCreated)
	require.True(t, conn.Live)
	s.standing(t, org, organizationStatusActive, "rejected")
	url, connPath := "https://login.example.com/sso", path+"/"+conn.ID.String()
	for _, rec := range []*httptest.ResponseRecorder{
		s.do(t, http.MethodPatch, connPath, owner.mfa, UpdateSSOConnectionRequest{SSOURL: &url}),
		s.do(t, http.MethodPost, connPath+"/sync", owner.mfa, nil),
	} {
		require.Equal(t, http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
		require.Contains(t, rec.Body.String(), errNotVerifiedBusiness.Message)
	}
	read := decode[SSOConnectionResponse](t, s.do(t, http.MethodGet, connPath, owner.token, nil), http.StatusOK)
	require.Equal(t, body.SSOURL, read.SSOURL)
	require.Equal(t, body.SSOURL, s.idp.Connections()[s.vouch(t, org, owner.user.Email).ConnectionID].SSOURL)
	require.Equal(t, []string{actionSSOCreated, actionSSOActivated}, s.actions(t, org))
	require.Equal(t, http.StatusOK, s.do(t, http.MethodPost, connPath+"/disable", owner.mfa, nil).Code)
	require.Empty(t, s.idp.Connections())
}

// TestSSOSignIn begins and finishes a single sign-on, checks the session is tied to the organization and that every refusal is the same 401, then enforces and disables the connection.
func TestSSOSignIn(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	ctx := context.Background()
	org, other, bare := s.business(t), s.business(t), testdb.Organization(t, s.db)
	owner, member, gone := s.seat(t, org, authn.RoleOwner), s.seat(t, org, authn.RoleOperator), s.seat(t, org, authn.RoleViewer)
	locked, guest, rival := s.seat(t, org, authn.RoleViewer), s.seatAt(t, org, authn.RoleViewer, "elsewhere.test"), s.seatAt(t, other, authn.RoleOwner, "other.test")
	stranger := s.verified(t, testdb.ConsoleUser(t, s.db), "")
	testdb.Member(t, s.db, other, member.user, authn.RoleViewer)
	conn := s.liveSSO(t, org, owner, "example.com")
	s.liveSSO(t, other, rival, "other.test")
	require.Equal(t, http.StatusOK, s.do(t, http.MethodPost, orgPath(org, "/members/", gone.seat.ID.String(), "/remove"), owner.mfa, nil).Code)
	_, err := s.db.NewUpdate().Model((*model.ConsoleUser)(nil)).Set("status = ?", "locked").Where("id = ?", locked.user.ID).Exec(ctx)
	require.NoError(t, err)
	here, there := s.vouch(t, org, member.user.Email), s.vouch(t, other, member.user.Email)
	challenge := idp.ChallengeFor(testVerifier)

	for _, req := range []SSOBeginRequest{{OrganizationSlug: org.Slug, CodeChallenge: challenge}, {Email: "Anyone@Example.com", CodeChallenge: challenge}} {
		begun := decode[SSOBeginResponse](t, s.do(t, http.MethodPost, ssoBeginPath, "", req), http.StatusOK)
		require.Contains(t, begun.URL, here.ConnectionID)
		require.Contains(t, begun.URL, challenge)
	}
	for _, req := range []SSOBeginRequest{{OrganizationSlug: "no-such-org"}, {OrganizationSlug: bare.Slug}, {Email: "anyone@nowhere.test"}} {
		req.CodeChallenge = challenge
		rec := s.do(t, http.MethodPost, ssoBeginPath, "", req)
		require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
		require.Contains(t, rec.Body.String(), errSSONotSetUp.Message)
	}
	require.Equal(t, http.StatusBadRequest, s.do(t, http.MethodPost, ssoBeginPath, "", SSOBeginRequest{OrganizationSlug: org.Slug, Email: member.user.Email, CodeChallenge: challenge}).Code)
	require.Equal(t, http.StatusBadRequest, s.do(t, http.MethodPost, ssoBeginPath, "", SSOBeginRequest{OrganizationSlug: org.Slug, CodeChallenge: "short"}).Code)

	in := decode[identity.SignedIn](t, s.finishSSO(t, here, testVerifier), http.StatusOK)
	require.Equal(t, authn.MethodSSO, in.Session.AuthMethod)
	require.Equal(t, org.PublicID, *in.Session.OrganizationID)
	require.NotNil(t, in.Session.MFASatisfiedAt)
	require.Equal(t, member.user.ID, in.User.ID)
	var session model.ConsoleSession
	require.NoError(t, s.db.NewSelect().Model(&session).Where("id = ?", in.Session.ID).Scan(ctx))
	require.Equal(t, conn.ID, *session.SSOConnectionID)
	require.Equal(t, org.ID, *session.OrganizationID)
	require.Contains(t, s.actions(t, org), "console_session.signed_in")
	require.Equal(t, http.StatusOK, s.do(t, http.MethodGet, orgPath(org), in.Token, nil).Code)
	require.Equal(t, http.StatusNotFound, s.do(t, http.MethodGet, orgPath(other), in.Token, nil).Code)
	seen := decode[httpapi.List[OrganizationResponse]](t, s.do(t, http.MethodGet, orgsPath, in.Token, nil), http.StatusOK)
	require.Len(t, seen.Items, 1)
	require.Equal(t, org.PublicID, seen.Items[0].ID)
	require.Len(t, decode[httpapi.List[OrganizationResponse]](t, s.do(t, http.MethodGet, orgsPath, member.token, nil), http.StatusOK).Items, 2)
	for _, rec := range []*httptest.ResponseRecorder{
		s.do(t, http.MethodGet, invitesPath, in.Token, nil),
		s.do(t, http.MethodPost, acceptPath, in.Token, AcceptInviteRequest{Token: "x"}),
		s.do(t, http.MethodPost, invitesPath+"/"+uuid.NewString()+"/accept", in.Token, nil),
		s.do(t, http.MethodPost, orgsPath, in.Token, CreateOrganizationRequest{Slug: "side-door", LegalName: "Side Door Ltd", DisplayName: "Side Door", CountryOfRegistration: "NG"}),
	} {
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		require.Contains(t, rec.Body.String(), authn.CodeSSOSession)
	}

	crossed, unknown := there, here
	crossed.OrganizationID, crossed.Email, unknown.Email = here.OrganizationID, rival.user.Email, "nobody@example.com"
	as := func(who idp.SSOIdentity, email string) idp.SSOIdentity {
		who.Email = email
		return who
	}
	refusals := []struct {
		name     string
		who      idp.SSOIdentity
		verifier string
	}{
		{"another organization's connection", crossed, testVerifier},
		{"an email outside the connection's domains", as(here, guest.user.Email), testVerifier},
		{"a user with no seat", as(here, stranger.Email), testVerifier},
		{"a removed seat", as(here, gone.user.Email), testVerifier},
		{"a locked user", as(here, locked.user.Email), testVerifier},
		{"an email nobody has", unknown, testVerifier},
		{"a missing code verifier", here, ""},
		{"another browser's code verifier", here, strings.Repeat("w", 43)},
	}
	for _, tt := range refusals {
		t.Run(tt.name, func(t *testing.T) {
			rec := s.finishSSO(t, tt.who, tt.verifier)
			require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
			require.Contains(t, rec.Body.String(), identity.ErrSignIn.Message)
		})
	}
	require.Equal(t, 1, s.ssoSessions(t))

	enforced, connPath := true, orgPath(org, "/sso-connections/", conn.ID.String())
	require.True(t, decode[SSOConnectionResponse](t, s.do(t, http.MethodPatch, connPath, owner.mfa, UpdateSSOConnectionRequest{Enforced: &enforced}), http.StatusOK).Enforced)
	shut := s.do(t, http.MethodGet, orgPath(org), member.token, nil)
	require.Equal(t, http.StatusForbidden, shut.Code)
	require.Contains(t, shut.Body.String(), authn.CodeSSORequired)
	require.Equal(t, http.StatusOK, s.do(t, http.MethodGet, orgPath(org), owner.token, nil).Code)
	require.Equal(t, http.StatusOK, s.do(t, http.MethodGet, orgPath(org), in.Token, nil).Code)
	require.Equal(t, http.StatusOK, s.do(t, http.MethodPost, connPath+"/disable", owner.mfa, nil).Code)
	require.Equal(t, http.StatusUnauthorized, s.do(t, http.MethodGet, orgPath(org), in.Token, nil).Code)
	require.Equal(t, http.StatusOK, s.do(t, http.MethodGet, orgPath(org), member.token, nil).Code)
	require.Equal(t, http.StatusUnauthorized, s.finishSSO(t, here, testVerifier).Code)
	require.Equal(t, 1, s.ssoSessions(t))
}

// TestWhoMayCall checks that missing sign-in, too low a role and a missing second factor are each refused and change nothing.
func TestWhoMayCall(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	org := testdb.Organization(t, s.db)
	owner, admin, viewer := s.seat(t, org, authn.RoleOwner), s.seat(t, org, authn.RoleAdmin), s.seat(t, org, authn.RoleViewer)
	seatPath, ssoPath := orgPath(org, "/members/", viewer.seat.ID.String()), orgPath(org, "/sso-connections")
	role, rename := ChangeRoleRequest{Role: authn.RoleOperator}, UpdateOrganizationRequest{DisplayName: "Taken Over"}
	invite, legal := CreateInviteRequest{Email: "new@example.com", Role: authn.RoleViewer}, AcceptLegalRequest{Document: "dpa", Version: "v3"}
	tests := []struct {
		name, method, path, token string
		body                      any
		want                      int
		code                      string
	}{
		{"nobody reads an organization", http.MethodGet, orgPath(org), "", nil, http.StatusUnauthorized, ""},
		{"nobody creates an organization", http.MethodPost, orgsPath, "", CreateOrganizationRequest{}, http.StatusUnauthorized, ""},
		{"nobody accepts an invite", http.MethodPost, acceptPath, "", AcceptInviteRequest{Token: "x"}, http.StatusUnauthorized, ""},
		{"nobody lists invites", http.MethodGet, invitesPath, "", nil, http.StatusUnauthorized, ""},
		{"admin reads sign-on setup values", http.MethodGet, ssoPath + "/" + uuid.NewString(), admin.mfa, nil, http.StatusForbidden, ""},
		{"an unknown token is refused", http.MethodGet, orgPath(org), authn.SessionTokenPrefix + "unknown", nil, http.StatusUnauthorized, ""},
		{"viewer renames", http.MethodPatch, orgPath(org), viewer.mfa, rename, http.StatusForbidden, ""},
		{"viewer invites", http.MethodPost, orgPath(org, "/invites"), viewer.mfa, invite, http.StatusForbidden, ""},
		{"viewer accepts a legal document", http.MethodPost, orgPath(org, "/legal-acceptances"), viewer.mfa, legal, http.StatusForbidden, ""},
		{"viewer reads the audit trail", http.MethodGet, orgPath(org, "/audit-events"), viewer.mfa, nil, http.StatusForbidden, ""},
		{"viewer removes a member", http.MethodPost, orgPath(org, "/members/", admin.seat.ID.String(), "/remove"), viewer.mfa, nil, http.StatusForbidden, ""},
		{"admin creates sign-on settings", http.MethodPost, ssoPath, admin.mfa, validSSO(t), http.StatusForbidden, ""},
		{"admin syncs sign-on settings", http.MethodPost, ssoPath + "/" + uuid.NewString() + "/sync", admin.mfa, nil, http.StatusForbidden, ""},
		{"owner syncs sign-on settings without a second factor", http.MethodPost, ssoPath + "/" + uuid.NewString() + "/sync", owner.token, nil, http.StatusForbidden, authn.CodeMFARequired},
		{"owner creates sign-on settings without a second factor", http.MethodPost, ssoPath, owner.token, validSSO(t), http.StatusForbidden, authn.CodeMFARequired},
		{"owner changes a role without a second factor", http.MethodPatch, seatPath, owner.token, role, http.StatusForbidden, authn.CodeMFARequired},
		{"admin removes a member without a second factor", http.MethodPost, seatPath + "/remove", admin.token, nil, http.StatusForbidden, authn.CodeMFARequired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := s.do(t, tt.method, tt.path, tt.token, tt.body)
			require.Equal(t, tt.want, rec.Code, rec.Body.String())
			require.Contains(t, rec.Body.String(), tt.code)
		})
	}
	require.Empty(t, s.actions(t, org))
	require.Len(t, decode[httpapi.List[MemberResponse]](t, s.do(t, http.MethodGet, orgPath(org, "/members"), viewer.token, nil), http.StatusOK).Items, 3)
}

// TestTenantIsolation checks that a member of another organization gets 404 on every route and id of this one and changes nothing.
func TestTenantIsolation(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	org, other := s.business(t), testdb.Organization(t, s.db)
	app := testdb.App(t, s.db, org)
	owner, target, outsider := s.seat(t, org, authn.RoleOwner), s.seat(t, org, authn.RoleOperator), s.seat(t, other, authn.RoleOwner)
	invite := s.invite(t, org, owner.token, "new@example.com", authn.RoleViewer)
	conn := decode[SSOConnectionResponse](t, s.do(t, http.MethodPost, orgPath(org, "/sso-connections"), owner.mfa, validSSO(t)), http.StatusCreated)
	seat, sso, revoke := "/members/"+target.seat.ID.String(), "/sso-connections/"+conn.ID.String(), "/invites/"+invite.ID.String()+"/revoke"
	role, enforced := ChangeRoleRequest{Role: authn.RoleAdmin}, true
	tests := []struct {
		name, method, path string
		body               any
	}{
		{"read the organization", http.MethodGet, orgPath(org), nil},
		{"rename the organization", http.MethodPatch, orgPath(org), UpdateOrganizationRequest{DisplayName: "Taken Over"}},
		{"list its members", http.MethodGet, orgPath(org, "/members"), nil},
		{"remove its member", http.MethodPost, orgPath(org, seat, "/remove"), nil},
		{"list its invites", http.MethodGet, orgPath(org, "/invites"), nil},
		{"invite into it", http.MethodPost, orgPath(org, "/invites"), CreateInviteRequest{Email: outsider.user.Email, Role: authn.RoleViewer}},
		{"list its sign-on settings", http.MethodGet, orgPath(org, "/sso-connections"), nil},
		{"read its sign-on settings through the own organization", http.MethodGet, orgPath(other, sso), nil},
		{"disable its sign-on settings", http.MethodPost, orgPath(org, sso, "/disable"), nil},
		{"accept a legal document for it", http.MethodPost, orgPath(org, "/legal-acceptances"), AcceptLegalRequest{Document: "dpa", Version: "v3"}},
		{"read its audit trail", http.MethodGet, orgPath(org, "/audit-events"), nil},
		{"change its member through the own organization", http.MethodPatch, orgPath(other, seat), role},
		{"remove its member through the own organization", http.MethodPost, orgPath(other, seat, "/remove"), nil},
		{"revoke its invite through the own organization", http.MethodPost, orgPath(other, revoke), nil},
		{"update its sign-on settings through the own organization", http.MethodPatch, orgPath(other, sso), UpdateSSOConnectionRequest{Enforced: &enforced}},
		{"disable its sign-on settings through the own organization", http.MethodPost, orgPath(other, sso, "/disable"), nil},
		{"sync its sign-on settings through the own organization", http.MethodPost, orgPath(other, sso, "/sync"), nil},
		{"read its app's audit trail through the own organization", http.MethodGet, orgPath(other, "/apps/", app.PublicID.String(), "/audit-events"), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := s.do(t, tt.method, tt.path, outsider.mfa, tt.body)
			require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
		})
	}
	require.Equal(t, []string{actionInviteCreated, actionSSOCreated, actionSSOActivated}, s.actions(t, org))
	require.Empty(t, s.actions(t, other))
	require.Equal(t, http.StatusOK, s.do(t, http.MethodGet, lookupPath+invite.Token, "", nil).Code)
	members := decode[httpapi.List[MemberResponse]](t, s.do(t, http.MethodGet, orgPath(org, "/members"), owner.token, nil), http.StatusOK)
	require.Len(t, members.Items, 2)
	mine := decode[httpapi.List[OrganizationResponse]](t, s.do(t, http.MethodGet, orgsPath, outsider.token, nil), http.StatusOK)
	require.Len(t, mine.Items, 1)
	require.Equal(t, other.PublicID, mine.Items[0].ID)
}

// TestAuditTrailHidesErasedDetailAndStaffAddresses checks what the audit routes show for erased entries, staff actions, filters and an app's own trail.
func TestAuditTrailHidesErasedDetailAndStaffAddresses(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	ctx := context.Background()
	org := testdb.Organization(t, s.db)
	app := testdb.App(t, s.db, org)
	admin := s.seat(t, org, authn.RoleAdmin)
	member := audit.Actor{Type: audit.ActorConsoleUser, ID: "u1"}
	staff := audit.Actor{Type: audit.ActorPlatformUser, ID: "s1"}
	memberClient := audit.Client{IP: "203.0.113.7", UserAgent: "console/1.0", DeviceID: "laptop-1"}
	staffClient := audit.Client{IP: "198.51.100.9", UserAgent: "staff/1.0"}
	err := store.InTx(ctx, s.db.DB, func(ctx context.Context, tx bun.Tx) error {
		events := []struct {
			client audit.Client
			event  audit.Event
		}{
			{memberClient, audit.Org(org.ID, member, actionMemberRemoved, "org_member", "m1").With(map[string]string{"role": "admin"}, nil)},
			{memberClient, audit.Org(org.ID, member, actionInviteCreated, "org_invite", "i1").With(nil, map[string]string{"role": "viewer"})},
			{staffClient, audit.Org(org.ID, staff, "organization.suspended", "organization", "o1").With(nil, map[string]string{"status": "suspended"})},
			{memberClient, audit.App(app.AppID, member, "api_key.created", "api_key", "k1")},
		}
		for _, e := range events {
			if err := audit.Record(audit.WithClient(ctx, e.client), tx, e.event); err != nil {
				return err
			}
		}
		return nil
	})
	require.NoError(t, err)
	_, err = s.db.NewUpdate().Model((*model.AuditEventDetail)(nil)).Set("erased_at = now()").
		Where("scope_type = ?", audit.ScopeOrg).Where("scope_id = ?", org.ID).Where("seq = ?", 1).Exec(ctx)
	require.NoError(t, err)

	trail := decode[httpapi.List[AuditEventResponse]](t, s.do(t, http.MethodGet, orgPath(org, "/audit-events"), admin.token, nil), http.StatusOK).Items
	require.Len(t, trail, 3)
	fromStaff, fromMember, erased := trail[0], trail[1], trail[2]
	require.Nil(t, fromStaff.IP)
	require.JSONEq(t, `{"status":"suspended"}`, string(fromStaff.After))
	require.Equal(t, memberClient.IP, *fromMember.IP)
	require.Equal(t, memberClient.UserAgent, *fromMember.UserAgent)
	require.Equal(t, memberClient.DeviceID, *fromMember.DeviceID)
	require.Nil(t, fromStaff.UserAgent)
	require.Equal(t, fromStaff.PrevHash, fromMember.Hash)
	require.True(t, erased.DetailErased)
	require.Nil(t, erased.Before)
	require.Nil(t, erased.IP)

	byTarget := decode[httpapi.List[AuditEventResponse]](t, s.do(t, http.MethodGet, orgPath(org, "/audit-events?target_type=org_invite&target_id=i1"), admin.token, nil), http.StatusOK)
	require.Len(t, byTarget.Items, 1)
	require.Equal(t, actionInviteCreated, byTarget.Items[0].Action)
	ofApp := decode[httpapi.List[AuditEventResponse]](t, s.do(t, http.MethodGet, orgPath(org, "/apps/", app.PublicID.String(), "/audit-events"), admin.token, nil), http.StatusOK)
	require.Len(t, ofApp.Items, 1)
	require.Equal(t, "api_key.created", ofApp.Items[0].Action)
}

// TestInviteResendAndDecline checks a resend swaps the token once per retry key and waits a minute, and the invitee declines only their own open invite.
func TestInviteResendAndDecline(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	ctx := context.Background()
	org := testdb.Organization(t, s.db)
	admin := s.seat(t, org, authn.RoleAdmin)
	alice, bob := s.verified(t, testdb.ConsoleUser(t, s.db), ""), s.verified(t, testdb.ConsoleUser(t, s.db), "")
	aliceToken, bobToken := s.signIn(t, alice, false, nil), s.signIn(t, bob, false, nil)
	sent := s.invite(t, org, admin.token, alice.Email, authn.RoleViewer)
	resendPath := orgPath(org, "/invites/", sent.ID.String(), "/resend")

	require.Equal(t, http.StatusTooManyRequests, s.do(t, http.MethodPost, resendPath, admin.token, nil).Code)
	_, err := s.db.NewUpdate().Model((*model.OrgInvite)(nil)).Set("expires_at = expires_at - interval '2 minutes'").
		Where("organization_id = ?", org.ID).Where("id = ?", sent.ID).Exec(ctx)
	require.NoError(t, err)
	first := decode[CreatedInviteResponse](t, s.call(t, http.MethodPost, resendPath, admin.token, "resend-1", nil), http.StatusOK)
	again := decode[CreatedInviteResponse](t, s.call(t, http.MethodPost, resendPath, admin.token, "resend-1", nil), http.StatusOK)
	require.Equal(t, first.Token, again.Token)
	require.NotEqual(t, sent.Token, first.Token)
	require.Equal(t, http.StatusNotFound, s.do(t, http.MethodGet, lookupPath+sent.Token, "", nil).Code)
	require.Equal(t, http.StatusOK, s.do(t, http.MethodGet, lookupPath+first.Token, "", nil).Code)
	require.Equal(t, http.StatusTooManyRequests, s.do(t, http.MethodPost, resendPath, admin.token, nil).Code)
	require.Equal(t, http.StatusBadRequest, s.call(t, http.MethodPost, resendPath, admin.token, "", nil).Code)

	declinePath := invitesPath + "/" + sent.ID.String() + "/decline"
	require.Equal(t, http.StatusNotFound, s.do(t, http.MethodPost, declinePath, bobToken, nil).Code)
	for range 2 {
		require.Equal(t, inviteStatusRevoked, decode[InviteResponse](t, s.do(t, http.MethodPost, declinePath, aliceToken, nil), http.StatusOK).Status)
	}
	require.Equal(t, http.StatusNotFound, s.do(t, http.MethodPost, invitesPath+"/"+sent.ID.String()+"/accept", aliceToken, nil).Code)
	require.Equal(t, http.StatusConflict, s.do(t, http.MethodPost, resendPath, admin.token, nil).Code)
	require.Equal(t, []string{actionInviteCreated, actionInviteResent, actionInviteRevoked}, s.actions(t, org))
	var declined model.AuditEvent
	require.NoError(t, s.db.NewSelect().Model(&declined).Where("scope_type = ?", audit.ScopeOrg).Where("scope_id = ?", org.ID).Where("action = ?", actionInviteRevoked).Scan(ctx))
	require.Equal(t, reasonDeclined, *declined.Reason)
	require.NotContains(t, s.details(t, org), first.Token)

	accepted := s.invite(t, org, admin.token, bob.Email, authn.RoleViewer)
	decode[AcceptInviteResponse](t, s.do(t, http.MethodPost, invitesPath+"/"+accepted.ID.String()+"/accept", bobToken, nil), http.StatusOK)
	require.Equal(t, http.StatusConflict, s.do(t, http.MethodPost, invitesPath+"/"+accepted.ID.String()+"/decline", bobToken, nil).Code)
}

// testAcceptURL is the console page the invite emails link to in the tests.
const testAcceptURL = "https://console.example.test/invites/accept"

// inviteMailer builds the invite email worker over an in-memory sender and returns both.
func (s server) inviteMailer(t *testing.T) (*InviteMailer, *email.MemorySender) {
	t.Helper()
	sender := email.NewMemorySender()
	mailer, err := email.NewMailer(sender, email.Config{})
	require.NoError(t, err)
	return NewInviteMailer(s.db.DB, s.sealer, mailer, zap.NewNop(), testAcceptURL), sender
}

// inviteEmails returns the queued emails of one invite, oldest send first.
func (s server) inviteEmails(t *testing.T, inviteID uuid.UUID) []model.OrgInviteEmail {
	t.Helper()
	var rows []model.OrgInviteEmail
	require.NoError(t, s.db.NewSelect().Model(&rows).Where("invite_id = ?", inviteID).Order("send_no").Scan(context.Background()))
	return rows
}

// allowResend moves an invite's last send two minutes into the past so the next resend is not refused as too soon.
func (s server) allowResend(t *testing.T, org model.Organization, inviteID uuid.UUID) {
	t.Helper()
	_, err := s.db.NewUpdate().Model((*model.OrgInvite)(nil)).Set("expires_at = expires_at - interval '2 minutes'").
		Where("organization_id = ?", org.ID).Where("id = ?", inviteID).Exec(context.Background())
	require.NoError(t, err)
}

// TestInviteEmails checks that creating and resending an invite each queue and send exactly one email with the current link, that a replayed request queues nothing more, and that a superseded email is never sent.
func TestInviteEmails(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	ctx := context.Background()
	org := testdb.Organization(t, s.db)
	admin := s.seat(t, org, authn.RoleAdmin)
	mailer, sender := s.inviteMailer(t)
	alice := "alice-" + uuid.NewString() + "@example.com"
	createPath := orgPath(org, "/invites")

	created := decode[CreatedInviteResponse](t, s.call(t, http.MethodPost, createPath, admin.token, "create-1", CreateInviteRequest{Email: alice, Role: authn.RoleViewer}), http.StatusCreated)
	replayed := decode[CreatedInviteResponse](t, s.call(t, http.MethodPost, createPath, admin.token, "create-1", CreateInviteRequest{Email: alice, Role: authn.RoleViewer}), http.StatusCreated)
	require.Equal(t, created.Token, replayed.Token)
	require.Len(t, s.inviteEmails(t, created.ID), 1)

	claimed, err := mailer.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, claimed)
	sent := sender.Messages()
	require.Len(t, sent, 1)
	require.Equal(t, alice, sent[0].To)
	require.Contains(t, sent[0].Text, testAcceptURL+"?token="+created.Token)
	require.Contains(t, sent[0].Subject, org.DisplayName)
	rows := s.inviteEmails(t, created.ID)
	require.NotNil(t, rows[0].DoneAt)
	require.Nil(t, rows[0].TokenSealed)
	claimed, err = mailer.RunOnce(ctx)
	require.NoError(t, err)
	require.Zero(t, claimed)

	resendPath := orgPath(org, "/invites/", created.ID.String(), "/resend")
	s.allowResend(t, org, created.ID)
	first := decode[CreatedInviteResponse](t, s.call(t, http.MethodPost, resendPath, admin.token, "resend-1", nil), http.StatusOK)
	again := decode[CreatedInviteResponse](t, s.call(t, http.MethodPost, resendPath, admin.token, "resend-1", nil), http.StatusOK)
	require.Equal(t, first.Token, again.Token)
	require.Len(t, s.inviteEmails(t, created.ID), 2)

	s.allowResend(t, org, created.ID)
	second := decode[CreatedInviteResponse](t, s.call(t, http.MethodPost, resendPath, admin.token, "resend-2", nil), http.StatusOK)
	require.Len(t, s.inviteEmails(t, created.ID), 3)
	claimed, err = mailer.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, claimed)
	sent = sender.Messages()
	require.Len(t, sent, 2)
	require.Contains(t, sent[1].Text, "token="+second.Token)
	require.NotContains(t, sent[1].Text, first.Token)
	rows = s.inviteEmails(t, created.ID)
	require.Equal(t, noteSuperseded, *rows[1].LastError)
	require.NotNil(t, rows[1].DoneAt)
	require.Nil(t, rows[2].LastError)
}

// TestInviteResendLimit checks that one invite is emailed at most five times in 24 hours, the first send included, and a refused resend queues nothing.
func TestInviteResendLimit(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	org := testdb.Organization(t, s.db)
	admin := s.seat(t, org, authn.RoleAdmin)
	created := s.invite(t, org, admin.token, "limit-"+uuid.NewString()+"@example.com", authn.RoleViewer)
	resendPath := orgPath(org, "/invites/", created.ID.String(), "/resend")
	for range inviteSendsPerDay - 1 {
		s.allowResend(t, org, created.ID)
		require.Equal(t, http.StatusOK, s.do(t, http.MethodPost, resendPath, admin.token, nil).Code)
	}
	s.allowResend(t, org, created.ID)
	rec := s.do(t, http.MethodPost, resendPath, admin.token, nil)
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.Contains(t, rec.Body.String(), "invite_send_limit")
	require.Len(t, s.inviteEmails(t, created.ID), inviteSendsPerDay)

	_, err := s.db.NewUpdate().Model((*model.OrgInviteEmail)(nil)).Set("created_at = created_at - interval '25 hours'").
		Where("invite_id = ?", created.ID).Exec(context.Background())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, s.do(t, http.MethodPost, resendPath, admin.token, nil).Code)
	rows := s.inviteEmails(t, created.ID)
	require.Len(t, rows, inviteSendsPerDay+1)
	require.Equal(t, inviteSendsPerDay+1, rows[len(rows)-1].SendNo)
}

// TestInviteEmailRetries checks that a failed send is kept with its error and tried again after 30 seconds doubling to an hour, and sends exactly once when the provider recovers.
func TestInviteEmailRetries(t *testing.T) {
	t.Parallel()
	require.Equal(t, 30*time.Second, inviteMailWait(1))
	require.Equal(t, time.Minute, inviteMailWait(2))
	require.Equal(t, inviteMailMaxWait, inviteMailWait(30))

	s := newServer(t)
	ctx := context.Background()
	org := testdb.Organization(t, s.db)
	admin := s.seat(t, org, authn.RoleAdmin)
	mailer, sender := s.inviteMailer(t)
	created := s.invite(t, org, admin.token, "retry-"+uuid.NewString()+"@example.com", authn.RoleViewer)

	sender.FailWith(email.ErrUnavailable)
	claimed, err := mailer.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, claimed)
	require.Empty(t, sender.Messages())
	row := s.inviteEmails(t, created.ID)[0]
	require.Nil(t, row.DoneAt)
	require.Equal(t, 1, row.Attempts)
	require.Contains(t, *row.LastError, "unavailable")
	require.NotNil(t, row.TokenSealed)
	claimed, err = mailer.RunOnce(ctx)
	require.NoError(t, err)
	require.Zero(t, claimed, "a failed email waits before its next try")

	sender.FailWith(nil)
	mailer.now = func() time.Time { return time.Now().Add(time.Hour) }
	claimed, err = mailer.RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, claimed)
	claimed, err = mailer.RunOnce(ctx)
	require.NoError(t, err)
	require.Zero(t, claimed)
	require.Len(t, sender.Messages(), 1)
	row = s.inviteEmails(t, created.ID)[0]
	require.NotNil(t, row.DoneAt)
	require.Equal(t, 2, row.Attempts)
	require.Nil(t, row.LastError)
}

// TestSignInRules saves the sign-in rules as an owner and checks they keep out members who signed in a way no longer allowed or without a second factor.
func TestSignInRules(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	org := testdb.Organization(t, s.db)
	owner, admin, viewer := s.seat(t, org, authn.RoleOwner), s.seat(t, org, authn.RoleAdmin), s.seat(t, org, authn.RoleViewer)
	byEmail := func(user model.ConsoleUser) string {
		token := authn.SessionTokenPrefix + secret.Token(32)
		now := store.Now()
		session := model.ConsoleSession{ID: store.NewID(), ConsoleUserID: user.ID, TokenHash: secret.Hash(token), AuthMethod: authn.MethodEmailCode, MFASatisfiedAt: &now, ExpiresAt: now.Add(time.Hour)}
		_, err := s.db.NewInsert().Model(&session).Exec(context.Background())
		require.NoError(t, err)
		return token
	}
	rulesPath := orgPath(org, "/signin-rules")
	yes, no := true, false
	noEmail := SignInRulesRequest{AllowEmailCode: &no, AllowGoogle: &yes, AllowPasskey: &yes, RequireMFA: &no}

	defaults := decode[SignInRulesResponse](t, s.do(t, http.MethodGet, rulesPath, viewer.token, nil), http.StatusOK)
	require.Equal(t, SignInRulesResponse{AllowEmailCode: true, AllowGoogle: true, AllowPasskey: true}, defaults)
	require.Equal(t, http.StatusForbidden, s.do(t, http.MethodPut, rulesPath, admin.mfa, noEmail).Code)
	require.Equal(t, http.StatusForbidden, s.do(t, http.MethodPut, rulesPath, owner.token, noEmail).Code)
	none := SignInRulesRequest{AllowEmailCode: &no, AllowGoogle: &no, AllowPasskey: &no, RequireMFA: &no}
	require.Equal(t, http.StatusUnprocessableEntity, s.do(t, http.MethodPut, rulesPath, owner.mfa, none).Code)
	require.Equal(t, http.StatusBadRequest, s.do(t, http.MethodPut, rulesPath, owner.mfa, map[string]any{"allow_google": true}).Code)

	viewerByEmail, ownerByEmail := byEmail(viewer.user), byEmail(owner.user)
	require.Equal(t, http.StatusOK, s.do(t, http.MethodGet, orgPath(org), viewerByEmail, nil).Code)
	for range 2 {
		saved := decode[SignInRulesResponse](t, s.do(t, http.MethodPut, rulesPath, owner.mfa, noEmail), http.StatusOK)
		require.False(t, saved.AllowEmailCode)
		require.True(t, saved.Saved)
	}
	require.Equal(t, []string{actionSignInRulesUpdated}, s.actions(t, org))
	refused := s.do(t, http.MethodGet, orgPath(org), viewerByEmail, nil)
	require.Equal(t, http.StatusForbidden, refused.Code)
	require.Contains(t, refused.Body.String(), authn.CodeSignInMethod)
	require.Equal(t, http.StatusOK, s.do(t, http.MethodGet, orgPath(org), ownerByEmail, nil).Code)
	require.Equal(t, http.StatusOK, s.do(t, http.MethodGet, orgPath(org), viewer.token, nil).Code)

	strict := SignInRulesRequest{AllowEmailCode: &yes, AllowGoogle: &yes, AllowPasskey: &yes, RequireMFA: &yes}
	decode[SignInRulesResponse](t, s.do(t, http.MethodPut, rulesPath, owner.mfa, strict), http.StatusOK)
	noFactor := s.do(t, http.MethodGet, orgPath(org), viewer.token, nil)
	require.Equal(t, http.StatusForbidden, noFactor.Code)
	require.Contains(t, noFactor.Body.String(), authn.CodeMFARequired)
	require.Equal(t, http.StatusOK, s.do(t, http.MethodGet, orgPath(org), viewer.mfa, nil).Code)
	require.Equal(t, http.StatusOK, s.do(t, http.MethodGet, orgPath(org), viewerByEmail, nil).Code)
	require.Equal(t, []string{actionSignInRulesUpdated, actionSignInRulesUpdated}, s.actions(t, org))
}

// TestSessionLimits saves the session limits as an owner and checks a session that sat unused too long or grew too old is ended on its next request, while new sessions live as long as the limits allow.
func TestSessionLimits(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	ctx := context.Background()
	org := testdb.Organization(t, s.db)
	owner, admin, viewer := s.seat(t, org, authn.RoleOwner), s.seat(t, org, authn.RoleAdmin), s.seat(t, org, authn.RoleViewer)
	aged := func(user model.ConsoleUser, age, unused time.Duration) string {
		token := authn.SessionTokenPrefix + secret.Token(32)
		now := store.Now()
		lastSeen := now.Add(-unused)
		session := model.ConsoleSession{ID: store.NewID(), ConsoleUserID: user.ID, TokenHash: secret.Hash(token), LastSeenAt: &lastSeen, ExpiresAt: now.Add(time.Hour), CreatedAt: now.Add(-age)}
		_, err := s.db.NewInsert().Model(&session).Exec(ctx)
		require.NoError(t, err)
		return token
	}
	limitsPath := orgPath(org, "/session-limits")
	limits := func(idle, hours int) SessionLimitsRequest {
		return SessionLimitsRequest{IdleMinutes: &idle, MaxHours: &hours}
	}

	defaults := decode[SessionLimitsResponse](t, s.do(t, http.MethodGet, limitsPath, viewer.token, nil), http.StatusOK)
	require.Equal(t, SessionLimitsResponse{MaxHours: 1}, defaults)
	require.Equal(t, http.StatusForbidden, s.do(t, http.MethodPut, limitsPath, admin.mfa, limits(15, 8)).Code)
	require.Equal(t, http.StatusForbidden, s.do(t, http.MethodPut, limitsPath, owner.token, limits(15, 8)).Code)
	require.Equal(t, http.StatusUnprocessableEntity, s.do(t, http.MethodPut, limitsPath, owner.mfa, limits(3, 8)).Code)
	require.Equal(t, http.StatusUnprocessableEntity, s.do(t, http.MethodPut, limitsPath, owner.mfa, limits(15, 169)).Code)
	require.Equal(t, http.StatusBadRequest, s.do(t, http.MethodPut, limitsPath, owner.mfa, map[string]any{"max_hours": 8}).Code)
	require.Equal(t, http.StatusBadRequest, s.call(t, http.MethodPut, limitsPath, owner.mfa, "", limits(15, 8)).Code)

	old, unused := aged(viewer.user, 9*time.Hour, 0), aged(viewer.user, time.Hour, 20*time.Minute)
	away := aged(viewer.user, time.Hour, 20*time.Minute)
	require.Equal(t, http.StatusOK, s.do(t, http.MethodGet, orgPath(org), old, nil).Code)
	for range 2 {
		saved := decode[SessionLimitsResponse](t, s.do(t, http.MethodPut, limitsPath, owner.mfa, limits(15, 8)), http.StatusOK)
		require.Equal(t, 15, saved.IdleMinutes)
		require.Equal(t, 8, saved.MaxHours)
		require.True(t, saved.Saved)
	}
	require.Equal(t, []string{actionSessionLimitsUpdated}, s.actions(t, org))

	for _, token := range []string{old, unused} {
		refused := s.do(t, http.MethodGet, orgPath(org), token, nil)
		require.Equal(t, http.StatusUnauthorized, refused.Code)
		require.Contains(t, refused.Body.String(), authn.CodeSessionExpired)
		require.Equal(t, http.StatusUnauthorized, s.do(t, http.MethodGet, "/console/v1/organizations", token, nil).Code)
	}
	back := s.do(t, http.MethodGet, "/console/v1/organizations", away, nil)
	require.Equal(t, http.StatusUnauthorized, back.Code)
	require.Contains(t, back.Body.String(), authn.CodeSessionExpired)
	ended := "console_session.ended"
	require.Equal(t, []string{actionSessionLimitsUpdated, ended, ended, ended}, s.actions(t, org))
	require.Contains(t, s.details(t, org), authn.ReasonMaxLimit)
	require.Contains(t, s.details(t, org), authn.ReasonIdleLimit)
	require.Equal(t, http.StatusOK, s.do(t, http.MethodGet, orgPath(org), viewer.token, nil).Code)
	key := uuid.NewString()
	require.Equal(t, http.StatusOK, s.call(t, http.MethodPut, limitsPath, owner.mfa, key, limits(30, 8)).Code)
	require.Equal(t, http.StatusUnprocessableEntity, s.call(t, http.MethodPut, limitsPath, owner.mfa, key, limits(15, 8)).Code)

	lifetime, err := authn.SessionLifetime(ctx, s.db, viewer.user.ID, time.Hour)
	require.NoError(t, err)
	require.Equal(t, 8*time.Hour, lifetime)
	other := testdb.Organization(t, s.db)
	testdb.Member(t, s.db, other, viewer.user, authn.RoleViewer)
	lifetime, err = authn.SessionLifetime(ctx, s.db, viewer.user.ID, 12*time.Hour)
	require.NoError(t, err)
	require.Equal(t, 12*time.Hour, lifetime)
	lifetime, err = authn.SessionLifetime(ctx, s.db, testdb.ConsoleUser(t, s.db).ID, 12*time.Hour)
	require.NoError(t, err)
	require.Equal(t, 12*time.Hour, lifetime)
}

// TestSSOConnectionTest tests a live configuration as an owner and checks each failure is reported with its reason instead of failing the request.
func TestSSOConnectionTest(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	ctx := context.Background()
	org := s.business(t)
	owner, admin := s.seat(t, org, authn.RoleOwner), s.seat(t, org, authn.RoleAdmin)
	conn := s.liveSSO(t, org, owner, "example.com")
	path := orgPath(org, "/sso-connections/"+conn.ID.String()+"/test")
	failing := func(out SSOTestResponse) []string {
		names := []string{}
		for _, check := range out.Checks {
			if !check.Passed {
				names = append(names, check.Name)
			}
		}
		return names
	}
	require.Equal(t, http.StatusForbidden, s.do(t, http.MethodPost, path, admin.mfa, nil).Code)
	require.Equal(t, http.StatusNotFound, s.do(t, http.MethodPost, orgPath(org, "/sso-connections/"+uuid.NewString()+"/test"), owner.token, nil).Code)

	good := decode[SSOTestResponse](t, s.do(t, http.MethodPost, path, owner.token, nil), http.StatusOK)
	require.True(t, good.Passed)
	require.Len(t, good.Checks, 4)
	require.Empty(t, failing(good))

	s.idp.FailWith(idp.ErrUnavailable)
	down := decode[SSOTestResponse](t, s.do(t, http.MethodPost, path, owner.token, nil), http.StatusOK)
	require.False(t, down.Passed)
	require.Equal(t, []string{checkProvider}, failing(down))
	s.idp.FailWith(nil)

	_, err := s.db.NewUpdate().Model((*model.SSOConnection)(nil)).Set("sso_url = ?", "https://moved.example.com/sso").Where("id = ?", conn.ID).Exec(ctx)
	require.NoError(t, err)
	drifted := decode[SSOTestResponse](t, s.do(t, http.MethodPost, path, owner.token, nil), http.StatusOK)
	require.Equal(t, []string{checkInSync}, failing(drifted))

	var providerID string
	require.NoError(t, s.db.NewSelect().Model((*model.SSOConnection)(nil)).Column("stytch_connection_id").Where("id = ?", conn.ID).Scan(ctx, &providerID))
	_, err = s.db.NewUpdate().Model((*model.SSOConnection)(nil)).Set("stytch_connection_id = null").Where("id = ?", conn.ID).Exec(ctx)
	require.NoError(t, err)
	unsaved := decode[SSOTestResponse](t, s.do(t, http.MethodPost, path, owner.token, nil), http.StatusOK)
	require.Equal(t, []string{checkSwitchedOn}, failing(unsaved))
	require.Contains(t, unsaved.Checks[0].Detail, "not saved at the sign-in provider")
	_, err = s.db.NewUpdate().Model((*model.SSOConnection)(nil)).Set("stytch_connection_id = ?", providerID).Where("id = ?", conn.ID).Exec(ctx)
	require.NoError(t, err)

	decode[SSOConnectionResponse](t, s.do(t, http.MethodPost, orgPath(org, "/sso-connections/"+conn.ID.String()+"/disable"), owner.mfa, nil), http.StatusOK)
	off := decode[SSOTestResponse](t, s.do(t, http.MethodPost, path, owner.token, nil), http.StatusOK)
	require.False(t, off.Passed)
	require.Equal(t, []string{checkSwitchedOn}, failing(off))
	require.Len(t, off.Checks, 1)
	require.Equal(t, []string{actionSSOCreated, actionSSOActivated, actionSSOTested, actionSSOTested, actionSSOTested, actionSSOTested, actionSSODisabled, actionSSOTested}, s.actions(t, org))

	old := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	require.False(t, certificateCheck(validSSO(t).Certificate, old).Passed)
	require.False(t, certificateCheck("not a certificate", store.Now()).Passed)
}
