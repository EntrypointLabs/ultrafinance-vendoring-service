// End-to-end tests of the identity routes through the real router and guards on a fresh Postgres, with a fake identity
// provider and a software passkey. They walk the three ways to sign in, the per-email limits, the first second factor,
// the late-proven email reset, single sign-on sessions, tampered ceremonies, sessions, passkeys, second factors and
// the account emails, checking rows, audit events and repeat safety.

package identity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	kitemail "github.com/EntrypointLabs/ultrafinance-kit/email"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/idempotency"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/config"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp/idptest"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/notice"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/testdb"
)

// These are the passkey settings and authenticator flag bits used by the tests.
const (
	testRPID     = "localhost"
	testOrigin   = "http://localhost:3000"
	flagPresent  = 0x01
	flagVerified = 0x04
	flagAttested = 0x40
)

// authenticator is a software passkey: a P-256 key with a credential id and a use counter.
type authenticator struct {
	key          *ecdsa.PrivateKey
	credentialID []byte
	userHandle   []byte
	signCount    uint32
	verifies     bool
	origin       string
}

// world is one running copy of the service: its router and the database behind it.
type world struct {
	engine *gin.Engine
	db     *postgres.DB
	sealer secret.Sealer
	idp    *idptest.Fake
}

// begun is a begin reply decoded with typed passkey options, as a browser would read it.
type begun[T any] struct {
	PublicKey T      `json:"public_key"`
	Ceremony  string `json:"ceremony"`
}

// newAuthenticator returns a software passkey that verifies its user.
func newAuthenticator(t *testing.T) *authenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &authenticator{key: key, credentialID: []byte(uuid.NewString()), verifies: true, origin: testOrigin}
}

// clientData builds the browser's signed description of a ceremony.
func (a *authenticator) clientData(t *testing.T, kind string, challenge []byte) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"type": kind, "challenge": encode(challenge), "origin": a.origin})
	require.NoError(t, err)
	return raw
}

// authData builds the authenticator data: the site fingerprint, the flags, the use counter and any extra bytes.
func (a *authenticator) authData(flags byte, extra []byte) []byte {
	if a.verifies {
		flags |= flagVerified
	}
	site := sha256.Sum256([]byte(testRPID))
	out := append(site[:], flags|flagPresent)
	out = binary.BigEndian.AppendUint32(out, a.signCount)
	return append(out, extra...)
}

// attest answers passkey creation options the way a browser would, with no attestation statement.
func (a *authenticator) attest(t *testing.T, opts protocol.PublicKeyCredentialCreationOptions) json.RawMessage {
	t.Helper()
	handle, ok := opts.User.ID.(string)
	require.True(t, ok)
	var err error
	a.userHandle, err = base64.RawURLEncoding.DecodeString(handle)
	require.NoError(t, err)
	publicKey, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: int64(webauthncose.AlgES256)},
		Curve:         int64(webauthncose.P256), XCoord: a.key.X.FillBytes(make([]byte, 32)), YCoord: a.key.Y.FillBytes(make([]byte, 32)),
	})
	require.NoError(t, err)
	attested := binary.BigEndian.AppendUint16(make([]byte, 16), uint16(len(a.credentialID)))
	attested = append(append(attested, a.credentialID...), publicKey...)
	object, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": a.authData(flagAttested, attested)})
	require.NoError(t, err)
	return a.credentialJSON(t, map[string]any{"clientDataJSON": encode(a.clientData(t, "webauthn.create", opts.Challenge)), "attestationObject": encode(object)})
}

// assert answers passkey sign-in options the way a browser would, bumping the use counter when it is in use.
func (a *authenticator) assert(t *testing.T, opts protocol.PublicKeyCredentialRequestOptions) json.RawMessage {
	t.Helper()
	if a.signCount > 0 {
		a.signCount++
	}
	clientData := a.clientData(t, "webauthn.get", opts.Challenge)
	authData := a.authData(0, nil)
	clientHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	require.NoError(t, err)
	answer := map[string]any{"clientDataJSON": encode(clientData), "authenticatorData": encode(authData), "signature": encode(signature), "userHandle": encode(a.userHandle)}
	return a.credentialJSON(t, answer)
}

// credentialJSON wraps a ceremony response in the public key credential shape browsers send.
func (a *authenticator) credentialJSON(t *testing.T, response map[string]any) json.RawMessage {
	t.Helper()
	id := encode(a.credentialID)
	raw, err := json.Marshal(map[string]any{"id": id, "rawId": id, "type": "public-key", "response": response})
	require.NoError(t, err)
	return raw
}

// encode returns bytes as unpadded URL-safe base64, the way browsers send them.
var encode = base64.RawURLEncoding.EncodeToString

// testConsole returns the console settings used by the tests.
func testConsole() config.Console {
	return config.Console{
		SessionTTL: 12 * time.Hour, MFAWindow: 15 * time.Minute, InviteTTL: 72 * time.Hour, CeremonyTTL: 5 * time.Minute,
		WebAuthnRPID: testRPID, WebAuthnRPName: "Test Console", WebAuthnOrigins: []string{testOrigin}, TOTPIssuer: "TestIssuer", RecoveryCodes: 4,
	}
}

// testSealer returns a sealer with a fresh random key.
func testSealer(t *testing.T) secret.Sealer {
	t.Helper()
	sealer, err := secret.NewLocalSealer(base64.StdEncoding.EncodeToString([]byte(uuid.NewString()[:32])))
	require.NoError(t, err)
	return sealer
}

// newWorld starts the service on a fresh database.
func newWorld(t *testing.T) world {
	return world{db: testdb.New(t), idp: idptest.New()}.with(t, testSealer(t), testConsole())
}

// with builds the real router, guards and identity routes on the same database with the given sealer and settings.
func (w world) with(t *testing.T, sealer secret.Sealer, console config.Console) world {
	t.Helper()
	gin.SetMode(gin.TestMode)
	cfg := config.Config{Console: console}
	cfg.Server.RequestTimeout, cfg.Server.MaxBodyBytes = 30*time.Second, 1<<20
	fetcher, err := auth.NewJWKSFetcher(auth.Issuer{Name: "test-staff", JWKSURL: "https://issuer.invalid/jwks.json", Kind: auth.User})
	require.NoError(t, err)
	guards := authn.NewGuards(w.db.DB, auth.NewVerifier(fetcher), authn.Config{
		Audience: "test", StaffIssuer: "test-staff", MFAWindow: console.MFAWindow, LastUsedEvery: time.Minute, RateLimitRPS: 1000, RateLimitBurst: 1000,
		IdempotencyTTL: time.Hour, KeyStore: middleware.NewMemoryIdempotencyStore(100), AppStore: idempotency.New(w.db.DB, time.Minute, nil, authn.IdempotencyCaller),
	})
	engine := gin.New()
	deps := httpapi.Deps{DB: w.db, Log: zap.NewNop(), Sealer: sealer, Cfg: cfg, Errors: httpapi.NewErrorMapper(), IDP: w.idp}
	httpapi.Register(engine, deps, guards, "{}", Register)
	return world{engine: engine, db: w.db, sealer: sealer, idp: w.idp}
}

// send sends one JSON request to a route such as "POST /me" and returns the whole reply.
func (w world) send(t *testing.T, route, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	method, path, _ := strings.Cut(route, " ")
	var payload bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&payload).Encode(body))
	}
	req := httptest.NewRequest(method, "/console/v1"+path, &payload)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	w.engine.ServeHTTP(rec, req)
	return rec
}

// do sends one JSON request, decodes the reply into out when given, and returns the status.
func (w world) do(t *testing.T, route, token string, body, out any) int {
	t.Helper()
	rec := w.send(t, route, token, body)
	if out != nil {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), out), rec.Body.String())
	}
	return rec.Code
}

// refused sends a request that must be refused with the given status and returns the error code of the reply.
func (w world) refused(t *testing.T, route, token string, body any, status int) string {
	t.Helper()
	var reply httperror.Response
	require.Equal(t, status, w.do(t, route, token, body, &reply), route)
	return reply.Error.Code
}

// newPasskey runs a begin step that creates a passkey and returns the finish request the browser would send.
func (w world) newPasskey(t *testing.T, route, token string, body any, a *authenticator, label string) RegisterFinishRequest {
	t.Helper()
	var reply begun[protocol.PublicKeyCredentialCreationOptions]
	require.Equal(t, http.StatusOK, w.do(t, route, token, body, &reply))
	require.Equal(t, protocol.VerificationRequired, reply.PublicKey.AuthenticatorSelection.UserVerification)
	return RegisterFinishRequest{Ceremony: reply.Ceremony, Credential: a.attest(t, reply.PublicKey), Label: label}
}

// emailSignIn asks for an emailed code, reads it from the fake provider and finishes the sign-in with it.
func (w world) emailSignIn(t *testing.T, address, fullName string) (SignedIn, int) {
	t.Helper()
	require.Equal(t, http.StatusNoContent, w.do(t, "POST /auth/email/begin", "", EmailBeginRequest{Email: address}, nil))
	var out SignedIn
	req := EmailFinishRequest{Email: address, Code: w.idp.Code(address), FullName: fullName}
	return out, w.do(t, "POST /auth/email/finish", "", req, &out)
}

// googleSignIn finishes a Google sign-in for the person with a token and code verifier the fake provider accepts.
func (w world) googleSignIn(t *testing.T, who idp.Identity) (SignedIn, int) {
	t.Helper()
	verifier := strings.Repeat("v", 43)
	var out SignedIn
	req := GoogleFinishRequest{Token: w.idp.GoogleToken(who, idp.ChallengeFor(verifier)), CodeVerifier: verifier}
	return out, w.do(t, "POST /auth/google/finish", "", req, &out)
}

// signUp creates a login by emailed code, adds the authenticator as its first passkey and returns the reply holding the session token.
func (w world) signUp(t *testing.T, a *authenticator) SignedIn {
	t.Helper()
	out, status := w.emailSignIn(t, email(), "Ada Lovelace")
	require.Equal(t, http.StatusCreated, status)
	add := w.newPasskey(t, "POST /passkeys/begin", out.Token, nil, a, "Laptop")
	require.Equal(t, http.StatusCreated, w.do(t, "POST /passkeys/finish", out.Token, add, nil))
	return out
}

// loginRequest begins a sign-in and returns the finish request the browser would send.
func (w world) loginRequest(t *testing.T, a *authenticator) LoginFinishRequest {
	t.Helper()
	var reply begun[protocol.PublicKeyCredentialRequestOptions]
	require.Equal(t, http.StatusOK, w.do(t, "POST /auth/login/begin", "", nil, &reply))
	return LoginFinishRequest{Ceremony: reply.Ceremony, Credential: a.assert(t, reply.PublicKey)}
}

// signIn tries to sign in with the authenticator, checks the status and returns the reply.
func (w world) signIn(t *testing.T, a *authenticator, want int) SignedIn {
	t.Helper()
	var out SignedIn
	require.Equal(t, want, w.do(t, "POST /auth/login/finish", "", w.loginRequest(t, a), &out))
	return out
}

// session reads a stored session by its id.
func (w world) session(t *testing.T, id uuid.UUID) model.ConsoleSession {
	t.Helper()
	var row model.ConsoleSession
	require.NoError(t, w.db.NewSelect().Model(&row).Where("id = ?", id).Scan(context.Background()))
	return row
}

// clearMFA wipes a session's second factor stamp, as if the check had gone stale or the token was stolen later.
func (w world) clearMFA(t *testing.T, sessionID uuid.UUID) {
	t.Helper()
	_, err := w.db.NewUpdate().Model((*model.ConsoleSession)(nil)).Set("mfa_satisfied_at = null").Where("id = ?", sessionID).Exec(context.Background())
	require.NoError(t, err)
}

// age moves a session's start back in time, as if it had been opened that long ago.
func (w world) age(t *testing.T, sessionID uuid.UUID, by time.Duration) {
	t.Helper()
	_, err := w.db.NewUpdate().Model((*model.ConsoleSession)(nil)).Set("created_at = ?", store.Now().Add(-by)).Where("id = ?", sessionID).Exec(context.Background())
	require.NoError(t, err)
}

// lock marks a user as locked.
func (w world) lock(t *testing.T, userID uuid.UUID) {
	t.Helper()
	_, err := w.db.NewUpdate().Model((*model.ConsoleUser)(nil)).Set("status = 'locked'").Where("id = ?", userID).Exec(context.Background())
	require.NoError(t, err)
}

// count returns how many rows of a table match a condition.
func (w world) count(t *testing.T, row any, where string, args ...any) int {
	t.Helper()
	n, err := w.db.NewSelect().Model(row).Where(where, args...).Count(context.Background())
	require.NoError(t, err)
	return int(n)
}

// orgFor inserts an organization and gives each listed user an owner seat in it.
func (w world) orgFor(t *testing.T, users ...SignedIn) model.Organization {
	t.Helper()
	org := testdb.Organization(t, w.db)
	for _, u := range users {
		testdb.Member(t, w.db, org, model.ConsoleUser{ID: u.User.ID}, authn.RoleOwner)
	}
	return org
}

// auditActions lists the actions written to one organization's audit trail, oldest first.
func (w world) auditActions(t *testing.T, org model.Organization) []string {
	t.Helper()
	var actions []string
	query := w.db.NewSelect().Model((*model.AuditEvent)(nil)).Column("action").Where("scope_type = ?", audit.ScopeOrg).Where("scope_id = ?", org.ID).Order("seq")
	require.NoError(t, query.Scan(context.Background(), &actions))
	return actions
}

// legacy inserts a login whose email was never proven, as logins made before verified sign-up were, and returns it with the token of a live session that passed its second factor.
func (w world) legacy(t *testing.T) (model.ConsoleUser, string) {
	t.Helper()
	user, now := testdb.ConsoleUser(t, w.db), store.Now()
	token := authn.SessionTokenPrefix + secret.Token(sessionTokenLength)
	session := model.ConsoleSession{ID: store.NewID(), ConsoleUserID: user.ID, TokenHash: secret.Hash(token), ExpiresAt: now.Add(time.Hour), MFASatisfiedAt: &now}
	_, err := w.db.NewInsert().Model(&session).Exec(context.Background())
	require.NoError(t, err)
	return user, token
}

// email returns a unique lowercase email address.
func email() string {
	return "ada-" + uuid.NewString()[:8] + "@example.com"
}

// codeAt returns the authenticator app code for a secret at a moment in time.
func codeAt(t *testing.T, key string, at time.Time) string {
	t.Helper()
	code, err := totp.GenerateCode(key, at)
	require.NoError(t, err)
	return code
}

// TestEmailSignIn walks sign-up and sign-in by emailed code: one answer at begin, codes that work once, one verified user and one 401.
func TestEmailSignIn(t *testing.T) {
	w := newWorld(t)
	address := email()
	first, status := w.emailSignIn(t, strings.ToUpper(address), "  Ada Lovelace ")
	require.Equal(t, http.StatusCreated, status)
	require.Equal(t, UserView{ID: first.User.ID, Email: address, FullName: "Ada Lovelace", Status: statusActive, LastLoginAt: first.User.LastLoginAt, CreatedAt: first.User.CreatedAt}, first.User)
	require.True(t, strings.HasPrefix(first.Token, authn.SessionTokenPrefix))
	require.Equal(t, authn.MethodEmailCode, first.Session.AuthMethod)
	require.Nil(t, first.Session.MFASatisfiedAt)
	require.Equal(t, 1, w.count(t, (*model.ConsoleSession)(nil), "id = ? and token_hash = ? and auth_method = 'email_code' and mfa_satisfied_at is null", first.Session.ID, secret.Hash(first.Token)))
	require.Equal(t, 1, w.count(t, (*model.ConsoleUser)(nil), "id = ? and email_verified_at is not null", first.User.ID))
	require.Equal(t, 1, w.count(t, (*model.AuditEvent)(nil), "scope_type = ? and action = ? and target_id = ?", audit.ScopePlatform, actionSignedUp, first.User.ID.String()))

	begin, finish := "POST /auth/email/begin", "POST /auth/email/finish"
	known, unknown := w.send(t, begin, "", EmailBeginRequest{Email: address}), w.send(t, begin, "", EmailBeginRequest{Email: email()})
	require.Equal(t, http.StatusNoContent, known.Code)
	require.Equal(t, known.Code, unknown.Code)
	require.Equal(t, known.Body.String(), unknown.Body.String())
	require.Len(t, w.idp.Sent(), 3)
	code := w.idp.Code(address)
	wrong := w.send(t, finish, "", EmailFinishRequest{Email: address, Code: code + "0"})
	stranger := w.send(t, finish, "", EmailFinishRequest{Email: email(), Code: code})
	var again SignedIn
	require.Equal(t, http.StatusOK, w.do(t, finish, "", EmailFinishRequest{Email: address, Code: code, FullName: "Someone Else"}, &again))
	require.Equal(t, first.User.ID, again.User.ID)
	require.Equal(t, "Ada Lovelace", again.User.FullName)
	used := w.send(t, finish, "", EmailFinishRequest{Email: address, Code: code})
	nameless, status := w.emailSignIn(t, "grace.hopper@example.org", "")
	require.Equal(t, http.StatusCreated, status)
	require.Equal(t, "grace.hopper", nameless.User.FullName)
	require.Equal(t, 2, w.count(t, (*model.ConsoleUser)(nil), "true"))

	w.lock(t, first.User.ID)
	require.Equal(t, http.StatusNoContent, w.do(t, begin, "", EmailBeginRequest{Email: address}, nil))
	locked := w.send(t, finish, "", EmailFinishRequest{Email: address, Code: w.idp.Code(address)})
	for _, reply := range []*httptest.ResponseRecorder{wrong, stranger, used, locked} {
		require.Equal(t, http.StatusUnauthorized, reply.Code)
		require.JSONEq(t, wrong.Body.String(), reply.Body.String())
	}
	require.Equal(t, 2, w.count(t, (*model.ConsoleSession)(nil), "console_user_id = ?", first.User.ID))
	w.idp.FailWith(idp.ErrUnavailable)
	require.Equal(t, httpapi.CodeSignInUnavailable, w.refused(t, begin, "", EmailBeginRequest{Email: address}, http.StatusServiceUnavailable))
	require.Equal(t, httpapi.CodeSignInUnavailable, w.refused(t, finish, "", EmailFinishRequest{Email: address, Code: code}, http.StatusServiceUnavailable))
	require.Equal(t, httpapi.CodeSignInUnavailable, w.refused(t, "POST /auth/google/finish", "", GoogleFinishRequest{Token: "t", CodeVerifier: strings.Repeat("v", 43)}, http.StatusServiceUnavailable))
}

// TestEmailLimits checks the per-email limits: a code over the send limit is silently not sent, and after too many wrong codes even the right one fails with the usual 401 unchecked, while other emails carry on.
func TestEmailLimits(t *testing.T) {
	w := newWorld(t)
	begin, finish := "POST /auth/email/begin", "POST /auth/email/finish"
	flooded, guessed := email(), email()
	for range emailSendLimit + 1 {
		reply := w.send(t, begin, "", EmailBeginRequest{Email: strings.ToUpper(flooded)})
		require.Equal(t, http.StatusNoContent, reply.Code)
		require.Empty(t, reply.Body.String())
	}
	require.Len(t, w.idp.Sent(), emailSendLimit)
	require.Equal(t, http.StatusNoContent, w.do(t, begin, "", EmailBeginRequest{Email: guessed}, nil))
	require.Len(t, w.idp.Sent(), emailSendLimit+1)

	code := w.idp.Code(guessed)
	wrong := w.send(t, finish, "", EmailFinishRequest{Email: guessed, Code: code + "0"})
	for range emailAttemptLimit - 2 {
		require.Equal(t, http.StatusUnauthorized, w.do(t, finish, "", EmailFinishRequest{Email: guessed, Code: code + "0"}, nil))
	}
	var in SignedIn
	require.Equal(t, http.StatusCreated, w.do(t, finish, "", EmailFinishRequest{Email: guessed, Code: code}, &in))
	require.Equal(t, http.StatusUnauthorized, w.do(t, finish, "", EmailFinishRequest{Email: guessed, Code: code + "0"}, nil))
	require.Equal(t, http.StatusNoContent, w.do(t, begin, "", EmailBeginRequest{Email: guessed}, nil))
	fresh := w.idp.Code(guessed)
	blocked := w.send(t, finish, "", EmailFinishRequest{Email: strings.ToUpper(guessed), Code: fresh})
	require.Equal(t, http.StatusUnauthorized, blocked.Code)
	require.Equal(t, http.StatusUnauthorized, wrong.Code)
	require.JSONEq(t, wrong.Body.String(), blocked.Body.String())
	require.Equal(t, fresh, w.idp.Code(guessed))
	require.Equal(t, 1, w.count(t, (*model.ConsoleSession)(nil), "console_user_id = ?", in.User.ID))
	_, status := w.emailSignIn(t, email(), "")
	require.Equal(t, http.StatusCreated, status)
}

// TestGoogleSignIn walks Google sign-up and sign-in: the start address, the verifier that must match, tokens that work once and one login per email.
func TestGoogleSignIn(t *testing.T) {
	w := newWorld(t)
	verifier := strings.Repeat("v", 43)
	challenge := idp.ChallengeFor(verifier)
	var start GoogleBeginResponse
	require.Equal(t, http.StatusOK, w.do(t, "POST /auth/google/begin", "", GoogleBeginRequest{CodeChallenge: challenge}, &start))
	require.Contains(t, start.URL, challenge)
	require.Equal(t, http.StatusBadRequest, w.do(t, "POST /auth/google/begin", "", GoogleBeginRequest{CodeChallenge: "not-a-challenge"}, nil))

	who := idp.Identity{Email: email(), FullName: "Grace Hopper"}
	token := w.idp.GoogleToken(who, challenge)
	finish := "POST /auth/google/finish"
	for _, bad := range []string{strings.Repeat("x", 43), "short"} {
		require.Equal(t, http.StatusUnauthorized, w.do(t, finish, "", GoogleFinishRequest{Token: token, CodeVerifier: bad}, nil), bad)
	}
	require.Equal(t, 0, w.count(t, (*model.ConsoleUser)(nil), "true"))
	var first SignedIn
	require.Equal(t, http.StatusCreated, w.do(t, finish, "", GoogleFinishRequest{Token: token, CodeVerifier: verifier}, &first))
	require.Equal(t, who.FullName, first.User.FullName)
	require.Equal(t, authn.MethodGoogle, first.Session.AuthMethod)
	require.Nil(t, w.session(t, first.Session.ID).MFASatisfiedAt)
	require.Equal(t, 1, w.count(t, (*model.ConsoleUser)(nil), "email = ? and email_verified_at is not null", who.Email))
	require.Equal(t, http.StatusUnauthorized, w.do(t, finish, "", GoogleFinishRequest{Token: token, CodeVerifier: verifier}, nil))

	second, status := w.googleSignIn(t, idp.Identity{Email: who.Email, FullName: "Another Name"})
	require.Equal(t, http.StatusOK, status)
	byEmail, status := w.emailSignIn(t, who.Email, "")
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, []uuid.UUID{first.User.ID, first.User.ID}, []uuid.UUID{second.User.ID, byEmail.User.ID})
	require.Equal(t, who.FullName, byEmail.User.FullName)
	require.Equal(t, 1, w.count(t, (*model.ConsoleUser)(nil), "true"))
	w.lock(t, first.User.ID)
	_, status = w.googleSignIn(t, who)
	require.Equal(t, http.StatusUnauthorized, status)
}

// TestPasskeySignIn walks passkey sign-in, its replay, its audit event and every passkey answer that must be refused.
func TestPasskeySignIn(t *testing.T) {
	w := newWorld(t)
	device := newAuthenticator(t)
	device.signCount = 1
	up := w.signUp(t, device)
	org := w.orgFor(t, up)
	var known, unknown begun[protocol.PublicKeyCredentialRequestOptions]
	require.Equal(t, http.StatusOK, w.do(t, "POST /auth/login/begin", "", LoginBeginRequest{Email: up.User.Email}, &known))
	require.Equal(t, http.StatusOK, w.do(t, "POST /auth/login/begin", "", LoginBeginRequest{Email: email()}, &unknown))
	known.PublicKey.Challenge, unknown.PublicKey.Challenge = nil, nil
	require.Equal(t, known.PublicKey, unknown.PublicKey)
	login := w.loginRequest(t, device)
	var in SignedIn
	require.Equal(t, http.StatusOK, w.do(t, "POST /auth/login/finish", "", login, &in))
	require.Equal(t, up.User.ID, in.User.ID)
	require.Equal(t, authn.MethodPasskey, in.Session.AuthMethod)
	require.NotNil(t, in.Session.MFASatisfiedAt)
	require.Equal(t, 1, w.count(t, (*model.ConsolePasskey)(nil), "sign_count = 2 and last_used_at is not null"))
	require.Equal(t, http.StatusUnauthorized, w.do(t, "POST /auth/login/finish", "", login, nil))
	require.Equal(t, []string{actionSignedIn}, w.auditActions(t, org))

	forged, stranger := newAuthenticator(t), newAuthenticator(t)
	stranger.userHandle = device.userHandle
	bad := map[string]func(a *authenticator){
		"a use counter that goes backwards": func(a *authenticator) { a.signCount = 1 },
		"a signature from another key":      func(a *authenticator) { a.key, a.signCount = forged.key, 1000 },
		"an answer from another website":    func(a *authenticator) { a.origin = "https://evil.example" },
		"an answer without verification":    func(a *authenticator) { a.verifies = false },
		"an unknown passkey":                func(a *authenticator) { *a = *stranger },
	}
	for name, change := range bad {
		t.Run(name, func(t *testing.T) {
			clone := *device
			change(&clone)
			w.signIn(t, &clone, http.StatusUnauthorized)
		})
	}
	require.Equal(t, 2, w.count(t, (*model.ConsoleSession)(nil), "true"))
	w.lock(t, up.User.ID)
	w.signIn(t, device, http.StatusUnauthorized)
}

// TestFirstFactor checks that an email or Google session has no second factor, may add one first factor in the window, and that a mailbox alone never changes a user's factors.
func TestFirstFactor(t *testing.T) {
	w := newWorld(t)
	address := email()
	fresh, _ := w.emailSignIn(t, address, "")
	late, _ := w.emailSignIn(t, address, "")
	rival, _ := w.emailSignIn(t, address, "")
	sensitive := []string{"POST /passkeys/" + uuid.NewString() + "/revoke", "POST /mfa/totp/revoke", "POST /mfa/recovery-codes"}
	enrol := []string{"POST /passkeys/begin", "POST /passkeys/finish", "POST /mfa/totp", "POST /mfa/totp/confirm"}
	body := TOTPCodeRequest{Code: "123456"}
	for _, route := range sensitive {
		require.Equal(t, authn.CodeMFARequired, w.refused(t, route, fresh.Token, body, http.StatusForbidden))
	}
	w.age(t, late.Session.ID, authn.FirstFactorWindow+time.Minute)
	for _, route := range enrol {
		require.Equal(t, authn.CodeMFARequired, w.refused(t, route, late.Token, body, http.StatusForbidden))
	}

	device := newAuthenticator(t)
	mine := w.newPasskey(t, "POST /passkeys/begin", fresh.Token, nil, device, "")
	theirs := w.newPasskey(t, "POST /passkeys/begin", rival.Token, nil, newAuthenticator(t), "")
	var added, again PasskeyView
	require.Equal(t, http.StatusCreated, w.do(t, "POST /passkeys/finish", fresh.Token, mine, &added))
	require.Equal(t, http.StatusCreated, w.do(t, "POST /passkeys/finish", fresh.Token, mine, &again))
	require.Equal(t, added.ID, again.ID)
	require.NotNil(t, w.session(t, fresh.Session.ID).MFASatisfiedAt)
	require.Equal(t, authn.CodeMFARequired, w.refused(t, "POST /passkeys/finish", rival.Token, theirs, http.StatusForbidden))

	attacker, status := w.emailSignIn(t, address, "")
	require.Equal(t, http.StatusOK, status)
	for _, route := range slices.Concat(enrol, sensitive) {
		require.Equal(t, authn.CodeMFARequired, w.refused(t, route, attacker.Token, body, http.StatusForbidden))
	}
	require.Equal(t, http.StatusUnprocessableEntity, w.do(t, "POST /mfa/verify", attacker.Token, VerifyRequest{Code: body.Code}, nil))
	require.Nil(t, w.session(t, attacker.Session.ID).MFASatisfiedAt)
	require.Equal(t, http.StatusOK, w.do(t, "GET /me", attacker.Token, nil, nil))
	require.Equal(t, 1, w.count(t, (*model.ConsolePasskey)(nil), "revoked_at is null"))
	require.Equal(t, 0, w.count(t, (*model.ConsoleMFA)(nil), "true"))
	require.Equal(t, fresh.User.ID, w.signIn(t, device, http.StatusOK).User.ID)

	who := idp.Identity{Email: email(), FullName: "Grace Hopper"}
	viaGoogle, _ := w.googleSignIn(t, who)
	var app TOTPEnrolment
	require.Equal(t, http.StatusCreated, w.do(t, "POST /mfa/totp", viaGoogle.Token, nil, &app))
	require.Nil(t, w.session(t, viaGoogle.Session.ID).MFASatisfiedAt)
	confirm := TOTPCodeRequest{Code: codeAt(t, app.Secret, time.Now())}
	for range 2 {
		require.Equal(t, http.StatusNoContent, w.do(t, "POST /mfa/totp/confirm", viaGoogle.Token, confirm, nil))
	}
	require.NotNil(t, w.session(t, viaGoogle.Session.ID).MFASatisfiedAt)
	next, _ := w.googleSignIn(t, who)
	for _, route := range enrol {
		require.Equal(t, authn.CodeMFARequired, w.refused(t, route, next.Token, body, http.StatusForbidden))
	}
}

// TestFirstProofResetsCredentials checks that proving the email of a login made before emails were verified ends its old passkey, second factors and sessions, once and audited, and lets the owner enrol afresh.
func TestFirstProofResetsCredentials(t *testing.T) {
	w := newWorld(t)
	squatter, old := w.legacy(t)
	org := testdb.Organization(t, w.db)
	testdb.Member(t, w.db, org, squatter, authn.RoleOwner)
	planted := newAuthenticator(t)
	require.Equal(t, http.StatusCreated, w.do(t, "POST /passkeys/finish", old, w.newPasskey(t, "POST /passkeys/begin", old, nil, planted, ""), nil))
	require.Equal(t, http.StatusCreated, w.do(t, "POST /mfa/totp", old, nil, nil))
	require.Equal(t, http.StatusCreated, w.do(t, "POST /mfa/recovery-codes", old, nil, nil))
	w.signIn(t, planted, http.StatusOK)
	require.Equal(t, 1, w.count(t, (*model.ConsoleUser)(nil), "id = ? and email_verified_at is null", squatter.ID))
	resets := func() int {
		return w.count(t, (*model.AuditEvent)(nil), "scope_type = ? and action = ? and target_id = ?", audit.ScopePlatform, actionCredentialsReset, squatter.ID.String())
	}
	require.Equal(t, 0, resets())

	owner, status := w.emailSignIn(t, squatter.Email, "")
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, squatter.ID, owner.User.ID)
	w.signIn(t, planted, http.StatusUnauthorized)
	require.Equal(t, http.StatusUnauthorized, w.do(t, "GET /me", old, nil, nil))
	require.Equal(t, http.StatusUnauthorized, w.do(t, "POST /mfa/recovery-codes", old, nil, nil))
	require.Equal(t, 0, w.count(t, (*model.ConsolePasskey)(nil), "revoked_at is null"))
	require.Equal(t, 0, w.count(t, (*model.ConsoleMFA)(nil), "revoked_at is null"))
	require.Equal(t, 2, w.count(t, (*model.ConsoleSession)(nil), "revoked_reason = ?", reasonFirstProof))
	require.Equal(t, 1, w.count(t, (*model.ConsoleSession)(nil), "id = ? and revoked_at is null", owner.Session.ID))
	require.Equal(t, 1, resets())
	actions := w.auditActions(t, org)
	require.Equal(t, []string{actionCredentialsReset, actionSignedIn}, actions[len(actions)-2:])

	device := newAuthenticator(t)
	require.Equal(t, http.StatusCreated, w.do(t, "POST /passkeys/finish", owner.Token, w.newPasskey(t, "POST /passkeys/begin", owner.Token, nil, device, ""), nil))
	_, status = w.emailSignIn(t, squatter.Email, "")
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, squatter.ID, w.signIn(t, device, http.StatusOK).User.ID)
	require.Equal(t, http.StatusOK, w.do(t, "GET /me", owner.Token, nil, nil))
	require.Equal(t, 1, resets())
}

// TestSSOSession checks a session minted for single sign-on: tied to its organization, audited there, and kept away from the user's own credentials and sessions.
func TestSSOSession(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	me := w.signUp(t, newAuthenticator(t))
	org, other := w.orgFor(t, me), w.orgFor(t, me)
	stytchID := "saml-connection-test"
	conn := model.SSOConnection{
		OrganizationID: org.ID, ID: store.NewID(), Protocol: idp.ProtocolSAML, EntityID: "https://idp.example", SSOURL: "https://idp.example/sso",
		Certificate: "certificate", Domains: []string{"example.com"}, StytchConnectionID: &stytchID,
	}
	_, err := w.db.NewInsert().Model(&conn).Exec(ctx)
	require.NoError(t, err)
	signIn := SSOSignIn{User: model.ConsoleUser{ID: me.User.ID}, Organization: org, ConnectionID: conn.ID, Client: Client{IP: "192.0.2.7", UserAgent: "test"}}
	sso, err := MintSSOSession(ctx, w.db.DB, zap.NewNop(), time.Hour, signIn)
	require.NoError(t, err)
	row := w.session(t, sso.Session.ID)
	require.Equal(t, secret.Hash(sso.Token), row.TokenHash)
	require.Equal(t, authn.MethodSSO, row.AuthMethod)
	require.Equal(t, org.ID, *row.OrganizationID)
	require.Equal(t, conn.ID, *row.SSOConnectionID)
	require.NotNil(t, row.MFASatisfiedAt)
	require.Equal(t, org.PublicID, *sso.Session.OrganizationID)
	require.Equal(t, []string{actionSignedIn}, w.auditActions(t, org))
	require.Empty(t, w.auditActions(t, other))

	var seen, whole MeView
	require.Equal(t, http.StatusOK, w.do(t, "GET /me", sso.Token, nil, &seen))
	require.Len(t, seen.Memberships, 1)
	require.Equal(t, org.PublicID, seen.Memberships[0].OrganizationID)
	require.Equal(t, http.StatusOK, w.do(t, "GET /me", me.Token, nil, &whole))
	require.Len(t, whole.Memberships, 2)
	confined := []string{
		"GET /sessions", "DELETE /sessions/" + me.Session.ID.String(), "POST /session/organization", "GET /passkeys", "POST /passkeys/begin", "POST /passkeys/finish",
		"POST /passkeys/" + uuid.NewString() + "/revoke", "POST /mfa/totp", "POST /mfa/totp/confirm", "POST /mfa/verify", "POST /mfa/totp/revoke", "POST /mfa/recovery-codes",
	}
	for _, route := range confined {
		require.Equal(t, authn.CodeSSOSession, w.refused(t, route, sso.Token, PinRequest{OrganizationID: &other.PublicID}, http.StatusForbidden))
	}
	require.Equal(t, org.ID, *w.session(t, sso.Session.ID).OrganizationID)
	require.Equal(t, http.StatusOK, w.do(t, "GET /me", me.Token, nil, nil))

	refused := func(signIn SSOSignIn) {
		_, err := MintSSOSession(ctx, w.db.DB, zap.NewNop(), time.Hour, signIn)
		var reply *httperror.Error
		require.ErrorAs(t, err, &reply)
		require.Equal(t, http.StatusUnauthorized, reply.Status)
	}
	foreign := signIn
	foreign.Organization = other
	refused(foreign)
	require.Equal(t, http.StatusNoContent, w.do(t, "POST /auth/logout", sso.Token, nil, nil))
	w.lock(t, me.User.ID)
	refused(signIn)
	require.Equal(t, 1, w.count(t, (*model.ConsoleSession)(nil), "auth_method = 'sso'"))
}

// TestCeremonyState checks that altered, expired, wrong-kind, wrong-key and wrong-site ceremony answers create nothing.
func TestCeremonyState(t *testing.T) {
	w := newWorld(t)
	me := w.signUp(t, newAuthenticator(t))
	begin, finish := "POST /passkeys/begin", "POST /passkeys/finish"
	good := w.newPasskey(t, begin, me.Token, nil, newAuthenticator(t), "")
	otherKey := w.with(t, testSealer(t), testConsole())
	short := testConsole()
	short.CeremonyTTL = -time.Second
	expired := w.with(t, w.sealer, short).newPasskey(t, begin, me.Token, nil, newAuthenticator(t), "")
	second := w.newPasskey(t, begin, me.Token, nil, newAuthenticator(t), "")
	phished := newAuthenticator(t)
	phished.origin = "https://evil.example"
	cases := []struct {
		name  string
		on    world
		route string
		body  any
	}{
		{"state cut short", w, finish, RegisterFinishRequest{Ceremony: good.Ceremony[:len(good.Ceremony)-4], Credential: good.Credential}},
		{"state sealed by another key", otherKey, finish, good},
		{"expired state", w, finish, expired},
		{"state of another kind", w, "POST /auth/login/finish", LoginFinishRequest{Ceremony: good.Ceremony, Credential: good.Credential}},
		{"answer to a different challenge", w, finish, RegisterFinishRequest{Ceremony: second.Ceremony, Credential: good.Credential}},
		{"answer from another website", w, finish, w.newPasskey(t, begin, me.Token, nil, phished, "")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, http.StatusBadRequest, tc.on.do(t, tc.route, me.Token, tc.body, nil))
		})
	}
	require.Equal(t, 1, w.count(t, (*model.ConsolePasskey)(nil), "true"))
	require.Equal(t, http.StatusCreated, w.do(t, finish, me.Token, good, nil))
}

// TestAccess checks every signed-in route against no token, a bad token, a stale second factor and an ended session.
func TestAccess(t *testing.T) {
	w := newWorld(t)
	me := w.signUp(t, newAuthenticator(t))
	open := []string{"GET /me", "GET /sessions", "DELETE /sessions/" + me.Session.ID.String(), "POST /session/organization", "GET /passkeys", "POST /mfa/verify", "POST /auth/logout"}
	guarded := []string{
		"POST /passkeys/begin", "POST /passkeys/finish", "POST /passkeys/" + uuid.NewString() + "/revoke",
		"POST /mfa/totp", "POST /mfa/totp/confirm", "POST /mfa/totp/revoke", "POST /mfa/recovery-codes",
	}
	routes := slices.Concat(open, guarded)
	body := TOTPCodeRequest{Code: "123456"}
	for _, route := range routes {
		t.Run("no session "+route, func(t *testing.T) {
			require.Equal(t, http.StatusUnauthorized, w.do(t, route, "", body, nil))
			require.Equal(t, http.StatusUnauthorized, w.do(t, route, "ufs_wrong", body, nil))
		})
	}
	w.clearMFA(t, me.Session.ID)
	for _, route := range guarded {
		t.Run("stale second factor "+route, func(t *testing.T) {
			var reply httperror.Response
			require.Equal(t, http.StatusForbidden, w.do(t, route, me.Token, body, &reply))
			require.Equal(t, authn.CodeMFARequired, reply.Error.Code)
		})
	}
	require.Equal(t, 0, w.count(t, (*model.ConsoleMFA)(nil), "true"))
	require.Equal(t, 1, w.count(t, (*model.ConsolePasskey)(nil), "revoked_at is null"))
	require.Equal(t, http.StatusUnprocessableEntity, w.do(t, "POST /mfa/verify", me.Token, body, nil))
	require.Nil(t, w.session(t, me.Session.ID).MFASatisfiedAt)
	require.Equal(t, http.StatusNoContent, w.do(t, "POST /auth/logout", me.Token, nil, nil))
	require.Equal(t, reasonLogout, *w.session(t, me.Session.ID).RevokedReason)
	for _, route := range routes {
		require.Equal(t, http.StatusUnauthorized, w.do(t, route, me.Token, body, nil), route)
	}
}

// TestSessionsAndPin walks the profile, pinning, listing and ending sessions, and keeps another user out of them.
func TestSessionsAndPin(t *testing.T) {
	w := newWorld(t)
	device := newAuthenticator(t)
	first := w.signUp(t, device)
	second := w.signIn(t, device, http.StatusOK)
	stranger := w.signUp(t, newAuthenticator(t))
	mine, left, foreign := w.orgFor(t, first), w.orgFor(t, first), w.orgFor(t, stranger)
	_, err := w.db.NewUpdate().Model((*model.OrgMember)(nil)).Set("status = 'removed'").Set("removed_at = now()").Where("organization_id = ?", left.ID).Exec(context.Background())
	require.NoError(t, err)
	var me MeView
	require.Equal(t, http.StatusOK, w.do(t, "GET /me", second.Token, nil, &me))
	require.Equal(t, []MembershipView{{OrganizationID: mine.PublicID, Slug: mine.Slug, DisplayName: mine.DisplayName, Role: authn.RoleOwner}}, me.Memberships)
	require.Equal(t, second.Session.ID, me.Session.ID)
	for range 2 {
		var pinned SessionView
		require.Equal(t, http.StatusOK, w.do(t, "POST /session/organization", second.Token, PinRequest{OrganizationID: &mine.PublicID}, &pinned))
		require.Equal(t, mine.PublicID, *pinned.OrganizationID)
	}
	unknown := uuid.New()
	for _, id := range []*uuid.UUID{&foreign.PublicID, &left.PublicID, &unknown} {
		require.Equal(t, http.StatusNotFound, w.do(t, "POST /session/organization", second.Token, PinRequest{OrganizationID: id}, nil))
	}
	require.Equal(t, mine.ID, *w.session(t, second.Session.ID).OrganizationID)

	var list httpapi.List[SessionView]
	require.Equal(t, http.StatusOK, w.do(t, "GET /sessions?limit=1", second.Token, nil, &list))
	require.Len(t, list.Items, 1)
	require.True(t, list.Items[0].Current)
	require.Equal(t, mine.PublicID, *list.Items[0].OrganizationID)
	require.NotNil(t, list.Items[0].LastSeenAt, "the session in use shows when it was last used")
	require.NotEmpty(t, list.Next)
	require.Equal(t, http.StatusOK, w.do(t, "GET /sessions", stranger.Token, nil, &list))
	require.Len(t, list.Items, 1)
	require.Equal(t, stranger.Session.ID, list.Items[0].ID)
	require.Equal(t, http.StatusOK, w.do(t, "POST /session/organization", second.Token, PinRequest{}, nil))
	require.Nil(t, w.session(t, second.Session.ID).OrganizationID)

	path := "/sessions/" + first.Session.ID.String()
	require.Equal(t, http.StatusNotFound, w.do(t, "DELETE "+path, stranger.Token, nil, nil))
	require.Equal(t, http.StatusOK, w.do(t, "GET /me", first.Token, nil, nil))
	require.Equal(t, http.StatusNoContent, w.do(t, "DELETE "+path, second.Token, nil, nil))
	revoked := w.session(t, first.Session.ID)
	require.Equal(t, reasonRevoked, *revoked.RevokedReason)
	require.Equal(t, http.StatusNoContent, w.do(t, "DELETE "+path, second.Token, nil, nil))
	require.Equal(t, revoked.RevokedAt, w.session(t, first.Session.ID).RevokedAt)
	require.Equal(t, http.StatusUnauthorized, w.do(t, "GET /me", first.Token, nil, nil))
	require.Equal(t, http.StatusOK, w.do(t, "GET /me", second.Token, nil, nil))
}

// TestPasskeys walks adding, listing and revoking passkeys with their audit events, replays and another user's attempts.
func TestPasskeys(t *testing.T) {
	w := newWorld(t)
	first, second := newAuthenticator(t), newAuthenticator(t)
	me, stranger := w.signUp(t, first), w.signUp(t, newAuthenticator(t))
	orgA, orgB, foreign := w.orgFor(t, me), w.orgFor(t, me), w.orgFor(t, stranger)
	add := w.newPasskey(t, "POST /passkeys/begin", me.Token, nil, second, "  Phone ")
	var added, again PasskeyView
	require.Equal(t, http.StatusCreated, w.do(t, "POST /passkeys/finish", me.Token, add, &added))
	require.Equal(t, "Phone", added.Label)
	require.Equal(t, http.StatusCreated, w.do(t, "POST /passkeys/finish", me.Token, add, &again))
	require.Equal(t, added.ID, again.ID)
	require.Equal(t, 2, w.count(t, (*model.ConsolePasskey)(nil), "console_user_id = ?", me.User.ID))
	require.Equal(t, []string{actionPasskeyAdded}, w.auditActions(t, orgA))
	require.Equal(t, []string{actionPasskeyAdded}, w.auditActions(t, orgB))

	third := newAuthenticator(t)
	stolen := w.newPasskey(t, "POST /passkeys/begin", me.Token, nil, third, "")
	require.Equal(t, http.StatusBadRequest, w.do(t, "POST /passkeys/finish", stranger.Token, stolen, nil))
	copied := *second
	claim := w.newPasskey(t, "POST /passkeys/begin", stranger.Token, nil, &copied, "")
	require.Equal(t, http.StatusConflict, w.do(t, "POST /passkeys/finish", stranger.Token, claim, nil))
	revoke := "POST /passkeys/" + added.ID.String() + "/revoke"
	require.Equal(t, http.StatusNotFound, w.do(t, revoke, stranger.Token, nil, nil))
	require.Equal(t, 2, w.count(t, (*model.ConsolePasskey)(nil), "console_user_id = ? and revoked_at is null", me.User.ID))
	require.Empty(t, w.auditActions(t, foreign))
	require.Equal(t, me.User.ID, w.signIn(t, second, http.StatusOK).User.ID)
	var list httpapi.List[PasskeyView]
	require.Equal(t, http.StatusOK, w.do(t, "GET /passkeys", stranger.Token, nil, &list))
	require.Len(t, list.Items, 1)
	require.Equal(t, http.StatusOK, w.do(t, "GET /passkeys", me.Token, nil, &list))
	require.Len(t, list.Items, 2)

	rename := "PATCH /passkeys/" + added.ID.String()
	var renamed PasskeyView
	require.Equal(t, http.StatusNotFound, w.do(t, rename, stranger.Token, RenamePasskeyRequest{Label: "Mine"}, nil))
	require.Equal(t, http.StatusBadRequest, w.do(t, rename, me.Token, RenamePasskeyRequest{Label: "   "}, nil))
	for range 2 {
		require.Equal(t, http.StatusOK, w.do(t, rename, me.Token, RenamePasskeyRequest{Label: " Work phone "}, &renamed))
		require.Equal(t, "Work phone", renamed.Label)
	}

	var revoked, repeat PasskeyView
	require.Equal(t, http.StatusOK, w.do(t, revoke, me.Token, nil, &revoked))
	require.Equal(t, http.StatusConflict, w.do(t, rename, me.Token, RenamePasskeyRequest{Label: "Gone"}, nil))
	require.NotNil(t, revoked.RevokedAt)
	require.Equal(t, http.StatusOK, w.do(t, revoke, me.Token, nil, &repeat))
	require.WithinDuration(t, *revoked.RevokedAt, *repeat.RevokedAt, time.Millisecond)
	require.Equal(t, []string{actionPasskeyAdded, actionSignedIn, actionPasskeyRenamed, actionPasskeyRevoked}, w.auditActions(t, orgB))
	w.signIn(t, second, http.StatusUnauthorized)
	require.Equal(t, http.StatusOK, w.do(t, "GET /passkeys", me.Token, nil, &list))
	require.Len(t, list.Items, 1)
	require.Equal(t, http.StatusConflict, w.do(t, "POST /passkeys/"+list.Items[0].ID.String()+"/revoke", me.Token, nil, nil))
	w.signIn(t, first, http.StatusOK)
}

// TestSecondFactors walks the authenticator app and recovery codes: shown once, used once, paused, replaced and removed.
func TestSecondFactors(t *testing.T) {
	w := newWorld(t)
	me, stranger := w.signUp(t, newAuthenticator(t)), w.signUp(t, newAuthenticator(t))
	org := w.orgFor(t, me)
	live := func(kind string) int {
		return w.count(t, (*model.ConsoleMFA)(nil), "kind = ? and revoked_at is null", kind)
	}
	verify := func(token string, req VerifyRequest) int { return w.do(t, "POST /mfa/verify", token, req, nil) }
	var stale, app TOTPEnrolment
	require.Equal(t, http.StatusCreated, w.do(t, "POST /mfa/totp", me.Token, nil, &stale))
	require.Equal(t, http.StatusCreated, w.do(t, "POST /mfa/totp", me.Token, nil, &app))
	require.Equal(t, 1, live(kindTOTP))
	var row model.ConsoleMFA
	require.NoError(t, w.db.NewSelect().Model(&row).Where("revoked_at is null").Scan(context.Background()))
	require.NotContains(t, string(row.SecretEnc), app.Secret)
	now := time.Now()
	current, next := codeAt(t, app.Secret, now), codeAt(t, app.Secret, now.Add(totpPeriodSeconds*time.Second))
	require.Equal(t, http.StatusUnprocessableEntity, verify(me.Token, VerifyRequest{Code: current}))
	require.Equal(t, http.StatusUnprocessableEntity, w.do(t, "POST /mfa/totp/confirm", me.Token, TOTPCodeRequest{Code: codeAt(t, stale.Secret, now)}, nil))
	stamp := w.session(t, me.Session.ID).MFASatisfiedAt
	for range 2 {
		require.Equal(t, http.StatusNoContent, w.do(t, "POST /mfa/totp/confirm", me.Token, TOTPCodeRequest{Code: current}, nil))
	}
	require.Equal(t, stamp, w.session(t, me.Session.ID).MFASatisfiedAt)
	require.Equal(t, http.StatusConflict, w.do(t, "POST /mfa/totp", me.Token, nil, nil))
	w.clearMFA(t, me.Session.ID)
	require.Equal(t, http.StatusUnprocessableEntity, verify(me.Token, VerifyRequest{Code: current}))
	require.Equal(t, http.StatusOK, verify(me.Token, VerifyRequest{Code: next}))
	require.NotNil(t, w.session(t, me.Session.ID).MFASatisfiedAt)
	require.Equal(t, http.StatusUnprocessableEntity, verify(me.Token, VerifyRequest{Code: next}))

	var old, codes RecoveryCodes
	require.Equal(t, http.StatusCreated, w.do(t, "POST /mfa/recovery-codes", me.Token, nil, &old))
	require.Equal(t, http.StatusCreated, w.do(t, "POST /mfa/recovery-codes", me.Token, nil, &codes))
	require.Len(t, codes.Codes, testConsole().RecoveryCodes)
	require.Equal(t, 1, live(kindRecoveryCodes))
	require.NoError(t, w.db.NewSelect().Model(&row).Where("kind = ?", kindRecoveryCodes).Where("revoked_at is null").Scan(context.Background()))
	require.NotContains(t, string(row.SecretEnc), codes.Codes[0])
	var view MeView
	require.Equal(t, http.StatusOK, w.do(t, "GET /me", me.Token, nil, &view))
	require.Equal(t, MFAView{TOTP: totpActive, RecoveryCodes: true, RecoveryCodesLeft: testConsole().RecoveryCodes}, view.MFA)

	w.clearMFA(t, me.Session.ID)
	w.clearMFA(t, stranger.Session.ID)
	require.Equal(t, http.StatusUnprocessableEntity, verify(me.Token, VerifyRequest{RecoveryCode: old.Codes[0]}))
	require.Equal(t, http.StatusUnprocessableEntity, verify(stranger.Token, VerifyRequest{RecoveryCode: codes.Codes[0]}))
	require.Nil(t, w.session(t, stranger.Session.ID).MFASatisfiedAt)
	require.Nil(t, w.session(t, me.Session.ID).MFASatisfiedAt)
	for range totpMaxFailures - 1 {
		require.Equal(t, http.StatusUnprocessableEntity, verify(me.Token, VerifyRequest{Code: next}))
	}
	require.Equal(t, http.StatusTooManyRequests, verify(me.Token, VerifyRequest{Code: next}))
	require.Equal(t, http.StatusOK, verify(me.Token, VerifyRequest{RecoveryCode: codes.Codes[0]}))
	require.NotNil(t, w.session(t, me.Session.ID).MFASatisfiedAt)
	require.Equal(t, http.StatusOK, w.do(t, "GET /me", me.Token, nil, &view))
	require.Equal(t, testConsole().RecoveryCodes-1, view.MFA.RecoveryCodesLeft)
	require.Equal(t, http.StatusUnprocessableEntity, verify(me.Token, VerifyRequest{RecoveryCode: codes.Codes[0]}))
	want := []string{actionTOTPEnrolled, actionTOTPEnrolled, actionTOTPConfirmed, actionRecoveryRegenerated, actionRecoveryRegenerated, actionRecoveryUsed}
	require.Equal(t, want, w.auditActions(t, org))
	for range 2 {
		require.Equal(t, http.StatusNoContent, w.do(t, "POST /mfa/totp/revoke", me.Token, nil, nil))
	}
	require.Equal(t, 0, live(kindTOTP)+live(kindRecoveryCodes))
	actions := w.auditActions(t, org)
	require.Len(t, actions, 8)
	require.ElementsMatch(t, []string{actionTOTPRevoked, actionRecoveryRevoked}, actions[6:])
	require.Equal(t, http.StatusUnprocessableEntity, verify(me.Token, VerifyRequest{RecoveryCode: codes.Codes[1]}))
	require.Equal(t, http.StatusOK, w.do(t, "GET /me", me.Token, nil, &view))
	require.Equal(t, MFAView{TOTP: totpNone}, view.MFA)
	require.Equal(t, http.StatusCreated, w.do(t, "POST /mfa/totp", me.Token, nil, nil))
}

// TestFirstProofLocksOrgTrailsBeforePlatform holds an organization's audit head and proves a first-proof sign-in waits on it without holding the platform head, so it cannot deadlock with a staff action that locks organization then platform.
func TestFirstProofLocksOrgTrailsBeforePlatform(t *testing.T) {
	w := newWorld(t)
	squatter, _ := w.legacy(t)
	org := testdb.Organization(t, w.db)
	testdb.Member(t, w.db, org, squatter, authn.RoleOwner)
	ctx := context.Background()
	for _, head := range []audit.ChainHeadRow{{ScopeType: audit.ScopeOrg, ScopeID: org.ID, Hash: []byte{}}, {ScopeType: audit.ScopePlatform, Hash: []byte{}}} {
		_, err := w.db.NewInsert().Model(&head).On("conflict (scope_type, scope_id) do nothing").Exec(ctx)
		require.NoError(t, err)
	}
	staff, err := w.db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = staff.Rollback() }()
	_, err = staff.ExecContext(ctx, "select 1 from audit_chain_head where scope_type = ? and scope_id = ? for update", audit.ScopeOrg, org.ID)
	require.NoError(t, err)

	done := make(chan int, 1)
	go func() {
		_, status := w.emailSignIn(t, squatter.Email, "")
		done <- status
	}()
	require.Eventually(t, func() bool {
		var waiting int
		err := w.db.NewRaw("select count(*) from pg_stat_activity where wait_event_type = 'Lock' and query ilike '%audit_chain_head%'").Scan(ctx, &waiting)
		return err == nil && waiting > 0
	}, 10*time.Second, 20*time.Millisecond, "sign-in never reached the organization's audit head")
	_, err = staff.ExecContext(ctx, "select 1 from audit_chain_head where scope_type = ? and scope_id = 0 for update nowait", audit.ScopePlatform)
	require.NoError(t, err, "sign-in held the platform audit head while waiting for an organization's")
	require.NoError(t, staff.Commit())
	require.Equal(t, http.StatusOK, <-done)
}

// TestRevokeOtherSessions checks ending all other sessions keeps the current one and other users' sessions, is audited once and ends none when repeated.
func TestRevokeOtherSessions(t *testing.T) {
	w := newWorld(t)
	device := newAuthenticator(t)
	first := w.signUp(t, device)
	second := w.signIn(t, device, http.StatusOK)
	third := w.signIn(t, device, http.StatusOK)
	stranger := w.signUp(t, newAuthenticator(t))
	org := w.orgFor(t, first)

	var out RevokedSessions
	require.Equal(t, http.StatusOK, w.do(t, "POST /sessions/revoke-others", third.Token, nil, &out))
	require.Equal(t, 2, out.Revoked)
	require.Equal(t, http.StatusOK, w.do(t, "POST /sessions/revoke-others", third.Token, nil, &out))
	require.Zero(t, out.Revoked)
	for _, gone := range []SignedIn{first, second} {
		require.Equal(t, reasonOthers, *w.session(t, gone.Session.ID).RevokedReason)
		require.Equal(t, http.StatusUnauthorized, w.do(t, "GET /me", gone.Token, nil, nil))
	}
	require.Equal(t, http.StatusOK, w.do(t, "GET /me", third.Token, nil, nil))
	require.Equal(t, http.StatusOK, w.do(t, "GET /me", stranger.Token, nil, nil))
	require.Equal(t, 1, w.count(t, (*model.AuditEvent)(nil), "scope_type = ? and scope_id = ? and action = ?", audit.ScopeOrg, org.ID, actionOthersEnded))
}

// sent runs the console email worker once with an in-memory sender and returns every email it has accepted so far.
func (w world) sent(t *testing.T, sender *kitemail.MemorySender) []kitemail.Message {
	t.Helper()
	mailer, err := kitemail.NewMailer(sender, kitemail.Config{AppURL: "https://platform.ultrafinance.xyz"})
	require.NoError(t, err)
	_, err = notice.NewMailer(w.db.DB, mailer, zap.NewNop()).RunOnce(context.Background())
	require.NoError(t, err)
	return sender.Messages()
}

// signInFrom signs in with the authenticator from the given browser and returns the reply.
func (w world) signInFrom(t *testing.T, a *authenticator, userAgent string) SignedIn {
	t.Helper()
	var payload bytes.Buffer
	require.NoError(t, json.NewEncoder(&payload).Encode(w.loginRequest(t, a)))
	req := httptest.NewRequest(http.MethodPost, "/console/v1/auth/login/finish", &payload)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	rec := httptest.NewRecorder()
	w.engine.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out SignedIn
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out
}

// TestAccountEmails checks a sign-in from a new browser, and a passkey or authenticator app added or removed, each email the person once, however often the request or the worker runs again.
func TestAccountEmails(t *testing.T) {
	const firefox = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"
	w := newWorld(t)
	first, second := newAuthenticator(t), newAuthenticator(t)
	me := w.signUp(t, first)
	sender := kitemail.NewMemorySender()
	subjects := func() []string {
		var out []string
		for _, msg := range w.sent(t, sender) {
			require.Equal(t, me.User.Email, msg.To)
			require.Contains(t, msg.From, "security@")
			require.Contains(t, msg.HTML, "https://platform.ultrafinance.xyz/account/security")
			out = append(out, msg.Subject)
		}
		return out
	}
	const added, removed, signedIn = "A sign-in method was added to your account", "A sign-in method was removed from your account", "New sign-in to your UltraFinance account"
	require.Equal(t, []string{added}, subjects())
	require.Contains(t, sender.Messages()[0].Text, "Passkey: Laptop")

	w.signIn(t, first, http.StatusOK)
	require.Equal(t, []string{added}, subjects())
	other := w.signInFrom(t, first, firefox)
	w.signInFrom(t, first, firefox)
	require.Equal(t, []string{added, signedIn}, subjects())
	alert := sender.Messages()[1]
	require.Contains(t, alert.Text, "Firefox on Windows")
	require.Contains(t, alert.Text, "192.0.2.1")
	require.Equal(t, 1, w.count(t, (*model.ConsoleEmail)(nil), "name = ? and dedupe_key = ?", kitemail.NewSignIn, other.Session.ID.String()))

	add := w.newPasskey(t, "POST /passkeys/begin", me.Token, nil, second, "Phone")
	var phone PasskeyView
	for range 2 {
		require.Equal(t, http.StatusCreated, w.do(t, "POST /passkeys/finish", me.Token, add, &phone))
	}
	for range 2 {
		require.Equal(t, http.StatusOK, w.do(t, "POST /passkeys/"+phone.ID.String()+"/revoke", me.Token, nil, nil))
	}
	require.Equal(t, []string{added, signedIn, added, removed}, subjects())
	require.Contains(t, sender.Messages()[2].Text, "Passkey: Phone")
	require.Contains(t, sender.Messages()[3].Text, "1 passkey")

	var app TOTPEnrolment
	require.Equal(t, http.StatusCreated, w.do(t, "POST /mfa/totp", me.Token, nil, &app))
	for range 2 {
		require.Equal(t, http.StatusNoContent, w.do(t, "POST /mfa/totp/confirm", me.Token, TOTPCodeRequest{Code: codeAt(t, app.Secret, time.Now())}, nil))
	}
	for range 2 {
		require.Equal(t, http.StatusNoContent, w.do(t, "POST /mfa/totp/revoke", me.Token, nil, nil))
	}
	require.Equal(t, []string{added, signedIn, added, removed, added, removed}, subjects())
	require.Contains(t, sender.Messages()[4].Text, methodAuthenticator)
	require.Equal(t, 6, w.count(t, (*model.ConsoleEmail)(nil), "done_at is not null"))
	require.Len(t, w.sent(t, sender), 6)
}

// TestNewDevice checks which sign-ins count as coming from a device the person has not used before.
func TestNewDevice(t *testing.T) {
	const chrome = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	updated := strings.Replace(chrome, "131", "132", 1)
	device, home, away := "device-1", "2001:db8:1:2::10", "203.0.113.9"
	earlier := []model.ConsoleSession{{IP: &home, UserAgent: ptrTo(chrome)}, {IP: &away, UserAgent: ptrTo(chrome), DeviceID: &device}}
	tests := []struct {
		name   string
		client Client
		past   []model.ConsoleSession
		want   bool
	}{
		{name: "first ever sign-in", client: Client{IP: away, UserAgent: chrome}, want: false},
		{name: "same browser updated on the same home network", client: Client{IP: "2001:db8:1:2::99", UserAgent: updated}, past: earlier, want: false},
		{name: "same browser on a new network", client: Client{IP: "198.51.100.4", UserAgent: chrome}, past: earlier, want: true},
		{name: "another browser on a known network", client: Client{IP: away, UserAgent: "curl/8.0"}, past: earlier, want: true},
		{name: "known device id anywhere", client: Client{IP: "198.51.100.4", UserAgent: "curl/8.0", DeviceID: device}, past: earlier, want: false},
		{name: "unknown device id on a known network", client: Client{IP: away, UserAgent: chrome, DeviceID: "device-2"}, past: earlier, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, isNewDevice(tt.past, tt.client))
		})
	}
	require.Equal(t, "Chrome on macOS", deviceName(chrome))
	require.Empty(t, deviceName("curl/8.0"))
}

// ptrTo returns a pointer to a copy of the given text.
func ptrTo(s string) *string {
	return &s
}
