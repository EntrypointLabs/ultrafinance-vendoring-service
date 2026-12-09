// Runs the Stytch provider against a local web server that stands in for Stytch, and checks the rules callers
// rely on: which Stytch failure becomes which error, that browser flows cannot finish without a code verifier,
// that saving twice creates one organization and one connection, that old certificates are removed and that
// the Stytch session of a single sign-on is revoked. Also checks the in-memory provider used by other tests.

package idp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp/idptest"
)

// These are the made-up keys and values the tests give the provider.
const (
	testSecret   = "secret-test-do-not-leak"
	testToken    = "public-token-test-1"
	testVerifier = "verifier-verifier-verifier-verifier-verifier-1"
	testOrgID    = "organization-test-1"
	googlePage   = "https://console.example.com/auth/google"
	ssoPage      = "https://console.example.com/auth/sso"
)

// call is one request the stand-in Stytch received.
type call struct {
	Route string
	Body  map[string]any
}

// reply is what the stand-in Stytch answers to one route.
type reply struct {
	Status int
	Body   any
}

// stytchStub is a web server standing in for Stytch: it answers each route from a table and remembers every request.
type stytchStub struct {
	mu      sync.Mutex
	replies map[string]reply
	calls   []call
}

// ServeHTTP records the request and sends the reply set for its route, or 404 when none is set.
func (s *stytchStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	route := r.Method + " " + r.URL.Path
	body := map[string]any{}
	_ = json.NewDecoder(r.Body).Decode(&body)
	s.calls = append(s.calls, call{Route: route, Body: body})
	answer, ok := s.replies[route]
	if !ok {
		answer = reply{Status: http.StatusNotFound, Body: map[string]any{"error_type": "not_found"}}
	}
	w.WriteHeader(answer.Status)
	_ = json.NewEncoder(w).Encode(answer.Body)
}

// set makes the stand-in answer a route with the given status and body.
func (s *stytchStub) set(route string, status int, body any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.replies[route] = reply{Status: status, Body: body}
}

// sent returns the bodies of every request received for a route, oldest first.
func (s *stytchStub) sent(route string) []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	bodies := []map[string]any{}
	for _, c := range s.calls {
		if c.Route == route {
			bodies = append(bodies, c.Body)
		}
	}
	return bodies
}

// newStytch starts a stand-in Stytch and returns it with a provider that talks to it.
func newStytch(t *testing.T) (*stytchStub, *idp.Stytch) {
	t.Helper()
	stub := &stytchStub{replies: map[string]reply{}}
	server := httptest.NewServer(stub)
	t.Cleanup(server.Close)
	provider, err := idp.NewStytch(idp.StytchConfig{
		ProjectID:         "project-test-1",
		Secret:            testSecret,
		PublicToken:       testToken,
		Env:               idp.StytchEnvTest,
		BaseURL:           server.URL,
		GoogleRedirectURL: googlePage,
		SSORedirectURL:    ssoPage,
	}, zap.NewNop())
	require.NoError(t, err)
	return stub, provider
}

// TestStytchEmailAndGoogle walks the email code and Google flows and checks how each Stytch failure is reported.
func TestStytchEmailAndGoogle(t *testing.T) {
	stub, provider := newStytch(t)
	ctx := context.Background()
	const sendRoute, checkRoute, googleRoute = "POST /v1/b2b/otps/email/discovery/send", "POST /v1/b2b/otps/email/discovery/authenticate", "POST /v1/b2b/oauth/discovery/authenticate"

	stub.set(sendRoute, http.StatusOK, map[string]any{})
	require.NoError(t, provider.SendEmailCode(ctx, " Ada@Example.com "))
	require.Equal(t, "ada@example.com", stub.sent(sendRoute)[0]["email_address"])

	stub.set(checkRoute, http.StatusOK, map[string]any{"email_address": "ada@example.com"})
	identity, err := provider.VerifyEmailCode(ctx, "Ada@example.com", "123456")
	require.NoError(t, err)
	require.Equal(t, idp.Identity{Email: "ada@example.com"}, identity)

	stub.set(checkRoute, http.StatusOK, map[string]any{"email_address": "eve@example.com"})
	_, err = provider.VerifyEmailCode(ctx, "ada@example.com", "123456")
	require.ErrorIs(t, err, idp.ErrInvalidCredential)

	for name, tc := range map[string]struct {
		status   int
		expected error
	}{
		"wrong or expired code":  {http.StatusNotFound, idp.ErrInvalidCredential},
		"malformed code":         {http.StatusBadRequest, idp.ErrInvalidCredential},
		"provider rate limit":    {http.StatusTooManyRequests, idp.ErrRateLimited},
		"provider failure":       {http.StatusInternalServerError, idp.ErrUnavailable},
		"our keys were refused":  {http.StatusUnauthorized, idp.ErrUnavailable},
		"our project is blocked": {http.StatusForbidden, idp.ErrUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			stub.set(checkRoute, tc.status, map[string]any{"error_type": "some_error", "error_message": "no"})
			_, err := provider.VerifyEmailCode(ctx, "ada@example.com", "000000")
			require.ErrorIs(t, err, tc.expected)
			require.NotContains(t, err.Error(), testSecret)
		})
	}
	stub.set(sendRoute, http.StatusBadRequest, map[string]any{"error_type": "inactive_email"})
	require.ErrorIs(t, provider.SendEmailCode(ctx, "ada@example.com"), idp.ErrRejected)

	challenge := idp.ChallengeFor(testVerifier)
	start, err := provider.GoogleStartURL(challenge)
	require.NoError(t, err)
	parsed, err := url.Parse(start)
	require.NoError(t, err)
	require.Equal(t, "/v1/b2b/public/oauth/google/discovery/start", parsed.Path)
	require.Equal(t, url.Values{"public_token": {testToken}, "discovery_redirect_url": {googlePage}, "pkce_code_challenge": {challenge}}, parsed.Query())
	_, err = provider.GoogleStartURL("")
	require.ErrorIs(t, err, idp.ErrRejected)

	stub.set(googleRoute, http.StatusOK, map[string]any{"email_address": "ada@example.com", "provider_type": "Microsoft"})
	_, err = provider.VerifyGoogle(ctx, "token-0", testVerifier)
	require.ErrorIs(t, err, idp.ErrInvalidCredential)
	stub.set(googleRoute, http.StatusOK, map[string]any{"email_address": "Ada@Example.com", "full_name": "Ada Lovelace", "provider_type": "Google"})
	_, err = provider.VerifyGoogle(ctx, "token-1", "")
	require.ErrorIs(t, err, idp.ErrInvalidCredential)
	identity, err = provider.VerifyGoogle(ctx, "token-1", testVerifier)
	require.NoError(t, err)
	require.Equal(t, idp.Identity{Email: "ada@example.com", FullName: "Ada Lovelace"}, identity)
	require.Equal(t, map[string]any{"discovery_oauth_token": "token-1", "pkce_code_verifier": testVerifier}, stub.sent(googleRoute)[1])
}

// TestStytchOrganizationAndSSO checks that saves are safe to repeat, old certificates are removed and the Stytch session is revoked.
func TestStytchOrganizationAndSSO(t *testing.T) {
	stub, provider := newStytch(t)
	ctx := context.Background()
	const externalID, reference = "0190aaaa-0000-7000-8000-000000000001", "0190bbbb-0000-7000-8000-000000000002"
	const getRoute, createRoute = "GET /v1/b2b/organizations/" + externalID, "POST /v1/b2b/organizations"
	const listRoute, samlCreateRoute = "GET /v1/b2b/sso/" + testOrgID, "POST /v1/b2b/sso/saml/" + testOrgID
	const samlRoute = "PUT /v1/b2b/sso/saml/" + testOrgID + "/connections/saml-1"
	const authRoute, revokeRoute = "POST /v1/b2b/sso/authenticate", "POST /v1/b2b/sessions/revoke"
	organization := map[string]any{"organization": map[string]any{"organization_id": testOrgID}}
	org := idp.Organization{ExternalID: externalID, Name: "Acme Ltd", Slug: "acme"}

	stub.set(createRoute, http.StatusOK, organization)
	id, err := provider.EnsureOrganization(ctx, org)
	require.NoError(t, err)
	require.Equal(t, testOrgID, id)
	created := stub.sent(createRoute)
	require.Len(t, created, 1)
	require.Equal(t, externalID, created[0]["organization_external_id"])
	require.Equal(t, "NOT_ALLOWED", created[0]["email_jit_provisioning"])
	require.Equal(t, []any{"sso"}, created[0]["allowed_auth_methods"])

	stub.set(getRoute, http.StatusOK, organization)
	id, err = provider.EnsureOrganization(ctx, org)
	require.NoError(t, err)
	require.Equal(t, testOrgID, id)
	require.Len(t, stub.sent(createRoute), 1)

	conn := idp.SSOConnection{OrganizationID: testOrgID, Reference: reference, Protocol: idp.ProtocolSAML, EntityID: "https://idp.example.com", SSOURL: "https://idp.example.com/sso", Certificate: "NEW"}
	saved := map[string]any{"connection": map[string]any{
		"connection_id": "saml-1", "status": "active", "acs_url": "https://stytch.example/acs", "audience_uri": "https://stytch.example/audience",
		"verification_certificates": []map[string]any{{"certificate_id": "cert-old", "certificate": "OLD"}, {"certificate_id": "cert-new", "certificate": " NEW\n"}},
	}}
	stub.set(listRoute, http.StatusOK, map[string]any{})
	stub.set(samlCreateRoute, http.StatusOK, map[string]any{"connection": map[string]any{"connection_id": "saml-1"}})
	stub.set(samlRoute, http.StatusOK, saved)
	stub.set("DELETE /v1/b2b/sso/saml/"+testOrgID+"/connections/saml-1/verification_certificates/cert-old", http.StatusOK, map[string]any{})
	details, err := provider.SaveSSOConnection(ctx, conn)
	require.NoError(t, err)
	require.Equal(t, idp.SSOConnectionDetails{
		ConnectionID: "saml-1", Active: true, ACSURL: "https://stytch.example/acs", AudienceURI: "https://stytch.example/audience", Attributes: idp.SAMLAttributes(),
	}, details)
	require.Equal(t, reference, stub.sent(samlCreateRoute)[0]["display_name"])
	require.Equal(t, "NEW", stub.sent(samlRoute)[0]["x509_certificate"])
	require.Len(t, stub.sent("DELETE /v1/b2b/sso/saml/"+testOrgID+"/connections/saml-1/verification_certificates/cert-old"), 1)
	require.Empty(t, stub.sent("DELETE /v1/b2b/sso/saml/"+testOrgID+"/connections/saml-1/verification_certificates/cert-new"))

	stub.set(listRoute, http.StatusOK, map[string]any{"saml_connections": []map[string]any{{
		"connection_id": "saml-1", "display_name": reference, "verification_certificates": []map[string]any{{"certificate_id": "cert-new", "certificate": "NEW"}},
	}}})
	_, err = provider.SaveSSOConnection(ctx, conn)
	require.NoError(t, err)
	require.Len(t, stub.sent(samlCreateRoute), 1)
	require.NotContains(t, stub.sent(samlRoute)[1], "x509_certificate")
	stub.set(listRoute, http.StatusOK, map[string]any{"saml_connections": []map[string]any{{
		"connection_id": "saml-1", "status": "active", "idp_entity_id": conn.EntityID, "idp_sso_url": "https://moved.example.com/sso",
		"verification_certificates": []map[string]any{{"certificate_id": "cert-new", "certificate": "NEW"}},
	}}})
	conn.ConnectionID = "saml-1"
	state, err := provider.ReadSSOConnection(ctx, conn)
	require.NoError(t, err)
	require.Equal(t, idp.SSOConnectionState{Found: true, Active: true, SameEntityID: true, TrustsCertificate: true}, state)
	conn.ConnectionID = "saml-gone"
	state, err = provider.ReadSSOConnection(ctx, conn)
	require.NoError(t, err)
	require.False(t, state.Found)
	_, err = provider.SaveSSOConnection(ctx, conn)
	require.ErrorIs(t, err, idp.ErrRejected)
	require.NoError(t, provider.DeleteSSOConnection(ctx, testOrgID, "saml-gone"))

	challenge := idp.ChallengeFor(testVerifier)
	start, err := provider.SSOStartURL("saml-1", challenge)
	require.NoError(t, err)
	parsed, err := url.Parse(start)
	require.NoError(t, err)
	require.Equal(t, "/v1/public/sso/start", parsed.Path)
	require.Equal(t, url.Values{
		"public_token": {testToken}, "connection_id": {"saml-1"}, "login_redirect_url": {ssoPage}, "signup_redirect_url": {ssoPage}, "pkce_code_challenge": {challenge},
	}, parsed.Query())

	stub.set(authRoute, http.StatusOK, map[string]any{
		"member": map[string]any{"email_address": "Ada@Example.com", "name": "Ada Lovelace"},
		"member_session": map[string]any{
			"member_session_id": "session-1", "organization_id": testOrgID,
			"authentication_factors": []map[string]any{{"type": "sso", "saml_sso_factor": map[string]any{"provider_id": "saml-1"}}},
		},
	})
	_, err = provider.VerifySSO(ctx, "token-1", "short")
	require.ErrorIs(t, err, idp.ErrInvalidCredential)
	require.Empty(t, stub.sent(authRoute))
	who, err := provider.VerifySSO(ctx, "token-1", testVerifier)
	require.NoError(t, err)
	require.Equal(t, idp.SSOIdentity{Identity: idp.Identity{Email: "ada@example.com", FullName: "Ada Lovelace"}, OrganizationID: testOrgID, ConnectionID: "saml-1"}, who)
	require.Equal(t, map[string]any{"sso_token": "token-1", "pkce_code_verifier": testVerifier, "session_duration_minutes": float64(5)}, stub.sent(authRoute)[0])
	require.Equal(t, []map[string]any{{"member_session_id": "session-1"}}, stub.sent(revokeRoute))

	stub.set(authRoute, http.StatusOK, map[string]any{"intermediate_session_token": "needs-mfa"})
	_, err = provider.VerifySSO(ctx, "token-2", testVerifier)
	require.ErrorIs(t, err, idp.ErrInvalidCredential)
}

// TestFakeAndDisabled checks the in-memory provider behaves like the real one where tests depend on it, and that the disabled one refuses.
func TestFakeAndDisabled(t *testing.T) {
	ctx := context.Background()
	fake := idptest.New()
	var _ idp.Provider = fake

	require.NoError(t, fake.SendEmailCode(ctx, "Ada@Example.com"))
	first := fake.Code("ada@example.com")
	require.NoError(t, fake.SendEmailCode(ctx, "ada@example.com"))
	second := fake.Code("ada@example.com")
	require.Equal(t, []idptest.SentCode{{Email: "ada@example.com", Code: first}, {Email: "ada@example.com", Code: second}}, fake.Sent())
	_, err := fake.VerifyEmailCode(ctx, "ada@example.com", first)
	require.ErrorIs(t, err, idp.ErrInvalidCredential)
	_, err = fake.VerifyEmailCode(ctx, "eve@example.com", second)
	require.ErrorIs(t, err, idp.ErrInvalidCredential)
	identity, err := fake.VerifyEmailCode(ctx, "ada@example.com", second)
	require.NoError(t, err)
	require.Equal(t, "ada@example.com", identity.Email)
	_, err = fake.VerifyEmailCode(ctx, "ada@example.com", second)
	require.ErrorIs(t, err, idp.ErrInvalidCredential)

	challenge := idp.ChallengeFor(testVerifier)
	start, err := fake.GoogleStartURL(challenge)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(start, idptest.GoogleStartURL))
	token := fake.GoogleToken(idp.Identity{Email: "ada@example.com", FullName: "Ada"}, challenge)
	_, err = fake.VerifyGoogle(ctx, token, strings.Repeat("x", 43))
	require.ErrorIs(t, err, idp.ErrInvalidCredential)
	_, err = fake.VerifySSO(ctx, token, testVerifier)
	require.ErrorIs(t, err, idp.ErrInvalidCredential)
	identity, err = fake.VerifyGoogle(ctx, token, testVerifier)
	require.NoError(t, err)
	require.Equal(t, "Ada", identity.FullName)
	_, err = fake.VerifyGoogle(ctx, token, testVerifier)
	require.ErrorIs(t, err, idp.ErrInvalidCredential)

	orgID, err := fake.EnsureOrganization(ctx, idp.Organization{ExternalID: "org-1", Name: "Acme", Slug: "acme"})
	require.NoError(t, err)
	again, err := fake.EnsureOrganization(ctx, idp.Organization{ExternalID: "org-1", Name: "Acme", Slug: "acme"})
	require.NoError(t, err)
	require.Equal(t, orgID, again)
	conn := idp.SSOConnection{OrganizationID: orgID, Reference: "ref-1", Protocol: idp.ProtocolSAML}
	details, err := fake.SaveSSOConnection(ctx, conn)
	require.NoError(t, err)
	retried, err := fake.SaveSSOConnection(ctx, conn)
	require.NoError(t, err)
	require.Equal(t, details.ConnectionID, retried.ConnectionID)
	require.Len(t, fake.Connections(), 1)
	require.NoError(t, fake.DeleteSSOConnection(ctx, orgID, details.ConnectionID))
	require.NoError(t, fake.DeleteSSOConnection(ctx, orgID, details.ConnectionID))
	require.Empty(t, fake.Connections())

	fake.FailWith(idp.ErrUnavailable)
	require.ErrorIs(t, fake.SendEmailCode(ctx, "ada@example.com"), idp.ErrUnavailable)
	fake.FailWith(nil)
	require.NoError(t, fake.SendEmailCode(ctx, "ada@example.com"))

	off := idp.Disabled()
	require.ErrorIs(t, off.SendEmailCode(ctx, "ada@example.com"), idp.ErrNotConfigured)
	_, err = off.SSOStartURL("saml-1", challenge)
	require.ErrorIs(t, err, idp.ErrNotConfigured)
}
