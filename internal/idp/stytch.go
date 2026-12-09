// The Stytch B2B implementation of Provider. Email codes and Google use the discovery calls, which prove an email
// without creating anything at Stytch. Organizations are found by our own id and connections by the caller's reference
// before being created, so retries change nothing. The browser start addresses are built here, and every Stytch failure
// becomes one of the package's five errors by its HTTP status.

package idp

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/pqtls"
	"github.com/stytchauth/stytch-go/v18/stytch/b2b/b2bstytchapi"
	oauthdiscovery "github.com/stytchauth/stytch-go/v18/stytch/b2b/oauth/discovery"
	"github.com/stytchauth/stytch-go/v18/stytch/b2b/organizations"
	otpdiscovery "github.com/stytchauth/stytch-go/v18/stytch/b2b/otp/email/discovery"
	"github.com/stytchauth/stytch-go/v18/stytch/b2b/sessions"
	"github.com/stytchauth/stytch-go/v18/stytch/b2b/sso"
	"github.com/stytchauth/stytch-go/v18/stytch/b2b/sso/oidc"
	"github.com/stytchauth/stytch-go/v18/stytch/b2b/sso/saml"
	"github.com/stytchauth/stytch-go/v18/stytch/stytcherror"
	"go.uber.org/zap"
)

// These are the two Stytch environments and the address each one is served from.
const (
	StytchEnvTest = "test"
	StytchEnvLive = "live"
	stytchTestURL = "https://test.stytch.com"
	stytchLiveURL = "https://api.stytch.com"
)

// These are the Stytch paths the browser opens to start a Google or a single sign-on flow.
const (
	googleStartPath = "/v1/b2b/public/oauth/google/discovery/start"
	ssoStartPath    = "/v1/public/sso/start"
)

// These are the Stytch organization settings used for every organization this service creates there.
const (
	stytchAllAllowed = "ALL_ALLOWED"
	stytchNotAllowed = "NOT_ALLOWED"
	stytchRestricted = "RESTRICTED"
	stytchOptional   = "OPTIONAL"
	stytchMethodSSO  = "sso"
	stytchActive     = "active"
	stytchGoogle     = "google"
)

// These limit how long one Stytch call may take and how short the Stytch session of a single sign-on is.
const (
	stytchTimeout        = 10 * time.Second
	stytchSessionMinutes = 5
)

// StytchConfig holds the Stytch keys, the environment and the console pages Stytch sends the browser back to.
type StytchConfig struct {
	ProjectID         string
	Secret            string
	PublicToken       string
	Env               string
	BaseURL           string
	GoogleRedirectURL string
	SSORedirectURL    string
}

// Stytch is the Provider backed by Stytch's B2B product.
type Stytch struct {
	api               *b2bstytchapi.API
	log               *zap.Logger
	baseURL           string
	publicToken       string
	googleRedirectURL string
	ssoRedirectURL    string
}

// NewStytch builds the Stytch provider from its settings without calling Stytch.
func NewStytch(cfg StytchConfig, log *zap.Logger) (*Stytch, error) {
	for name, value := range map[string]string{
		"project id":          cfg.ProjectID,
		"secret":              cfg.Secret,
		"public token":        cfg.PublicToken,
		"google redirect url": cfg.GoogleRedirectURL,
		"sso redirect url":    cfg.SSORedirectURL,
	} {
		if value == "" {
			return nil, fmt.Errorf("idp: stytch %s must not be empty", name)
		}
	}
	baseURL := strings.TrimSuffix(cfg.BaseURL, "/")
	if baseURL == "" {
		baseURL = stytchTestURL
		if cfg.Env == StytchEnvLive {
			baseURL = stytchLiveURL
		}
	}
	api, err := b2bstytchapi.NewClient(
		cfg.ProjectID,
		cfg.Secret,
		b2bstytchapi.WithSkipJWKSInitialization(),
		b2bstytchapi.WithHTTPClient(pqtls.Client(stytchTimeout)),
		b2bstytchapi.WithBaseURI(baseURL),
	)
	if err != nil {
		return nil, fmt.Errorf("idp: building the stytch client: %w", err)
	}
	return &Stytch{
		api:               api,
		log:               log,
		baseURL:           baseURL,
		publicToken:       cfg.PublicToken,
		googleRedirectURL: cfg.GoogleRedirectURL,
		ssoRedirectURL:    cfg.SSORedirectURL,
	}, nil
}

// failed turns a Stytch failure into one of the package's errors; refused is used when Stytch said no to the values.
func failed(action string, err error, refused error) error {
	kind := ErrUnavailable
	if stytchErr, ok := errors.AsType[stytcherror.Error](err); ok {
		isOurFault := stytchErr.StatusCode == http.StatusUnauthorized || stytchErr.StatusCode == http.StatusForbidden
		switch {
		case stytchErr.StatusCode == http.StatusTooManyRequests:
			kind = ErrRateLimited
		case stytchErr.StatusCode >= http.StatusBadRequest && stytchErr.StatusCode < http.StatusInternalServerError && !isOurFault:
			kind = refused
		}
	}
	return fmt.Errorf("idp: %s: %w: %w", action, kind, err)
}

// isMissing reports whether Stytch answered that the thing asked for does not exist.
func isMissing(err error) bool {
	stytchErr, ok := errors.AsType[stytcherror.Error](err)
	return ok && stytchErr.StatusCode == http.StatusNotFound
}

// SendEmailCode asks Stytch to email a one-time sign-in code; a new code replaces any earlier one.
func (s *Stytch) SendEmailCode(ctx context.Context, email string) error {
	_, err := s.api.OTPs.Email.Discovery.Send(ctx, &otpdiscovery.SendParams{EmailAddress: NormalizeEmail(email)})
	if err != nil {
		return failed("sending an email code", err, ErrRejected)
	}
	return nil
}

// VerifyEmailCode checks an emailed code and returns the email it proves.
func (s *Stytch) VerifyEmailCode(ctx context.Context, email, code string) (Identity, error) {
	email = NormalizeEmail(email)
	resp, err := s.api.OTPs.Email.Discovery.Authenticate(ctx, &otpdiscovery.AuthenticateParams{EmailAddress: email, Code: code})
	if err != nil {
		return Identity{}, failed("checking an email code", err, ErrInvalidCredential)
	}
	if NormalizeEmail(resp.EmailAddress) != email {
		return Identity{}, fmt.Errorf("idp: checking an email code: %w: stytch answered for another email", ErrInvalidCredential)
	}
	return Identity{Email: email}, nil
}

// startURL builds a Stytch address for the browser from a path and its query values.
func (s *Stytch) startURL(path string, query url.Values) string {
	query.Set("public_token", s.publicToken)
	return s.baseURL + path + "?" + query.Encode()
}

// GoogleStartURL returns the address that starts a Google sign-in tied to the caller's code challenge.
func (s *Stytch) GoogleStartURL(codeChallenge string) (string, error) {
	if !ValidChallenge(codeChallenge) {
		return "", fmt.Errorf("idp: starting google sign-in: %w: malformed code challenge", ErrRejected)
	}
	return s.startURL(googleStartPath, url.Values{
		"discovery_redirect_url": {s.googleRedirectURL},
		"pkce_code_challenge":    {codeChallenge},
	}), nil
}

// VerifyGoogle checks the token Stytch handed the browser after Google, refuses one from any other sign-in provider, and returns the proven email and name.
func (s *Stytch) VerifyGoogle(ctx context.Context, token, codeVerifier string) (Identity, error) {
	if token == "" || !ValidVerifier(codeVerifier) {
		return Identity{}, fmt.Errorf("idp: checking a google token: %w: missing token or malformed code verifier", ErrInvalidCredential)
	}
	resp, err := s.api.OAuth.Discovery.Authenticate(ctx, &oauthdiscovery.AuthenticateParams{
		DiscoveryOAuthToken: token,
		PkceCodeVerifier:    codeVerifier,
	})
	if err != nil {
		return Identity{}, failed("checking a google token", err, ErrInvalidCredential)
	}
	if !strings.EqualFold(resp.ProviderType, stytchGoogle) {
		return Identity{}, fmt.Errorf("idp: checking a google token: %w: the token came from another sign-in provider", ErrInvalidCredential)
	}
	email := NormalizeEmail(resp.EmailAddress)
	if email == "" {
		return Identity{}, fmt.Errorf("idp: checking a google token: %w: stytch returned no email", ErrInvalidCredential)
	}
	return Identity{Email: email, FullName: strings.TrimSpace(resp.FullName)}, nil
}

// EnsureOrganization returns the Stytch organization for one of ours, creating it the first time.
func (s *Stytch) EnsureOrganization(ctx context.Context, org Organization) (string, error) {
	lookup := &organizations.GetParams{OrganizationID: org.ExternalID}
	found, err := s.api.Organizations.Get(ctx, lookup)
	if err == nil {
		return found.Organization.OrganizationID, nil
	}
	if !isMissing(err) {
		return "", failed("finding an organization", err, ErrRejected)
	}
	created, createErr := s.api.Organizations.Create(ctx, &organizations.CreateParams{
		OrganizationName:       org.Name,
		OrganizationSlug:       org.Slug,
		OrganizationExternalID: org.ExternalID,
		SSOJITProvisioning:     stytchAllAllowed,
		EmailJITProvisioning:   stytchNotAllowed,
		EmailInvites:           stytchNotAllowed,
		AuthMethods:            stytchRestricted,
		AllowedAuthMethods:     []string{stytchMethodSSO},
		MFAPolicy:              stytchOptional,
	})
	if createErr == nil {
		return created.Organization.OrganizationID, nil
	}
	if found, err = s.api.Organizations.Get(ctx, lookup); err == nil {
		return found.Organization.OrganizationID, nil
	}
	return "", failed("creating an organization", createErr, ErrRejected)
}

// SaveSSOConnection creates or updates a SAML or OIDC connection and returns what the customer's IT team needs.
func (s *Stytch) SaveSSOConnection(ctx context.Context, conn SSOConnection) (SSOConnectionDetails, error) {
	if conn.OrganizationID == "" || conn.Reference == "" {
		return SSOConnectionDetails{}, fmt.Errorf("idp: saving an sso connection: %w: missing organization or reference", ErrRejected)
	}
	existing, err := s.api.SSO.GetConnections(ctx, &sso.GetConnectionsParams{OrganizationID: conn.OrganizationID})
	if err != nil {
		return SSOConnectionDetails{}, failed("listing sso connections", err, ErrRejected)
	}
	switch conn.Protocol {
	case ProtocolSAML:
		return s.saveSAML(ctx, conn, existing.SAMLConnections)
	case ProtocolOIDC:
		return s.saveOIDC(ctx, conn, existing.OIDCConnections)
	default:
		return SSOConnectionDetails{}, fmt.Errorf("idp: saving an sso connection: %w: unknown protocol", ErrRejected)
	}
}

// matches reports whether a stored connection is the one being saved, by its id or else by our reference.
func (c SSOConnection) matches(connectionID, displayName string) bool {
	if c.ConnectionID != "" {
		return c.ConnectionID == connectionID
	}
	return c.Reference == displayName
}

// errConnectionGone is returned when a connection id we hold no longer exists at Stytch.
func errConnectionGone() error {
	return fmt.Errorf("idp: saving an sso connection: %w: the connection no longer exists", ErrRejected)
}

// saveSAML stores a SAML connection and, once Stytch lists the given certificate, removes every other one it trusted.
func (s *Stytch) saveSAML(ctx context.Context, conn SSOConnection, existing []sso.SAMLConnection) (SSOConnectionDetails, error) {
	var current *sso.SAMLConnection
	for i := range existing {
		if conn.matches(existing[i].ConnectionID, existing[i].DisplayName) {
			current = &existing[i]
		}
	}
	if current == nil {
		if conn.ConnectionID != "" {
			return SSOConnectionDetails{}, errConnectionGone()
		}
		created, err := s.api.SSO.SAML.CreateConnection(ctx, &saml.CreateConnectionParams{
			OrganizationID: conn.OrganizationID,
			DisplayName:    conn.Reference,
		})
		if err != nil {
			return SSOConnectionDetails{}, failed("creating a saml connection", err, ErrRejected)
		}
		current = created.Connection
	}
	update := &saml.UpdateConnectionParams{
		OrganizationID:   conn.OrganizationID,
		ConnectionID:     current.ConnectionID,
		DisplayName:      conn.Reference,
		IDPEntityID:      conn.EntityID,
		IDPSSOURL:        conn.SSOURL,
		AttributeMapping: map[string]any{},
	}
	for key, attribute := range SAMLAttributes() {
		update.AttributeMapping[key] = attribute
	}
	if !trusts(current.VerificationCertificates, conn.Certificate) {
		update.X509Certificate = conn.Certificate
	}
	updated, err := s.api.SSO.SAML.UpdateConnection(ctx, update)
	if err != nil {
		return SSOConnectionDetails{}, failed("updating a saml connection", err, ErrRejected)
	}
	saved := updated.Connection
	stale := []sso.X509Certificate{}
	if trusts(saved.VerificationCertificates, conn.Certificate) {
		stale = slices.DeleteFunc(slices.Clone(saved.VerificationCertificates), func(known sso.X509Certificate) bool {
			return sameCertificate(known.Certificate, conn.Certificate)
		})
	}
	for _, old := range stale {
		_, err := s.api.SSO.SAML.DeleteVerificationCertificate(ctx, &saml.DeleteVerificationCertificateParams{
			OrganizationID: conn.OrganizationID,
			ConnectionID:   saved.ConnectionID,
			CertificateID:  old.CertificateID,
		})
		if err != nil && !isMissing(err) {
			return SSOConnectionDetails{}, failed("removing an old saml certificate", err, ErrRejected)
		}
	}
	return SSOConnectionDetails{
		ConnectionID: saved.ConnectionID,
		Active:       saved.Status == stytchActive,
		ACSURL:       saved.AcsURL,
		AudienceURI:  saved.AudienceURI,
		Attributes:   SAMLAttributes(),
	}, nil
}

// derBytes returns the binary form of a PEM certificate, or the trimmed text when it is not PEM.
func derBytes(certificate string) []byte {
	if block, _ := pem.Decode([]byte(certificate)); block != nil {
		return block.Bytes
	}
	return []byte(strings.TrimSpace(certificate))
}

// sameCertificate reports whether two PEM texts hold the same certificate, ignoring line breaks and spacing.
func sameCertificate(a, b string) bool {
	return bytes.Equal(derBytes(a), derBytes(b))
}

// trusts reports whether the certificate is already one of those Stytch checks sign-ins against.
func trusts(certificates []sso.X509Certificate, certificate string) bool {
	for _, known := range certificates {
		if sameCertificate(known.Certificate, certificate) {
			return true
		}
	}
	return false
}

// saveOIDC stores an OIDC connection; an empty client secret keeps the one Stytch already has.
func (s *Stytch) saveOIDC(ctx context.Context, conn SSOConnection, existing []sso.OIDCConnection) (SSOConnectionDetails, error) {
	connectionID := ""
	for _, known := range existing {
		if conn.matches(known.ConnectionID, known.DisplayName) {
			connectionID = known.ConnectionID
		}
	}
	if connectionID == "" {
		if conn.ConnectionID != "" {
			return SSOConnectionDetails{}, errConnectionGone()
		}
		created, err := s.api.SSO.OIDC.CreateConnection(ctx, &oidc.CreateConnectionParams{
			OrganizationID: conn.OrganizationID,
			DisplayName:    conn.Reference,
		})
		if err != nil {
			return SSOConnectionDetails{}, failed("creating an oidc connection", err, ErrRejected)
		}
		connectionID = created.Connection.ConnectionID
	}
	updated, err := s.api.SSO.OIDC.UpdateConnection(ctx, &oidc.UpdateConnectionParams{
		OrganizationID: conn.OrganizationID,
		ConnectionID:   connectionID,
		DisplayName:    conn.Reference,
		Issuer:         conn.Issuer,
		ClientID:       conn.ClientID,
		ClientSecret:   conn.ClientSecret,
	})
	if err != nil {
		return SSOConnectionDetails{}, failed("updating an oidc connection", err, ErrRejected)
	}
	return SSOConnectionDetails{
		ConnectionID: updated.Connection.ConnectionID,
		Active:       updated.Connection.Status == stytchActive,
		RedirectURL:  updated.Connection.RedirectURL,
	}, nil
}

// ReadSSOConnection reads a SAML connection at Stytch and compares it with the given values, changing nothing.
func (s *Stytch) ReadSSOConnection(ctx context.Context, conn SSOConnection) (SSOConnectionState, error) {
	if conn.OrganizationID == "" || conn.ConnectionID == "" {
		return SSOConnectionState{}, fmt.Errorf("idp: reading an sso connection: %w: missing organization or connection", ErrRejected)
	}
	existing, err := s.api.SSO.GetConnections(ctx, &sso.GetConnectionsParams{OrganizationID: conn.OrganizationID})
	if err != nil {
		return SSOConnectionState{}, failed("listing sso connections", err, ErrRejected)
	}
	for _, known := range existing.SAMLConnections {
		if known.ConnectionID != conn.ConnectionID {
			continue
		}
		return SSOConnectionState{
			Found:             true,
			Active:            known.Status == stytchActive,
			SameEntityID:      known.IDPEntityID == conn.EntityID,
			SameSSOURL:        known.IDPSSOURL == conn.SSOURL,
			TrustsCertificate: trusts(known.VerificationCertificates, conn.Certificate),
		}, nil
	}
	return SSOConnectionState{}, nil
}

// DeleteSSOConnection removes a connection at Stytch, which is how one is switched off; a missing one is fine.
func (s *Stytch) DeleteSSOConnection(ctx context.Context, organizationID, connectionID string) error {
	_, err := s.api.SSO.DeleteConnection(ctx, &sso.DeleteConnectionParams{OrganizationID: organizationID, ConnectionID: connectionID})
	if err != nil && !isMissing(err) {
		return failed("deleting an sso connection", err, ErrRejected)
	}
	return nil
}

// SSOStartURL returns the address that starts single sign-on through one connection, tied to the caller's code challenge.
func (s *Stytch) SSOStartURL(connectionID, codeChallenge string) (string, error) {
	if connectionID == "" || !ValidChallenge(codeChallenge) {
		return "", fmt.Errorf("idp: starting single sign-on: %w: missing connection or malformed code challenge", ErrRejected)
	}
	return s.startURL(ssoStartPath, url.Values{
		"connection_id":       {connectionID},
		"login_redirect_url":  {s.ssoRedirectURL},
		"signup_redirect_url": {s.ssoRedirectURL},
		"pkce_code_challenge": {codeChallenge},
	}), nil
}

// VerifySSO checks the token Stytch handed the browser after single sign-on and ends the Stytch session it started.
func (s *Stytch) VerifySSO(ctx context.Context, token, codeVerifier string) (SSOIdentity, error) {
	if token == "" || !ValidVerifier(codeVerifier) {
		return SSOIdentity{}, fmt.Errorf("idp: checking an sso token: %w: missing token or malformed code verifier", ErrInvalidCredential)
	}
	resp, err := s.api.SSO.Authenticate(ctx, &sso.AuthenticateParams{
		SSOToken:               token,
		PkceCodeVerifier:       codeVerifier,
		SessionDurationMinutes: stytchSessionMinutes,
	})
	if err != nil {
		return SSOIdentity{}, failed("checking an sso token", err, ErrInvalidCredential)
	}
	if resp.MemberSession == nil {
		return SSOIdentity{}, fmt.Errorf("idp: checking an sso token: %w: stytch asked for another sign-in step", ErrInvalidCredential)
	}
	s.revoke(ctx, resp.MemberSession.MemberSessionID)
	identity := SSOIdentity{
		Identity:       Identity{Email: NormalizeEmail(resp.Member.EmailAddress), FullName: strings.TrimSpace(resp.Member.Name)},
		OrganizationID: resp.MemberSession.OrganizationID,
	}
	for _, factor := range resp.MemberSession.AuthenticationFactors {
		switch {
		case factor.SAMLSSOFactor != nil:
			identity.ConnectionID = factor.SAMLSSOFactor.ProviderID
		case factor.OIDCSSOFactor != nil:
			identity.ConnectionID = factor.OIDCSSOFactor.ProviderID
		}
	}
	if identity.Email == "" || identity.OrganizationID == "" || identity.ConnectionID == "" {
		return SSOIdentity{}, fmt.Errorf("idp: checking an sso token: %w: stytch left out the email, organization or connection", ErrInvalidCredential)
	}
	return identity, nil
}

// revoke ends a Stytch session we never use; a failure is only logged because the session expires in minutes anyway.
func (s *Stytch) revoke(ctx context.Context, memberSessionID string) {
	_, err := s.api.Sessions.Revoke(ctx, &sessions.RevokeParams{MemberSessionID: memberSessionID})
	if err != nil {
		s.log.Warn("idp: revoking the stytch session of a single sign-on failed", zap.Error(err))
	}
}
