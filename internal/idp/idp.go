// Package idp defines what the service needs from an outside identity provider: the Provider interface, the plain
// values passed in and out, and the five errors every implementation returns. Also holds Disabled, a provider that
// answers ErrNotConfigured to every call so the service can run with no provider keys.
package idp

import (
	"context"
	"errors"
	"strings"
)

// These are the single sign-on protocols a connection may use.
const (
	ProtocolSAML = "saml"
	ProtocolOIDC = "oidc"
)

var ErrNotConfigured = errors.New("this sign-in method is not available")

var ErrInvalidCredential = errors.New("sign-in failed")

var ErrRateLimited = errors.New("too many attempts, try again later")

var ErrUnavailable = errors.New("sign-in is temporarily unavailable, try again shortly")

var ErrRejected = errors.New("the sign-in provider refused these values")

// Identity is a person the provider has proven: an email they control and, when known, their name.
type Identity struct {
	Email    string
	FullName string
}

// SSOIdentity is a person a customer's identity provider vouched for, and which connection vouched.
type SSOIdentity struct {
	Identity
	OrganizationID string
	ConnectionID   string
}

// Organization describes one of our organizations to the provider; ExternalID is our public id for it.
type Organization struct {
	ExternalID string
	Name       string
	Slug       string
}

// SSOConnection is a single sign-on setup to store at the provider; an empty ConnectionID creates it.
type SSOConnection struct {
	OrganizationID string
	ConnectionID   string
	Reference      string
	Protocol       string
	EntityID       string
	SSOURL         string
	Certificate    string
	Issuer         string
	ClientID       string
	ClientSecret   string
}

// SSOConnectionDetails is what the provider answers after a save: its id and the values the customer's IT team needs.
type SSOConnectionDetails struct {
	ConnectionID string
	Active       bool
	ACSURL       string
	AudienceURI  string
	RedirectURL  string
	Attributes   map[string]string
}

// SSOConnectionState is what the provider holds for a SAML connection right now, compared with the values asked about.
type SSOConnectionState struct {
	Found             bool
	Active            bool
	SameEntityID      bool
	SameSSOURL        bool
	TrustsCertificate bool
}

// Provider is everything the service asks of an outside identity provider.
type Provider interface {
	SendEmailCode(ctx context.Context, email string) error
	VerifyEmailCode(ctx context.Context, email, code string) (Identity, error)
	GoogleStartURL(codeChallenge string) (string, error)
	VerifyGoogle(ctx context.Context, token, codeVerifier string) (Identity, error)
	EnsureOrganization(ctx context.Context, org Organization) (string, error)
	SaveSSOConnection(ctx context.Context, conn SSOConnection) (SSOConnectionDetails, error)
	ReadSSOConnection(ctx context.Context, conn SSOConnection) (SSOConnectionState, error)
	DeleteSSOConnection(ctx context.Context, organizationID, connectionID string) error
	SSOStartURL(connectionID, codeChallenge string) (string, error)
	VerifySSO(ctx context.Context, token, codeVerifier string) (SSOIdentity, error)
}

// SAMLAttributes returns what a customer's SAML identity provider must send: the value by the name it is sent under.
func SAMLAttributes() map[string]string {
	return map[string]string{"email": "NameID", "first_name": "firstName", "last_name": "lastName"}
}

// NormalizeEmail trims and lowercases an email so one address is always written the same way.
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// disabled is the provider used when no identity provider is set up.
type disabled struct{}

// Disabled returns a provider that answers ErrNotConfigured to every call.
func Disabled() Provider {
	return disabled{}
}

// SendEmailCode always answers ErrNotConfigured.
func (disabled) SendEmailCode(context.Context, string) error {
	return ErrNotConfigured
}

// VerifyEmailCode always answers ErrNotConfigured.
func (disabled) VerifyEmailCode(context.Context, string, string) (Identity, error) {
	return Identity{}, ErrNotConfigured
}

// GoogleStartURL always answers ErrNotConfigured.
func (disabled) GoogleStartURL(string) (string, error) {
	return "", ErrNotConfigured
}

// VerifyGoogle always answers ErrNotConfigured.
func (disabled) VerifyGoogle(context.Context, string, string) (Identity, error) {
	return Identity{}, ErrNotConfigured
}

// EnsureOrganization always answers ErrNotConfigured.
func (disabled) EnsureOrganization(context.Context, Organization) (string, error) {
	return "", ErrNotConfigured
}

// SaveSSOConnection always answers ErrNotConfigured.
func (disabled) SaveSSOConnection(context.Context, SSOConnection) (SSOConnectionDetails, error) {
	return SSOConnectionDetails{}, ErrNotConfigured
}

// ReadSSOConnection answers ErrNotConfigured.
func (disabled) ReadSSOConnection(context.Context, SSOConnection) (SSOConnectionState, error) {
	return SSOConnectionState{}, ErrNotConfigured
}

// DeleteSSOConnection always answers ErrNotConfigured.
func (disabled) DeleteSSOConnection(context.Context, string, string) error {
	return ErrNotConfigured
}

// SSOStartURL always answers ErrNotConfigured.
func (disabled) SSOStartURL(string, string) (string, error) {
	return "", ErrNotConfigured
}

// VerifySSO always answers ErrNotConfigured.
func (disabled) VerifySSO(context.Context, string, string) (SSOIdentity, error) {
	return SSOIdentity{}, ErrNotConfigured
}
