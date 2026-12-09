// Package idptest is an identity provider kept in memory for tests. It hands out email codes and one-time tokens that
// the test can read or mint, checks the code verifier against the challenge a token was minted for, and keeps
// organizations and connections in maps guarded by one lock. FailWith makes every call return a chosen error.
package idptest

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"sync"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp"
)

// These are the made-up addresses the fake uses in place of the provider's own.
const (
	GoogleStartURL = "https://idp.test/google/start"
	SSOStartURL    = "https://idp.test/sso/start"
	connectionURL  = "https://idp.test/connections/"
)

// SentCode is one email code the fake was asked to send.
type SentCode struct {
	Email string
	Code  string
}

// grant is what a one-time token proves and the code challenge it only works with.
type grant struct {
	identity      idp.SSOIdentity
	codeChallenge string
	isSSO         bool
}

// Fake is an idp.Provider that keeps everything in memory.
type Fake struct {
	mu            sync.Mutex
	err           error
	serial        int
	codes         map[string]string
	sent          []SentCode
	grants        map[string]grant
	organizations map[string]string
	connections   map[string]idp.SSOConnection
}

// New returns an empty fake identity provider.
func New() *Fake {
	return &Fake{
		codes:         map[string]string{},
		sent:          []SentCode{},
		grants:        map[string]grant{},
		organizations: map[string]string{},
		connections:   map[string]idp.SSOConnection{},
	}
}

// begin takes the lock and returns the error every call must fail with, if one was set.
func (f *Fake) begin() error {
	f.mu.Lock()
	return f.err
}

// next returns a new number, used to make codes, tokens and ids unique.
func (f *Fake) next() int {
	f.serial++
	return f.serial
}

// FailWith makes every later call return err; nil makes calls work again.
func (f *Fake) FailWith(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

// SetCode makes code the one valid code for the email, replacing any other.
func (f *Fake) SetCode(email, code string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.codes[idp.NormalizeEmail(email)] = code
}

// Code returns the code that currently works for the email, or nothing when there is none.
func (f *Fake) Code(email string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.codes[idp.NormalizeEmail(email)]
}

// Sent returns every email code the fake was asked to send, oldest first.
func (f *Fake) Sent() []SentCode {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.sent)
}

// GoogleToken mints a one-time token that signs the person in through Google with the matching code verifier.
func (f *Fake) GoogleToken(identity idp.Identity, codeChallenge string) string {
	return f.mint("google", grant{identity: idp.SSOIdentity{Identity: identity}, codeChallenge: codeChallenge})
}

// SSOToken mints a one-time token that signs the person in through single sign-on with the matching code verifier.
func (f *Fake) SSOToken(identity idp.SSOIdentity, codeChallenge string) string {
	return f.mint("sso", grant{identity: identity, codeChallenge: codeChallenge, isSSO: true})
}

// mint stores a grant under a new token and returns the token.
func (f *Fake) mint(kind string, g grant) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	g.identity.Email = idp.NormalizeEmail(g.identity.Email)
	token := fmt.Sprintf("fake-%s-token-%d", kind, f.next())
	f.grants[token] = g
	return token
}

// Organizations returns the provider id of every organization created, by our own id for it.
func (f *Fake) Organizations() map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.organizations)
}

// Connections returns every connection that exists at the provider as it was last saved, by provider id.
func (f *Fake) Connections() map[string]idp.SSOConnection {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.connections)
}

// SendEmailCode records the email and makes a new code the only valid one for it.
func (f *Fake) SendEmailCode(_ context.Context, email string) error {
	err := f.begin()
	defer f.mu.Unlock()
	if err != nil {
		return err
	}
	email = idp.NormalizeEmail(email)
	code := fmt.Sprintf("%06d", f.next())
	f.codes[email] = code
	f.sent = append(f.sent, SentCode{Email: email, Code: code})
	return nil
}

// VerifyEmailCode accepts the current code for the email once and refuses everything else.
func (f *Fake) VerifyEmailCode(_ context.Context, email, code string) (idp.Identity, error) {
	err := f.begin()
	defer f.mu.Unlock()
	if err != nil {
		return idp.Identity{}, err
	}
	email = idp.NormalizeEmail(email)
	if want, ok := f.codes[email]; !ok || code != want {
		return idp.Identity{}, idp.ErrInvalidCredential
	}
	delete(f.codes, email)
	return idp.Identity{Email: email}, nil
}

// GoogleStartURL returns a made-up start address that carries the code challenge.
func (f *Fake) GoogleStartURL(codeChallenge string) (string, error) {
	err := f.begin()
	defer f.mu.Unlock()
	if err != nil {
		return "", err
	}
	if !idp.ValidChallenge(codeChallenge) {
		return "", idp.ErrRejected
	}
	return GoogleStartURL + "?" + url.Values{"pkce_code_challenge": {codeChallenge}}.Encode(), nil
}

// VerifyGoogle accepts a token from GoogleToken once, with the code verifier of its challenge.
func (f *Fake) VerifyGoogle(_ context.Context, token, codeVerifier string) (idp.Identity, error) {
	identity, err := f.redeem(token, codeVerifier, false)
	return identity.Identity, err
}

// redeem checks a token of the wanted kind against its code verifier and uses it up.
func (f *Fake) redeem(token, codeVerifier string, isSSO bool) (idp.SSOIdentity, error) {
	err := f.begin()
	defer f.mu.Unlock()
	if err != nil {
		return idp.SSOIdentity{}, err
	}
	g, ok := f.grants[token]
	if !ok || g.isSSO != isSSO || !idp.ValidVerifier(codeVerifier) || idp.ChallengeFor(codeVerifier) != g.codeChallenge {
		return idp.SSOIdentity{}, idp.ErrInvalidCredential
	}
	delete(f.grants, token)
	return g.identity, nil
}

// EnsureOrganization returns the same provider id every time it is asked about the same organization.
func (f *Fake) EnsureOrganization(_ context.Context, org idp.Organization) (string, error) {
	err := f.begin()
	defer f.mu.Unlock()
	if err != nil {
		return "", err
	}
	if org.ExternalID == "" {
		return "", idp.ErrRejected
	}
	if _, ok := f.organizations[org.ExternalID]; !ok {
		f.organizations[org.ExternalID] = fmt.Sprintf("organization-fake-%d", f.next())
	}
	return f.organizations[org.ExternalID], nil
}

// SaveSSOConnection stores a connection, reusing the one with the same id or reference in that organization.
func (f *Fake) SaveSSOConnection(_ context.Context, conn idp.SSOConnection) (idp.SSOConnectionDetails, error) {
	err := f.begin()
	defer f.mu.Unlock()
	if err != nil {
		return idp.SSOConnectionDetails{}, err
	}
	isKnownProtocol := conn.Protocol == idp.ProtocolSAML || conn.Protocol == idp.ProtocolOIDC
	isKnownOrganization := slices.Contains(slices.Collect(maps.Values(f.organizations)), conn.OrganizationID)
	if !isKnownProtocol || !isKnownOrganization || conn.Reference == "" {
		return idp.SSOConnectionDetails{}, idp.ErrRejected
	}
	if conn.ConnectionID == "" {
		conn.ConnectionID = fmt.Sprintf("%s-connection-fake-%d", conn.Protocol, f.next())
		for id, known := range f.connections {
			if known.OrganizationID == conn.OrganizationID && known.Reference == conn.Reference {
				conn.ConnectionID = id
			}
		}
	} else if known, ok := f.connections[conn.ConnectionID]; !ok || known.OrganizationID != conn.OrganizationID {
		return idp.SSOConnectionDetails{}, idp.ErrRejected
	}
	f.connections[conn.ConnectionID] = conn
	details := idp.SSOConnectionDetails{ConnectionID: conn.ConnectionID, Active: true}
	if conn.Protocol == idp.ProtocolOIDC {
		details.RedirectURL = connectionURL + conn.ConnectionID + "/callback"
		return details, nil
	}
	details.ACSURL = connectionURL + conn.ConnectionID + "/acs"
	details.AudienceURI = connectionURL + conn.ConnectionID
	details.Attributes = idp.SAMLAttributes()
	return details, nil
}

// ReadSSOConnection compares a stored connection with the given values; one that was never saved is not found.
func (f *Fake) ReadSSOConnection(_ context.Context, conn idp.SSOConnection) (idp.SSOConnectionState, error) {
	err := f.begin()
	defer f.mu.Unlock()
	if err != nil {
		return idp.SSOConnectionState{}, err
	}
	known, ok := f.connections[conn.ConnectionID]
	if !ok || known.OrganizationID != conn.OrganizationID {
		return idp.SSOConnectionState{}, nil
	}
	return idp.SSOConnectionState{
		Found:             true,
		Active:            true,
		SameEntityID:      known.EntityID == conn.EntityID,
		SameSSOURL:        known.SSOURL == conn.SSOURL,
		TrustsCertificate: known.Certificate == conn.Certificate,
	}, nil
}

// DeleteSSOConnection forgets a connection; deleting one that is not there changes nothing.
func (f *Fake) DeleteSSOConnection(_ context.Context, organizationID, connectionID string) error {
	err := f.begin()
	defer f.mu.Unlock()
	if err != nil {
		return err
	}
	if f.connections[connectionID].OrganizationID == organizationID {
		delete(f.connections, connectionID)
	}
	return nil
}

// SSOStartURL returns a made-up start address that carries the connection and the code challenge.
func (f *Fake) SSOStartURL(connectionID, codeChallenge string) (string, error) {
	err := f.begin()
	defer f.mu.Unlock()
	if err != nil {
		return "", err
	}
	if connectionID == "" || !idp.ValidChallenge(codeChallenge) {
		return "", idp.ErrRejected
	}
	return SSOStartURL + "?" + url.Values{"connection_id": {connectionID}, "pkce_code_challenge": {codeChallenge}}.Encode(), nil
}

// VerifySSO accepts a token from SSOToken once, with the code verifier of its challenge.
func (f *Fake) VerifySSO(_ context.Context, token, codeVerifier string) (idp.SSOIdentity, error) {
	return f.redeem(token, codeVerifier, true)
}
