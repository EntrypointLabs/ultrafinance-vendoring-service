// Holds the single sign-on handshake. Begin finds the one live configuration for an organization slug or an
// email's domain and asks the identity provider for the address to send the browser to. Finish has the
// provider check the returned token, then accepts it only for an existing active user with an active seat in
// the organization whose own configuration vouched, with an email on one of its domains. Every refusal is
// the same 401.

package organization

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/identity"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

var errSSONotSetUp = httperror.NotFound("single sign-on is not set up for this organization or email")

var errSSOBeginInput = httperror.BadRequest("send either organization_slug or email")

// refused returns the generic sign-in failure and keeps the real reason for the log only.
func refused(reason string) error {
	return identity.ErrSignIn.Wrap(errors.New("organization: sso sign-in refused: " + reason))
}

// emailDomain returns the part of an email after the last @, or nothing when there is none.
func emailDomain(email string) string {
	at := strings.LastIndex(email, "@")
	if at < 0 {
		return ""
	}
	return email[at+1:]
}

// connectionFor finds the one live configuration for an organization slug, or else for the domain of an email.
func (s *Service) connectionFor(ctx context.Context, req SSOBeginRequest) (model.SSOConnection, error) {
	if req.OrganizationSlug != "" {
		org, err := organizationBySlug(ctx, s.db, req.OrganizationSlug)
		if err != nil {
			return model.SSOConnection{}, err
		}
		return liveSSOConnection(ctx, s.db, org.ID)
	}
	rows, err := liveSSOConnectionsForDomain(ctx, s.db, emailDomain(idp.NormalizeEmail(req.Email)))
	if err != nil {
		return model.SSOConnection{}, err
	}
	if len(rows) != 1 {
		return model.SSOConnection{}, store.ErrNotFound
	}
	return rows[0], nil
}

// BeginSSO returns the address that starts a single sign-on for an organization slug or an email, answering the same whenever none can be started.
func (s *Service) BeginSSO(ctx context.Context, req SSOBeginRequest) (string, error) {
	if (req.OrganizationSlug == "") == (req.Email == "") {
		return "", errSSOBeginInput
	}
	if !idp.ValidChallenge(req.CodeChallenge) {
		return "", identity.ErrChallenge
	}
	conn, err := s.connectionFor(ctx, req)
	if errors.Is(err, store.ErrNotFound) {
		return "", errSSONotSetUp.Wrap(err)
	}
	if err != nil {
		return "", fmt.Errorf("organization: finding an sso connection: %w", err)
	}
	start, err := s.idp.SSOStartURL(*conn.StytchConnectionID, req.CodeChallenge)
	if err != nil {
		return "", fmt.Errorf("organization: building the sso start address: %w", err)
	}
	return start, nil
}

// proven asks the identity provider who a returned token belongs to, turning a bad token or verifier into the generic refusal.
func (s *Service) proven(ctx context.Context, req SSOFinishRequest) (idp.SSOIdentity, error) {
	if req.Token == "" || !idp.ValidVerifier(req.CodeVerifier) {
		return idp.SSOIdentity{}, refused("missing token or malformed code verifier")
	}
	who, err := s.idp.VerifySSO(ctx, req.Token, req.CodeVerifier)
	if errors.Is(err, idp.ErrInvalidCredential) || errors.Is(err, idp.ErrRejected) {
		return who, identity.ErrSignIn.Wrap(err)
	}
	if err != nil {
		return who, fmt.Errorf("organization: verifying an sso token: %w", err)
	}
	return who, nil
}

// vouchedBy finds the live configuration and organization that the identity provider says vouched, refusing ids that do not belong together.
func (s *Service) vouchedBy(ctx context.Context, who idp.SSOIdentity) (model.SSOConnection, model.Organization, error) {
	if who.ConnectionID == "" || who.OrganizationID == "" {
		return model.SSOConnection{}, model.Organization{}, refused("the provider named no connection or organization")
	}
	conn, err := ssoConnectionByProviderID(ctx, s.db, who.ConnectionID)
	if errors.Is(err, store.ErrNotFound) {
		return conn, model.Organization{}, refused("unknown provider connection")
	}
	if err != nil {
		return conn, model.Organization{}, fmt.Errorf("organization: reading an sso connection: %w", err)
	}
	org, err := organizationByID(ctx, s.db, conn.OrganizationID)
	if err != nil {
		return conn, org, fmt.Errorf("organization: reading the organization: %w", err)
	}
	if org.StytchOrganizationID == nil || *org.StytchOrganizationID != who.OrganizationID {
		return conn, org, refused("the connection belongs to another provider organization")
	}
	if !isLive(conn) {
		return conn, org, refused("the connection is disabled")
	}
	return conn, org, nil
}

// FinishSSO checks a returned single sign-on token and says whose session to open, with every refusal answered by the same 401.
func (s *Service) FinishSSO(ctx context.Context, req SSOFinishRequest, client identity.Client) (identity.SSOSignIn, error) {
	who, err := s.proven(ctx, req)
	if err != nil {
		return identity.SSOSignIn{}, err
	}
	conn, org, err := s.vouchedBy(ctx, who)
	if err != nil {
		return identity.SSOSignIn{}, err
	}
	email := idp.NormalizeEmail(who.Email)
	if !slices.Contains(conn.Domains, emailDomain(email)) {
		return identity.SSOSignIn{}, refused("the email is not on one of the connection's domains")
	}
	user, err := consoleUserByEmail(ctx, s.db, email)
	if errors.Is(err, store.ErrNotFound) {
		return identity.SSOSignIn{}, refused("no console user has this email")
	}
	if err != nil {
		return identity.SSOSignIn{}, fmt.Errorf("organization: reading a user by email: %w", err)
	}
	if user.Status != userStatusActive {
		return identity.SSOSignIn{}, refused("the user is not active")
	}
	seat, err := liveSeatOfUser(ctx, s.db, org.ID, user.ID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && seat.Status != memberStatusActive) {
		return identity.SSOSignIn{}, refused("the user holds no active seat in the organization")
	}
	if err != nil {
		return identity.SSOSignIn{}, fmt.Errorf("organization: reading a seat: %w", err)
	}
	return identity.SSOSignIn{User: user, Organization: org, ConnectionID: conn.ID, Client: client}, nil
}
