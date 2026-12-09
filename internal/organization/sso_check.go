// Tests a stored single sign-on configuration without signing anybody in: that it is switched on, that its
// certificate is in date, and that the identity provider holds it, active, with the same values. Each check reports
// pass or fail with the reason, and every test is written to the organization's audit trail.

package organization

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the audit action of a test, the names of its checks and the layout of the dates in their details.
const (
	actionSSOTested      = "sso_connection.tested"
	checkSwitchedOn      = "switched_on"
	checkCertificateDate = "certificate"
	checkProvider        = "provider"
	checkInSync          = "in_sync"
	checkDateLayout      = "2 Jan 2006"
)

// passed returns a check that passed, with what was found.
func passed(name, detail string) SSOCheck {
	return SSOCheck{Name: name, Passed: true, Detail: detail}
}

// failedCheck returns a check that failed, with the reason.
func failedCheck(name, detail string) SSOCheck {
	return SSOCheck{Name: name, Detail: detail}
}

// certificateCheck reports whether the stored certificate can be read and is in date at the given time.
func certificateCheck(text string, now time.Time) SSOCheck {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return failedCheck(checkCertificateDate, "The signing certificate cannot be read. Save a new one.")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return failedCheck(checkCertificateDate, "The signing certificate cannot be read. Save a new one.")
	}
	switch {
	case now.Before(cert.NotBefore):
		return failedCheck(checkCertificateDate, "The signing certificate is not valid until "+cert.NotBefore.UTC().Format(checkDateLayout)+".")
	case now.After(cert.NotAfter):
		return failedCheck(checkCertificateDate, "The signing certificate expired on "+cert.NotAfter.UTC().Format(checkDateLayout)+". Save your identity provider's new one.")
	}
	return passed(checkCertificateDate, "The signing certificate is valid until "+cert.NotAfter.UTC().Format(checkDateLayout)+".")
}

// providerChecks reports whether the identity provider holds the configuration, active, and with the stored values.
func providerChecks(state idp.SSOConnectionState, err error) []SSOCheck {
	switch {
	case errors.Is(err, idp.ErrNotConfigured):
		return []SSOCheck{failedCheck(checkProvider, "Single sign-on is not set up on this server.")}
	case err != nil:
		return []SSOCheck{failedCheck(checkProvider, "The sign-in provider could not be reached. Try again shortly.")}
	case !state.Found:
		return []SSOCheck{failedCheck(checkProvider, "The sign-in provider no longer holds this connection. Save it again.")}
	case !state.Active:
		return []SSOCheck{failedCheck(checkProvider, "The connection is not active at the sign-in provider yet. Save it again.")}
	}
	held := passed(checkProvider, "The sign-in provider holds this connection and it is active.")
	if state.SameEntityID && state.SameSSOURL && state.TrustsCertificate {
		return []SSOCheck{held, passed(checkInSync, "The entity ID, sign-on URL and certificate match what is saved here.")}
	}
	return []SSOCheck{held, failedCheck(checkInSync, "The sign-in provider holds different values from the ones saved here. Save the connection again.")}
}

// TestSSOConnection checks one stored configuration against the identity provider, changing nothing, and writes the outcome to the audit trail.
func (s *Service) TestSSOConnection(ctx context.Context, caller Caller, id uuid.UUID) (SSOTestResponse, error) {
	conn, err := s.GetSSOConnection(ctx, caller.Organization.ID, id)
	if err != nil {
		return SSOTestResponse{}, err
	}
	now := store.Now()
	out := SSOTestResponse{CheckedAt: now, Checks: s.checksOf(ctx, conn, now)}
	out.Passed = true
	for _, check := range out.Checks {
		out.Passed = out.Passed && check.Passed
	}
	return out, audit.Record(ctx, s.db, ssoEvent(caller, actionSSOTested, conn.ID).With(nil, out))
}

// checksOf runs every check on a configuration, stopping at the identity provider when it is switched off.
func (s *Service) checksOf(ctx context.Context, conn model.SSOConnection, now time.Time) []SSOCheck {
	if conn.DisabledAt != nil {
		return []SSOCheck{failedCheck(checkSwitchedOn, "Single sign-on is switched off, so nobody can sign in through it.")}
	}
	if !isLive(conn) {
		return []SSOCheck{failedCheck(checkSwitchedOn, "This connection is not saved at the sign-in provider yet, so nobody can sign in through it. Save it again.")}
	}
	checks := []SSOCheck{passed(checkSwitchedOn, "Single sign-on is switched on."), certificateCheck(conn.Certificate, now)}
	providerOrg, err := s.providerOrganization(ctx, s.db, conn.OrganizationID)
	if err != nil {
		return append(checks, providerChecks(idp.SSOConnectionState{}, err)...)
	}
	state, err := s.idp.ReadSSOConnection(ctx, idp.SSOConnection{
		OrganizationID: providerOrg,
		ConnectionID:   *conn.StytchConnectionID,
		EntityID:       conn.EntityID,
		SSOURL:         conn.SSOURL,
		Certificate:    conn.Certificate,
	})
	return append(checks, providerChecks(state, err)...)
}
