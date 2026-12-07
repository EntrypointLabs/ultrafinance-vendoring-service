// Holds the rules for single sign-on configurations and keeps each one in step with the identity provider.
// Turning one on goes to the provider first, under the row lock, and our row records the provider's ids
// after; turning one off changes our row first and removes it at the provider after. Either way a request
// that stopped half way is finished by sending it again or by sync. Reading one never calls the provider.
// See doc.go for the rules on verified businesses, domains and enforcing.

package organization

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// pemCertificateBlock is the PEM block type of a certificate.
const pemCertificateBlock = "CERTIFICATE"

// msgSSONotFound is the reply for a configuration that does not exist in the caller's organization.
const msgSSONotFound = "sso connection not found"

// reasonSSODisabled is the reason stamped on sessions that end because their sign-on configuration was disabled.
const reasonSSODisabled = "sso connection disabled"

var errOnlySAML = httperror.Unprocessable("only saml single sign-on is available for now; oidc is not supported yet")

var errEnforceOnCreate = httperror.Unprocessable("a new sso connection cannot be enforced; switch enforced on after signing in through it once")

var errSSOExists = httperror.Conflict("this organization already has an sso connection; update it or disable it first")

var errDomainTaken = httperror.Conflict("one of these domains is already used by another organization's single sign-on")

var errNotVerifiedBusiness = httperror.Unprocessable("single sign-on is only for verified businesses: the organization must be active and its business verification approved")

// publicMailboxDomains lists, in alphabetical order, mailbox providers anybody can get an address on, so no organization may claim them.
var publicMailboxDomains = []string{
	"126.com", "163.com", "aol.com", "fastmail.com", "gmail.com", "gmx.com", "gmx.net", "googlemail.com", "hey.com", "hotmail.com",
	"icloud.com", "live.com", "mac.com", "mail.com", "me.com", "msn.com", "outlook.com", "pm.me", "proton.me", "protonmail.com",
	"qq.com", "tuta.com", "tutanota.com", "yahoo.com", "yandex.com", "yandex.ru", "ymail.com", "zoho.com",
}

// SavedSSO is a stored configuration and, when the identity provider was asked, the values the customer's IT team needs.
type SavedSSO struct {
	Connection model.SSOConnection
	Setup      *idp.SSOConnectionDetails
}

// activationSnapshot is what the audit trail keeps when a configuration starts to exist at the identity provider.
type activationSnapshot struct {
	Live                 bool   `json:"live"`
	ProviderConnectionID string `json:"provider_connection_id"`
}

// disabledSnapshot is the audited part of a disabled configuration plus how many sessions ended with it.
type disabledSnapshot struct {
	ssoSnapshot
	SessionsRevoked int64 `json:"sessions_revoked"`
}

// domainPattern matches a lowercase domain name such as example.com.
var domainPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// ssoSnapshot is the part of a single sign-on configuration written to the audit trail.
type ssoSnapshot struct {
	Protocol          string   `json:"protocol"`
	EntityID          string   `json:"entity_id"`
	SSOURL            string   `json:"sso_url"`
	CertificateSHA256 string   `json:"certificate_sha256"`
	Domains           []string `json:"domains"`
	Enforced          bool     `json:"enforced"`
	Disabled          bool     `json:"disabled"`
}

// equal reports whether two snapshots describe the same configuration.
func (s ssoSnapshot) equal(other ssoSnapshot) bool {
	return s.Protocol == other.Protocol &&
		s.EntityID == other.EntityID &&
		s.SSOURL == other.SSOURL &&
		s.CertificateSHA256 == other.CertificateSHA256 &&
		slices.Equal(s.Domains, other.Domains) &&
		s.Enforced == other.Enforced &&
		s.Disabled == other.Disabled
}

// checkCertificate makes sure the text is exactly one PEM encoded X.509 certificate.
func checkCertificate(text string) error {
	block, rest := pem.Decode([]byte(text))
	if block == nil || block.Type != pemCertificateBlock || len(bytes.TrimSpace(rest)) != 0 {
		return httperror.Unprocessable("certificate must be exactly one PEM encoded X.509 certificate")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return httperror.Unprocessable("certificate is not a valid X.509 certificate").Wrap(err)
	}
	return nil
}

// fingerprint returns the SHA-256 of a PEM certificate in hex, or nothing when the text is not PEM.
func fingerprint(text string) string {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return ""
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:])
}

// checkSSOURL makes sure the sign-on address is an https URL with a host.
func checkSSOURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || !strings.HasPrefix(raw, "https://") {
		return httperror.Unprocessable("sso_url must be an https URL")
	}
	return nil
}

// checkDomains makes sure there is at least one domain and that each is a lowercase domain name, listed once, that is not a public mailbox provider.
func checkDomains(domains []string) error {
	if len(domains) == 0 {
		return httperror.Unprocessable("domains must list at least one domain")
	}
	seen := make(map[string]bool, len(domains))
	for _, domain := range domains {
		if !domainPattern.MatchString(domain) || len(domain) > 253 {
			return httperror.Unprocessable("each domain must be a lowercase domain name such as example.com")
		}
		if seen[domain] {
			return httperror.Unprocessable("each domain may be listed only once")
		}
		if slices.Contains(publicMailboxDomains, domain) {
			return httperror.Unprocessable(domain + " is a public mailbox provider and cannot be claimed for single sign-on")
		}
		seen[domain] = true
	}
	return nil
}

// check validates a whole configuration against the same rules the database enforces, plus the certificate.
func check(conn model.SSOConnection) error {
	if conn.Protocol != idp.ProtocolSAML && conn.Protocol != idp.ProtocolOIDC {
		return httperror.Unprocessable("protocol must be saml or oidc")
	}
	if conn.EntityID == "" {
		return httperror.Unprocessable("entity_id must not be blank")
	}
	if conn.Enforced && conn.DisabledAt != nil {
		return httperror.Unprocessable("a disabled sso connection cannot be enforced")
	}
	if err := checkSSOURL(conn.SSOURL); err != nil {
		return err
	}
	if err := checkDomains(conn.Domains); err != nil {
		return err
	}
	return checkCertificate(conn.Certificate)
}

// ssoSnapshotOf returns the audited part of a configuration.
func ssoSnapshotOf(conn model.SSOConnection) ssoSnapshot {
	return ssoSnapshot{
		Protocol:          conn.Protocol,
		EntityID:          conn.EntityID,
		SSOURL:            conn.SSOURL,
		CertificateSHA256: fingerprint(conn.Certificate),
		Domains:           conn.Domains,
		Enforced:          conn.Enforced,
		Disabled:          conn.DisabledAt != nil,
	}
}

// apply copies the fields present in an update request onto a configuration.
func apply(conn *model.SSOConnection, req UpdateSSOConnectionRequest) {
	if req.Protocol != nil {
		conn.Protocol = *req.Protocol
	}
	if req.EntityID != nil {
		conn.EntityID = strings.TrimSpace(*req.EntityID)
	}
	if req.SSOURL != nil {
		conn.SSOURL = *req.SSOURL
	}
	if req.Certificate != nil {
		conn.Certificate = *req.Certificate
	}
	if req.Domains != nil {
		conn.Domains = req.Domains
	}
	if req.Enforced != nil {
		conn.Enforced = *req.Enforced
	}
}

// ssoEvent starts an audit event about one single sign-on configuration.
func ssoEvent(caller Caller, action string, id uuid.UUID) audit.Event {
	return audit.Org(caller.Organization.ID, caller.Actor, action, targetSSOConnection, id.String())
}

// isLive reports whether people can sign in through a configuration: it is not disabled and exists at the identity provider.
func isLive(conn model.SSOConnection) bool {
	return conn.DisabledAt == nil && conn.StytchConnectionID != nil
}

// publishable reports whether a configuration belongs at the identity provider: it is not disabled and uses SAML.
func publishable(conn model.SSOConnection) bool {
	return conn.DisabledAt == nil && conn.Protocol == idp.ProtocolSAML
}

// providerFailure adds context to an identity provider error and turns "slow down" into "try again", so a retry is never answered from memory.
func providerFailure(err error) error {
	if errors.Is(err, idp.ErrRateLimited) {
		return fmt.Errorf("organization: the identity provider is limiting calls (%v): %w", err, idp.ErrUnavailable)
	}
	return fmt.Errorf("organization: calling the identity provider: %w", err)
}

// proveDomains makes sure an active member of the organization has a verified email on each of the given domains.
func proveDomains(ctx context.Context, db bun.IDB, orgID int, domains []string) error {
	for _, domain := range domains {
		proved, err := memberProvedDomain(ctx, db, orgID, domain)
		if err != nil {
			return fmt.Errorf("organization: checking who uses a domain: %w", err)
		}
		if !proved {
			return httperror.Unprocessable("no active member of this organization has a verified email on " + domain)
		}
	}
	return nil
}

// added returns the domains in next that are not in previous.
func added(previous, next []string) []string {
	return slices.DeleteFunc(slices.Clone(next), func(domain string) bool { return slices.Contains(previous, domain) })
}

// admit refuses a configuration of an organization that is not a verified business, one whose domains another organization's live single sign-on uses, or one that would go over the connection limit.
func (s *Service) admit(ctx context.Context, db bun.IDB, conn model.SSOConnection) error {
	org, err := organizationByID(ctx, db, conn.OrganizationID)
	if err != nil {
		return fmt.Errorf("organization: reading the organization: %w", err)
	}
	if org.Status != organizationStatusActive || org.KYBStatus != kybStatusApproved {
		return errNotVerifiedBusiness
	}
	taken, err := domainLiveElsewhere(ctx, db, conn.OrganizationID, conn.Domains)
	if err != nil {
		return fmt.Errorf("organization: checking domains: %w", err)
	}
	if taken {
		return errDomainTaken
	}
	if conn.StytchConnectionID != nil {
		return nil
	}
	used, err := countProviderConnections(ctx, db)
	if err != nil {
		return fmt.Errorf("organization: counting sso connections: %w", err)
	}
	if used >= int64(s.ssoLimit) {
		return httperror.Conflict(fmt.Sprintf("the limit of %d single sign-on connections has been reached; contact support", s.ssoLimit))
	}
	return nil
}

// mayEnforce allows switching enforcement on only for a live configuration that somebody has already signed in through.
func mayEnforce(ctx context.Context, db bun.IDB, conn model.SSOConnection) error {
	if !isLive(conn) {
		return httperror.Unprocessable("only a live sso connection can be enforced")
	}
	proven, err := signedInThrough(ctx, db, conn.OrganizationID, conn.ID)
	if err != nil {
		return fmt.Errorf("organization: checking sso sign-ins: %w", err)
	}
	if !proven {
		return httperror.Unprocessable("sign in through this sso connection once before enforcing it")
	}
	return nil
}

// providerOrganization returns the identity provider's id for an organization, creating it there and recording it the first time.
func (s *Service) providerOrganization(ctx context.Context, tx bun.IDB, orgID int) (string, error) {
	org, err := organizationByID(ctx, tx, orgID)
	if err != nil {
		return "", fmt.Errorf("organization: reading the organization: %w", err)
	}
	if org.StytchOrganizationID != nil {
		return *org.StytchOrganizationID, nil
	}
	providerID, err := s.idp.EnsureOrganization(ctx, idp.Organization{ExternalID: org.PublicID.String(), Name: org.DisplayName, Slug: org.Slug})
	if err != nil {
		return "", providerFailure(err)
	}
	if err := setStytchOrganizationID(ctx, tx, org.ID, providerID); err != nil {
		return "", fmt.Errorf("organization: recording the provider organization: %w", err)
	}
	return providerID, nil
}

// publish saves a configuration at the identity provider while its row is held, and records the provider's id the first time.
func (s *Service) publish(ctx context.Context, tx bun.IDB, caller Caller, conn *model.SSOConnection) (*idp.SSOConnectionDetails, error) {
	if err := lockSSOPublishing(ctx, tx); err != nil {
		return nil, fmt.Errorf("organization: waiting to publish an sso connection: %w", err)
	}
	if err := s.admit(ctx, tx, *conn); err != nil {
		return nil, err
	}
	providerOrg, err := s.providerOrganization(ctx, tx, conn.OrganizationID)
	if err != nil {
		return nil, err
	}
	known := ""
	if conn.StytchConnectionID != nil {
		known = *conn.StytchConnectionID
	}
	details, err := s.idp.SaveSSOConnection(ctx, idp.SSOConnection{
		OrganizationID: providerOrg,
		ConnectionID:   known,
		Reference:      conn.ID.String(),
		Protocol:       idp.ProtocolSAML,
		EntityID:       conn.EntityID,
		SSOURL:         conn.SSOURL,
		Certificate:    conn.Certificate,
	})
	if err != nil {
		return nil, providerFailure(err)
	}
	if details.ConnectionID == known {
		return &details, nil
	}
	if err := setStytchConnectionID(ctx, tx, conn.OrganizationID, conn.ID, details.ConnectionID); err != nil {
		return nil, fmt.Errorf("organization: recording the provider connection: %w", err)
	}
	conn.StytchConnectionID = &details.ConnectionID
	after := activationSnapshot{Live: true, ProviderConnectionID: details.ConnectionID}
	return &details, audit.Record(ctx, tx, ssoEvent(caller, actionSSOActivated, conn.ID).With(nil, after))
}

// holdSSOConnection holds the organization and then one of its configurations, always in that order, until the transaction ends.
func holdSSOConnection(ctx context.Context, tx bun.IDB, orgID int, id uuid.UUID) (model.SSOConnection, error) {
	if _, err := lockOrganization(ctx, tx, orgID); err != nil {
		return model.SSOConnection{}, missing(err, "organization not found")
	}
	conn, err := lockSSOConnection(ctx, tx, orgID, id)
	if err != nil {
		return conn, missing(err, msgSSONotFound)
	}
	return conn, nil
}

// publishStored holds a stored configuration and publishes it if it belongs at the identity provider.
func (s *Service) publishStored(ctx context.Context, caller Caller, id uuid.UUID) (SavedSSO, error) {
	var out SavedSSO
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		out.Connection, err = holdSSOConnection(ctx, tx, caller.Organization.ID, id)
		if err != nil {
			return err
		}
		if !publishable(out.Connection) {
			return nil
		}
		out.Setup, err = s.publish(ctx, tx, caller, &out.Connection)
		return err
	})
	return out, err
}

// ListSSOConnections returns one page, plus one extra row, of the organization's single sign-on configurations.
func (s *Service) ListSSOConnections(ctx context.Context, orgID int, page store.Page) ([]model.SSOConnection, error) {
	rows, err := ssoConnections(ctx, s.db, orgID, page)
	if err != nil {
		return nil, fmt.Errorf("organization: listing sso connections: %w", err)
	}
	return rows, nil
}

// GetSSOConnection returns one configuration of the organization as it is stored, asking the identity provider nothing.
func (s *Service) GetSSOConnection(ctx context.Context, orgID int, id uuid.UUID) (model.SSOConnection, error) {
	conn, err := ssoConnection(ctx, s.db, orgID, id)
	if err != nil {
		return conn, missing(err, msgSSONotFound)
	}
	return conn, nil
}

// SyncSSOConnection saves the stored configuration at the identity provider again and returns it with the IT team's values; repeating it changes nothing.
func (s *Service) SyncSSOConnection(ctx context.Context, caller Caller, id uuid.UUID) (SavedSSO, error) {
	return s.publishStored(ctx, caller, id)
}

// reserve stores the wanted configuration as the organization's open one, or reuses the open one when it can, and returns its id.
func (s *Service) reserve(ctx context.Context, tx bun.IDB, caller Caller, wanted model.SSOConnection) (uuid.UUID, error) {
	orgID := caller.Organization.ID
	if _, err := lockOrganization(ctx, tx, orgID); err != nil {
		return uuid.Nil, missing(err, "organization not found")
	}
	open, err := openSSOConnection(ctx, tx, orgID)
	if errors.Is(err, store.ErrNotFound) {
		if err := proveDomains(ctx, tx, orgID, wanted.Domains); err != nil {
			return uuid.Nil, err
		}
		if err := s.admit(ctx, tx, wanted); err != nil {
			return uuid.Nil, err
		}
		if err := insertRow(ctx, tx, &wanted); err != nil {
			return uuid.Nil, fmt.Errorf("organization: storing an sso connection: %w", err)
		}
		return wanted.ID, audit.Record(ctx, tx, ssoEvent(caller, actionSSOCreated, wanted.ID).With(nil, ssoSnapshotOf(wanted)))
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("organization: reading the open sso connection: %w", err)
	}
	before, after := ssoSnapshotOf(open), ssoSnapshotOf(wanted)
	if before.equal(after) {
		return open.ID, nil
	}
	if isLive(open) {
		return uuid.Nil, errSSOExists
	}
	if err := proveDomains(ctx, tx, orgID, added(open.Domains, wanted.Domains)); err != nil {
		return uuid.Nil, err
	}
	wanted.ID, wanted.CreatedAt, wanted.UpdatedAt = open.ID, open.CreatedAt, store.Now()
	if err := saveSSOConnection(ctx, tx, &wanted); err != nil {
		return uuid.Nil, fmt.Errorf("organization: replacing an sso connection that never went live: %w", err)
	}
	return open.ID, audit.Record(ctx, tx, ssoEvent(caller, actionSSOUpdated, open.ID).With(before, after))
}

// CreateSSOConnection validates and stores a single sign-on configuration, then saves it at the identity provider so people can sign in with it.
func (s *Service) CreateSSOConnection(ctx context.Context, caller Caller, req CreateSSOConnectionRequest) (SavedSSO, error) {
	conn := model.SSOConnection{
		OrganizationID: caller.Organization.ID,
		ID:             store.NewID(),
		Protocol:       req.Protocol,
		EntityID:       strings.TrimSpace(req.EntityID),
		SSOURL:         req.SSOURL,
		Certificate:    req.Certificate,
		Domains:        req.Domains,
	}
	if err := check(conn); err != nil {
		return SavedSSO{}, err
	}
	if conn.Protocol != idp.ProtocolSAML {
		return SavedSSO{}, errOnlySAML
	}
	if req.Enforced {
		return SavedSSO{}, errEnforceOnCreate
	}
	var id uuid.UUID
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		id, err = s.reserve(ctx, tx, caller, conn)
		return err
	})
	if err != nil {
		return SavedSSO{}, err
	}
	return s.publishStored(ctx, caller, id)
}

// UpdateSSOConnection changes the given fields of a configuration; sending values it already has changes nothing.
func (s *Service) UpdateSSOConnection(ctx context.Context, caller Caller, id uuid.UUID, req UpdateSSOConnectionRequest) (SavedSSO, error) {
	var out SavedSSO
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		conn, err := holdSSOConnection(ctx, tx, caller.Organization.ID, id)
		if err != nil {
			return err
		}
		out.Connection = conn
		before := ssoSnapshotOf(conn)
		apply(&conn, req)
		if err := check(conn); err != nil {
			return err
		}
		if conn.Protocol != idp.ProtocolSAML && before.Protocol == idp.ProtocolSAML {
			return errOnlySAML
		}
		if err := proveDomains(ctx, tx, conn.OrganizationID, added(before.Domains, conn.Domains)); err != nil {
			return err
		}
		if conn.Enforced && !before.Enforced {
			if err := mayEnforce(ctx, tx, conn); err != nil {
				return err
			}
		}
		if publishable(conn) {
			if out.Setup, err = s.publish(ctx, tx, caller, &conn); err != nil {
				return err
			}
		}
		out.Connection = conn
		after := ssoSnapshotOf(conn)
		if before.equal(after) {
			return nil
		}
		conn.UpdatedAt = store.Now()
		if err := saveSSOConnection(ctx, tx, &conn); err != nil {
			return fmt.Errorf("organization: updating an sso connection: %w", err)
		}
		out.Connection = conn
		return audit.Record(ctx, tx, ssoEvent(caller, actionSSOUpdated, conn.ID).With(before, after))
	})
	return out, err
}

// switchOff marks a held configuration as disabled, stops enforcing it and ends the sessions started through it; doing it twice changes nothing.
func switchOff(ctx context.Context, tx bun.IDB, caller Caller, conn *model.SSOConnection) error {
	if conn.DisabledAt != nil {
		return nil
	}
	now := store.Now()
	before := ssoSnapshotOf(*conn)
	conn.DisabledAt, conn.Enforced, conn.UpdatedAt = &now, false, now
	if err := saveSSOConnection(ctx, tx, conn); err != nil {
		return fmt.Errorf("organization: disabling an sso connection: %w", err)
	}
	revoked, err := revokeSSOSessions(ctx, tx, conn.OrganizationID, conn.ID, reasonSSODisabled, now)
	if err != nil {
		return fmt.Errorf("organization: ending sso sessions: %w", err)
	}
	after := disabledSnapshot{ssoSnapshot: ssoSnapshotOf(*conn), SessionsRevoked: revoked}
	return audit.Record(ctx, tx, ssoEvent(caller, actionSSODisabled, conn.ID).With(before, after))
}

// DisableSSOConnection switches a configuration off and stops enforcing it, then removes it at the identity provider; disabling it twice changes nothing.
func (s *Service) DisableSSOConnection(ctx context.Context, caller Caller, id uuid.UUID) (model.SSOConnection, error) {
	var conn model.SSOConnection
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		conn, err = holdSSOConnection(ctx, tx, caller.Organization.ID, id)
		if err != nil {
			return err
		}
		return switchOff(ctx, tx, caller, &conn)
	})
	if err != nil || conn.StytchConnectionID == nil {
		return conn, err
	}
	org, err := organizationByID(ctx, s.db, conn.OrganizationID)
	if err != nil {
		return conn, fmt.Errorf("organization: reading the organization: %w", err)
	}
	if org.StytchOrganizationID != nil {
		if err := s.idp.DeleteSSOConnection(ctx, *org.StytchOrganizationID, *conn.StytchConnectionID); err != nil {
			return conn, providerFailure(err)
		}
	}
	if err := clearStytchConnectionID(ctx, s.db, conn.OrganizationID, conn.ID, *conn.StytchConnectionID); err != nil {
		return conn, fmt.Errorf("organization: forgetting the provider connection: %w", err)
	}
	conn.StytchConnectionID = nil
	return conn, nil
}
