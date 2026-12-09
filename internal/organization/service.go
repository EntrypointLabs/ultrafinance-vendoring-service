// Package organization holds the rules for creating, listing and renaming organizations, accepting legal documents and
// reading audit trails. Every change runs in one transaction together with its audit event. A rename locks the
// organization row and writes nothing when the name is unchanged; a legal acceptance is inserted only once
// per document version, so a repeat returns the first row.
package organization

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/go-playground/validator/v10"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/config"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the action and target names this package writes to the audit trail.
const (
	actionOrganizationCreated = "organization.created"
	actionOrganizationUpdated = "organization.updated"
	actionMemberRoleChanged   = "member.role_changed"
	actionMemberRemoved       = "member.removed"
	actionMemberLeft          = "member.left"
	actionInviteCreated       = "invite.created"
	actionInviteRevoked       = "invite.revoked"
	actionInviteAccepted      = "invite.accepted"
	actionInviteResent        = "invite.resent"
	actionSSOCreated          = "sso_connection.created"
	actionSSOUpdated          = "sso_connection.updated"
	actionSSODisabled         = "sso_connection.disabled"
	actionSSOActivated        = "sso_connection.activated"
	actionLegalAccepted       = "legal.accepted"
	targetOrganization        = "organization"
	targetMember              = "org_member"
	targetInvite              = "org_invite"
	targetSSOConnection       = "sso_connection"
	targetLegalAcceptance     = "legal_acceptance"
)

// These are the starting states of a new organization and a new seat, and the two states a verified business is in.
const (
	organizationStatusPending = "pending"
	organizationStatusActive  = "active"
	kybStatusNotStarted       = "not_started"
	kybStatusApproved         = "approved"
	memberStatusActive        = "active"
)

// slugPattern mirrors the database rule for organization slugs.
var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$`)

// countryCheck tests whether a country of registration is an ISO 3166-1 alpha-2 code.
var countryCheck = validator.New()

// Service holds the rules for organizations, their seats, invites, sign-on settings and legal acceptances.
type Service struct {
	db         *bun.DB
	sessionTTL time.Duration
	inviteTTL  time.Duration
	idp        idp.Provider
	ssoLimit   int
	sealer     secret.Sealer
}

// Caller is a signed-in member acting on the organization named in the URL.
type Caller struct {
	User         model.ConsoleUser
	Organization model.Organization
	Seat         model.OrgMember
	Actor        audit.Actor
}

// Membership is one organization a console user belongs to and the seat they hold in it.
type Membership struct {
	Organization model.Organization
	Seat         model.OrgMember
}

// AuditEntry is one audit event together with its detail row, when one exists.
type AuditEntry struct {
	Event  model.AuditEvent
	Detail *model.AuditEventDetail
}

// organizationSnapshot is the part of an organization written to the audit trail.
type organizationSnapshot struct {
	Slug                  string `json:"slug"`
	LegalName             string `json:"legal_name"`
	DisplayName           string `json:"display_name"`
	CountryOfRegistration string `json:"country_of_registration"`
	Status                string `json:"status"`
}

// legalSnapshot is the part of a legal acceptance written to the audit trail.
type legalSnapshot struct {
	Document string `json:"document"`
	Version  string `json:"version"`
}

// NewService returns a service that stores its data in db, takes how long invites and sessions live from console, keeps at most ssoLimit sign-on configurations at the identity provider and seals queued invite tokens with sealer.
func NewService(db *bun.DB, console config.Console, provider idp.Provider, ssoLimit int, sealer secret.Sealer) *Service {
	return &Service{db: db, inviteTTL: console.InviteTTL, sessionTTL: console.SessionTTL, idp: provider, ssoLimit: ssoLimit, sealer: sealer}
}

// missing turns a missing row into a not found reply with the given message and adds context to any other error.
func missing(err error, message string) error {
	if errors.Is(err, store.ErrNotFound) {
		return httperror.NotFound(message).Wrap(err)
	}
	return fmt.Errorf("organization: reading a row: %w", err)
}

// taken turns a clash with an existing row into a conflict reply with the given message and adds context to any other error.
func taken(err error, message string) error {
	if errors.Is(err, store.ErrConflict) {
		return httperror.Conflict(message).Wrap(err)
	}
	return fmt.Errorf("organization: writing a row: %w", err)
}

// snapshotOf returns the audited part of an organization.
func snapshotOf(org model.Organization) organizationSnapshot {
	return organizationSnapshot{
		Slug:                  org.Slug,
		LegalName:             org.LegalName,
		DisplayName:           org.DisplayName,
		CountryOfRegistration: org.CountryOfRegistration,
		Status:                org.Status,
	}
}

// newOrganization checks the request and returns the organization it describes, not yet stored.
func newOrganization(req CreateOrganizationRequest) (model.Organization, error) {
	org := model.Organization{
		Slug:                  req.Slug,
		LegalName:             strings.TrimSpace(req.LegalName),
		DisplayName:           strings.TrimSpace(req.DisplayName),
		CountryOfRegistration: strings.ToUpper(strings.TrimSpace(req.CountryOfRegistration)),
		Status:                organizationStatusPending,
		KYBStatus:             kybStatusNotStarted,
	}
	switch {
	case !slugPattern.MatchString(org.Slug):
		return org, httperror.Unprocessable("slug must be 3 to 40 lowercase letters, digits or hyphens and must not start or end with a hyphen")
	case org.LegalName == "" || org.DisplayName == "":
		return org, httperror.Unprocessable("legal_name and display_name must not be blank")
	case countryCheck.Var(org.CountryOfRegistration, "required,iso3166_1_alpha2") != nil:
		return org, httperror.Unprocessable("Choose a valid country.")
	}
	return org, nil
}

// CreateOrganization stores a new pending organization and gives the user its first owner seat.
func (s *Service) CreateOrganization(ctx context.Context, user model.ConsoleUser, actor audit.Actor, req CreateOrganizationRequest) (Membership, error) {
	org, err := newOrganization(req)
	if err != nil {
		return Membership{}, err
	}
	seat := model.OrgMember{ID: store.NewID(), ConsoleUserID: user.ID, Role: authn.RoleOwner, Status: memberStatusActive}
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		if err := insertRow(ctx, tx, &org); err != nil {
			return taken(err, "this slug is already taken")
		}
		seat.OrganizationID = org.ID
		if err := insertRow(ctx, tx, &seat); err != nil {
			return fmt.Errorf("organization: creating the owner seat: %w", err)
		}
		event := audit.Org(org.ID, actor, actionOrganizationCreated, targetOrganization, org.PublicID.String())
		return audit.Record(ctx, tx, event.With(nil, snapshotOf(org)))
	})
	return Membership{Organization: org, Seat: seat}, err
}

// ListOrganizations returns one page, plus one extra row, of the organizations in which the caller holds a live seat; a single sign-on session sees only its own organization.
func (s *Service) ListOrganizations(ctx context.Context, caller authn.ConsoleCaller, page store.Page) ([]Membership, error) {
	var onlyOrgID *int
	if authn.ViaSSO(caller.Session) {
		if onlyOrgID = caller.Session.OrganizationID; onlyOrgID == nil {
			return nil, nil
		}
	}
	seats, err := liveSeatsOfUser(ctx, s.db, caller.User.ID, onlyOrgID, page)
	if err != nil {
		return nil, fmt.Errorf("organization: listing seats: %w", err)
	}
	ids := make([]int, 0, len(seats))
	for _, seat := range seats {
		ids = append(ids, seat.OrganizationID)
	}
	orgs, err := organizationsByIDs(ctx, s.db, ids)
	if err != nil {
		return nil, fmt.Errorf("organization: listing organizations: %w", err)
	}
	byID := make(map[int]model.Organization, len(orgs))
	for _, org := range orgs {
		byID[org.ID] = org
	}
	out := make([]Membership, 0, len(seats))
	for _, seat := range seats {
		out = append(out, Membership{Organization: byID[seat.OrganizationID], Seat: seat})
	}
	return out, nil
}

// RenameOrganization changes the display name of the caller's organization; repeating the same name changes nothing.
func (s *Service) RenameOrganization(ctx context.Context, caller Caller, displayName string) (model.Organization, error) {
	name := strings.TrimSpace(displayName)
	if name == "" {
		return model.Organization{}, httperror.Unprocessable("display_name must not be blank")
	}
	var org model.Organization
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		org, err = lockOrganization(ctx, tx, caller.Organization.ID)
		if err != nil {
			return missing(err, "organization not found")
		}
		if org.DisplayName == name {
			return nil
		}
		before := snapshotOf(org)
		org.DisplayName, org.UpdatedAt = name, store.Now()
		if err := setDisplayName(ctx, tx, org.ID, name, org.UpdatedAt); err != nil {
			return fmt.Errorf("organization: renaming: %w", err)
		}
		event := audit.Org(org.ID, caller.Actor, actionOrganizationUpdated, targetOrganization, org.PublicID.String())
		return audit.Record(ctx, tx, event.With(before, snapshotOf(org)))
	})
	return org, err
}

// AcceptLegal records that the caller accepted a document version and reports whether this call was the first to do so.
func (s *Service) AcceptLegal(ctx context.Context, caller Caller, req AcceptLegalRequest) (model.LegalAcceptance, bool, error) {
	version := strings.TrimSpace(req.Version)
	if version == "" {
		return model.LegalAcceptance{}, false, httperror.Unprocessable("version must not be blank")
	}
	orgID := caller.Organization.ID
	row := model.LegalAcceptance{
		OrganizationID: orgID,
		ID:             store.NewID(),
		Document:       req.Document,
		Version:        version,
		AcceptedBy:     caller.User.ID,
		AcceptedAt:     store.Now(),
	}
	if ip := audit.ClientFrom(ctx).IP; ip != "" {
		row.IP = &ip
	}
	var created bool
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		created, err = insertLegalAcceptance(ctx, tx, &row)
		if err != nil {
			return fmt.Errorf("organization: recording a legal acceptance: %w", err)
		}
		row, err = legalAcceptance(ctx, tx, orgID, req.Document, version)
		if err != nil {
			return fmt.Errorf("organization: reading a legal acceptance: %w", err)
		}
		if !created {
			return nil
		}
		event := audit.Org(orgID, caller.Actor, actionLegalAccepted, targetLegalAcceptance, row.ID.String())
		return audit.Record(ctx, tx, event.With(nil, legalSnapshot{Document: row.Document, Version: row.Version}))
	})
	return row, created, err
}

// ListLegalAcceptances returns one page, plus one extra row, of the organization's legal acceptances.
func (s *Service) ListLegalAcceptances(ctx context.Context, orgID int, page store.Page) ([]model.LegalAcceptance, error) {
	rows, err := legalAcceptances(ctx, s.db, orgID, page)
	if err != nil {
		return nil, fmt.Errorf("organization: listing legal acceptances: %w", err)
	}
	return rows, nil
}

// ListAuditEvents returns one page, plus one extra row, of an audit trail with the detail of each entry.
func (s *Service) ListAuditEvents(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	events, err := auditEvents(ctx, s.db, f)
	if err != nil {
		return nil, fmt.Errorf("organization: listing audit events: %w", err)
	}
	seqs := make([]int64, 0, len(events))
	for _, event := range events {
		seqs = append(seqs, event.Seq)
	}
	details, err := auditDetails(ctx, s.db, f.ScopeType, f.ScopeID, seqs)
	if err != nil {
		return nil, fmt.Errorf("organization: listing audit details: %w", err)
	}
	bySeq := make(map[int64]*model.AuditEventDetail, len(details))
	for i := range details {
		bySeq[details[i].Seq] = &details[i]
	}
	out := make([]AuditEntry, 0, len(events))
	for _, event := range events {
		out = append(out, AuditEntry{Event: event, Detail: bySeq[event.Seq]})
	}
	return out, nil
}
