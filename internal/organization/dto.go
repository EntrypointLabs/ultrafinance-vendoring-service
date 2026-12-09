// Defines the JSON bodies this package accepts, with the size and value rules on each field, and the replies
// it sends. The helper functions copy database rows into reply shapes: an invite's status is worked out from
// its timestamps, its token fingerprint is left out, and an audit entry hides erased detail and the
// addresses of platform staff.

package organization

import (
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the states an invite can be shown in.
const (
	inviteStatusPending  = "pending"
	inviteStatusAccepted = "accepted"
	inviteStatusRevoked  = "revoked"
	inviteStatusExpired  = "expired"
)

// CreateOrganizationRequest is the body sent to create an organization.
type CreateOrganizationRequest struct {
	Slug                  string `json:"slug" binding:"required,min=3,max=40"`
	LegalName             string `json:"legal_name" binding:"required,max=200"`
	DisplayName           string `json:"display_name" binding:"required,max=200"`
	CountryOfRegistration string `json:"country_of_registration" binding:"max=64" validate:"required"`
}

// UpdateOrganizationRequest is the body sent to rename an organization.
type UpdateOrganizationRequest struct {
	DisplayName string `json:"display_name" binding:"required,max=200"`
}

// AcceptInviteRequest is the body sent to accept an invite.
type AcceptInviteRequest struct {
	Token string `json:"token" binding:"required,max=128"`
}

// ChangeRoleRequest is the body sent to give a member a different role.
type ChangeRoleRequest struct {
	Role string `json:"role" binding:"required,oneof=owner admin operator viewer"`
}

// CreateInviteRequest is the body sent to invite someone into an organization.
type CreateInviteRequest struct {
	Email string `json:"email" binding:"required,email,max=254"`
	Role  string `json:"role" binding:"required,oneof=admin operator viewer"`
}

// CreateSSOConnectionRequest is the body sent to store a single sign-on configuration; only saml is available and enforced must be false.
type CreateSSOConnectionRequest struct {
	Protocol    string   `json:"protocol" binding:"required,oneof=saml oidc"`
	EntityID    string   `json:"entity_id" binding:"required,max=1024"`
	SSOURL      string   `json:"sso_url" binding:"required,max=2048"`
	Certificate string   `json:"certificate" binding:"required,max=16384"`
	Domains     []string `json:"domains" binding:"required,min=1,max=50,dive,required,max=253"`
	Enforced    bool     `json:"enforced"`
}

// UpdateSSOConnectionRequest is the body sent to change a single sign-on configuration; fields left out stay as they are.
type UpdateSSOConnectionRequest struct {
	Protocol    *string  `json:"protocol" binding:"omitempty,oneof=saml oidc"`
	EntityID    *string  `json:"entity_id" binding:"omitempty,max=1024"`
	SSOURL      *string  `json:"sso_url" binding:"omitempty,max=2048"`
	Certificate *string  `json:"certificate" binding:"omitempty,max=16384"`
	Domains     []string `json:"domains" binding:"omitempty,max=50,dive,required,max=253"`
	Enforced    *bool    `json:"enforced"`
}

// SSOBeginRequest names the organization, or an email on one of its domains, to start a single sign-on for, with the browser's code challenge.
type SSOBeginRequest struct {
	OrganizationSlug string `json:"organization_slug" binding:"omitempty,max=40"`
	Email            string `json:"email" binding:"omitempty,email,max=254"`
	CodeChallenge    string `json:"code_challenge" binding:"required,max=128"`
}

// SSOBeginResponse is the address to send the browser to so the person can sign in at their own identity provider.
type SSOBeginResponse struct {
	URL string `json:"url"`
}

// SSOFinishRequest carries the token the identity provider sent the browser back with and the code verifier of the challenge sent at the start.
type SSOFinishRequest struct {
	Token        string `json:"token" binding:"max=2048"`
	CodeVerifier string `json:"code_verifier" binding:"max=128"`
}

// AcceptLegalRequest is the body sent to accept one version of a legal document.
type AcceptLegalRequest struct {
	Document string `json:"document" binding:"required,oneof=terms dpa copy_trading_attestation pooled_settlement_attestation"`
	Version  string `json:"version" binding:"required,max=64"`
}

// OrganizationResponse is an organization as shown to its members.
type OrganizationResponse struct {
	ID                    uuid.UUID `json:"id"`
	Slug                  string    `json:"slug"`
	LegalName             string    `json:"legal_name"`
	DisplayName           string    `json:"display_name"`
	CountryOfRegistration string    `json:"country_of_registration"`
	Status                string    `json:"status"`
	KYBStatus             string    `json:"kyb_status"`
	Role                  string    `json:"role"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// MemberResponse is one seat in an organization with the email and name of the person holding it, whether they have a passkey or authenticator app, and when they last used the console.
type MemberResponse struct {
	ID           uuid.UUID  `json:"id"`
	UserID       uuid.UUID  `json:"user_id"`
	Email        string     `json:"email"`
	FullName     string     `json:"full_name"`
	Role         string     `json:"role"`
	Status       string     `json:"status"`
	TwoFactor    bool       `json:"two_factor"`
	LastActiveAt *time.Time `json:"last_active_at"`
	InvitedBy    *uuid.UUID `json:"invited_by,omitempty"`
	RemovedAt    *time.Time `json:"removed_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// InviteResponse is an invite as shown to the organization, without its token.
type InviteResponse struct {
	ID         uuid.UUID  `json:"id"`
	Email      string     `json:"email"`
	Role       string     `json:"role"`
	Status     string     `json:"status"`
	InvitedBy  uuid.UUID  `json:"invited_by"`
	ExpiresAt  time.Time  `json:"expires_at"`
	AcceptedAt *time.Time `json:"accepted_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// CreatedInviteResponse is a new invite together with its token, which is shown only this once.
type CreatedInviteResponse struct {
	InviteResponse
	Token string `json:"token"`
}

// InviteLookupResponse is what the accept screen shows about an open invite.
type InviteLookupResponse struct {
	OrganizationDisplayName string    `json:"organization_display_name"`
	Email                   string    `json:"email"`
	Role                    string    `json:"role"`
	ExpiresAt               time.Time `json:"expires_at"`
}

// AcceptInviteResponse is the organization joined and the seat the caller now holds in it.
type AcceptInviteResponse struct {
	Organization OrganizationResponse `json:"organization"`
	Member       MemberResponse       `json:"member"`
}

// MyInviteResponse is an open invite as shown to the person it was sent to.
type MyInviteResponse struct {
	ID                      uuid.UUID `json:"id"`
	OrganizationDisplayName string    `json:"organization_display_name"`
	Role                    string    `json:"role"`
	ExpiresAt               time.Time `json:"expires_at"`
	CreatedAt               time.Time `json:"created_at"`
}

// SSOSetupResponse holds the values the customer's IT team enters in their own identity provider.
type SSOSetupResponse struct {
	ACSURL      string            `json:"acs_url"`
	AudienceURI string            `json:"audience_uri"`
	Attributes  map[string]string `json:"attributes"`
}

// SSOConnectionResponse is a stored single sign-on configuration; live says whether people can sign in through it, and setup is sent only by create, update and sync.
type SSOConnectionResponse struct {
	ID          uuid.UUID         `json:"id"`
	Protocol    string            `json:"protocol"`
	EntityID    string            `json:"entity_id"`
	SSOURL      string            `json:"sso_url"`
	Certificate string            `json:"certificate"`
	Domains     []string          `json:"domains"`
	Enforced    bool              `json:"enforced"`
	Live        bool              `json:"live"`
	Setup       *SSOSetupResponse `json:"setup,omitempty"`
	DisabledAt  *time.Time        `json:"disabled_at,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

// SSOCheck is one check of a single sign-on test: its name, whether it passed and what was found.
type SSOCheck struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// SSOTestResponse is the outcome of testing a single sign-on configuration; passed is true only when every check passed.
type SSOTestResponse struct {
	Passed    bool       `json:"passed"`
	CheckedAt time.Time  `json:"checked_at"`
	Checks    []SSOCheck `json:"checks"`
}

// LegalAcceptanceResponse is the record of one accepted version of a legal document.
type LegalAcceptanceResponse struct {
	ID         uuid.UUID `json:"id"`
	Document   string    `json:"document"`
	Version    string    `json:"version"`
	AcceptedBy uuid.UUID `json:"accepted_by"`
	AcceptedAt time.Time `json:"accepted_at"`
	IP         *string   `json:"ip,omitempty"`
}

// AuditEventResponse is one entry of an audit trail with its chain hashes in hex.
type AuditEventResponse struct {
	Seq          int64           `json:"seq"`
	OccurredAt   time.Time       `json:"occurred_at"`
	ActorType    string          `json:"actor_type"`
	ActorID      *string         `json:"actor_id,omitempty"`
	Action       string          `json:"action"`
	TargetType   *string         `json:"target_type,omitempty"`
	TargetID     *string         `json:"target_id,omitempty"`
	RequestID    *string         `json:"request_id,omitempty"`
	Reason       *string         `json:"reason,omitempty"`
	Before       json.RawMessage `json:"before,omitempty" swaggertype:"object"`
	After        json.RawMessage `json:"after,omitempty" swaggertype:"object"`
	IP           *string         `json:"ip,omitempty"`
	UserAgent    *string         `json:"user_agent,omitempty"`
	DeviceID     *string         `json:"device_id,omitempty"`
	DetailErased bool            `json:"detail_erased"`
	DetailDigest string          `json:"detail_digest"`
	PrevHash     string          `json:"prev_hash"`
	Hash         string          `json:"hash"`
}

// newOrganizationResponse shapes an organization and the caller's role in it for a reply.
func newOrganizationResponse(org model.Organization, role string) OrganizationResponse {
	return OrganizationResponse{
		ID:                    org.PublicID,
		Slug:                  org.Slug,
		LegalName:             org.LegalName,
		DisplayName:           org.DisplayName,
		CountryOfRegistration: org.CountryOfRegistration,
		Status:                org.Status,
		KYBStatus:             org.KYBStatus,
		Role:                  role,
		CreatedAt:             org.CreatedAt,
		UpdatedAt:             org.UpdatedAt,
	}
}

// newMembershipResponse shapes one of the caller's organizations for a reply.
func newMembershipResponse(m Membership) OrganizationResponse {
	return newOrganizationResponse(m.Organization, m.Seat.Role)
}

// newMemberResponse shapes a seat and its holder for a reply.
func newMemberResponse(m Member) MemberResponse {
	return MemberResponse{
		ID:           m.Seat.ID,
		UserID:       m.Seat.ConsoleUserID,
		Email:        m.User.Email,
		FullName:     m.User.FullName,
		Role:         m.Seat.Role,
		Status:       m.Seat.Status,
		TwoFactor:    m.TwoFactor,
		LastActiveAt: m.LastActiveAt,
		InvitedBy:    m.Seat.InvitedBy,
		RemovedAt:    m.Seat.RemovedAt,
		CreatedAt:    m.Seat.CreatedAt,
		UpdatedAt:    m.Seat.UpdatedAt,
	}
}

// newInviteResponse shapes an invite for a reply, leaving out its token fingerprint.
func newInviteResponse(invite model.OrgInvite) InviteResponse {
	return InviteResponse{
		ID:         invite.ID,
		Email:      invite.Email,
		Role:       invite.Role,
		Status:     inviteStatus(invite, time.Now()),
		InvitedBy:  invite.InvitedBy,
		ExpiresAt:  invite.ExpiresAt,
		AcceptedAt: invite.AcceptedAt,
		RevokedAt:  invite.RevokedAt,
		CreatedAt:  invite.CreatedAt,
	}
}

// inviteStatus names the state of an invite at the given time.
func inviteStatus(invite model.OrgInvite, now time.Time) string {
	switch {
	case invite.AcceptedAt != nil:
		return inviteStatusAccepted
	case invite.RevokedAt != nil:
		return inviteStatusRevoked
	case !invite.ExpiresAt.After(now):
		return inviteStatusExpired
	default:
		return inviteStatusPending
	}
}

// newSSOConnectionResponse shapes a single sign-on configuration for a reply.
func newSSOConnectionResponse(conn model.SSOConnection) SSOConnectionResponse {
	return SSOConnectionResponse{
		ID:          conn.ID,
		Protocol:    conn.Protocol,
		EntityID:    conn.EntityID,
		SSOURL:      conn.SSOURL,
		Certificate: conn.Certificate,
		Domains:     conn.Domains,
		Enforced:    conn.Enforced,
		Live:        isLive(conn),
		DisabledAt:  conn.DisabledAt,
		CreatedAt:   conn.CreatedAt,
		UpdatedAt:   conn.UpdatedAt,
	}
}

// newSavedSSOResponse shapes a single sign-on configuration and the IT team's values, when there are any, for a reply.
func newSavedSSOResponse(saved SavedSSO) SSOConnectionResponse {
	out := newSSOConnectionResponse(saved.Connection)
	if saved.Setup != nil {
		out.Setup = newSSOSetupResponse(*saved.Setup)
	}
	return out
}

// newSSOSetupResponse shapes the identity provider's answer into the values the IT team needs.
func newSSOSetupResponse(details idp.SSOConnectionDetails) *SSOSetupResponse {
	return &SSOSetupResponse{ACSURL: details.ACSURL, AudienceURI: details.AudienceURI, Attributes: details.Attributes}
}

// newMyInviteResponse shapes an open invite for the person it was sent to.
func newMyInviteResponse(found InviteLookup) MyInviteResponse {
	return MyInviteResponse{
		ID:                      found.Invite.ID,
		OrganizationDisplayName: found.OrganizationDisplayName,
		Role:                    found.Invite.Role,
		ExpiresAt:               found.Invite.ExpiresAt,
		CreatedAt:               found.Invite.CreatedAt,
	}
}

// newLegalAcceptanceResponse shapes a legal acceptance for a reply.
func newLegalAcceptanceResponse(row model.LegalAcceptance) LegalAcceptanceResponse {
	return LegalAcceptanceResponse{
		ID:         row.ID,
		Document:   row.Document,
		Version:    row.Version,
		AcceptedBy: row.AcceptedBy,
		AcceptedAt: row.AcceptedAt,
		IP:         row.IP,
	}
}

// newAuditEventResponse shapes an audit entry for a reply, hiding erased detail and where platform staff called from.
func newAuditEventResponse(entry AuditEntry) AuditEventResponse {
	e := entry.Event
	out := AuditEventResponse{
		Seq:          e.Seq,
		OccurredAt:   e.OccurredAt,
		ActorType:    e.ActorType,
		ActorID:      e.ActorID,
		Action:       e.Action,
		TargetType:   e.TargetType,
		TargetID:     e.TargetID,
		RequestID:    e.RequestID,
		Reason:       e.Reason,
		DetailErased: entry.Detail != nil && entry.Detail.ErasedAt != nil,
		DetailDigest: hex.EncodeToString(e.DetailDigest),
		PrevHash:     hex.EncodeToString(e.PrevHash),
		Hash:         hex.EncodeToString(e.Hash),
	}
	if entry.Detail == nil || out.DetailErased {
		return out
	}
	out.Before, out.After = entry.Detail.Before, entry.Detail.After
	if e.ActorType != audit.ActorPlatformUser {
		out.IP, out.UserAgent, out.DeviceID = entry.Detail.IP, entry.Detail.UserAgent, entry.Detail.DeviceID
	}
	return out
}

// SignInRulesRequest is the body for saving how the organization's members may sign in; every field is required.
type SignInRulesRequest struct {
	AllowEmailCode *bool `json:"allow_email_code" binding:"required"`
	AllowGoogle    *bool `json:"allow_google" binding:"required"`
	AllowPasskey   *bool `json:"allow_passkey" binding:"required"`
	RequireMFA     *bool `json:"require_mfa" binding:"required"`
}

// SignInRulesResponse is how the organization's members may sign in; saved is false while the defaults apply.
type SignInRulesResponse struct {
	AllowEmailCode bool       `json:"allow_email_code"`
	AllowGoogle    bool       `json:"allow_google"`
	AllowPasskey   bool       `json:"allow_passkey"`
	RequireMFA     bool       `json:"require_mfa"`
	Saved          bool       `json:"saved"`
	UpdatedAt      *time.Time `json:"updated_at"`
}

// signInRulesSnapshot is the part of the sign-in rules written to the audit trail.
type signInRulesSnapshot struct {
	AllowEmailCode bool `json:"allow_email_code"`
	AllowGoogle    bool `json:"allow_google"`
	AllowPasskey   bool `json:"allow_passkey"`
	RequireMFA     bool `json:"require_mfa"`
}

// newSignInRulesResponse shapes the sign-in rules for a reply.
func newSignInRulesResponse(rule model.OrgSignInRule) SignInRulesResponse {
	out := SignInRulesResponse{
		AllowEmailCode: rule.AllowEmailCode,
		AllowGoogle:    rule.AllowGoogle,
		AllowPasskey:   rule.AllowPasskey,
		RequireMFA:     rule.RequireMFA,
		Saved:          !rule.UpdatedAt.IsZero(),
	}
	if out.Saved {
		out.UpdatedAt = &rule.UpdatedAt
	}
	return out
}

// SessionLimitsRequest is the body for saving how long a session may use the organization; both fields are required.
type SessionLimitsRequest struct {
	IdleMinutes *int `json:"idle_minutes" binding:"required"`
	MaxHours    *int `json:"max_hours" binding:"required"`
}

// SessionLimitsResponse is how long a session may use the organization; saved is false while the defaults apply.
type SessionLimitsResponse struct {
	IdleMinutes int        `json:"idle_minutes"`
	MaxHours    int        `json:"max_hours"`
	Saved       bool       `json:"saved"`
	UpdatedAt   *time.Time `json:"updated_at"`
}

// sessionLimitsSnapshot is the part of the session limits written to the audit trail.
type sessionLimitsSnapshot struct {
	IdleMinutes int `json:"idle_minutes"`
	MaxHours    int `json:"max_hours"`
}

// newSessionLimitsResponse shapes the session limits for a reply.
func newSessionLimitsResponse(limit model.OrgSessionLimit) SessionLimitsResponse {
	out := SessionLimitsResponse{IdleMinutes: limit.IdleMinutes, MaxHours: limit.MaxHours, Saved: !limit.UpdatedAt.IsZero()}
	if out.Saved {
		out.UpdatedAt = &limit.UpdatedAt
	}
	return out
}
