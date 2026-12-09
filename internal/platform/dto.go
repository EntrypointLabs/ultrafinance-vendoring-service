// The fixed values the staff routes accept and write (statuses, audit target names, queue topics), the request
// and reply shapes of every staff route, and the functions that turn stored rows into replies. Replies name
// organizations and apps by their public ids and show audit hashes as hex text.

package platform

import (
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/shopspring/decimal"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/businesscheck"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the fixed values the staff routes accept and write.
const (
	statusActive    = "active"
	statusDisabled  = "disabled"
	statusPending   = "pending"
	statusSuspended = "suspended"
	statusClosed    = "closed"
	statusDraft     = "draft"
	statusLive      = "live"

	kybApproved = "approved"
	kybRejected = "rejected"

	capabilityRestricted = "restricted"

	productSpot = "spot"
)

// These are the kinds of thing an audit event written by this package can be about.
const (
	targetPlatformUser = "platform_user"
	targetOrganization = "organization"
	targetApp          = "app"
	targetCapability   = "app_capability"
	targetProduct      = "app_product"
	targetMarket       = "market"
	targetGrant        = "platform_access_grant"
	targetCheck        = "business_check"
	targetDocument     = "business_check_document"
)

// reasonCheckApproved is the reason written when an approved business check activates its organization.
const reasonCheckApproved = "business check approved"

// These are the messages queued for an app when staff change it.
const (
	topicStatusChanged     = credential.EventAppStatusChanged
	topicCapabilityDecided = "app.capability_decided"
)

// CreateStaffRequest is the body for adding a platform staff member; subject is their id at the staff sign-in provider and defaults to id.
type CreateStaffRequest struct {
	ID       uuid.UUID `json:"id" binding:"required"`
	Subject  string    `json:"subject" binding:"omitempty,max=256" example:"member-live-fde03dd1-fff7-4b3c-9b31-ead3fbc224de"`
	Email    string    `json:"email" binding:"required,email,max=254"`
	FullName string    `json:"full_name" binding:"required,max=200"`
	Role     string    `json:"role" binding:"required,oneof=support risk compliance engineer admin"`
}

// UpdateStaffRequest is the body for changing a staff member's name, role or status.
type UpdateStaffRequest struct {
	FullName *string `json:"full_name" binding:"omitempty,min=1,max=200"`
	Role     *string `json:"role" binding:"omitempty,oneof=support risk compliance engineer admin"`
	Status   *string `json:"status" binding:"omitempty,oneof=active disabled"`
}

// StaffView is a platform staff member as shown to staff.
type StaffView struct {
	ID          uuid.UUID  `json:"id"`
	Subject     string     `json:"subject"`
	Email       string     `json:"email"`
	FullName    string     `json:"full_name"`
	Role        string     `json:"role"`
	Status      string     `json:"status"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// OrgStatusRequest is the body for moving an organization to a new status.
type OrgStatusRequest struct {
	Status string `json:"status" binding:"required,oneof=active suspended closed"`
	Reason string `json:"reason" binding:"required,max=1000"`
}

// OrgKYBRequest is the body for recording the outcome of a business check; reason is required for a rejection and is emailed to the organization's owners.
type OrgKYBRequest struct {
	KYBStatus  string  `json:"kyb_status" binding:"required,oneof=not_started in_review approved rejected"`
	KYBCaseRef *string `json:"kyb_case_ref" binding:"omitempty,min=1,max=200"`
	Reason     string  `json:"reason" binding:"max=1000"`
}

// RequestDocumentsRequest is the body for asking a business for more documents: what is needed, in words the business reads, and optionally the day to upload by (YYYY-MM-DD).
type RequestDocumentsRequest struct {
	Needed   string `json:"needed" binding:"required,max=1000"`
	UploadBy string `json:"upload_by" binding:"omitempty,datetime=2006-01-02" example:"2026-12-31"`
}

// CheckView is an organization's business check as shown to staff, with the organization it belongs to.
type CheckView struct {
	Organization OrgView `json:"organization"`
	businesscheck.Response
}

// DocumentLinkView is a short-lived link that downloads one business check document without a staff token.
type DocumentLinkView struct {
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}

// OrgView is an organization as shown to staff.
type OrgView struct {
	ID                    uuid.UUID `json:"id"`
	Slug                  string    `json:"slug"`
	LegalName             string    `json:"legal_name"`
	DisplayName           string    `json:"display_name"`
	CountryOfRegistration string    `json:"country_of_registration"`
	Status                string    `json:"status"`
	KYBStatus             string    `json:"kyb_status"`
	KYBCaseRef            *string   `json:"kyb_case_ref,omitempty"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// OrgDetailView is an organization with its live member count and its apps.
type OrgDetailView struct {
	OrgView
	MemberCount int       `json:"member_count"`
	Apps        []AppView `json:"apps"`
}

// ReasonRequest is the body for an action that must say why it was taken.
type ReasonRequest struct {
	Reason string `json:"reason" binding:"required,max=1000"`
}

// AppView is an app as shown to staff; wallet_app_id is the app's number in the wallet service's staff routes.
type AppView struct {
	ID                     uuid.UUID  `json:"id"`
	WalletAppID            int        `json:"wallet_app_id"`
	OrganizationID         uuid.UUID  `json:"organization_id"`
	Name                   string     `json:"name"`
	Slug                   string     `json:"slug"`
	Status                 string     `json:"status"`
	SigningPausedAt        *time.Time `json:"signing_paused_at,omitempty"`
	SigningPausedActorType *string    `json:"signing_paused_actor_type,omitempty"`
	SigningPausedActorID   *uuid.UUID `json:"signing_paused_actor_id,omitempty"`
	SigningPausedReason    *string    `json:"signing_paused_reason,omitempty"`
	LiveAt                 *time.Time `json:"live_at,omitempty"`
	CreatedAt              time.Time  `json:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at"`
}

// DecisionRequest is the body for restricting one capability of an app or lifting the restriction, and for setting its limits.
type DecisionRequest struct {
	PlatformStatus     string           `json:"platform_status" binding:"required,oneof=active restricted"`
	MaxLeverageCeiling *decimal.Decimal `json:"max_leverage_ceiling"`
	Jurisdictions      []string         `json:"jurisdictions" binding:"max=300"`
	EvidenceRef        *string          `json:"evidence_ref" binding:"omitempty,min=1,max=500"`
	Reason             *string          `json:"reason" binding:"omitempty,min=1,max=1000"`
}

// CapabilityView is one capability of an app and the platform's decision on it.
type CapabilityView struct {
	AppID              uuid.UUID        `json:"app_id"`
	Capability         string           `json:"capability"`
	PlatformStatus     string           `json:"platform_status"`
	MaxLeverageCeiling *decimal.Decimal `json:"max_leverage_ceiling,omitempty"`
	Jurisdictions      []string         `json:"jurisdictions,omitempty"`
	EvidenceRef        *string          `json:"evidence_ref,omitempty"`
	RequestedBy        *uuid.UUID       `json:"requested_by,omitempty"`
	RequestedAt        time.Time        `json:"requested_at"`
	DecidedBy          *uuid.UUID       `json:"decided_by,omitempty"`
	DecidedAt          *time.Time       `json:"decided_at,omitempty"`
	Reason             *string          `json:"reason,omitempty"`
	CreatedAt          time.Time        `json:"created_at"`
	UpdatedAt          time.Time        `json:"updated_at"`
}

// CreateMarketRequest is the body for adding a market to the catalog.
type CreateMarketRequest struct {
	Venue            string           `json:"venue" binding:"required"`
	Product          string           `json:"product" binding:"required,oneof=perps spot predictions"`
	Symbol           string           `json:"symbol" binding:"required,max=64"`
	VenueMaxLeverage *decimal.Decimal `json:"venue_max_leverage"`
}

// UpdateMarketRequest changes a market's status, leverage or owner (staff by default, sync hands it back); product is only refused.
type UpdateMarketRequest struct {
	Status           *string          `json:"status" binding:"omitempty,oneof=listed reduce_only delisted"`
	VenueMaxLeverage *decimal.Decimal `json:"venue_max_leverage"`
	StatusSource     *string          `json:"status_source" binding:"omitempty,oneof=sync staff"`
	Product          *string          `json:"product" swaggerignore:"true"`
}

// MarketView is one market of the catalog.
type MarketView struct {
	ID               uuid.UUID        `json:"id"`
	Venue            string           `json:"venue"`
	Product          string           `json:"product"`
	Symbol           string           `json:"symbol"`
	VenueMaxLeverage *decimal.Decimal `json:"venue_max_leverage,omitempty"`
	Status           string           `json:"status"`
	StatusSource     string           `json:"status_source"`
	MissingCount     int              `json:"missing_count"`
	LastSeenAt       *time.Time       `json:"last_seen_at,omitempty"`
	FirstSeenAt      *time.Time       `json:"first_seen_at,omitempty"`
	Volume24hUSD     *decimal.Decimal `json:"volume_24h_usd,omitempty"`
	LiquidityUSD     *decimal.Decimal `json:"liquidity_usd,omitempty"`
	OpenInterestUSD  *decimal.Decimal `json:"open_interest_usd,omitempty"`
	ProviderListedAt *time.Time       `json:"provider_listed_at,omitempty"`
	MetricsUpdatedAt *time.Time       `json:"metrics_updated_at,omitempty"`
	MetricsEstimated bool             `json:"metrics_estimated"`
	CreatedAt        time.Time        `json:"created_at"`
	UpdatedAt        time.Time        `json:"updated_at"`
}

// CreateGrantRequest is the body for approving a colleague's break-glass access to one app, with the lifetime in seconds.
type CreateGrantRequest struct {
	PlatformUserID uuid.UUID `json:"platform_user_id" binding:"required"`
	AppID          uuid.UUID `json:"app_id" binding:"required"`
	Scope          string    `json:"scope" binding:"required,oneof=read write"`
	Reason         string    `json:"reason" binding:"required,max=1000"`
	TicketRef      string    `json:"ticket_ref" binding:"required,max=200"`
	ExpiresIn      int64     `json:"expires_in" binding:"required"`
}

// GrantView is one break-glass access grant.
type GrantView struct {
	ID             uuid.UUID  `json:"id"`
	PlatformUserID uuid.UUID  `json:"platform_user_id"`
	AppID          uuid.UUID  `json:"app_id"`
	Scope          string     `json:"scope"`
	Reason         string     `json:"reason"`
	TicketRef      string     `json:"ticket_ref"`
	ApprovedBy     uuid.UUID  `json:"approved_by"`
	ApprovedAt     time.Time  `json:"approved_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

// AuditDetailView is the erasable part of an audit event.
type AuditDetailView struct {
	Before    json.RawMessage `json:"before,omitempty" swaggertype:"object"`
	After     json.RawMessage `json:"after,omitempty" swaggertype:"object"`
	IP        *string         `json:"ip,omitempty"`
	UserAgent *string         `json:"user_agent,omitempty"`
	DeviceID  *string         `json:"device_id,omitempty"`
	ErasedAt  *time.Time      `json:"erased_at,omitempty"`
}

// AuditEventView is one audit event with its hashes in hex and, where allowed, its detail.
type AuditEventView struct {
	Seq          int64            `json:"seq"`
	OccurredAt   time.Time        `json:"occurred_at"`
	ActorType    string           `json:"actor_type"`
	ActorID      *string          `json:"actor_id,omitempty"`
	Action       string           `json:"action"`
	TargetType   *string          `json:"target_type,omitempty"`
	TargetID     *string          `json:"target_id,omitempty"`
	RequestID    *string          `json:"request_id,omitempty"`
	Reason       *string          `json:"reason,omitempty"`
	DetailDigest string           `json:"detail_digest"`
	PrevHash     string           `json:"prev_hash"`
	Hash         string           `json:"hash"`
	Detail       *AuditDetailView `json:"detail,omitempty"`
}

// VerifyView is the result of rechecking part of an audit chain.
type VerifyView struct {
	ScopeType      string `json:"scope_type"`
	FromSeq        int64  `json:"from_seq"`
	ToSeq          int64  `json:"to_seq"`
	Checked        int    `json:"checked"`
	HeadSeq        int64  `json:"head_seq"`
	HeadHash       string `json:"head_hash"`
	ReachedHead    bool   `json:"reached_head"`
	OK             bool   `json:"ok"`
	FirstBrokenSeq *int64 `json:"first_broken_seq,omitempty"`
	Problem        string `json:"problem,omitempty"`
}

// UsageView is one metered quantity of an app for one month.
type UsageView struct {
	Metric   string          `json:"metric"`
	Quantity decimal.Decimal `json:"quantity"`
	SealedAt *time.Time      `json:"sealed_at,omitempty"`
}

// UsageReport is everything metered for an app in one month.
type UsageReport struct {
	Period string      `json:"period"`
	Items  []UsageView `json:"items"`
}

// staffView turns a platform user row into its reply shape.
func staffView(u model.PlatformUser) StaffView {
	return StaffView{
		ID:          u.ID,
		Subject:     u.Subject,
		Email:       u.Email,
		FullName:    u.FullName,
		Role:        u.Role,
		Status:      u.Status,
		LastLoginAt: u.LastLoginAt,
		CreatedAt:   u.CreatedAt,
		UpdatedAt:   u.UpdatedAt,
	}
}

// orgView turns an organization row into its reply shape.
func orgView(o model.Organization) OrgView {
	return OrgView{
		ID:                    o.PublicID,
		Slug:                  o.Slug,
		LegalName:             o.LegalName,
		DisplayName:           o.DisplayName,
		CountryOfRegistration: o.CountryOfRegistration,
		Status:                o.Status,
		KYBStatus:             o.KYBStatus,
		KYBCaseRef:            o.KYBCaseRef,
		CreatedAt:             o.CreatedAt,
		UpdatedAt:             o.UpdatedAt,
	}
}

// appView turns an app row into its reply shape, naming its organization by public id.
func appView(a model.App, orgPublicID uuid.UUID) AppView {
	return AppView{
		ID:                     a.PublicID,
		WalletAppID:            a.AppID,
		OrganizationID:         orgPublicID,
		Name:                   a.Name,
		Slug:                   a.Slug,
		Status:                 a.Status,
		SigningPausedAt:        a.SigningPausedAt,
		SigningPausedActorType: a.SigningPausedActorType,
		SigningPausedActorID:   a.SigningPausedActorID,
		SigningPausedReason:    a.SigningPausedReason,
		LiveAt:                 a.LiveAt,
		CreatedAt:              a.CreatedAt,
		UpdatedAt:              a.UpdatedAt,
	}
}

// capabilityView turns a capability row into its reply shape, naming its app by public id.
func capabilityView(row model.AppCapability, appPublicID uuid.UUID) CapabilityView {
	return CapabilityView{
		AppID:              appPublicID,
		Capability:         row.Capability,
		PlatformStatus:     row.PlatformStatus,
		MaxLeverageCeiling: row.MaxLeverageCeiling,
		Jurisdictions:      row.Jurisdictions,
		EvidenceRef:        row.EvidenceRef,
		RequestedBy:        row.RequestedBy,
		RequestedAt:        row.RequestedAt,
		DecidedBy:          row.DecidedBy,
		DecidedAt:          row.DecidedAt,
		Reason:             row.Reason,
		CreatedAt:          row.CreatedAt,
		UpdatedAt:          row.UpdatedAt,
	}
}

// marketView turns a market row into its reply shape.
func marketView(m model.Market) MarketView {
	return MarketView{
		ID:               m.ID,
		Venue:            m.Venue,
		Product:          m.Product,
		Symbol:           m.Symbol,
		VenueMaxLeverage: m.VenueMaxLeverage,
		Status:           m.Status,
		StatusSource:     m.StatusSource,
		MissingCount:     m.MissingCount,
		LastSeenAt:       m.LastSeenAt,
		FirstSeenAt:      m.FirstSeenAt,
		Volume24hUSD:     m.Volume24hUSD,
		LiquidityUSD:     m.LiquidityUSD,
		OpenInterestUSD:  m.OpenInterestUSD,
		ProviderListedAt: m.ProviderListedAt,
		MetricsUpdatedAt: m.MetricsUpdatedAt,
		MetricsEstimated: m.MetricsEstimated,
		CreatedAt:        m.CreatedAt,
		UpdatedAt:        m.UpdatedAt,
	}
}

// grantView turns an access grant row into its reply shape, naming its app by public id.
func grantView(g model.PlatformAccessGrant, appPublicID uuid.UUID) GrantView {
	return GrantView{
		ID:             g.ID,
		PlatformUserID: g.PlatformUserID,
		AppID:          appPublicID,
		Scope:          g.Scope,
		Reason:         g.Reason,
		TicketRef:      g.TicketRef,
		ApprovedBy:     g.ApprovedBy,
		ApprovedAt:     g.ApprovedAt,
		ExpiresAt:      g.ExpiresAt,
		RevokedAt:      g.RevokedAt,
		CreatedAt:      g.CreatedAt,
	}
}

// auditEventView turns an audit event row into its reply shape with hex hashes and an optional detail.
func auditEventView(e model.AuditEvent, detail *model.AuditEventDetail) AuditEventView {
	view := AuditEventView{
		Seq:          e.Seq,
		OccurredAt:   e.OccurredAt,
		ActorType:    e.ActorType,
		ActorID:      e.ActorID,
		Action:       e.Action,
		TargetType:   e.TargetType,
		TargetID:     e.TargetID,
		RequestID:    e.RequestID,
		Reason:       e.Reason,
		DetailDigest: hex.EncodeToString(e.DetailDigest),
		PrevHash:     hex.EncodeToString(e.PrevHash),
		Hash:         hex.EncodeToString(e.Hash),
	}
	if detail != nil {
		view.Detail = &AuditDetailView{Before: detail.Before, After: detail.After, IP: detail.IP, UserAgent: detail.UserAgent, DeviceID: detail.DeviceID, ErasedAt: detail.ErasedAt}
	}
	return view
}

// usageView turns a usage meter row into its reply shape.
func usageView(m model.UsageMeter) UsageView {
	return UsageView{Metric: m.Metric, Quantity: m.Quantity, SealedAt: m.SealedAt}
}
