// Package model holds one Go struct per database table, tagged for bun with the table name, the columns and the keys.
// The file was generated once from the SQL schema by a script and is now kept by hand next to the migrations.
// Columns that may be null are pointers, columns with a database default are left out of inserts when zero,
// exact numbers are decimals and JSON columns are raw JSON. The structs hold data only and have no methods.
package model

import (
	"encoding/json"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/idempotency"
	"github.com/EntrypointLabs/ultrafinance-kit/outbox"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"
)

// Organization is one row of the organization table: the company that signed up.
type Organization struct {
	bun.BaseModel `bun:"table:organization,alias:organization"`

	ID                    int       `bun:"id,pk,autoincrement"`
	PublicID              uuid.UUID `bun:"public_id,nullzero,default:uuidv7()"`
	Slug                  string    `bun:"slug"`
	LegalName             string    `bun:"legal_name"`
	DisplayName           string    `bun:"display_name"`
	CountryOfRegistration string    `bun:"country_of_registration"`
	Status                string    `bun:"status,nullzero,default:'pending'"`
	KYBStatus             string    `bun:"kyb_status,nullzero,default:'not_started'"`
	KYBCaseRef            *string   `bun:"kyb_case_ref"`
	StytchOrganizationID  *string   `bun:"stytch_organization_id"`
	CreatedAt             time.Time `bun:"created_at,nullzero,default:now()"`
	UpdatedAt             time.Time `bun:"updated_at,nullzero,default:now()"`
}

// BusinessPerson is one owner or director a business names in its business check.
type BusinessPerson struct {
	FullName string `json:"full_name"`
	Role     string `json:"role"`
}

// BusinessCheck is one row of the business_check table: what an organization sent to be verified and where its review stands.
type BusinessCheck struct {
	bun.BaseModel `bun:"table:business_check,alias:business_check"`

	OrganizationID        int              `bun:"organization_id,pk"`
	Status                string           `bun:"status,nullzero,default:'in_progress'"`
	LegalName             string           `bun:"legal_name"`
	CountryOfRegistration string           `bun:"country_of_registration"`
	People                []BusinessPerson `bun:"people,type:jsonb"`
	DocumentsNeeded       *string          `bun:"documents_needed"`
	UploadBy              *time.Time       `bun:"upload_by,type:date"`
	RejectionReason       *string          `bun:"rejection_reason"`
	UpdatedBy             *uuid.UUID       `bun:"updated_by"`
	SubmittedAt           *time.Time       `bun:"submitted_at"`
	DecidedAt             *time.Time       `bun:"decided_at"`
	DecidedBy             *uuid.UUID       `bun:"decided_by"`
	CreatedAt             time.Time        `bun:"created_at,nullzero,default:now()"`
	UpdatedAt             time.Time        `bun:"updated_at,nullzero,default:now()"`
}

// BusinessCheckDocument is one row of the business_check_document table: one file uploaded for a business check.
type BusinessCheckDocument struct {
	bun.BaseModel `bun:"table:business_check_document,alias:business_check_document"`

	ID             uuid.UUID  `bun:"id,pk,nullzero,default:uuidv7()"`
	OrganizationID int        `bun:"organization_id"`
	Kind           string     `bun:"kind"`
	FileName       string     `bun:"file_name"`
	ContentType    string     `bun:"content_type"`
	SizeBytes      int        `bun:"size_bytes"`
	SHA256         string     `bun:"sha256"`
	ObjectKey      string     `bun:"object_key"`
	UploadedBy     uuid.UUID  `bun:"uploaded_by"`
	CreatedAt      time.Time  `bun:"created_at,nullzero,default:now()"`
	RemovedAt      *time.Time `bun:"removed_at"`
}

// ConsoleUser is one row of the console_user table.
type ConsoleUser struct {
	bun.BaseModel `bun:"table:console_user,alias:console_user"`

	ID              uuid.UUID  `bun:"id,pk,nullzero,default:uuidv7()"`
	Email           string     `bun:"email"`
	FullName        string     `bun:"full_name"`
	Status          string     `bun:"status,nullzero,default:'active'"`
	EmailVerifiedAt *time.Time `bun:"email_verified_at"`
	LastLoginAt     *time.Time `bun:"last_login_at"`
	CreatedAt       time.Time  `bun:"created_at,nullzero,default:now()"`
	UpdatedAt       time.Time  `bun:"updated_at,nullzero,default:now()"`
}

// ConsolePasskey is one row of the console_passkey table.
type ConsolePasskey struct {
	bun.BaseModel `bun:"table:console_passkey,alias:console_passkey"`

	ID            uuid.UUID  `bun:"id,pk,nullzero,default:uuidv7()"`
	ConsoleUserID uuid.UUID  `bun:"console_user_id"`
	CredentialID  []byte     `bun:"credential_id"`
	PublicKey     []byte     `bun:"public_key"`
	SignCount     int64      `bun:"sign_count"`
	Label         string     `bun:"label"`
	LastUsedAt    *time.Time `bun:"last_used_at"`
	RevokedAt     *time.Time `bun:"revoked_at"`
	CreatedAt     time.Time  `bun:"created_at,nullzero,default:now()"`
}

// ConsoleMFA is one row of the console_mfa table.
type ConsoleMFA struct {
	bun.BaseModel `bun:"table:console_mfa,alias:console_mfa"`

	ID            uuid.UUID  `bun:"id,pk,nullzero,default:uuidv7()"`
	ConsoleUserID uuid.UUID  `bun:"console_user_id"`
	Kind          string     `bun:"kind"`
	SecretEnc     []byte     `bun:"secret_enc"`
	KMSKeyRef     string     `bun:"kms_key_ref"`
	ConfirmedAt   *time.Time `bun:"confirmed_at"`
	RevokedAt     *time.Time `bun:"revoked_at"`
	CreatedAt     time.Time  `bun:"created_at,nullzero,default:now()"`
}

// ConsoleSession is one row of the console_session table.
type ConsoleSession struct {
	bun.BaseModel `bun:"table:console_session,alias:console_session"`

	ID              uuid.UUID  `bun:"id,pk,nullzero,default:uuidv7()"`
	ConsoleUserID   uuid.UUID  `bun:"console_user_id"`
	OrganizationID  *int       `bun:"organization_id"`
	TokenHash       []byte     `bun:"token_hash"`
	AuthMethod      string     `bun:"auth_method,nullzero,default:'passkey'"`
	SSOConnectionID *uuid.UUID `bun:"sso_connection_id"`
	IP              *string    `bun:"ip,type:inet"`
	UserAgent       *string    `bun:"user_agent"`
	DeviceID        *string    `bun:"device_id"`
	LastSeenAt      *time.Time `bun:"last_seen_at"`
	LastSeenIP      *string    `bun:"last_seen_ip,type:inet"`
	MFASatisfiedAt  *time.Time `bun:"mfa_satisfied_at"`
	ExpiresAt       time.Time  `bun:"expires_at"`
	RevokedAt       *time.Time `bun:"revoked_at"`
	RevokedReason   *string    `bun:"revoked_reason"`
	CreatedAt       time.Time  `bun:"created_at,nullzero,default:now()"`
}

// OrgMember is one row of the org_member table.
type OrgMember struct {
	bun.BaseModel `bun:"table:org_member,alias:org_member"`

	OrganizationID int        `bun:"organization_id,pk"`
	ID             uuid.UUID  `bun:"id,pk,nullzero,default:uuidv7()"`
	ConsoleUserID  uuid.UUID  `bun:"console_user_id"`
	Role           string     `bun:"role"`
	Status         string     `bun:"status,nullzero,default:'active'"`
	InvitedBy      *uuid.UUID `bun:"invited_by"`
	RemovedAt      *time.Time `bun:"removed_at"`
	CreatedAt      time.Time  `bun:"created_at,nullzero,default:now()"`
	UpdatedAt      time.Time  `bun:"updated_at,nullzero,default:now()"`
}

// OrgSignInRule is one row of the org_signin_rule table.
type OrgSignInRule struct {
	bun.BaseModel `bun:"table:org_signin_rule,alias:org_signin_rule"`

	OrganizationID int       `bun:"organization_id,pk"`
	AllowEmailCode bool      `bun:"allow_email_code"`
	AllowGoogle    bool      `bun:"allow_google"`
	AllowPasskey   bool      `bun:"allow_passkey"`
	RequireMFA     bool      `bun:"require_mfa"`
	UpdatedBy      uuid.UUID `bun:"updated_by"`
	CreatedAt      time.Time `bun:"created_at,nullzero,default:now()"`
	UpdatedAt      time.Time `bun:"updated_at,nullzero,default:now()"`
}

// OrgSessionLimit is one row of the org_session_limit table: how long a session may sit unused and how long it may live.
type OrgSessionLimit struct {
	bun.BaseModel `bun:"table:org_session_limit,alias:org_session_limit"`

	OrganizationID int       `bun:"organization_id,pk"`
	IdleMinutes    int       `bun:"idle_minutes"`
	MaxHours       int       `bun:"max_hours"`
	UpdatedBy      uuid.UUID `bun:"updated_by"`
	CreatedAt      time.Time `bun:"created_at,nullzero,default:now()"`
	UpdatedAt      time.Time `bun:"updated_at,nullzero,default:now()"`
}

// OrgInvite is one row of the org_invite table.
type OrgInvite struct {
	bun.BaseModel `bun:"table:org_invite,alias:org_invite"`

	OrganizationID int        `bun:"organization_id,pk"`
	ID             uuid.UUID  `bun:"id,pk,nullzero,default:uuidv7()"`
	Email          string     `bun:"email"`
	Role           string     `bun:"role"`
	TokenHash      []byte     `bun:"token_hash"`
	InvitedBy      uuid.UUID  `bun:"invited_by"`
	ExpiresAt      time.Time  `bun:"expires_at"`
	AcceptedAt     *time.Time `bun:"accepted_at"`
	RevokedAt      *time.Time `bun:"revoked_at"`
	CreatedAt      time.Time  `bun:"created_at,nullzero,default:now()"`
}

// OrgInviteEmail is one row of the org_invite_email table: one email an invite needs, on create or on a resend.
type OrgInviteEmail struct {
	bun.BaseModel `bun:"table:org_invite_email,alias:org_invite_email"`

	OrganizationID int        `bun:"organization_id,pk"`
	ID             uuid.UUID  `bun:"id,pk,nullzero,default:uuidv7()"`
	InviteID       uuid.UUID  `bun:"invite_id"`
	SendNo         int        `bun:"send_no"`
	SentBy         uuid.UUID  `bun:"sent_by"`
	TokenSealed    []byte     `bun:"token_sealed"`
	TokenKey       *string    `bun:"token_key"`
	AvailableAt    time.Time  `bun:"available_at,nullzero,default:now()"`
	Attempts       int        `bun:"attempts"`
	LeasedUntil    *time.Time `bun:"leased_until"`
	DoneAt         *time.Time `bun:"done_at"`
	FailedAt       *time.Time `bun:"failed_at"`
	LastError      *string    `bun:"last_error"`
	CreatedAt      time.Time  `bun:"created_at,nullzero,default:now()"`
}

// ConsoleEmail is one row of the console_email table: one email queued for a console user or for an organization's owners.
type ConsoleEmail struct {
	bun.BaseModel `bun:"table:console_email,alias:console_email"`

	ID             uuid.UUID       `bun:"id,pk,nullzero,default:uuidv7()"`
	ConsoleUserID  *uuid.UUID      `bun:"console_user_id"`
	OrganizationID *int            `bun:"organization_id"`
	Name           string          `bun:"name"`
	DedupeKey      string          `bun:"dedupe_key"`
	Data           json.RawMessage `bun:"data,type:jsonb"`
	AvailableAt    time.Time       `bun:"available_at,nullzero,default:now()"`
	Attempts       int             `bun:"attempts"`
	LeasedUntil    *time.Time      `bun:"leased_until"`
	DoneAt         *time.Time      `bun:"done_at"`
	FailedAt       *time.Time      `bun:"failed_at"`
	LastError      *string         `bun:"last_error"`
	CreatedAt      time.Time       `bun:"created_at,nullzero,default:now()"`
}

// SSOConnection is one row of the sso_connection table.
type SSOConnection struct {
	bun.BaseModel `bun:"table:sso_connection,alias:sso_connection"`

	OrganizationID     int        `bun:"organization_id,pk"`
	ID                 uuid.UUID  `bun:"id,pk,nullzero,default:uuidv7()"`
	Protocol           string     `bun:"protocol"`
	EntityID           string     `bun:"entity_id"`
	SSOURL             string     `bun:"sso_url"`
	Certificate        string     `bun:"certificate"`
	Domains            []string   `bun:"domains,array"`
	Enforced           bool       `bun:"enforced"`
	StytchConnectionID *string    `bun:"stytch_connection_id"`
	DisabledAt         *time.Time `bun:"disabled_at"`
	CreatedAt          time.Time  `bun:"created_at,nullzero,default:now()"`
	UpdatedAt          time.Time  `bun:"updated_at,nullzero,default:now()"`
}

// LegalAcceptance is one row of the legal_acceptance table: which terms and attestations the organization accepted, which version, and who clicked.
type LegalAcceptance struct {
	bun.BaseModel `bun:"table:legal_acceptance,alias:legal_acceptance"`

	OrganizationID int       `bun:"organization_id,pk"`
	ID             uuid.UUID `bun:"id,pk,nullzero,default:uuidv7()"`
	Document       string    `bun:"document"`
	Version        string    `bun:"version"`
	AcceptedBy     uuid.UUID `bun:"accepted_by"`
	AcceptedAt     time.Time `bun:"accepted_at,nullzero,default:now()"`
	IP             *string   `bun:"ip,type:inet"`
}

// PlatformUser is one row of the platform_user table.
type PlatformUser struct {
	bun.BaseModel `bun:"table:platform_user,alias:platform_user"`

	ID          uuid.UUID  `bun:"id,pk,nullzero,default:uuidv7()"`
	Subject     string     `bun:"subject"`
	Email       string     `bun:"email"`
	FullName    string     `bun:"full_name"`
	Role        string     `bun:"role"`
	Status      string     `bun:"status,nullzero,default:'active'"`
	LastLoginAt *time.Time `bun:"last_login_at"`
	CreatedAt   time.Time  `bun:"created_at,nullzero,default:now()"`
	UpdatedAt   time.Time  `bun:"updated_at,nullzero,default:now()"`
}

// App is one row of the app table: one trading product and the tenant boundary.
type App struct {
	bun.BaseModel `bun:"table:app,alias:app"`

	AppID                  int        `bun:"app_id,pk,autoincrement"`
	OrganizationID         int        `bun:"organization_id"`
	PublicID               uuid.UUID  `bun:"public_id,nullzero,default:uuidv7()"`
	Name                   string     `bun:"name"`
	Slug                   string     `bun:"slug"`
	Status                 string     `bun:"status,nullzero,default:'draft'"`
	PrivyOrganizationID    *string    `bun:"privy_organization_id"`
	SigningPausedAt        *time.Time `bun:"signing_paused_at"`
	SigningPausedActorType *string    `bun:"signing_paused_actor_type"`
	SigningPausedActorID   *uuid.UUID `bun:"signing_paused_actor_id"`
	SigningPausedReason    *string    `bun:"signing_paused_reason"`
	LiveAt                 *time.Time `bun:"live_at"`
	AllowedIPs             []string   `bun:"allowed_ips,array,type:cidr[]"`
	AllowedOrigins         []string   `bun:"allowed_origins,array"`
	CreatedAt              time.Time  `bun:"created_at,nullzero,default:now()"`
	UpdatedAt              time.Time  `bun:"updated_at,nullzero,default:now()"`
}

// AppStatus returns the app's status, so the kit's API key check can load an App.
func (a *App) AppStatus() string {
	return a.Status
}

// AppCapability is one row of the app_capability table: our limits on what this app offers, active unless staff restrict it.
type AppCapability struct {
	bun.BaseModel `bun:"table:app_capability,alias:app_capability"`

	AppID              int              `bun:"app_id,pk"`
	Capability         string           `bun:"capability,pk"`
	PlatformStatus     string           `bun:"platform_status,nullzero,default:'active'"`
	MaxLeverageCeiling *decimal.Decimal `bun:"max_leverage_ceiling"`
	Jurisdictions      []string         `bun:"jurisdictions,array"`
	EvidenceRef        *string          `bun:"evidence_ref"`
	RequestedBy        *uuid.UUID       `bun:"requested_by"`
	RequestedByActor   *string          `bun:"requested_by_actor"`
	RequestedAt        time.Time        `bun:"requested_at,nullzero,default:now()"`
	DecidedBy          *uuid.UUID       `bun:"decided_by"`
	DecidedAt          *time.Time       `bun:"decided_at"`
	Reason             *string          `bun:"reason"`
	CreatedAt          time.Time        `bun:"created_at,nullzero,default:now()"`
	UpdatedAt          time.Time        `bun:"updated_at,nullzero,default:now()"`
}

// AppProduct is one row of the app_product table: what the business has switched on, within what app_capability allows.
type AppProduct struct {
	bun.BaseModel `bun:"table:app_product,alias:app_product"`

	AppID          int        `bun:"app_id,pk"`
	Product        string     `bun:"product,pk"`
	Enabled        bool       `bun:"enabled"`
	EnabledAt      *time.Time `bun:"enabled_at"`
	EnabledBy      *uuid.UUID `bun:"enabled_by"`
	EnabledByActor *string    `bun:"enabled_by_actor"`
	CreatedAt      time.Time  `bun:"created_at,nullzero,default:now()"`
	UpdatedAt      time.Time  `bun:"updated_at,nullzero,default:now()"`
}

// AppPredictionVenue is one row of the app_prediction_venue table: whether the business has one prediction venue switched on for its app.
type AppPredictionVenue struct {
	bun.BaseModel `bun:"table:app_prediction_venue,alias:app_prediction_venue"`

	AppID          int        `bun:"app_id,pk"`
	Venue          string     `bun:"venue,pk"`
	Enabled        bool       `bun:"enabled"`
	UpdatedBy      *uuid.UUID `bun:"updated_by"`
	UpdatedByActor *string    `bun:"updated_by_actor"`
	CreatedAt      time.Time  `bun:"created_at,nullzero,default:now()"`
	UpdatedAt      time.Time  `bun:"updated_at,nullzero,default:now()"`
}

// AppMCPTool is one row of the app_mcp_tool table: whether the business switched one MCP tool on or off for its app.
type AppMCPTool struct {
	bun.BaseModel `bun:"table:app_mcp_tool,alias:app_mcp_tool"`

	AppID          int        `bun:"app_id,pk"`
	Tool           string     `bun:"tool,pk"`
	Enabled        bool       `bun:"enabled"`
	UpdatedBy      *uuid.UUID `bun:"updated_by"`
	UpdatedByActor string     `bun:"updated_by_actor"`
	CreatedAt      time.Time  `bun:"created_at,nullzero,default:now()"`
	UpdatedAt      time.Time  `bun:"updated_at,nullzero,default:now()"`
}

// MCPClient is one row of the mcp_client table: an MCP client that initialized with one of the app's keys.
type MCPClient struct {
	bun.BaseModel `bun:"table:mcp_client,alias:mcp_client"`

	AppID         int       `bun:"app_id,pk"`
	APIKeyID      uuid.UUID `bun:"api_key_id,pk"`
	ClientName    string    `bun:"client_name,pk"`
	ClientVersion string    `bun:"client_version"`
	FirstSeenAt   time.Time `bun:"first_seen_at,nullzero,default:now()"`
	LastSeenAt    time.Time `bun:"last_seen_at,nullzero,default:now()"`
}

// These say who owns a market's status and leverage: the catalog sync, or staff, whose writes the sync never changes.
const (
	MarketSourceSync  = "sync"
	MarketSourceStaff = "staff"
)

// These are the statuses a market of the catalog can have.
const (
	MarketListed     = "listed"
	MarketReduceOnly = "reduce_only"
	MarketDelisted   = "delisted"
)

// Market is one row of the market table: global catalog of markets per venue.
type Market struct {
	bun.BaseModel `bun:"table:market,alias:market"`

	ID               uuid.UUID        `bun:"id,pk,nullzero,default:uuidv7()"`
	Venue            string           `bun:"venue"`
	Product          string           `bun:"product"`
	Symbol           string           `bun:"symbol"`
	VenueMaxLeverage *decimal.Decimal `bun:"venue_max_leverage"`
	Status           string           `bun:"status,nullzero,default:'listed'"`
	StatusSource     string           `bun:"status_source,nullzero,default:'staff'"`
	MissingCount     int              `bun:"missing_count"`
	LastSeenAt       *time.Time       `bun:"last_seen_at"`
	FirstSeenAt      *time.Time       `bun:"first_seen_at"`
	Volume24hUSD     *decimal.Decimal `bun:"volume_24h_usd"`
	LiquidityUSD     *decimal.Decimal `bun:"liquidity_usd"`
	OpenInterestUSD  *decimal.Decimal `bun:"open_interest_usd"`
	ProviderListedAt *time.Time       `bun:"provider_listed_at"`
	MetricsUpdatedAt *time.Time       `bun:"metrics_updated_at"`
	MetricsEstimated bool             `bun:"metrics_estimated"`
	AssetClass       *string          `bun:"asset_class"`
	CreatedAt        time.Time        `bun:"created_at,nullzero,default:now()"`
	UpdatedAt        time.Time        `bun:"updated_at,nullzero,default:now()"`
}

// MarketSyncState is one row of the market_sync_state table: the latest catalog sync outcome for one venue.
type MarketSyncState struct {
	bun.BaseModel `bun:"table:market_sync_state,alias:market_sync_state"`

	Venue               string     `bun:"venue,pk"`
	LastAttemptAt       *time.Time `bun:"last_attempt_at"`
	LastSuccessAt       *time.Time `bun:"last_success_at"`
	LastErrorAt         *time.Time `bun:"last_error_at"`
	LastError           *string    `bun:"last_error"`
	ConsecutiveFailures int        `bun:"consecutive_failures"`
	FailingSince        *time.Time `bun:"failing_since"`
	NextAttemptAt       *time.Time `bun:"next_attempt_at"`
	Added               int        `bun:"added"`
	Updated             int        `bun:"updated"`
	Delisted            int        `bun:"delisted"`
	UpdatedAt           time.Time  `bun:"updated_at,nullzero,default:now()"`
}

// MarketListedEvent is one row of the market_listed_event table: written once, the first time the sync adds a market.
type MarketListedEvent struct {
	bun.BaseModel `bun:"table:market_listed_event,alias:market_listed_event"`

	ID               uuid.UUID        `bun:"id,pk,nullzero,default:uuidv7()"`
	MarketID         uuid.UUID        `bun:"market_id"`
	Venue            string           `bun:"venue"`
	Product          string           `bun:"product"`
	Symbol           string           `bun:"symbol"`
	Status           string           `bun:"status"`
	VenueMaxLeverage *decimal.Decimal `bun:"venue_max_leverage"`
	AvailableAt      time.Time        `bun:"available_at,nullzero,default:now()"`
	Attempts         int              `bun:"attempts"`
	LeasedUntil      *time.Time       `bun:"leased_until"`
	DoneAt           *time.Time       `bun:"done_at"`
	LastError        *string          `bun:"last_error"`
	Bulk             bool             `bun:"bulk"`
	FailedAt         *time.Time       `bun:"failed_at"`
	CreatedAt        time.Time        `bun:"created_at,nullzero,default:now()"`
}

// AppMarketPolicy is one row of the app_market_policy table: what an app wants done with new markets of one product.
type AppMarketPolicy struct {
	bun.BaseModel `bun:"table:app_market_policy,alias:app_market_policy"`

	AppID                    int              `bun:"app_id,pk"`
	Product                  string           `bun:"product,pk"`
	Mode                     string           `bun:"mode"`
	Venues                   []string         `bun:"venues,array"`
	MinVolume24hUSD          *decimal.Decimal `bun:"min_volume_24h_usd"`
	MinLiquidityUSD          *decimal.Decimal `bun:"min_liquidity_usd"`
	MinOpenInterestUSD       *decimal.Decimal `bun:"min_open_interest_usd"`
	NotifyMinVolume24hUSD    *decimal.Decimal `bun:"notify_min_volume_24h_usd"`
	NotifyMinLiquidityUSD    *decimal.Decimal `bun:"notify_min_liquidity_usd"`
	NotifyMinOpenInterestUSD *decimal.Decimal `bun:"notify_min_open_interest_usd"`
	UpdatedBy                *uuid.UUID       `bun:"updated_by"`
	UpdatedByActor           *string          `bun:"updated_by_actor"`
	CreatedAt                time.Time        `bun:"created_at,nullzero,default:now()"`
	UpdatedAt                time.Time        `bun:"updated_at,nullzero,default:now()"`
}

// AppMarketDecision is one row of the app_market_decision table: what the new market policy did for one app, market and reason.
type AppMarketDecision struct {
	bun.BaseModel `bun:"table:app_market_decision,alias:app_market_decision"`

	AppID      int        `bun:"app_id,pk"`
	MarketID   uuid.UUID  `bun:"market_id,pk"`
	Reason     string     `bun:"reason,pk"`
	Outcome    string     `bun:"outcome"`
	Detail     *string    `bun:"detail"`
	Notice     string     `bun:"notice"`
	CreatedAt  time.Time  `bun:"created_at,nullzero,default:now()"`
	DigestedAt *time.Time `bun:"digested_at"`
}

// AppMarket is one row of the app_market table: which markets this app lists and its own leverage cap per market.
type AppMarket struct {
	bun.BaseModel `bun:"table:app_market,alias:app_market"`

	AppID       int              `bun:"app_id,pk"`
	MarketID    uuid.UUID        `bun:"market_id,pk"`
	Product     string           `bun:"product"`
	Enabled     bool             `bun:"enabled"`
	MaxLeverage *decimal.Decimal `bun:"max_leverage"`
	CreatedAt   time.Time        `bun:"created_at,nullzero,default:now()"`
	UpdatedAt   time.Time        `bun:"updated_at,nullzero,default:now()"`
}

// TierLimit is one row of the tier_limit table: limits per KYC tier.
type TierLimit struct {
	bun.BaseModel `bun:"table:tier_limit,alias:tier_limit"`

	AppID                   int              `bun:"app_id,pk"`
	ID                      uuid.UUID        `bun:"id,pk,nullzero,default:uuidv7()"`
	Tier                    int16            `bun:"tier"`
	Version                 int              `bun:"version"`
	Name                    string           `bun:"name"`
	DepositLimitUSDDay      *decimal.Decimal `bun:"deposit_limit_usd_day"`
	WithdrawalLimitUSDDay   *decimal.Decimal `bun:"withdrawal_limit_usd_day"`
	MaxLeverage             *decimal.Decimal `bun:"max_leverage"`
	WithdrawalCooldownHours int              `bun:"withdrawal_cooldown_hours"`
	SpotEnabled             bool             `bun:"spot_enabled"`
	PerpsEnabled            bool             `bun:"perps_enabled"`
	EffectiveAt             time.Time        `bun:"effective_at,nullzero,default:now()"`
	ChangedBy               *uuid.UUID       `bun:"changed_by"`
	ChangedByActor          *string          `bun:"changed_by_actor"`
	CreatedAt               time.Time        `bun:"created_at,nullzero,default:now()"`
}

// Agent is one row of the agent table.
type Agent struct {
	bun.BaseModel `bun:"table:agent,alias:agent"`

	AppID            int              `bun:"app_id,pk"`
	ID               uuid.UUID        `bun:"id,pk,nullzero,default:uuidv7()"`
	Name             string           `bun:"name"`
	Purpose          *string          `bun:"purpose"`
	Status           string           `bun:"status,nullzero,default:'active'"`
	AllowedTools     []string         `bun:"allowed_tools,array,nullzero,default:'{}'"`
	SpendLimitUSDDay *decimal.Decimal `bun:"spend_limit_usd_day"`
	OrderLimitUSD    *decimal.Decimal `bun:"order_limit_usd"`
	MaxLeverage      *decimal.Decimal `bun:"max_leverage"`
	AllowedMarkets   []string         `bun:"allowed_markets,array"`
	Access           string           `bun:"access,nullzero,default:'both'"`
	ExpiresAt        *time.Time       `bun:"expires_at"`
	CreatedBy        uuid.UUID        `bun:"created_by"`
	PausedAt         *time.Time       `bun:"paused_at"`
	CreatedAt        time.Time        `bun:"created_at,nullzero,default:now()"`
	UpdatedAt        time.Time        `bun:"updated_at,nullzero,default:now()"`
}

// APIKey is one row of the api_key table, shared through the kit.
type APIKey = apikey.Row

// WebhookEndpoint is one row of the webhook_endpoint table: where we send events.
type WebhookEndpoint struct {
	bun.BaseModel `bun:"table:webhook_endpoint,alias:webhook_endpoint"`

	AppID               int        `bun:"app_id,pk"`
	ID                  uuid.UUID  `bun:"id,pk,nullzero,default:uuidv7()"`
	URL                 string     `bun:"url"`
	Events              []string   `bun:"events,array"`
	SecretEnc           []byte     `bun:"secret_enc"`
	SecretPrevEnc       []byte     `bun:"secret_prev_enc"`
	SecretPrevExpiresAt *time.Time `bun:"secret_prev_expires_at"`
	KMSKeyRef           string     `bun:"kms_key_ref"`
	Status              string     `bun:"status,nullzero,default:'active'"`
	FailureStreak       int        `bun:"failure_streak"`
	LastSuccessAt       *time.Time `bun:"last_success_at"`
	LastFailureAt       *time.Time `bun:"last_failure_at"`
	LastFailureCode     *string    `bun:"last_failure_code"`
	CreatedBy           uuid.UUID  `bun:"created_by"`
	DisabledAt          *time.Time `bun:"disabled_at"`
	CreatedAt           time.Time  `bun:"created_at,nullzero,default:now()"`
	UpdatedAt           time.Time  `bun:"updated_at,nullzero,default:now()"`
}

// Outbox is one row of the outbox table, shared through the kit.
type Outbox = outbox.Row

// WebhookDelivery is one row of the webhook_delivery table.
type WebhookDelivery struct {
	bun.BaseModel `bun:"table:webhook_delivery,alias:webhook_delivery"`

	AppID             int       `bun:"app_id,pk"`
	ID                uuid.UUID `bun:"id,pk,nullzero,default:uuidv7()"`
	WebhookEndpointID uuid.UUID `bun:"webhook_endpoint_id"`
	EventID           uuid.UUID `bun:"event_id"`
	EventType         string    `bun:"event_type"`
	Attempt           int       `bun:"attempt"`
	ResponseCode      *int      `bun:"response_code"`
	Error             *string   `bun:"error"`
	DurationMs        *int      `bun:"duration_ms"`
	CreatedAt         time.Time `bun:"created_at,nullzero,default:now()"`
}

// IdempotencyRecord is one row of the idempotency_record table, shared through the kit.
type IdempotencyRecord = idempotency.Row

// ProviderCall is one row of the provider_call table.
type ProviderCall struct {
	bun.BaseModel `bun:"table:provider_call,alias:provider_call"`

	AppID          int        `bun:"app_id,pk"`
	ID             uuid.UUID  `bun:"id,pk,nullzero,default:uuidv7()"`
	Provider       string     `bun:"provider"`
	Operation      string     `bun:"operation"`
	IdempotencyKey string     `bun:"idempotency_key"`
	RequestHash    []byte     `bun:"request_hash"`
	TargetType     *string    `bun:"target_type"`
	TargetID       *uuid.UUID `bun:"target_id"`
	Status         string     `bun:"status,nullzero,default:'pending'"`
	ProviderRef    *string    `bun:"provider_ref"`
	Attempts       int        `bun:"attempts"`
	LastError      *string    `bun:"last_error"`
	CreatedAt      time.Time  `bun:"created_at,nullzero,default:now()"`
	UpdatedAt      time.Time  `bun:"updated_at,nullzero,default:now()"`
}

// InboundEvent is one row of the inbound_event table: every webhook we receive, by the sender's own event id.
type InboundEvent struct {
	bun.BaseModel `bun:"table:inbound_event,alias:inbound_event"`

	Provider   string    `bun:"provider,pk"`
	EventID    string    `bun:"event_id,pk"`
	AppID      *int      `bun:"app_id"`
	ReceivedAt time.Time `bun:"received_at,nullzero,default:now()"`
}

// Customer is one row of the customer table.
type Customer struct {
	bun.BaseModel `bun:"table:customer,alias:customer"`

	AppID            int        `bun:"app_id,pk"`
	ID               uuid.UUID  `bun:"id,pk,nullzero,default:uuidv7()"`
	RefHMAC          []byte     `bun:"ref_hmac"`
	HMACKeyVersion   int16      `bun:"hmac_key_version"`
	ShreddedAt       *time.Time `bun:"shredded_at"`
	Status           string     `bun:"status,nullzero,default:'active'"`
	RiskState        string     `bun:"risk_state,nullzero,default:'clear'"`
	Tier             int16      `bun:"tier"`
	Country          *string    `bun:"country"`
	FirstSeenAt      time.Time  `bun:"first_seen_at,nullzero,default:now()"`
	FrozenAt         *time.Time `bun:"frozen_at"`
	FrozenReasonCode *string    `bun:"frozen_reason_code"`
	ClosedAt         *time.Time `bun:"closed_at"`
	CreatedAt        time.Time  `bun:"created_at,nullzero,default:now()"`
	UpdatedAt        time.Time  `bun:"updated_at,nullzero,default:now()"`
}

// CopySettings is one row of the copy_settings table: the business's copy trading rules.
type CopySettings struct {
	bun.BaseModel `bun:"table:copy_settings,alias:copy_settings"`

	AppID              int              `bun:"app_id,pk"`
	Version            int              `bun:"version,pk"`
	EffectiveAt        time.Time        `bun:"effective_at,nullzero,default:now()"`
	ChangedBy          *uuid.UUID       `bun:"changed_by"`
	ChangedByActor     *string          `bun:"changed_by_actor"`
	PerformanceFeePct  decimal.Decimal  `bun:"performance_fee_pct"`
	TraderSharePct     decimal.Decimal  `bun:"trader_share_pct"`
	SubscriptionUSD    decimal.Decimal  `bun:"subscription_usd"`
	ManagementFeePct   decimal.Decimal  `bun:"management_fee_pct"`
	Settlement         string           `bun:"settlement"`
	TradersSetFee      bool             `bun:"traders_set_fee"`
	TraderFeeMaxPct    *decimal.Decimal `bun:"trader_fee_max_pct"`
	MinTier            int16            `bun:"min_tier"`
	MinAccountAgeDays  int              `bun:"min_account_age_days"`
	MinEquityUSD       decimal.Decimal  `bun:"min_equity_usd"`
	MinVolume30dUSD    decimal.Decimal  `bun:"min_volume_30d_usd"`
	PauseDrawdownPct   *decimal.Decimal `bun:"pause_drawdown_pct"`
	Approval           string           `bun:"approval"`
	CopyPerps          bool             `bun:"copy_perps"`
	CopySpot           bool             `bun:"copy_spot"`
	CopyPredictions    bool             `bun:"copy_predictions"`
	ModeProportional   bool             `bun:"mode_proportional"`
	ModeRatio          bool             `bun:"mode_ratio"`
	ModeFixed          bool             `bun:"mode_fixed"`
	MinCopyUSD         decimal.Decimal  `bun:"min_copy_usd"`
	MaxAllocPct        *decimal.Decimal `bun:"max_alloc_pct"`
	MaxTraders         *int             `bun:"max_traders"`
	MaxLeverage        *decimal.Decimal `bun:"max_leverage"`
	MaxSlippageBps     *int             `bun:"max_slippage_bps"`
	StopLossPct        *decimal.Decimal `bun:"stop_loss_pct"`
	TraderCapacityUSD  *decimal.Decimal `bun:"trader_capacity_usd"`
	FailureHandling    *string          `bun:"failure_handling"`
	RetryWindowSeconds *int             `bun:"retry_window_seconds"`
	CreatedAt          time.Time        `bun:"created_at,nullzero,default:now()"`
}

// CopyTrader is one row of the copy_trader table.
type CopyTrader struct {
	bun.BaseModel `bun:"table:copy_trader,alias:copy_trader"`

	AppID             int              `bun:"app_id,pk"`
	ID                uuid.UUID        `bun:"id,pk,nullzero,default:uuidv7()"`
	CustomerID        uuid.UUID        `bun:"customer_id"`
	PublicName        *string          `bun:"public_name"`
	Status            string           `bun:"status,nullzero,default:'in_review'"`
	PerformanceFeePct *decimal.Decimal `bun:"performance_fee_pct"`
	ListedAt          *time.Time       `bun:"listed_at"`
	PausedAt          *time.Time       `bun:"paused_at"`
	PauseReasonCode   *string          `bun:"pause_reason_code"`
	EquityUSD         *decimal.Decimal `bun:"equity_usd"`
	RealizedPnlUSD    *decimal.Decimal `bun:"realized_pnl_usd"`
	PeakPnlUSD        *decimal.Decimal `bun:"peak_pnl_usd"`
	Return30dPct      *decimal.Decimal `bun:"return_30d_pct"`
	DrawdownPct       *decimal.Decimal `bun:"drawdown_pct"`
	Volume30dUSD      *decimal.Decimal `bun:"volume_30d_usd"`
	Products          []string         `bun:"products,array,nullzero,default:'{}'"`
	FeesEarnedUSD     decimal.Decimal  `bun:"fees_earned_usd"`
	StatsAt           *time.Time       `bun:"stats_at"`
	CreatedAt         time.Time        `bun:"created_at,nullzero,default:now()"`
	UpdatedAt         time.Time        `bun:"updated_at,nullzero,default:now()"`
}

// CopyFollow is one row of the copy_follow table.
type CopyFollow struct {
	bun.BaseModel `bun:"table:copy_follow,alias:copy_follow"`

	AppID                    int              `bun:"app_id,pk"`
	ID                       uuid.UUID        `bun:"id,pk,nullzero,default:uuidv7()"`
	CopierCustomerID         uuid.UUID        `bun:"copier_customer_id"`
	CopyTraderID             uuid.UUID        `bun:"copy_trader_id"`
	SettingsVersion          int              `bun:"settings_version"`
	Mode                     string           `bun:"mode"`
	AmountUSD                *decimal.Decimal `bun:"amount_usd"`
	Ratio                    *decimal.Decimal `bun:"ratio"`
	MaxLeverage              *decimal.Decimal `bun:"max_leverage"`
	MaxSlippageBps           *int             `bun:"max_slippage_bps"`
	StopLossPct              *decimal.Decimal `bun:"stop_loss_pct"`
	HighWaterMarkUSD         decimal.Decimal  `bun:"high_water_mark_usd"`
	TermsVersion             string           `bun:"terms_version"`
	RiskDisclosureAcceptedAt time.Time        `bun:"risk_disclosure_accepted_at"`
	Status                   string           `bun:"status,nullzero,default:'active'"`
	StartedAt                time.Time        `bun:"started_at,nullzero,default:now()"`
	StoppedAt                *time.Time       `bun:"stopped_at"`
	StopReasonCode           *string          `bun:"stop_reason_code"`
	CopiedFills              int              `bun:"copied_fills"`
	CopiedVolumeUSD          decimal.Decimal  `bun:"copied_volume_usd"`
	RealizedPnlUSD           decimal.Decimal  `bun:"realized_pnl_usd"`
	PeakPnlUSD               decimal.Decimal  `bun:"peak_pnl_usd"`
	DrawdownPct              decimal.Decimal  `bun:"drawdown_pct"`
	MaxDrawdownPct           decimal.Decimal  `bun:"max_drawdown_pct"`
	FeesAccruedUSD           decimal.Decimal  `bun:"fees_accrued_usd"`
	FeesSettledUSD           decimal.Decimal  `bun:"fees_settled_usd"`
	FeesChargedThrough       *time.Time       `bun:"fees_charged_through,type:date"`
	CreatedAt                time.Time        `bun:"created_at,nullzero,default:now()"`
	UpdatedAt                time.Time        `bun:"updated_at,nullzero,default:now()"`
}

// CopyEngineCursor is one row of the copy_engine_cursor table: where the engine has read an app's fills up to.
type CopyEngineCursor struct {
	bun.BaseModel `bun:"table:copy_engine_cursor,alias:copy_engine_cursor"`

	AppID      int        `bun:"app_id,pk"`
	AfterAt    time.Time  `bun:"after_at"`
	AfterRef   string     `bun:"after_ref"`
	LeaseOwner *uuid.UUID `bun:"lease_owner"`
	LeaseUntil *time.Time `bun:"lease_until"`
	UpdatedAt  time.Time  `bun:"updated_at,nullzero,default:now()"`
}

// CopyOrder is one row of the copy_order table: one leg of a leader fill copied for one follow.
type CopyOrder struct {
	bun.BaseModel `bun:"table:copy_order,alias:copy_order"`

	AppID          int              `bun:"app_id,pk"`
	ID             uuid.UUID        `bun:"id,pk,nullzero,default:uuidv7()"`
	FollowID       uuid.UUID        `bun:"follow_id"`
	LeaderFillRef  string           `bun:"leader_fill_ref"`
	Leg            int16            `bun:"leg"`
	Action         string           `bun:"action"`
	Venue          string           `bun:"venue"`
	Symbol         string           `bun:"symbol"`
	Side           string           `bun:"side"`
	Size           decimal.Decimal  `bun:"size"`
	LimitPrice     decimal.Decimal  `bun:"limit_price"`
	ReduceOnly     bool             `bun:"reduce_only"`
	Status         string           `bun:"status"`
	ReasonCode     *string          `bun:"reason_code"`
	Attempt        int              `bun:"attempt"`
	NextAttemptAt  time.Time        `bun:"next_attempt_at"`
	RetryUntil     time.Time        `bun:"retry_until"`
	VenueOrderID   *string          `bun:"venue_order_id"`
	FilledSize     decimal.Decimal  `bun:"filled_size"`
	FilledPrice    *decimal.Decimal `bun:"filled_price"`
	RealizedPnlUSD decimal.Decimal  `bun:"realized_pnl_usd"`
	FilledAt       *time.Time       `bun:"filled_at"`
	LeaderFilledAt time.Time        `bun:"leader_filled_at"`
	CreatedAt      time.Time        `bun:"created_at,nullzero,default:now()"`
	UpdatedAt      time.Time        `bun:"updated_at,nullzero,default:now()"`
}

// CopyPosition is one row of the copy_position table: a follow's open copied position in one market, positive when long.
type CopyPosition struct {
	bun.BaseModel `bun:"table:copy_position,alias:copy_position"`

	AppID      int             `bun:"app_id,pk"`
	FollowID   uuid.UUID       `bun:"follow_id,pk"`
	Venue      string          `bun:"venue,pk"`
	Symbol     string          `bun:"symbol,pk"`
	Size       decimal.Decimal `bun:"size"`
	EntryPrice decimal.Decimal `bun:"entry_price"`
	UpdatedAt  time.Time       `bun:"updated_at,nullzero,default:now()"`
}

// CopyFee is one row of the copy_fee table: one fee charged to a copier.
type CopyFee struct {
	bun.BaseModel `bun:"table:copy_fee,alias:copy_fee"`

	AppID         int             `bun:"app_id,pk"`
	ID            uuid.UUID       `bun:"id,pk,nullzero,default:uuidv7()"`
	FollowID      uuid.UUID       `bun:"follow_id"`
	Kind          string          `bun:"kind"`
	Period        string          `bun:"period"`
	AmountUSD     decimal.Decimal `bun:"amount_usd"`
	TraderUSD     decimal.Decimal `bun:"trader_usd"`
	Status        string          `bun:"status,nullzero,default:'accrued'"`
	SettleAfter   time.Time       `bun:"settle_after"`
	SettlementRef *string         `bun:"settlement_ref"`
	AccruedAt     *time.Time      `bun:"accrued_at"`
	SettledAt     *time.Time      `bun:"settled_at"`
	CreatedAt     time.Time       `bun:"created_at,nullzero,default:now()"`
}

// PlatformAccessGrant is one row of the platform_access_grant table: break glass.
type PlatformAccessGrant struct {
	bun.BaseModel `bun:"table:platform_access_grant,alias:platform_access_grant"`

	ID             uuid.UUID  `bun:"id,pk,nullzero,default:uuidv7()"`
	PlatformUserID uuid.UUID  `bun:"platform_user_id"`
	AppID          int        `bun:"app_id"`
	Scope          string     `bun:"scope"`
	Reason         string     `bun:"reason"`
	TicketRef      string     `bun:"ticket_ref"`
	ApprovedBy     uuid.UUID  `bun:"approved_by"`
	ApprovedAt     time.Time  `bun:"approved_at,nullzero,default:now()"`
	ExpiresAt      time.Time  `bun:"expires_at"`
	RevokedAt      *time.Time `bun:"revoked_at"`
	CreatedAt      time.Time  `bun:"created_at,nullzero,default:now()"`
}

// AuditChainHead is one row of the audit_chain_head table, shared with every service through the kit.
type AuditChainHead = audit.ChainHeadRow

// AuditEvent is one row of the audit_event table: append only, shared through the kit.
type AuditEvent = audit.EventRow

// AuditEventDetail is one row of the audit_event_detail table: the erasable part of an audit event.
type AuditEventDetail = audit.EventDetailRow

// UsageMeter is one row of the usage_meter table.
type UsageMeter struct {
	bun.BaseModel `bun:"table:usage_meter,alias:usage_meter"`

	AppID       int             `bun:"app_id,pk"`
	PeriodStart time.Time       `bun:"period_start,pk"`
	Metric      string          `bun:"metric,pk"`
	Quantity    decimal.Decimal `bun:"quantity"`
	SealedAt    *time.Time      `bun:"sealed_at"`
	CreatedAt   time.Time       `bun:"created_at,nullzero,default:now()"`
	UpdatedAt   time.Time       `bun:"updated_at,nullzero,default:now()"`
}

// AppTradingFee is one row of the app_trading_fee table: one saved version of the business's trading fee.
type AppTradingFee struct {
	bun.BaseModel `bun:"table:app_trading_fee,alias:app_trading_fee"`

	AppID           int        `bun:"app_id,pk"`
	Version         int        `bun:"version,pk"`
	EffectiveAt     time.Time  `bun:"effective_at,nullzero,default:now()"`
	ChangedBy       *uuid.UUID `bun:"changed_by"`
	ChangedByActor  *string    `bun:"changed_by_actor"`
	PerpFeeTenthBps int        `bun:"perp_fee_tenth_bps"`
	SpotFeeTenthBps int        `bun:"spot_fee_tenth_bps"`
	CreatedAt       time.Time  `bun:"created_at,nullzero,default:now()"`
}

// AppTradingPolicy is one row of the app_trading_policy table: one saved version of the business's trading policy.
type AppTradingPolicy struct {
	bun.BaseModel `bun:"table:app_trading_policy,alias:app_trading_policy"`

	AppID                  int              `bun:"app_id,pk"`
	Version                int              `bun:"version,pk"`
	MaxLeverage            *decimal.Decimal `bun:"max_leverage"`
	MaxLeverageCrypto      *decimal.Decimal `bun:"max_leverage_crypto"`
	MaxLeverageStocks      *decimal.Decimal `bun:"max_leverage_stocks"`
	MaxLeverageCommodities *decimal.Decimal `bun:"max_leverage_commodities"`
	MaxLeverageForex       *decimal.Decimal `bun:"max_leverage_forex"`
	BlockedCountries       []string         `bun:"blocked_countries,array,nullzero,default:'{}'"`
	BlockedPerpsCountries  []string         `bun:"blocked_perps_countries,array,nullzero,default:'{}'"`
	PinnedPerpsVenue       *string          `bun:"pinned_perps_venue"`
	PinnedSpotVenue        *string          `bun:"pinned_spot_venue"`
	ChangedBy              *uuid.UUID       `bun:"changed_by"`
	ChangedByActor         string           `bun:"changed_by_actor"`
	CreatedAt              time.Time        `bun:"created_at,nullzero,default:now()"`
}

// ReferralSettings is one row of the referral_settings table: one saved version of the business's referral rules.
type ReferralSettings struct {
	bun.BaseModel `bun:"table:referral_settings,alias:referral_settings"`

	AppID               int              `bun:"app_id,pk"`
	Version             int              `bun:"version,pk"`
	EffectiveAt         time.Time        `bun:"effective_at,nullzero,default:now()"`
	ChangedBy           *uuid.UUID       `bun:"changed_by"`
	ChangedByActor      *string          `bun:"changed_by_actor"`
	Enabled             bool             `bun:"enabled"`
	PayoutMode          string           `bun:"payout_mode"`
	HoldDays            int              `bun:"hold_days"`
	FeeSharePct         *decimal.Decimal `bun:"fee_share_pct"`
	FeeShareDays        *int             `bun:"fee_share_days"`
	RefereeDiscountPct  *decimal.Decimal `bun:"referee_discount_pct"`
	RefereeDiscountDays *int             `bun:"referee_discount_days"`
	SignupBonusUSD      *decimal.Decimal `bun:"signup_bonus_usd"`
	DepositBonusUSD     *decimal.Decimal `bun:"deposit_bonus_usd"`
	DepositBonusMinUSD  *decimal.Decimal `bun:"deposit_bonus_min_usd"`
	TradeBonusUSD       *decimal.Decimal `bun:"trade_bonus_usd"`
	BonusRecipient      string           `bun:"bonus_recipient"`
	ReferrerCapUSD      *decimal.Decimal `bun:"referrer_cap_usd"`
	AppMonthlyCapUSD    *decimal.Decimal `bun:"app_monthly_cap_usd"`
	CreatedAt           time.Time        `bun:"created_at,nullzero,default:now()"`
}

// ReferralCode is one row of the referral_code table: a code one customer shares to refer others.
type ReferralCode struct {
	bun.BaseModel `bun:"table:referral_code,alias:referral_code"`

	AppID              int              `bun:"app_id,pk"`
	ID                 uuid.UUID        `bun:"id,pk"`
	Code               string           `bun:"code"`
	CodeLower          string           `bun:"code_lower,scanonly"`
	CustomerID         uuid.UUID        `bun:"customer_id"`
	Kind               string           `bun:"kind"`
	Status             string           `bun:"status,nullzero,default:'active'"`
	FeeSharePct        *decimal.Decimal `bun:"fee_share_pct"`
	RefereeDiscountPct *decimal.Decimal `bun:"referee_discount_pct"`
	SignupBonusUSD     *decimal.Decimal `bun:"signup_bonus_usd"`
	DepositBonusUSD    *decimal.Decimal `bun:"deposit_bonus_usd"`
	TradeBonusUSD      *decimal.Decimal `bun:"trade_bonus_usd"`
	MaxUses            *int             `bun:"max_uses"`
	Uses               int              `bun:"uses"`
	CreatedAt          time.Time        `bun:"created_at,nullzero,default:now()"`
	DisabledAt         *time.Time       `bun:"disabled_at"`
}

// Referral is one row of the referral table: one customer referred by another.
type Referral struct {
	bun.BaseModel `bun:"table:referral,alias:referral"`

	AppID              int        `bun:"app_id,pk"`
	ID                 uuid.UUID  `bun:"id,pk"`
	ReferrerCustomerID uuid.UUID  `bun:"referrer_customer_id"`
	RefereeCustomerID  uuid.UUID  `bun:"referee_customer_id"`
	CodeID             uuid.UUID  `bun:"code_id"`
	SettingsVersion    int        `bun:"settings_version"`
	Status             string     `bun:"status,nullzero,default:'active'"`
	ReviewReason       *string    `bun:"review_reason"`
	SignupIPHash       []byte     `bun:"signup_ip_hash"`
	DeviceIDHash       []byte     `bun:"device_id_hash"`
	LinkedAt           time.Time  `bun:"linked_at,nullzero,default:now()"`
	VoidedAt           *time.Time `bun:"voided_at"`
	VoidReason         *string    `bun:"void_reason"`
}

// APIRequestLog is one row of the api_request_logs table: one request an API key sent to /v1.
type APIRequestLog struct {
	bun.BaseModel `bun:"table:api_request_logs,alias:api_request_logs"`

	AppID     int       `bun:"app_id,pk"`
	ID        uuid.UUID `bun:"id,pk"`
	RequestID string    `bun:"request_id"`
	APIKeyID  uuid.UUID `bun:"api_key_id"`
	KeyID     string    `bun:"key_id"`
	Method    string    `bun:"method"`
	Path      string    `bun:"path"`
	Route     string    `bun:"route"`
	Status    int       `bun:"status"`
	LatencyUS int64     `bun:"latency_us"`
	ClientIP  *string   `bun:"client_ip"`
	CreatedAt time.Time `bun:"created_at"`
}

// OAuthClient is one row of the oauth_client table: an MCP client that registered itself.
type OAuthClient struct {
	bun.BaseModel `bun:"table:oauth_client,alias:oauth_client"`

	ClientID     string    `bun:"client_id,pk"`
	ClientName   string    `bun:"client_name"`
	RedirectURIs []string  `bun:"redirect_uris,array"`
	CreatedAt    time.Time `bun:"created_at,nullzero,default:now()"`
}

// OAuthAuthorization is one row of the oauth_authorization table: a sign-in request from an MCP client and, once approved, the grant behind its tokens.
type OAuthAuthorization struct {
	bun.BaseModel `bun:"table:oauth_authorization,alias:oauth_authorization"`

	ID            uuid.UUID  `bun:"id,pk,nullzero,default:uuidv7()"`
	RequestHash   []byte     `bun:"request_hash"`
	ClientID      string     `bun:"client_id"`
	RedirectURI   string     `bun:"redirect_uri"`
	State         *string    `bun:"state"`
	CodeChallenge string     `bun:"code_challenge"`
	Scope         string     `bun:"scope"`
	Resource      string     `bun:"resource"`
	Status        string     `bun:"status,nullzero,default:'pending'"`
	ExpiresAt     time.Time  `bun:"expires_at"`
	DecidedBy     *uuid.UUID `bun:"decided_by"`
	DecidedAt     *time.Time `bun:"decided_at"`
	AppID         *int       `bun:"app_id"`
	APIKeyID      *uuid.UUID `bun:"api_key_id"`
	KeyTokenEnc   []byte     `bun:"key_token_enc"`
	KeyTokenRef   *string    `bun:"key_token_ref"`
	CodeHash      []byte     `bun:"code_hash"`
	CodeExpiresAt *time.Time `bun:"code_expires_at"`
	CodeUsedAt    *time.Time `bun:"code_used_at"`
	RevokedAt     *time.Time `bun:"revoked_at"`
	CreatedAt     time.Time  `bun:"created_at,nullzero,default:now()"`
}

// OAuthToken is one row of the oauth_token table: the hash of an access or refresh token given to an MCP client.
type OAuthToken struct {
	bun.BaseModel `bun:"table:oauth_token,alias:oauth_token"`

	TokenHash       []byte     `bun:"token_hash,pk"`
	AuthorizationID uuid.UUID  `bun:"authorization_id"`
	Kind            string     `bun:"kind"`
	ExpiresAt       time.Time  `bun:"expires_at"`
	UsedAt          *time.Time `bun:"used_at"`
	CreatedAt       time.Time  `bun:"created_at,nullzero,default:now()"`
}
