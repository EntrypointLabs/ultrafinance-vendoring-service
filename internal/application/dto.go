// Defines the fixed values the app tables accept, the audit action names, the JSON bodies and replies of
// this package and the queue message sent when signing is paused or resumed. The helper functions copy
// database rows into reply shapes; the same shapes are written to the audit trail as before and after.

package application

import (
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the fixed values the app tables accept.
const (
	capabilityPerps = "perps"

	statusActive = "active"

	marketDelisted = "delisted"
)

// These are the audit actions, audit target kinds and queue topics this package writes.
const (
	actionAppCreated           = "app.created"
	actionAppUpdated           = "app.updated"
	actionSigningPaused        = "app.signing_paused"
	actionSigningResumed       = "app.signing_resumed"
	actionProductEnabled       = "app.product_enabled"
	actionProductDisabled      = "app.product_disabled"
	actionMarketUpdated        = "app.market_updated"
	actionTierLimitSaved       = "app.tier_limit_saved"
	actionAccessChanged        = "app.access_changed"
	actionTradingFeeSaved      = "app.trading_fee_saved"
	actionTradingPolicyUpdated = "trading_policy.updated"

	targetApp           = "app"
	targetCapability    = "app_capability"
	targetProduct       = "app_product"
	targetMarket        = "app_market"
	targetTierLimit     = "tier_limit"
	targetTradingFee    = "app_trading_fee"
	targetTradingPolicy = "app_trading_policy"
)

// caller is whoever makes a change, as the audit trail and the rows record them; userID is nil for an API key.
type caller struct {
	actor  audit.Actor
	userID *uuid.UUID
}

// actorText is the caller as the rows' actor columns store it.
func (c caller) actorText() *string {
	return authn.ActorText(c.actor)
}

// createAppRequest is the body for creating an app.
type createAppRequest struct {
	Name string `json:"name" binding:"required,max=100"`
	Slug string `json:"slug" binding:"required,max=40"`
}

// updateAppRequest is the body for changing an app's name.
type updateAppRequest struct {
	Name string `json:"name" binding:"required,max=100"`
}

// pauseRequest is the body for pausing an app's signing.
type pauseRequest struct {
	Reason string `json:"reason" binding:"required,max=500"`
}

// closeRequest is the body for deleting an app: its name, typed again to confirm, and an optional reason.
type closeRequest struct {
	Confirm string `json:"confirm" binding:"required,max=100"`
	Reason  string `json:"reason" binding:"max=500"`
}

// productRequest is the body for switching a product on or off.
type productRequest struct {
	Enabled *bool `json:"enabled" binding:"required"`
}

// marketRequest is the body for listing a market in an app, with the app's own leverage cap: left out keeps the cap, null removes it.
type marketRequest struct {
	Enabled     *bool                             `json:"enabled" binding:"required"`
	MaxLeverage httpapi.Nullable[decimal.Decimal] `json:"max_leverage" swaggertype:"string" extensions:"x-nullable"`
}

// tierLimitRequest is the body for saving a new version of one tier's limits; absent limits mean no limit and an absent product switch means on.
type tierLimitRequest struct {
	Name                    string           `json:"name" binding:"required,max=100"`
	DepositLimitUSDDay      *decimal.Decimal `json:"deposit_limit_usd_day" swaggertype:"string"`
	WithdrawalLimitUSDDay   *decimal.Decimal `json:"withdrawal_limit_usd_day" swaggertype:"string"`
	MaxLeverage             *decimal.Decimal `json:"max_leverage" swaggertype:"string"`
	WithdrawalCooldownHours int              `json:"withdrawal_cooldown_hours" binding:"min=0,max=8760"`
	SpotEnabled             *bool            `json:"spot_enabled"`
	PerpsEnabled            *bool            `json:"perps_enabled"`
	EffectiveAt             *time.Time       `json:"effective_at"`
}

// tradingFeeRequest is the body for saving a new version of the app's trading fee, in tenths of a basis point.
type tradingFeeRequest struct {
	PerpFeeTenthBps *int       `json:"perp_fee_tenth_bps" binding:"required,min=0,max=100"`
	SpotFeeTenthBps *int       `json:"spot_fee_tenth_bps" binding:"required,min=0,max=1000"`
	EffectiveAt     *time.Time `json:"effective_at"`
}

// leverageCaps are the highest leverage per asset class; a class left out or null has no cap of its own.
type leverageCaps struct {
	Crypto      *decimal.Decimal `json:"crypto" swaggertype:"string" example:"50"`
	Stocks      *decimal.Decimal `json:"stocks" swaggertype:"string" example:"10"`
	Commodities *decimal.Decimal `json:"commodities" swaggertype:"string" example:"20"`
	Forex       *decimal.Decimal `json:"forex" swaggertype:"string" example:"25"`
}

// blockedRegion is one country whose customers may not trade at all (scope all) or may not open perps orders (scope perps).
type blockedRegion struct {
	Country string `json:"country" example:"US"`
	Scope   string `json:"scope" enums:"all,perps" example:"perps"`
}

// venuePins name the one venue each product's orders must go to; null means any venue.
type venuePins struct {
	Perps *string `json:"perps" example:"phoenix"`
	Spot  *string `json:"spot" example:"jupiter"`
}

// tradingPolicyRequest is the body for saving the app's whole trading policy; anything left out or null is not limited.
type tradingPolicyRequest struct {
	MaxLeverage    *decimal.Decimal `json:"max_leverage" swaggertype:"string" example:"50"`
	LeverageCaps   leverageCaps     `json:"leverage_caps"`
	BlockedRegions []blockedRegion  `json:"blocked_regions" binding:"max=500"`
	VenuePins      venuePins        `json:"venue_pins"`
}

// tradingPolicyResponse is the app's trading policy in force; version 0 with nothing set means none was ever saved.
type tradingPolicyResponse struct {
	Version        int              `json:"version"`
	MaxLeverage    *decimal.Decimal `json:"max_leverage" swaggertype:"string" example:"50"`
	LeverageCaps   leverageCaps     `json:"leverage_caps"`
	BlockedRegions []blockedRegion  `json:"blocked_regions"`
	VenuePins      venuePins        `json:"venue_pins"`
	ChangedBy      *uuid.UUID       `json:"changed_by"`
	ChangedByActor *string          `json:"changed_by_actor" example:"console_user:0198c1de-0000-7000-8000-000000000001"`
	CreatedAt      *time.Time       `json:"created_at"`
}

// newTradingPolicyResponse turns a trading policy row into its reply shape: countries blocked from everything first, then those blocked from perps.
func newTradingPolicyResponse(p model.AppTradingPolicy) tradingPolicyResponse {
	regions := make([]blockedRegion, 0, len(p.BlockedCountries)+len(p.BlockedPerpsCountries))
	for _, country := range p.BlockedCountries {
		regions = append(regions, blockedRegion{Country: country, Scope: scopeAll})
	}
	for _, country := range p.BlockedPerpsCountries {
		regions = append(regions, blockedRegion{Country: country, Scope: scopePerps})
	}
	out := tradingPolicyResponse{
		Version:     p.Version,
		MaxLeverage: p.MaxLeverage,
		LeverageCaps: leverageCaps{
			Crypto:      p.MaxLeverageCrypto,
			Stocks:      p.MaxLeverageStocks,
			Commodities: p.MaxLeverageCommodities,
			Forex:       p.MaxLeverageForex,
		},
		BlockedRegions: regions,
		VenuePins:      venuePins{Perps: p.PinnedPerpsVenue, Spot: p.PinnedSpotVenue},
		ChangedBy:      p.ChangedBy,
	}
	if p.Version > 0 {
		out.ChangedByActor, out.CreatedAt = &p.ChangedByActor, &p.CreatedAt
	}
	return out
}

// marketFilter holds the optional filters for the market catalog.
type marketFilter struct {
	Venue   string
	Product string
	Status  string
}

// appResponse is an app as the console sees it.
type appResponse struct {
	ID                     uuid.UUID  `json:"id"`
	Name                   string     `json:"name"`
	Slug                   string     `json:"slug"`
	Status                 string     `json:"status"`
	SigningPaused          bool       `json:"signing_paused"`
	SigningPausedAt        *time.Time `json:"signing_paused_at"`
	SigningPausedActorType *string    `json:"signing_paused_actor_type"`
	SigningPausedActorID   *uuid.UUID `json:"signing_paused_actor_id"`
	SigningPausedReason    *string    `json:"signing_paused_reason"`
	LiveAt                 *time.Time `json:"live_at"`
	CreatedAt              time.Time  `json:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at"`
}

// capabilityResponse is one capability of an app: whether platform staff restricted it, and the limits they set.
type capabilityResponse struct {
	Capability         string           `json:"capability"`
	PlatformStatus     string           `json:"platform_status"`
	MaxLeverageCeiling *decimal.Decimal `json:"max_leverage_ceiling" swaggertype:"string"`
	Jurisdictions      []string         `json:"jurisdictions"`
	EvidenceRef        *string          `json:"evidence_ref"`
	RequestedBy        *uuid.UUID       `json:"requested_by"`
	RequestedByActor   *string          `json:"requested_by_actor"`
	RequestedAt        time.Time        `json:"requested_at"`
	DecidedAt          *time.Time       `json:"decided_at"`
	Reason             *string          `json:"reason"`
	CreatedAt          time.Time        `json:"created_at"`
	UpdatedAt          time.Time        `json:"updated_at"`
}

// productResponse is one product of an app and whether it is switched on.
type productResponse struct {
	Product        string     `json:"product"`
	Enabled        bool       `json:"enabled"`
	EnabledAt      *time.Time `json:"enabled_at"`
	EnabledBy      *uuid.UUID `json:"enabled_by"`
	EnabledByActor *string    `json:"enabled_by_actor"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// marketResponse is one market from the global catalog.
type marketResponse struct {
	ID               uuid.UUID        `json:"id"`
	Venue            string           `json:"venue"`
	Product          string           `json:"product"`
	Symbol           string           `json:"symbol"`
	VenueMaxLeverage *decimal.Decimal `json:"venue_max_leverage" swaggertype:"string"`
	Volume24hUSD     *decimal.Decimal `json:"volume_24h_usd" swaggertype:"string"`
	AssetClass       *string          `json:"asset_class"`
	Status           string           `json:"status"`
	CreatedAt        time.Time        `json:"created_at"`
	UpdatedAt        time.Time        `json:"updated_at"`
}

// appMarketResponse is one market an app lists, with the catalog details and the app's own leverage cap.
type appMarketResponse struct {
	MarketID         uuid.UUID        `json:"market_id"`
	Venue            string           `json:"venue"`
	Product          string           `json:"product"`
	Symbol           string           `json:"symbol"`
	VenueMaxLeverage *decimal.Decimal `json:"venue_max_leverage" swaggertype:"string"`
	MarketStatus     string           `json:"market_status"`
	Enabled          bool             `json:"enabled"`
	MaxLeverage      *decimal.Decimal `json:"max_leverage" swaggertype:"string"`
	CreatedAt        time.Time        `json:"created_at"`
	UpdatedAt        time.Time        `json:"updated_at"`
}

// tierLimitResponse is one saved version of the limits for one tier.
type tierLimitResponse struct {
	ID                      uuid.UUID        `json:"id"`
	Tier                    int16            `json:"tier"`
	Version                 int              `json:"version"`
	Name                    string           `json:"name"`
	DepositLimitUSDDay      *decimal.Decimal `json:"deposit_limit_usd_day" swaggertype:"string"`
	WithdrawalLimitUSDDay   *decimal.Decimal `json:"withdrawal_limit_usd_day" swaggertype:"string"`
	MaxLeverage             *decimal.Decimal `json:"max_leverage" swaggertype:"string"`
	WithdrawalCooldownHours int              `json:"withdrawal_cooldown_hours"`
	SpotEnabled             bool             `json:"spot_enabled"`
	PerpsEnabled            bool             `json:"perps_enabled"`
	EffectiveAt             time.Time        `json:"effective_at"`
	ChangedBy               *uuid.UUID       `json:"changed_by"`
	ChangedByActor          *string          `json:"changed_by_actor"`
	CreatedAt               time.Time        `json:"created_at"`
}

// tradingFeeResponse is one saved version of the app's trading fee.
type tradingFeeResponse struct {
	Version         int        `json:"version"`
	PerpFeeTenthBps int        `json:"perp_fee_tenth_bps"`
	SpotFeeTenthBps int        `json:"spot_fee_tenth_bps"`
	EffectiveAt     time.Time  `json:"effective_at"`
	ChangedBy       *uuid.UUID `json:"changed_by"`
	ChangedByActor  *string    `json:"changed_by_actor"`
	CreatedAt       time.Time  `json:"created_at"`
}

// usageResponse is one metered quantity for one month.
type usageResponse struct {
	Period    string          `json:"period"`
	Metric    string          `json:"metric"`
	Quantity  decimal.Decimal `json:"quantity" swaggertype:"string"`
	SealedAt  *time.Time      `json:"sealed_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// staffResponse names one platform staff member.
type staffResponse struct {
	ID       uuid.UUID `json:"id"`
	FullName string    `json:"full_name"`
	Email    string    `json:"email"`
}

// accessGrantResponse is one break-glass grant platform staff held or hold on an app.
type accessGrantResponse struct {
	ID         uuid.UUID     `json:"id"`
	Staff      staffResponse `json:"staff"`
	Scope      string        `json:"scope"`
	Reason     string        `json:"reason"`
	TicketRef  string        `json:"ticket_ref"`
	ApprovedBy staffResponse `json:"approved_by"`
	ApprovedAt time.Time     `json:"approved_at"`
	ExpiresAt  time.Time     `json:"expires_at"`
	RevokedAt  *time.Time    `json:"revoked_at"`
	CreatedAt  time.Time     `json:"created_at"`
}

// newAppResponse turns an app row into its console shape.
func newAppResponse(a model.App) appResponse {
	return appResponse{
		ID:                     a.PublicID,
		Name:                   a.Name,
		Slug:                   a.Slug,
		Status:                 a.Status,
		SigningPaused:          a.SigningPausedAt != nil,
		SigningPausedAt:        a.SigningPausedAt,
		SigningPausedActorType: a.SigningPausedActorType,
		SigningPausedActorID:   a.SigningPausedActorID,
		SigningPausedReason:    a.SigningPausedReason,
		LiveAt:                 a.LiveAt,
		CreatedAt:              a.CreatedAt,
		UpdatedAt:              a.UpdatedAt,
	}
}

// newCapabilityResponse turns a capability row into its console shape.
func newCapabilityResponse(c model.AppCapability) capabilityResponse {
	return capabilityResponse{
		Capability:         c.Capability,
		PlatformStatus:     c.PlatformStatus,
		MaxLeverageCeiling: c.MaxLeverageCeiling,
		Jurisdictions:      c.Jurisdictions,
		EvidenceRef:        c.EvidenceRef,
		RequestedBy:        c.RequestedBy,
		RequestedByActor:   c.RequestedByActor,
		RequestedAt:        c.RequestedAt,
		DecidedAt:          c.DecidedAt,
		Reason:             c.Reason,
		CreatedAt:          c.CreatedAt,
		UpdatedAt:          c.UpdatedAt,
	}
}

// newProductResponse turns a product row into its console shape.
func newProductResponse(p model.AppProduct) productResponse {
	return productResponse{
		Product:        p.Product,
		Enabled:        p.Enabled,
		EnabledAt:      p.EnabledAt,
		EnabledBy:      p.EnabledBy,
		EnabledByActor: p.EnabledByActor,
		CreatedAt:      p.CreatedAt,
		UpdatedAt:      p.UpdatedAt,
	}
}

// newMarketResponse turns a catalog row into its console shape.
func newMarketResponse(m model.Market) marketResponse {
	return marketResponse{
		ID:               m.ID,
		Venue:            m.Venue,
		Product:          m.Product,
		Symbol:           m.Symbol,
		VenueMaxLeverage: m.VenueMaxLeverage,
		Volume24hUSD:     m.Volume24hUSD,
		AssetClass:       m.AssetClass,
		Status:           m.Status,
		CreatedAt:        m.CreatedAt,
		UpdatedAt:        m.UpdatedAt,
	}
}

// newAppMarketResponse joins an app's market row with its catalog row.
func newAppMarketResponse(am model.AppMarket, m model.Market) appMarketResponse {
	return appMarketResponse{
		MarketID:         am.MarketID,
		Venue:            m.Venue,
		Product:          am.Product,
		Symbol:           m.Symbol,
		VenueMaxLeverage: m.VenueMaxLeverage,
		MarketStatus:     m.Status,
		Enabled:          am.Enabled,
		MaxLeverage:      am.MaxLeverage,
		CreatedAt:        am.CreatedAt,
		UpdatedAt:        am.UpdatedAt,
	}
}

// newTierLimitResponse turns a tier limit row into its console shape.
func newTierLimitResponse(l model.TierLimit) tierLimitResponse {
	return tierLimitResponse{
		ID:                      l.ID,
		Tier:                    l.Tier,
		Version:                 l.Version,
		Name:                    l.Name,
		DepositLimitUSDDay:      l.DepositLimitUSDDay,
		WithdrawalLimitUSDDay:   l.WithdrawalLimitUSDDay,
		MaxLeverage:             l.MaxLeverage,
		WithdrawalCooldownHours: l.WithdrawalCooldownHours,
		SpotEnabled:             l.SpotEnabled,
		PerpsEnabled:            l.PerpsEnabled,
		EffectiveAt:             l.EffectiveAt,
		ChangedBy:               l.ChangedBy,
		ChangedByActor:          l.ChangedByActor,
		CreatedAt:               l.CreatedAt,
	}
}

// newUsageResponse turns a usage row into its console shape.
func newUsageResponse(u model.UsageMeter) usageResponse {
	return usageResponse{
		Period:    u.PeriodStart.Format(periodLayout),
		Metric:    u.Metric,
		Quantity:  u.Quantity,
		SealedAt:  u.SealedAt,
		UpdatedAt: u.UpdatedAt,
	}
}

// newStaffResponse names a staff member, keeping only the id when the person could not be found.
func newStaffResponse(id uuid.UUID, staff map[uuid.UUID]model.PlatformUser) staffResponse {
	u := staff[id]
	return staffResponse{ID: id, FullName: u.FullName, Email: u.Email}
}

// newAccessGrantResponse turns an access grant row into its console shape with the staff names filled in.
func newAccessGrantResponse(g model.PlatformAccessGrant, staff map[uuid.UUID]model.PlatformUser) accessGrantResponse {
	return accessGrantResponse{
		ID:         g.ID,
		Staff:      newStaffResponse(g.PlatformUserID, staff),
		Scope:      g.Scope,
		Reason:     g.Reason,
		TicketRef:  g.TicketRef,
		ApprovedBy: newStaffResponse(g.ApprovedBy, staff),
		ApprovedAt: g.ApprovedAt,
		ExpiresAt:  g.ExpiresAt,
		RevokedAt:  g.RevokedAt,
		CreatedAt:  g.CreatedAt,
	}
}

// accessRequest is the full set of networks and websites an app's keys may be used from; an empty list means no limit.
type accessRequest struct {
	AllowedIPs     []string `json:"allowed_ips" binding:"max=50" example:"203.0.113.0/24"`
	AllowedOrigins []string `json:"allowed_origins" binding:"max=50" example:"https://app.example.com"`
}

// accessResponse is an app's trusted networks and websites; an empty list means no limit.
type accessResponse struct {
	AppID          uuid.UUID `json:"app_id"`
	AllowedIPs     []string  `json:"allowed_ips"`
	AllowedOrigins []string  `json:"allowed_origins"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// newAccessResponse reads an app's access lists for the console, as empty lists rather than null.
func newAccessResponse(a model.App) accessResponse {
	return accessResponse{
		AppID:          a.PublicID,
		AllowedIPs:     orEmpty(a.AllowedIPs),
		AllowedOrigins: orEmpty(a.AllowedOrigins),
		UpdatedAt:      a.UpdatedAt,
	}
}

// orEmpty returns an empty list in place of nil, so the JSON shows [] for no limit.
func orEmpty(items []string) []string {
	if items == nil {
		return []string{}
	}
	return items
}

// newTradingFeeResponse turns a trading fee row into its reply shape.
func newTradingFeeResponse(f model.AppTradingFee) tradingFeeResponse {
	return tradingFeeResponse{
		Version: f.Version, PerpFeeTenthBps: f.PerpFeeTenthBps, SpotFeeTenthBps: f.SpotFeeTenthBps,
		EffectiveAt: f.EffectiveAt, ChangedBy: f.ChangedBy, ChangedByActor: f.ChangedByActor, CreatedAt: f.CreatedAt,
	}
}
