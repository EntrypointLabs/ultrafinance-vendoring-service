// The names, states and limits the referral rules share, the JSON bodies and replies of this package, and the
// helpers that copy database rows into reply shapes. The same shapes go into the audit trail as before and
// after, and into webhook payloads.

package referral

import (
	"time"

	"github.com/google/uuid"
	"github.com/shopspring/decimal"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the ways rewards are paid and who gets a fixed bonus.
const (
	payoutAuto        = "auto"
	payoutBusiness    = "business"
	recipientReferrer = "referrer"
)

// These are the kinds and states of a code.
const (
	codeAuto     = "auto"
	codeCustom   = "custom"
	codeActive   = "active"
	codeDisabled = "disabled"
)

// These are the states of a referral and the reason a referral waits in review.
const (
	referralActive = "active"
	referralReview = "review"
	referralVoid   = "void"
	reasonShared   = "shared_signal"
)

// These are the customer states a referrer and a referee must be in.
const (
	customerActive = "active"
	riskBlocked    = "blocked"
)

// These are the audit target names this package writes.
const (
	targetSettings = "referral_settings"
	targetCode     = "referral_code"
	targetReferral = "referral"
)

// These are the URL and query parameter names the handlers read.
const (
	codeParam     = "code_id"
	referralParam = "referral_id"
	statusQuery   = "status"
	kindQuery     = "kind"
	customerQuery = "customer_id"
	referrerQuery = "referrer_customer_id"
	refereeQuery  = "referee_customer_id"
)

// settingsRequest is the full set of referral rules to save as a new version; a reward left out is switched off.
type settingsRequest struct {
	Enabled             *bool            `json:"enabled" binding:"required"`
	PayoutMode          string           `json:"payout_mode" binding:"required,oneof=auto business"`
	HoldDays            int              `json:"hold_days" binding:"min=0,max=90"`
	FeeSharePct         *decimal.Decimal `json:"fee_share_pct" swaggertype:"string"`
	FeeShareDays        *int             `json:"fee_share_days" binding:"omitempty,min=1,max=3650"`
	RefereeDiscountPct  *decimal.Decimal `json:"referee_discount_pct" swaggertype:"string"`
	RefereeDiscountDays *int             `json:"referee_discount_days" binding:"omitempty,min=1,max=3650"`
	SignupBonusUSD      *decimal.Decimal `json:"signup_bonus_usd" swaggertype:"string"`
	DepositBonusUSD     *decimal.Decimal `json:"deposit_bonus_usd" swaggertype:"string"`
	DepositBonusMinUSD  *decimal.Decimal `json:"deposit_bonus_min_usd" swaggertype:"string"`
	TradeBonusUSD       *decimal.Decimal `json:"trade_bonus_usd" swaggertype:"string"`
	BonusRecipient      string           `json:"bonus_recipient" binding:"omitempty,oneof=referrer referee both"`
	ReferrerCapUSD      *decimal.Decimal `json:"referrer_cap_usd" swaggertype:"string"`
	AppMonthlyCapUSD    *decimal.Decimal `json:"app_monthly_cap_usd" swaggertype:"string"`
	EffectiveAt         *time.Time       `json:"effective_at"`
}

// settingsResponse is one saved version of the referral rules.
type settingsResponse struct {
	Version             int              `json:"version"`
	EffectiveAt         time.Time        `json:"effective_at"`
	Enabled             bool             `json:"enabled"`
	PayoutMode          string           `json:"payout_mode"`
	HoldDays            int              `json:"hold_days"`
	FeeSharePct         *decimal.Decimal `json:"fee_share_pct" swaggertype:"string"`
	FeeShareDays        *int             `json:"fee_share_days"`
	RefereeDiscountPct  *decimal.Decimal `json:"referee_discount_pct" swaggertype:"string"`
	RefereeDiscountDays *int             `json:"referee_discount_days"`
	SignupBonusUSD      *decimal.Decimal `json:"signup_bonus_usd" swaggertype:"string"`
	DepositBonusUSD     *decimal.Decimal `json:"deposit_bonus_usd" swaggertype:"string"`
	DepositBonusMinUSD  *decimal.Decimal `json:"deposit_bonus_min_usd" swaggertype:"string"`
	TradeBonusUSD       *decimal.Decimal `json:"trade_bonus_usd" swaggertype:"string"`
	BonusRecipient      string           `json:"bonus_recipient"`
	ReferrerCapUSD      *decimal.Decimal `json:"referrer_cap_usd" swaggertype:"string"`
	AppMonthlyCapUSD    *decimal.Decimal `json:"app_monthly_cap_usd" swaggertype:"string"`
	ChangedBy           *uuid.UUID       `json:"changed_by"`
	ChangedByActor      *string          `json:"changed_by_actor"`
	CreatedAt           time.Time        `json:"created_at"`
}

// autoCodeRequest names the customer whose auto code to return or make.
type autoCodeRequest struct {
	CustomerID uuid.UUID `json:"customer_id" binding:"required"`
}

// codeRates are a custom code's own rates; a rate left out means the settings in force.
type codeRates struct {
	FeeSharePct        *decimal.Decimal `json:"fee_share_pct" swaggertype:"string"`
	RefereeDiscountPct *decimal.Decimal `json:"referee_discount_pct" swaggertype:"string"`
	SignupBonusUSD     *decimal.Decimal `json:"signup_bonus_usd" swaggertype:"string"`
	DepositBonusUSD    *decimal.Decimal `json:"deposit_bonus_usd" swaggertype:"string"`
	TradeBonusUSD      *decimal.Decimal `json:"trade_bonus_usd" swaggertype:"string"`
}

// customCodeRequest is the body for adding a custom code owned by one customer.
type customCodeRequest struct {
	CustomerID uuid.UUID `json:"customer_id" binding:"required"`
	Code       string    `json:"code" binding:"required"`
	MaxUses    *int      `json:"max_uses" binding:"omitempty,min=1"`
	Rates      codeRates `json:"rates"`
}

// codeResponse is one code as shown to the business and to staff.
type codeResponse struct {
	ID         uuid.UUID  `json:"id"`
	Code       string     `json:"code"`
	CustomerID uuid.UUID  `json:"customer_id"`
	Kind       string     `json:"kind"`
	Status     string     `json:"status"`
	MaxUses    *int       `json:"max_uses"`
	Uses       int        `json:"uses"`
	CreatedAt  time.Time  `json:"created_at"`
	DisabledAt *time.Time `json:"disabled_at"`
	Rates      codeRates  `json:"rates"`
}

// linkRequest is the body for attaching a referee to the customer whose code they used.
type linkRequest struct {
	Code              string    `json:"code" binding:"required"`
	RefereeCustomerID uuid.UUID `json:"referee_customer_id" binding:"required"`
	SignupIP          string    `json:"signup_ip"`
	DeviceID          string    `json:"device_id" binding:"max=128"`
}

// reasonRequest carries the short reason code for voiding a referral.
type reasonRequest struct {
	ReasonCode string `json:"reason_code" binding:"required"`
}

// referralResponse is one referral as shown to the business and to staff, and sent in its webhooks.
type referralResponse struct {
	ID                 uuid.UUID  `json:"id"`
	ReferrerCustomerID uuid.UUID  `json:"referrer_customer_id"`
	RefereeCustomerID  uuid.UUID  `json:"referee_customer_id"`
	CodeID             uuid.UUID  `json:"code_id"`
	SettingsVersion    int        `json:"settings_version"`
	Status             string     `json:"status"`
	ReviewReason       *string    `json:"review_reason"`
	LinkedAt           time.Time  `json:"linked_at"`
	VoidedAt           *time.Time `json:"voided_at"`
	VoidReason         *string    `json:"void_reason"`
}

// codeFilter holds the optional filters of a code list.
type codeFilter struct {
	CustomerID uuid.UUID
	Kind       string
	Status     string
}

// referralFilter holds the optional filters of a referral list.
type referralFilter struct {
	ReferrerID uuid.UUID
	RefereeID  uuid.UUID
	Status     string
}

// toSettingsResponse turns a settings row into its reply shape.
func toSettingsResponse(s model.ReferralSettings) settingsResponse {
	return settingsResponse{
		Version: s.Version, EffectiveAt: s.EffectiveAt, Enabled: s.Enabled, PayoutMode: s.PayoutMode, HoldDays: s.HoldDays,
		FeeSharePct: s.FeeSharePct, FeeShareDays: s.FeeShareDays, RefereeDiscountPct: s.RefereeDiscountPct, RefereeDiscountDays: s.RefereeDiscountDays,
		SignupBonusUSD: s.SignupBonusUSD, DepositBonusUSD: s.DepositBonusUSD, DepositBonusMinUSD: s.DepositBonusMinUSD, TradeBonusUSD: s.TradeBonusUSD,
		BonusRecipient: s.BonusRecipient, ReferrerCapUSD: s.ReferrerCapUSD, AppMonthlyCapUSD: s.AppMonthlyCapUSD,
		ChangedBy: s.ChangedBy, ChangedByActor: s.ChangedByActor, CreatedAt: s.CreatedAt,
	}
}

// toCodeResponse turns a code row into its reply shape.
func toCodeResponse(c model.ReferralCode) codeResponse {
	return codeResponse{
		ID: c.ID, Code: c.Code, CustomerID: c.CustomerID, Kind: c.Kind, Status: c.Status, MaxUses: c.MaxUses, Uses: c.Uses,
		CreatedAt: c.CreatedAt, DisabledAt: c.DisabledAt, Rates: ratesOf(c),
	}
}

// ratesOf returns the custom rates a code carries.
func ratesOf(c model.ReferralCode) codeRates {
	return codeRates{
		FeeSharePct: c.FeeSharePct, RefereeDiscountPct: c.RefereeDiscountPct,
		SignupBonusUSD: c.SignupBonusUSD, DepositBonusUSD: c.DepositBonusUSD, TradeBonusUSD: c.TradeBonusUSD,
	}
}

// toReferralResponse turns a referral row into its reply shape, leaving out the signal fingerprints.
func toReferralResponse(r model.Referral) referralResponse {
	return referralResponse{
		ID: r.ID, ReferrerCustomerID: r.ReferrerCustomerID, RefereeCustomerID: r.RefereeCustomerID, CodeID: r.CodeID,
		SettingsVersion: r.SettingsVersion, Status: r.Status, ReviewReason: r.ReviewReason, LinkedAt: r.LinkedAt,
		VoidedAt: r.VoidedAt, VoidReason: r.VoidReason,
	}
}

// SampleEvents returns a realistic payload for each referral webhook this service sends, built the way the real ones are, for console test sends.
func SampleEvents(uuid.UUID) map[string]any {
	now := time.Now().UTC()
	linked := model.Referral{
		ID: uuid.New(), ReferrerCustomerID: uuid.New(), RefereeCustomerID: uuid.New(), CodeID: uuid.New(),
		SettingsVersion: 1, Status: referralActive, LinkedAt: now,
	}
	flagged, voided := linked, linked
	shared, voidReason := reasonShared, "business_void"
	flagged.Status, flagged.ReviewReason = referralReview, &shared
	voided.Status, voided.VoidedAt, voided.VoidReason = referralVoid, &now, &voidReason
	return map[string]any{
		credential.EventReferralLinked:  toReferralResponse(linked),
		credential.EventReferralFlagged: toReferralResponse(flagged),
		credential.EventReferralVoided:  toReferralResponse(voided),
	}
}
