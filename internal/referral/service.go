// Package referral runs an app's referral program. Its shared parts: who is calling, the settings in force and whether
// referrals are on, whether a customer may refer or be referred, and the number checks for rates and dollar amounts.
package referral

import (
	"context"
	"errors"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the largest whole dollar amount and the decimal places the reward columns store.
const (
	maxWholeUSD = 99_999_999_999_999
	usdPlaces   = 6
)

var errNotEnabled = httperror.Unprocessable("referrals are switched off for this app")

// caller says which app a request is about and who sent it.
type caller struct {
	appID  int
	actor  audit.Actor
	userID *uuid.UUID
}

// service holds the referral rules and runs each change in one transaction.
type service struct {
	db *bun.DB
}

// enabledSettings returns the settings in force, or an error when none are saved or they switch referrals off.
func enabledSettings(ctx context.Context, db bun.IDB, appID int) (model.ReferralSettings, error) {
	settings, err := settingsInForce(ctx, db, appID)
	if errors.Is(err, store.ErrNotFound) {
		return settings, errNotEnabled
	}
	if err != nil {
		return settings, err
	}
	if !settings.Enabled {
		return settings, errNotEnabled
	}
	return settings, nil
}

// mayRefer returns an error unless the customer is active and not blocked by a risk review.
func mayRefer(c model.Customer, who string) error {
	if c.Status != customerActive {
		return httperror.Unprocessable("the " + who + " is not active")
	}
	if c.RiskState == riskBlocked {
		return httperror.Unprocessable("the " + who + " is blocked by a risk review")
	}
	return nil
}

// usdRule builds the check for a dollar amount of at least the given minimum with six decimal places.
func usdRule(name string, value *decimal.Decimal, minimum decimal.Decimal) httpapi.DecimalRule {
	return httpapi.DecimalRule{Name: name, Value: value, Min: minimum, Max: decimal.NewFromInt(maxWholeUSD), Places: usdPlaces}
}

// positiveUSD is the smallest reward or cap that is not zero.
var positiveUSD = decimal.New(1, -usdPlaces)

// checkRates makes sure a custom code's own rates fit the ranges their columns allow.
func checkRates(r *codeRates) error {
	return httpapi.CheckDecimals(
		httpapi.PctRule("fee_share_pct", r.FeeSharePct, 100),
		httpapi.PctRule("referee_discount_pct", r.RefereeDiscountPct, 100),
		usdRule("signup_bonus_usd", r.SignupBonusUSD, decimal.Zero),
		usdRule("deposit_bonus_usd", r.DepositBonusUSD, decimal.Zero),
		usdRule("trade_bonus_usd", r.TradeBonusUSD, decimal.Zero),
	)
}

// notFoundAs replaces a missing row error with the given message and leaves other errors as they are.
func notFoundAs(err error, message string) error {
	if errors.Is(err, store.ErrNotFound) {
		return httperror.NotFound(message)
	}
	return err
}

// wrongState is the error for a change the row's current status does not allow.
func wrongState(target, status string) error {
	return httperror.Conflict("this cannot be done while the " + target + " is " + status)
}

// changedMeanwhile turns a lost status race into a conflict the caller can retry.
func changedMeanwhile(err error, target string) error {
	if errors.Is(err, store.ErrNotFound) {
		return httperror.Conflict("the " + target + " was changed by someone else at the same time; try again").Wrap(err)
	}
	return err
}
