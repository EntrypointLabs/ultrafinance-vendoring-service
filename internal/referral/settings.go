// The app's referral settings, kept as numbered versions that are never edited. A save checks every value and
// that each reward comes with the values it needs, then inserts the next version with its audit event. Saving
// rules identical to the latest version adds nothing, and a clash over the same version number is retried once.

package referral

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// saveAttempts is how many times a settings save is tried when someone else takes the same version number first.
const saveAttempts = 2

// currentSettings returns the settings in force for the app.
func (s *service) currentSettings(ctx context.Context, appID int) (model.ReferralSettings, error) {
	settings, err := settingsInForce(ctx, s.db, appID)
	return settings, notFoundAs(err, "no referral settings have been saved")
}

// settingsVersions returns one page of the app's settings versions, newest first.
func (s *service) settingsVersions(ctx context.Context, appID, before, limit int) ([]model.ReferralSettings, error) {
	return listSettings(ctx, s.db, appID, before, limit)
}

// saveSettings saves the rules as a new version and reports whether a row was added; unchanged rules return the latest version.
func (s *service) saveSettings(ctx context.Context, who caller, req settingsRequest) (model.ReferralSettings, bool, error) {
	row, err := newSettings(who, req)
	if err != nil {
		return row, false, err
	}
	var saved model.ReferralSettings
	var created bool
	for range saveAttempts {
		saved, created, err = s.insertNextVersion(ctx, who, row, req.EffectiveAt != nil)
		if !errors.Is(err, store.ErrConflict) {
			break
		}
	}
	if errors.Is(err, store.ErrConflict) {
		return saved, false, httperror.Conflict("the settings were changed by someone else at the same time; try again").Wrap(err)
	}
	return saved, created, err
}

// insertNextVersion saves the rules under the next version number in one transaction with its audit event.
func (s *service) insertNextVersion(ctx context.Context, who caller, row model.ReferralSettings, scheduled bool) (model.ReferralSettings, bool, error) {
	var saved model.ReferralSettings
	var created bool
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		latest, err := latestSettings(ctx, tx, who.appID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		var before any
		if err == nil {
			same, err := sameTerms(latest, row, scheduled)
			if err != nil {
				return err
			}
			if same {
				saved = latest
				return nil
			}
			before = toSettingsResponse(latest)
		}
		row.Version = latest.Version + 1
		ok, err := insertSettings(ctx, tx, &row)
		if err != nil {
			return err
		}
		if !ok {
			return store.ErrConflict
		}
		saved, created = row, true
		event := audit.App(who.appID, who.actor, "referral_settings.saved", targetSettings, strconv.Itoa(row.Version))
		return audit.Record(ctx, tx, event.With(before, toSettingsResponse(row)))
	})
	return saved, created, err
}

// newSettings checks a settings request against every rule of the table and builds the row to save.
func newSettings(who caller, req settingsRequest) (model.ReferralSettings, error) {
	row := model.ReferralSettings{
		AppID: who.appID, ChangedBy: who.userID, ChangedByActor: authn.ActorText(who.actor), Enabled: *req.Enabled, PayoutMode: req.PayoutMode, HoldDays: req.HoldDays,
		FeeSharePct: req.FeeSharePct, FeeShareDays: req.FeeShareDays, RefereeDiscountPct: req.RefereeDiscountPct, RefereeDiscountDays: req.RefereeDiscountDays,
		SignupBonusUSD: req.SignupBonusUSD, DepositBonusUSD: req.DepositBonusUSD, DepositBonusMinUSD: req.DepositBonusMinUSD, TradeBonusUSD: req.TradeBonusUSD,
		BonusRecipient: req.BonusRecipient, ReferrerCapUSD: req.ReferrerCapUSD, AppMonthlyCapUSD: req.AppMonthlyCapUSD,
	}
	if row.BonusRecipient == "" {
		row.BonusRecipient = recipientReferrer
	}
	if req.EffectiveAt != nil {
		row.EffectiveAt = req.EffectiveAt.UTC().Truncate(time.Microsecond)
		if row.EffectiveAt.Before(store.Now()) {
			return row, httperror.Unprocessable("effective_at must not be in the past; leave it out to apply the settings now")
		}
	}
	err := httpapi.CheckDecimals(
		httpapi.PctRule("fee_share_pct", row.FeeSharePct, 100),
		httpapi.PctRule("referee_discount_pct", row.RefereeDiscountPct, 100),
		usdRule("signup_bonus_usd", row.SignupBonusUSD, positiveUSD),
		usdRule("deposit_bonus_usd", row.DepositBonusUSD, positiveUSD),
		usdRule("deposit_bonus_min_usd", row.DepositBonusMinUSD, decimal.Zero),
		usdRule("trade_bonus_usd", row.TradeBonusUSD, positiveUSD),
		usdRule("referrer_cap_usd", row.ReferrerCapUSD, positiveUSD),
		usdRule("app_monthly_cap_usd", row.AppMonthlyCapUSD, positiveUSD),
	)
	if err != nil {
		return row, err
	}
	return row, checkPairs(row)
}

// checkPairs makes sure each reward comes with the values it needs and nothing is set for a reward that is off.
func checkPairs(row model.ReferralSettings) error {
	switch {
	case (row.RefereeDiscountPct == nil) != (row.RefereeDiscountDays == nil):
		return httperror.Unprocessable("referee_discount_pct and referee_discount_days must be given together")
	case row.FeeShareDays != nil && row.FeeSharePct == nil:
		return httperror.Unprocessable("fee_share_days needs fee_share_pct")
	case row.DepositBonusUSD != nil && row.DepositBonusMinUSD == nil:
		return httperror.Unprocessable("deposit_bonus_min_usd is required when deposit_bonus_usd is set")
	case row.DepositBonusMinUSD != nil && row.DepositBonusUSD == nil:
		return httperror.Unprocessable("deposit_bonus_min_usd needs deposit_bonus_usd")
	}
	return nil
}

// sameTerms reports whether the rules being saved are exactly the latest saved version, so a repeated save adds nothing.
func sameTerms(latest, next model.ReferralSettings, scheduled bool) (bool, error) {
	if scheduled && !latest.EffectiveAt.Equal(next.EffectiveAt) {
		return false, nil
	}
	if !scheduled && latest.EffectiveAt.After(store.Now()) {
		return false, nil
	}
	next.Version, next.EffectiveAt, next.ChangedBy, next.ChangedByActor, next.CreatedAt = latest.Version, latest.EffectiveAt, latest.ChangedBy, latest.ChangedByActor, latest.CreatedAt
	old, err := json.Marshal(toSettingsResponse(latest))
	if err != nil {
		return false, fmt.Errorf("referral: comparing settings: %w", err)
	}
	fresh, err := json.Marshal(toSettingsResponse(next))
	if err != nil {
		return false, fmt.Errorf("referral: comparing settings: %w", err)
	}
	return bytes.Equal(old, fresh), nil
}
