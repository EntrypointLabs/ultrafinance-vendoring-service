// The app's copy trading settings, kept as numbered versions that are never edited. A save checks every value,
// that the copied products are switched on and that leverage is under the platform's ceiling, then inserts the
// next version with its audit event. Saving rules identical to the latest version adds nothing, and a clash
// over the same version number is retried once before answering 409.

package copytrading

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// saveAttempts is how many times a settings save is tried when someone else takes the same version number first.
const saveAttempts = 2

// productSwitch pairs a settings flag with the product the app must have switched on for it.
type productSwitch struct {
	field   string
	product string
	wanted  bool
}

// currentSettings returns the settings in force for the app.
func (s *service) currentSettings(ctx context.Context, appID int) (model.CopySettings, error) {
	settings, err := settingsInForce(ctx, s.db, appID)
	return settings, notFoundAs(err, "no copy trading settings have been saved")
}

// settingsVersions returns one page of the app's settings versions, newest first.
func (s *service) settingsVersions(ctx context.Context, appID, before, limit int) ([]model.CopySettings, error) {
	return listSettings(ctx, s.db, appID, before, limit)
}

// saveSettings saves the rules as a new version and reports whether a row was added; unchanged rules return the latest version.
func (s *service) saveSettings(ctx context.Context, who caller, req settingsRequest) (model.CopySettings, bool, error) {
	if err := s.requireEnabled(ctx, who.appID); err != nil {
		return model.CopySettings{}, false, err
	}
	row, err := newSettings(who, req)
	if err != nil {
		return model.CopySettings{}, false, err
	}
	if err := s.checkAgainstApp(ctx, row); err != nil {
		return model.CopySettings{}, false, err
	}
	var saved model.CopySettings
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
func (s *service) insertNextVersion(ctx context.Context, who caller, row model.CopySettings, scheduled bool) (model.CopySettings, bool, error) {
	var saved model.CopySettings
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
		if err := insertSettings(ctx, tx, &row); err != nil {
			return err
		}
		saved, created = row, true
		event := audit.App(who.appID, who.actor, "copy_settings.saved", targetSettings, strconv.Itoa(row.Version))
		return audit.Record(ctx, tx, event.With(before, toSettingsResponse(row)))
	})
	return saved, created, err
}

// checkAgainstApp makes sure the rules only copy products the app has switched on and stay under the platform's leverage ceiling.
func (s *service) checkAgainstApp(ctx context.Context, row model.CopySettings) error {
	enabled, err := enabledProducts(ctx, s.db, row.AppID)
	if err != nil {
		return err
	}
	for _, p := range []productSwitch{
		{field: "copy_perps", product: productPerps, wanted: row.CopyPerps},
		{field: "copy_spot", product: productSpot, wanted: row.CopySpot},
		{field: "copy_predictions", product: productPredictions, wanted: row.CopyPredictions},
	} {
		if p.wanted && !slices.Contains(enabled, p.product) {
			return httperror.Unprocessable(p.field + " needs the " + p.product + " product to be enabled for this app")
		}
	}
	if row.MaxLeverage == nil {
		return nil
	}
	ceiling, err := leverageCeiling(ctx, s.db, row.AppID)
	if err != nil {
		return err
	}
	if ceiling != nil && row.MaxLeverage.GreaterThan(*ceiling) {
		return httperror.Unprocessable("max_leverage may not exceed the app's leverage ceiling of " + ceiling.String())
	}
	return nil
}

// newSettings checks a settings request against every rule of the table and builds the row to save.
func newSettings(who caller, req settingsRequest) (model.CopySettings, error) {
	row := model.CopySettings{
		AppID:              who.appID,
		ChangedBy:          who.userID,
		ChangedByActor:     authn.ActorText(who.actor),
		PerformanceFeePct:  *req.PerformanceFeePct,
		TraderSharePct:     *req.TraderSharePct,
		SubscriptionUSD:    req.SubscriptionUSD,
		ManagementFeePct:   req.ManagementFeePct,
		Settlement:         req.Settlement,
		TradersSetFee:      *req.TradersSetFee,
		TraderFeeMaxPct:    req.TraderFeeMaxPct,
		MinTier:            req.MinTier,
		MinAccountAgeDays:  req.MinAccountAgeDays,
		MinEquityUSD:       req.MinEquityUSD,
		MinVolume30dUSD:    req.MinVolume30dUSD,
		PauseDrawdownPct:   req.PauseDrawdownPct,
		Approval:           req.Approval,
		CopyPerps:          *req.CopyPerps,
		CopySpot:           *req.CopySpot,
		CopyPredictions:    *req.CopyPredictions,
		ModeProportional:   *req.ModeProportional,
		ModeRatio:          *req.ModeRatio,
		ModeFixed:          *req.ModeFixed,
		MinCopyUSD:         req.MinCopyUSD,
		MaxAllocPct:        req.MaxAllocPct,
		MaxTraders:         req.MaxTraders,
		MaxLeverage:        req.MaxLeverage,
		MaxSlippageBps:     req.MaxSlippageBps,
		StopLossPct:        req.StopLossPct,
		TraderCapacityUSD:  req.TraderCapacityUSD,
		FailureHandling:    req.FailureHandling,
		RetryWindowSeconds: req.RetryWindowSeconds,
	}
	if req.EffectiveAt != nil {
		row.EffectiveAt = req.EffectiveAt.UTC().Truncate(time.Microsecond)
		if row.EffectiveAt.Before(store.Now()) {
			return row, httperror.Unprocessable("effective_at must not be in the past; leave it out to apply the settings now")
		}
	}
	if err := checkSettingsNumbers(&row); err != nil {
		return row, err
	}
	return row, checkSettingsChoices(row)
}

// checkSettingsNumbers makes sure every fee, amount and limit in the settings is inside the range its column allows.
func checkSettingsNumbers(row *model.CopySettings) error {
	return httpapi.CheckDecimals(
		httpapi.PctRule("performance_fee_pct", &row.PerformanceFeePct, 50),
		httpapi.PctRule("trader_share_pct", &row.TraderSharePct, 100),
		usdRule("subscription_usd", &row.SubscriptionUSD),
		httpapi.PctRule("management_fee_pct", &row.ManagementFeePct, 10),
		httpapi.PctRule("trader_fee_max_pct", row.TraderFeeMaxPct, 50),
		usdRule("min_equity_usd", &row.MinEquityUSD),
		usdRule("min_volume_30d_usd", &row.MinVolume30dUSD),
		httpapi.PctRule("pause_drawdown_pct", row.PauseDrawdownPct, 100),
		usdRule("min_copy_usd", &row.MinCopyUSD),
		httpapi.PctRule("max_alloc_pct", row.MaxAllocPct, 100),
		leverageRule("max_leverage", row.MaxLeverage),
		httpapi.PctRule("stop_loss_pct", row.StopLossPct, 100),
		usdRule("trader_capacity_usd", row.TraderCapacityUSD),
	)
}

// checkSettingsChoices makes sure the settings allow at least one mode and one product and cap trader-set fees.
func checkSettingsChoices(row model.CopySettings) error {
	if !row.ModeProportional && !row.ModeRatio && !row.ModeFixed {
		return httperror.Unprocessable("at least one of mode_proportional, mode_ratio and mode_fixed must be true")
	}
	if !row.CopyPerps && !row.CopySpot && !row.CopyPredictions {
		return httperror.Unprocessable("at least one of copy_perps, copy_spot and copy_predictions must be true")
	}
	if row.TradersSetFee && row.TraderFeeMaxPct == nil {
		return httperror.Unprocessable("trader_fee_max_pct is required when traders_set_fee is true")
	}
	return checkEngineChoices(row)
}

// checkEngineChoices makes sure a business switching the copy engine on has chosen every limit it copies under.
func checkEngineChoices(row model.CopySettings) error {
	retry := row.FailureHandling != nil && *row.FailureHandling == failureRetry
	if retry != (row.RetryWindowSeconds != nil) {
		return httperror.Unprocessable("retry_window_seconds is required when failure_handling is retry and not allowed otherwise")
	}
	if row.FailureHandling == nil {
		return nil
	}
	if row.MaxSlippageBps == nil || row.MaxLeverage == nil {
		return httperror.Unprocessable("max_slippage_bps and max_leverage are required when failure_handling is set, because every copy is placed under them")
	}
	return nil
}

// sameTerms reports whether the rules being saved are exactly the latest saved version, so a repeated save adds nothing.
func sameTerms(latest, next model.CopySettings, scheduled bool) (bool, error) {
	if scheduled && !latest.EffectiveAt.Equal(next.EffectiveAt) {
		return false, nil
	}
	if !scheduled && latest.EffectiveAt.After(store.Now()) {
		return false, nil
	}
	next.Version, next.EffectiveAt, next.ChangedBy, next.ChangedByActor, next.CreatedAt = latest.Version, latest.EffectiveAt, latest.ChangedBy, latest.ChangedByActor, latest.CreatedAt
	old, err := json.Marshal(toSettingsResponse(latest))
	if err != nil {
		return false, fmt.Errorf("copytrading: comparing settings: %w", err)
	}
	fresh, err := json.Marshal(toSettingsResponse(next))
	if err != nil {
		return false, fmt.Errorf("copytrading: comparing settings: %w", err)
	}
	return bytes.Equal(old, fresh), nil
}
