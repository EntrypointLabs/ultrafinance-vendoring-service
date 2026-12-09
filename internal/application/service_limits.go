// Holds the rules for tier limits, usage and access grants. Limits are kept as versions: each save inserts a
// new row under the next version number, trying once more if another save took it, and old versions are
// never changed. The limits in force are the newest version of each tier whose start time has passed.
// Leverage may not exceed the ceiling platform staff set on the perps capability.

package application

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are how a usage month is written and how many times a tier limit save is tried when two saves collide.
const (
	periodLayout     = "2006-01"
	tierSaveAttempts = 2
)

// withinCeiling refuses a leverage above the ceiling platform staff set on the app's capability, when one is set.
func (s *service) withinCeiling(ctx context.Context, db bun.IDB, appID int, capability string, leverage decimal.Decimal) error {
	row, err := s.repo.capability(ctx, db, appID, capability, false)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if row.MaxLeverageCeiling != nil && leverage.GreaterThan(*row.MaxLeverageCeiling) {
		return httperror.Unprocessable("max_leverage is above the ceiling set for this app (" + row.MaxLeverageCeiling.String() + ")")
	}
	return nil
}

// currentTierLimits returns, for each tier, the newest saved version that has already taken effect.
func (s *service) currentTierLimits(ctx context.Context, app model.App) ([]model.TierLimit, error) {
	rows, err := s.repo.tierLimits(ctx, s.db, app.AppID)
	if err != nil {
		return nil, err
	}
	return inForce(rows, store.Now()), nil
}

// inForce picks the first row of each tier that is in effect at the given time, from rows sorted by tier and newest version first.
func inForce(rows []model.TierLimit, at time.Time) []model.TierLimit {
	out := make([]model.TierLimit, 0)
	for _, row := range rows {
		if row.EffectiveAt.After(at) {
			continue
		}
		if len(out) > 0 && out[len(out)-1].Tier == row.Tier {
			continue
		}
		out = append(out, row)
	}
	return out
}

// listTierVersions returns one page of the saved versions of one tier.
func (s *service) listTierVersions(ctx context.Context, app model.App, tier int16, page store.Page) ([]model.TierLimit, error) {
	return s.repo.tierVersions(ctx, s.db, app.AppID, tier, page)
}

// saveTierLimit stores a new version of one tier's limits; older versions are never changed.
func (s *service) saveTierLimit(ctx context.Context, app model.App, by caller, tier int16, req tierLimitRequest) (model.TierLimit, error) {
	if err := httpapi.RequireOpen(app); err != nil {
		return model.TierLimit{}, err
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return model.TierLimit{}, httperror.BadRequest("name must not be blank")
	}
	checks := []error{
		checkAmount("deposit_limit_usd_day", req.DepositLimitUSDDay),
		checkAmount("withdrawal_limit_usd_day", req.WithdrawalLimitUSDDay),
		checkLeverage(req.MaxLeverage),
	}
	for _, err := range checks {
		if err != nil {
			return model.TierLimit{}, err
		}
	}
	now := store.Now()
	row := model.TierLimit{
		AppID:                   app.AppID,
		Tier:                    tier,
		Name:                    name,
		DepositLimitUSDDay:      req.DepositLimitUSDDay,
		WithdrawalLimitUSDDay:   req.WithdrawalLimitUSDDay,
		MaxLeverage:             req.MaxLeverage,
		WithdrawalCooldownHours: req.WithdrawalCooldownHours,
		SpotEnabled:             req.SpotEnabled == nil || *req.SpotEnabled,
		PerpsEnabled:            req.PerpsEnabled == nil || *req.PerpsEnabled,
		EffectiveAt:             now,
		ChangedBy:               by.userID,
		ChangedByActor:          by.actorText(),
		CreatedAt:               now,
	}
	if req.EffectiveAt != nil {
		row.EffectiveAt = req.EffectiveAt.UTC().Truncate(time.Microsecond)
	}
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		if req.MaxLeverage != nil {
			if err := s.withinCeiling(ctx, tx, app.AppID, capabilityPerps, *req.MaxLeverage); err != nil {
				return err
			}
		}
		if err := s.insertNextVersion(ctx, tx, &row); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.App(app.AppID, by.actor, actionTierLimitSaved, targetTierLimit, row.ID.String()).
			With(nil, newTierLimitResponse(row)))
	})
	return row, err
}

// insertNextVersion stores the row under the next free version number, trying again once if another save took that number.
func (s *service) insertNextVersion(ctx context.Context, tx bun.IDB, row *model.TierLimit) error {
	for range tierSaveAttempts {
		latest, err := s.repo.latestTierVersion(ctx, tx, row.AppID, row.Tier)
		if err != nil {
			return err
		}
		row.ID = store.NewID()
		row.Version = latest + 1
		added, err := s.repo.insertTierLimit(ctx, tx, row)
		if err != nil {
			return err
		}
		if added {
			return nil
		}
	}
	return httperror.Conflict("this tier's limits were saved by someone else at the same time; try again")
}

// listUsage returns an app's metered quantities for one month, the current month when none is given.
func (s *service) listUsage(ctx context.Context, app model.App, period string) ([]model.UsageMeter, error) {
	start := store.Now()
	if period != "" {
		parsed, err := time.Parse(periodLayout, period)
		if err != nil {
			return nil, httperror.BadRequest("period must look like YYYY-MM")
		}
		start = parsed
	}
	start = time.Date(start.Year(), start.Month(), 1, 0, 0, 0, 0, time.UTC)
	return s.repo.usage(ctx, s.db, app.AppID, start)
}

// listAccessGrants returns one page of the staff access grants on an app and the staff they name.
func (s *service) listAccessGrants(ctx context.Context, app model.App, page store.Page) ([]model.PlatformAccessGrant, map[uuid.UUID]model.PlatformUser, error) {
	rows, err := s.repo.accessGrants(ctx, s.db, app.AppID, page)
	if err != nil {
		return nil, nil, err
	}
	ids := make([]uuid.UUID, 0, 2*len(rows))
	for _, row := range rows {
		ids = append(ids, row.PlatformUserID, row.ApprovedBy)
	}
	staff, err := s.repo.staffByID(ctx, s.db, ids)
	return rows, staff, err
}
