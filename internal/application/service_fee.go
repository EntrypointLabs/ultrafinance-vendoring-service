// Holds the rules for an app's trading fee, the Hyperliquid builder fee its customers pay on each trade. Each save
// adds a numbered version that is never edited, under a lock on the app so two saves cannot take the same number.
// Saving the fee already in place adds nothing; a new version is audited and queues the app.trading_fee_changed
// webhook and an email to every owner in the same transaction. The version in force is the newest that has started.

package application

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/outbox"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

var errNoTradingFee = httperror.NotFound("no trading fee has been saved for this app")

// currentTradingFee returns the app's trading fee version in force now.
func (s *service) currentTradingFee(ctx context.Context, appID int) (model.AppTradingFee, error) {
	row, err := s.repo.tradingFeeInForce(ctx, s.db, appID)
	if errors.Is(err, store.ErrNotFound) {
		return row, errNoTradingFee
	}
	return row, err
}

// tradingFeeVersions returns one page of the app's saved trading fee versions, newest first.
func (s *service) tradingFeeVersions(ctx context.Context, appID, before, limit int) ([]model.AppTradingFee, error) {
	return s.repo.tradingFeeVersions(ctx, s.db, appID, before, limit)
}

// saveTradingFee saves a new version of the app's trading fee and reports whether one was added.
func (s *service) saveTradingFee(ctx context.Context, app model.App, by caller, req tradingFeeRequest) (model.AppTradingFee, bool, error) {
	if err := httpapi.RequireOpen(app); err != nil {
		return model.AppTradingFee{}, false, err
	}
	now := store.Now()
	row := model.AppTradingFee{
		AppID: app.AppID, ChangedBy: by.userID, ChangedByActor: by.actorText(), EffectiveAt: now, CreatedAt: now,
		PerpFeeTenthBps: *req.PerpFeeTenthBps, SpotFeeTenthBps: *req.SpotFeeTenthBps,
	}
	if req.EffectiveAt != nil {
		row.EffectiveAt = req.EffectiveAt.UTC().Truncate(time.Microsecond)
		if row.EffectiveAt.Before(now) {
			return row, false, httperror.Unprocessable("effective_at must not be in the past; leave it out to apply the fee now")
		}
	}
	var saved model.AppTradingFee
	var created bool
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		cur, err := s.repo.lockApp(ctx, tx, app.OrganizationID, app.AppID)
		if err != nil {
			return err
		}
		if err := httpapi.RequireOpen(cur); err != nil {
			return err
		}
		latest, err := s.repo.latestTradingFee(ctx, tx, app.AppID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		var before any
		if err == nil {
			if sameFee(latest, row, req.EffectiveAt != nil, now) {
				saved = latest
				return nil
			}
			before = newTradingFeeResponse(latest)
		}
		row.Version = latest.Version + 1
		if err := s.repo.insertTradingFee(ctx, tx, &row); err != nil {
			return err
		}
		saved, created = row, true
		event := audit.App(app.AppID, by.actor, actionTradingFeeSaved, targetTradingFee, strconv.Itoa(row.Version)).
			With(before, newTradingFeeResponse(row))
		if err := audit.Record(ctx, tx, event); err != nil {
			return err
		}
		return announceTradingFee(ctx, tx, cur, by, row)
	})
	return saved, created, err
}

// sameFee reports whether a save repeats the latest version, so it adds nothing.
func sameFee(latest, next model.AppTradingFee, scheduled bool, now time.Time) bool {
	if latest.PerpFeeTenthBps != next.PerpFeeTenthBps || latest.SpotFeeTenthBps != next.SpotFeeTenthBps {
		return false
	}
	if scheduled {
		return latest.EffectiveAt.Equal(next.EffectiveAt)
	}
	return !latest.EffectiveAt.After(now)
}

// announceTradingFee queues the app.trading_fee_changed webhook and the owner email for a newly saved version.
func announceTradingFee(ctx context.Context, tx bun.IDB, app model.App, by caller, row model.AppTradingFee) error {
	payload := credential.TradingFeeEvent{
		AppID: app.PublicID, Version: row.Version, PerpFeeTenthBps: row.PerpFeeTenthBps, SpotFeeTenthBps: row.SpotFeeTenthBps,
		EffectiveAt: row.EffectiveAt, ActorType: by.actor.Type, ActorID: by.actor.ID, ChangedAt: row.CreatedAt,
	}
	key := credential.TradingFeeDedupeKey(app.PublicID, row.Version)
	if err := outbox.Enqueue(ctx, tx, app.AppID, credential.EventAppTradingFeeChanged, key, payload); err != nil {
		return err
	}
	return outbox.Enqueue(ctx, tx, app.AppID, credential.TradingFeeEmailTopic, key, payload)
}
