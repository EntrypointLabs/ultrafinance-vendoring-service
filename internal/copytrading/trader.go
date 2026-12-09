// Traders: customers others may copy. Registering checks the customer against the settings in force and inserts once
// per customer, listed at once or left in review. Each later change locks the trader row, saves only if the status is
// unchanged and writes an audit event. Delisting is final and stops every follow of the trader in the same step;
// rejecting a trader in review delists them.

package copytrading

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/outbox"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// traderEdit lists the columns a change touched and how many follows it stopped; no columns means nothing changed.
type traderEdit struct {
	columns        []string
	followsStopped int
}

// traderChange edits a trader row that is locked for the change and says what it touched.
type traderChange func(ctx context.Context, tx bun.Tx, t *model.CopyTrader) (traderEdit, error)

// trader returns one of the app's traders.
func (s *service) trader(ctx context.Context, appID int, id uuid.UUID) (model.CopyTrader, error) {
	row, err := findTrader(ctx, s.db, appID, id, lockNone)
	return row, notFoundAs(err, "trader not found")
}

// traders returns one page of the app's traders.
func (s *service) traders(ctx context.Context, appID int, f traderFilter, page store.Page) ([]model.CopyTrader, error) {
	return listTraders(ctx, s.db, appID, f, page)
}

// registerTrader makes a customer a trader, announces a trader listed at once and reports whether a row was added; a customer who already is one gets that trader back.
func (s *service) registerTrader(ctx context.Context, who caller, req traderRegisterRequest) (model.CopyTrader, bool, error) {
	if err := s.requireEnabled(ctx, who.appID); err != nil {
		return model.CopyTrader{}, false, err
	}
	existing, err := findTraderByCustomer(ctx, s.db, who.appID, req.CustomerID)
	if err == nil {
		return existing, false, registeredAlready(existing)
	}
	if !errors.Is(err, store.ErrNotFound) {
		return existing, false, err
	}
	row, err := s.newTrader(ctx, who.appID, req)
	if err != nil {
		return row, false, err
	}
	created := false
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		taken, err := nameTaken(ctx, tx, who.appID, *row.PublicName, row.ID)
		if err != nil {
			return err
		}
		if taken {
			return errNameTaken
		}
		if created, err = insertTrader(ctx, tx, &row); err != nil {
			return err
		}
		if !created {
			if row, err = findTraderByCustomer(ctx, tx, who.appID, req.CustomerID); err != nil {
				return err
			}
			return registeredAlready(row)
		}
		event := audit.App(who.appID, who.actor, "copy_trader.registered", targetTrader, row.ID.String())
		if err := audit.Record(ctx, tx, event.With(nil, toTraderSnapshot(row))); err != nil {
			return err
		}
		return announceListed(ctx, tx, model.CopyTrader{Status: traderInReview}, row)
	})
	if errors.Is(err, store.ErrConflict) {
		err = errNameTaken.Wrap(err)
	}
	return row, created, err
}

// newTrader checks the customer and the request against the settings in force and builds the trader row.
func (s *service) newTrader(ctx context.Context, appID int, req traderRegisterRequest) (model.CopyTrader, error) {
	settings, err := rulesInForce(ctx, s.db, appID)
	if err != nil {
		return model.CopyTrader{}, err
	}
	customer, err := findCustomer(ctx, s.db, appID, req.CustomerID, lockNone)
	if err != nil {
		return model.CopyTrader{}, notFoundAs(err, "customer not found")
	}
	if err := mayTrade(customer, settings); err != nil {
		return model.CopyTrader{}, err
	}
	if err := s.meetsMinimums(ctx, appID, customer.ID, settings); err != nil {
		return model.CopyTrader{}, err
	}
	name, err := cleanName(req.PublicName)
	if err != nil {
		return model.CopyTrader{}, err
	}
	if err := checkTraderFee(settings, req.PerformanceFeePct); err != nil {
		return model.CopyTrader{}, err
	}
	row := model.CopyTrader{
		AppID:             appID,
		ID:                store.NewID(),
		CustomerID:        customer.ID,
		PublicName:        &name,
		Status:            traderInReview,
		PerformanceFeePct: req.PerformanceFeePct,
	}
	if settings.Approval == approvalAuto {
		now := store.Now()
		row.Status, row.ListedAt = traderListed, &now
	}
	return row, nil
}

// approveTrader lists a trader that was waiting for review and announces the listing.
func (s *service) approveTrader(ctx context.Context, who caller, id uuid.UUID) (model.CopyTrader, error) {
	if err := s.requireEnabled(ctx, who.appID); err != nil {
		return model.CopyTrader{}, err
	}
	return s.changeTrader(ctx, who, id, "copy_trader.approved", func(_ context.Context, _ bun.Tx, t *model.CopyTrader) (traderEdit, error) {
		switch t.Status {
		case traderListed:
			return traderEdit{}, nil
		case traderInReview:
			now := store.Now()
			t.Status, t.ListedAt = traderListed, &now
			return traderEdit{columns: []string{"status", "listed_at"}}, nil
		}
		return traderEdit{}, wrongState(targetTrader, t.Status)
	})
}

// rejectTrader turns down a trader who is still waiting for review, which is final like delisting.
func (s *service) rejectTrader(ctx context.Context, who caller, id uuid.UUID) (model.CopyTrader, error) {
	return s.changeTrader(ctx, who, id, "copy_trader.rejected", func(_ context.Context, _ bun.Tx, t *model.CopyTrader) (traderEdit, error) {
		switch t.Status {
		case traderDelisted:
			return traderEdit{}, nil
		case traderInReview:
			t.Status = traderDelisted
			return traderEdit{columns: []string{"status"}}, nil
		}
		return traderEdit{}, wrongState(targetTrader, t.Status)
	})
}

// pauseTrader hides a listed trader from new copiers and records why.
func (s *service) pauseTrader(ctx context.Context, who caller, id uuid.UUID, reason string) (model.CopyTrader, error) {
	if err := httpapi.CheckReasonCode(reason); err != nil {
		return model.CopyTrader{}, err
	}
	return s.changeTrader(ctx, who, id, "copy_trader.paused", func(_ context.Context, _ bun.Tx, t *model.CopyTrader) (traderEdit, error) {
		switch t.Status {
		case traderPaused:
			return traderEdit{}, nil
		case traderListed:
			now := store.Now()
			t.Status, t.PausedAt, t.PauseReasonCode = traderPaused, &now, &reason
			return traderEdit{columns: []string{"status", "paused_at", "pause_reason_code"}}, nil
		}
		return traderEdit{}, wrongState(targetTrader, t.Status)
	})
}

// resumeTrader lists a paused trader again.
func (s *service) resumeTrader(ctx context.Context, who caller, id uuid.UUID) (model.CopyTrader, error) {
	if err := s.requireEnabled(ctx, who.appID); err != nil {
		return model.CopyTrader{}, err
	}
	return s.changeTrader(ctx, who, id, "copy_trader.resumed", func(_ context.Context, _ bun.Tx, t *model.CopyTrader) (traderEdit, error) {
		switch t.Status {
		case traderListed:
			return traderEdit{}, nil
		case traderPaused:
			t.Status, t.PausedAt, t.PauseReasonCode = traderListed, nil, nil
			return traderEdit{columns: []string{"status", "paused_at", "pause_reason_code"}}, nil
		}
		return traderEdit{}, wrongState(targetTrader, t.Status)
	})
}

// delistTrader takes a trader off the list for good and stops everyone who was copying them, under the given audit action.
func (s *service) delistTrader(ctx context.Context, who caller, id uuid.UUID, action string) (model.CopyTrader, error) {
	return s.changeTrader(ctx, who, id, action, func(ctx context.Context, tx bun.Tx, t *model.CopyTrader) (traderEdit, error) {
		if t.Status == traderDelisted {
			return traderEdit{}, nil
		}
		follows, err := stopTraderFollows(ctx, tx, t.AppID, t.ID, reasonTraderDelisted)
		if err != nil {
			return traderEdit{}, err
		}
		messages, err := stoppedMessages(follows)
		if err != nil {
			return traderEdit{}, err
		}
		if err := enqueueMany(ctx, tx, messages); err != nil {
			return traderEdit{}, err
		}
		t.Status = traderDelisted
		return traderEdit{columns: []string{"status"}, followsStopped: len(follows)}, nil
	})
}

// updateTrader changes a trader's public name, their own fee, or both.
func (s *service) updateTrader(ctx context.Context, who caller, id uuid.UUID, req traderUpdateRequest) (model.CopyTrader, error) {
	if req.PublicName == nil && req.PerformanceFeePct == nil {
		return model.CopyTrader{}, httperror.BadRequest("give public_name, performance_fee_pct or both")
	}
	if err := s.requireEnabled(ctx, who.appID); err != nil {
		return model.CopyTrader{}, err
	}
	row, err := s.changeTrader(ctx, who, id, "copy_trader.updated", func(ctx context.Context, tx bun.Tx, t *model.CopyTrader) (traderEdit, error) {
		if t.Status == traderDelisted {
			return traderEdit{}, wrongState(targetTrader, t.Status)
		}
		var edit traderEdit
		renamed, err := rename(ctx, tx, t, req.PublicName)
		if err != nil {
			return edit, err
		}
		if renamed {
			edit.columns = append(edit.columns, "public_name")
		}
		repriced, err := reprice(ctx, tx, t, req.PerformanceFeePct)
		if err != nil {
			return edit, err
		}
		if repriced {
			edit.columns = append(edit.columns, "performance_fee_pct")
		}
		return edit, nil
	})
	if errors.Is(err, store.ErrConflict) {
		err = errNameTaken.Wrap(err)
	}
	return row, err
}

// changeTrader locks a trader, applies one change guarded by the state it was read in, and writes the audit event; it works even while copy trading is switched off.
func (s *service) changeTrader(ctx context.Context, who caller, id uuid.UUID, action string, change traderChange) (model.CopyTrader, error) {
	var row model.CopyTrader
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		if row, err = findTrader(ctx, tx, who.appID, id, lockUpdate); err != nil {
			return notFoundAs(err, "trader not found")
		}
		before := row
		edit, err := change(ctx, tx, &row)
		if err != nil || len(edit.columns) == 0 {
			return err
		}
		if err := saveTrader(ctx, tx, &row, before.Status, edit.columns...); err != nil {
			return err
		}
		after := toTraderSnapshot(row)
		after.NameChanged = slices.Contains(edit.columns, "public_name")
		after.FollowsStopped = edit.followsStopped
		event := audit.App(who.appID, who.actor, action, targetTrader, row.ID.String())
		if err := audit.Record(ctx, tx, event.With(toTraderSnapshot(before), after)); err != nil {
			return err
		}
		return announceListed(ctx, tx, before, row)
	})
	return row, err
}

// announceListed queues copy.trader.listed when a trader moved from review to listed, once per trader; any other change queues nothing.
func announceListed(ctx context.Context, tx bun.Tx, before, row model.CopyTrader) error {
	if before.Status != traderInReview || row.Status != traderListed {
		return nil
	}
	return outbox.Enqueue(ctx, tx, row.AppID, topicTraderListed, dedupeKey(row.ID, topicTraderListed), toTraderResponse(row))
}

// rename sets a new public name on the trader when one is given and it differs, and reports whether it changed.
func rename(ctx context.Context, tx bun.Tx, t *model.CopyTrader, raw *string) (bool, error) {
	if raw == nil {
		return false, nil
	}
	name, err := cleanName(*raw)
	if err != nil {
		return false, err
	}
	if t.PublicName != nil && *t.PublicName == name {
		return false, nil
	}
	taken, err := nameTaken(ctx, tx, t.AppID, name, t.ID)
	if err != nil {
		return false, err
	}
	if taken {
		return false, errNameTaken
	}
	t.PublicName = &name
	return true, nil
}

// reprice sets a new fee on the trader when one is given, the settings allow it and it differs, and reports whether it changed.
func reprice(ctx context.Context, tx bun.Tx, t *model.CopyTrader, fee *decimal.Decimal) (bool, error) {
	if fee == nil {
		return false, nil
	}
	settings, err := rulesInForce(ctx, tx, t.AppID)
	if err != nil {
		return false, err
	}
	if err := checkTraderFee(settings, fee); err != nil {
		return false, err
	}
	if t.PerformanceFeePct != nil && t.PerformanceFeePct.Equal(*fee) {
		return false, nil
	}
	t.PerformanceFeePct = fee
	return true, nil
}

// mayTrade returns an error unless the customer is in good standing and meets the tier and account age the settings ask of traders.
func mayTrade(c model.Customer, settings model.CopySettings) error {
	if err := eligibleCustomer(c); err != nil {
		return err
	}
	if c.Tier < settings.MinTier {
		return httperror.Unprocessable("the customer's tier is below the minimum for traders")
	}
	if !olderThan(c.FirstSeenAt, settings.MinAccountAgeDays) {
		return httperror.Unprocessable("the customer's account is too new to be a trader")
	}
	return nil
}

// meetsMinimums makes sure a customer has the balance and 30-day volume the app asks of traders, reading them from the wallet only when the app asks for any.
func (s *service) meetsMinimums(ctx context.Context, appID int, customerID uuid.UUID, settings model.CopySettings) error {
	if !settings.MinEquityUSD.IsPositive() && !settings.MinVolume30dUSD.IsPositive() {
		return nil
	}
	if !s.wallet.Configured() {
		return httperror.New(http.StatusServiceUnavailable, "wallet_not_configured", "the wallet service is needed to check the app's minimum balance and volume for traders")
	}
	summary, err := (clients{wallet: s.wallet}).summary(ctx, appID, customerID)
	if err != nil {
		return err
	}
	if summary.Equity.LessThan(settings.MinEquityUSD) {
		return httperror.Unprocessable("the customer's balance is below the app's minimum for traders")
	}
	if summary.Volume30d.LessThan(settings.MinVolume30dUSD) {
		return httperror.Unprocessable("the customer's 30-day trading volume is below the app's minimum for traders")
	}
	return nil
}

// checkTraderFee makes sure a trader's own fee is allowed by the settings and under their cap.
func checkTraderFee(settings model.CopySettings, fee *decimal.Decimal) error {
	if fee == nil {
		return nil
	}
	if !settings.TradersSetFee {
		return httperror.Unprocessable("traders may not set their own fee in this app")
	}
	if err := httpapi.CheckDecimals(httpapi.PctRule("performance_fee_pct", fee, 50)); err != nil {
		return err
	}
	if settings.TraderFeeMaxPct != nil && fee.GreaterThan(*settings.TraderFeeMaxPct) {
		return httperror.Unprocessable("performance_fee_pct may not exceed the app's limit of " + settings.TraderFeeMaxPct.String())
	}
	return nil
}

// registeredAlready returns an error when the customer's existing trader was delisted, since that is final.
func registeredAlready(t model.CopyTrader) error {
	if t.Status == traderDelisted {
		return httperror.Conflict("this customer was delisted as a trader and cannot be registered again")
	}
	return nil
}

// wrongState is the answer when a change does not apply to the state the row is in.
func wrongState(target, status string) error {
	return httperror.Conflict("this cannot be done while the " + target + " is " + status)
}
