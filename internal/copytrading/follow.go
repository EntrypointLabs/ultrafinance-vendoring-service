// Follows: one copier copying one trader. Starting a follow locks the copier's customer row, hands back a live
// follow if one already exists, checks the request against the settings in force and inserts with "do nothing
// on conflict". Pause, resume and stop lock the follow row and only save while its status is unchanged. Every
// real change writes an audit event in the same transaction; starting and stopping also queue a message.

package copytrading

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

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

// followChange edits a follow row that is locked for the change and returns the columns it touched; none means nothing changed.
type followChange func(f *model.CopyFollow) ([]string, error)

// follow returns one of the app's follows.
func (s *service) follow(ctx context.Context, appID int, id uuid.UUID) (model.CopyFollow, error) {
	row, err := findFollow(ctx, s.db, appID, id, lockNone)
	return row, notFoundAs(err, "follow not found")
}

// follows returns one page of the app's follows.
func (s *service) follows(ctx context.Context, appID int, f followFilter, page store.Page) ([]model.CopyFollow, error) {
	return listFollows(ctx, s.db, appID, f, page)
}

// startFollow makes a copier follow a trader and reports whether a row was added; a copier already following gets that follow back.
func (s *service) startFollow(ctx context.Context, who caller, req followRequest) (model.CopyFollow, bool, error) {
	if err := s.requireEnabled(ctx, who.appID); err != nil {
		return model.CopyFollow{}, false, err
	}
	var row model.CopyFollow
	created := false
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		copier, err := findCustomer(ctx, tx, who.appID, req.CopierCustomerID, lockQueue)
		if err != nil {
			return notFoundAs(err, "customer not found")
		}
		row, err = findLiveFollow(ctx, tx, who.appID, copier.ID, req.CopyTraderID)
		if err == nil || !errors.Is(err, store.ErrNotFound) {
			return err
		}
		settings, err := rulesInForce(ctx, tx, who.appID)
		if err != nil {
			return err
		}
		if row, err = newFollow(who.appID, req, settings); err != nil {
			return err
		}
		if err := checkParties(ctx, tx, copier, req.CopyTraderID, settings); err != nil {
			return err
		}
		if err := checkCapacity(ctx, tx, row, settings); err != nil {
			return err
		}
		if created, err = insertFollow(ctx, tx, &row); err != nil {
			return err
		}
		if !created {
			row, err = findLiveFollow(ctx, tx, who.appID, copier.ID, req.CopyTraderID)
			return err
		}
		return announceFollow(ctx, tx, who, "copy_follow.started", topicFollowStarted, nil, row)
	})
	return row, created, err
}

// pauseFollow stops copying new trades for a follow until it is resumed.
func (s *service) pauseFollow(ctx context.Context, who caller, id uuid.UUID) (model.CopyFollow, error) {
	return s.changeFollow(ctx, who, id, "copy_follow.paused", func(f *model.CopyFollow) ([]string, error) {
		switch f.Status {
		case followPaused:
			return nil, nil
		case followActive:
			f.Status = followPaused
			return []string{"status"}, nil
		}
		return nil, wrongState(targetFollow, f.Status)
	})
}

// resumeFollow lets a paused follow copy trades again.
func (s *service) resumeFollow(ctx context.Context, who caller, id uuid.UUID) (model.CopyFollow, error) {
	if err := s.requireEnabled(ctx, who.appID); err != nil {
		return model.CopyFollow{}, err
	}
	return s.changeFollow(ctx, who, id, "copy_follow.resumed", func(f *model.CopyFollow) ([]string, error) {
		switch f.Status {
		case followActive:
			return nil, nil
		case followPaused:
			f.Status = followActive
			return []string{"status"}, nil
		}
		return nil, wrongState(targetFollow, f.Status)
	})
}

// stopFollow ends a follow for good and records why.
func (s *service) stopFollow(ctx context.Context, who caller, id uuid.UUID, reason string) (model.CopyFollow, error) {
	if err := httpapi.CheckReasonCode(reason); err != nil {
		return model.CopyFollow{}, err
	}
	return s.changeFollow(ctx, who, id, "copy_follow.stopped", func(f *model.CopyFollow) ([]string, error) {
		if f.Status == followStopped {
			return nil, nil
		}
		now := store.Now()
		f.Status, f.StoppedAt, f.StopReasonCode = followStopped, &now, &reason
		return []string{"status", "stopped_at", "stop_reason_code"}, nil
	})
}

// changeFollow locks a follow, applies one change guarded by the state it was read in, and writes the audit event; it works even while copy trading is switched off.
func (s *service) changeFollow(ctx context.Context, who caller, id uuid.UUID, action string, change followChange) (model.CopyFollow, error) {
	var row model.CopyFollow
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		if row, err = findFollow(ctx, tx, who.appID, id, lockUpdate); err != nil {
			return notFoundAs(err, "follow not found")
		}
		before := row
		columns, err := change(&row)
		if err != nil || len(columns) == 0 {
			return err
		}
		if err := saveFollow(ctx, tx, &row, before.Status, columns...); err != nil {
			return err
		}
		topic := ""
		if row.Status == followStopped {
			topic = topicFollowStopped
		}
		return announceFollow(ctx, tx, who, action, topic, toFollowResponse(before), row)
	})
	return row, err
}

// announceFollow writes the audit event for a follow change and, when a topic is given, queues the message about it.
func announceFollow(ctx context.Context, tx bun.Tx, who caller, action, topic string, before any, row model.CopyFollow) error {
	after := toFollowResponse(row)
	event := audit.App(who.appID, who.actor, action, targetFollow, row.ID.String())
	if err := audit.Record(ctx, tx, event.With(before, after)); err != nil {
		return err
	}
	if topic == "" {
		return nil
	}
	return outbox.Enqueue(ctx, tx, who.appID, topic, dedupeKey(row.ID, topic), after)
}

// checkParties makes sure the copier may copy, the trader is open to copiers and the copier is under the limit of traders.
func checkParties(ctx context.Context, tx bun.Tx, copier model.Customer, traderID uuid.UUID, settings model.CopySettings) error {
	if err := eligibleCustomer(copier); err != nil {
		return err
	}
	trader, err := findTrader(ctx, tx, copier.AppID, traderID, lockShare)
	if err != nil {
		return notFoundAs(err, "trader not found")
	}
	if trader.CustomerID == copier.ID {
		return httperror.Unprocessable("a trader cannot copy themself")
	}
	if trader.Status != traderListed {
		return httperror.Unprocessable("this trader is not open to new copiers")
	}
	if settings.MaxTraders == nil {
		return nil
	}
	following, err := countLiveFollows(ctx, tx, copier.AppID, copier.ID)
	if err != nil {
		return err
	}
	if following >= int64(*settings.MaxTraders) {
		return httperror.Unprocessable("the copier already follows the most traders this app allows")
	}
	return nil
}

// checkCapacity makes sure the follow's amount fits in what is left of the trader's capacity, counting every live follow's amount.
func checkCapacity(ctx context.Context, tx bun.Tx, row model.CopyFollow, settings model.CopySettings) error {
	if settings.TraderCapacityUSD == nil || row.AmountUSD == nil {
		return nil
	}
	taken, err := liveAllocation(ctx, tx, row.AppID, row.CopyTraderID)
	if err != nil {
		return err
	}
	if taken.Add(*row.AmountUSD).GreaterThan(*settings.TraderCapacityUSD) {
		return httperror.Unprocessable("the trader has no capacity left for this amount; at most " + decimal.Max(settings.TraderCapacityUSD.Sub(taken), decimal.Zero).String() + " is left")
	}
	return nil
}

// newFollow checks a follow request against the table's rules and the settings in force and builds the row.
func newFollow(appID int, req followRequest, settings model.CopySettings) (model.CopyFollow, error) {
	row := model.CopyFollow{
		AppID:                    appID,
		ID:                       store.NewID(),
		CopierCustomerID:         req.CopierCustomerID,
		CopyTraderID:             req.CopyTraderID,
		SettingsVersion:          settings.Version,
		Mode:                     req.Mode,
		AmountUSD:                req.AmountUSD,
		Ratio:                    req.Ratio,
		HighWaterMarkUSD:         decimal.Zero,
		TermsVersion:             strings.TrimSpace(req.TermsVersion),
		RiskDisclosureAcceptedAt: req.RiskDisclosureAcceptedAt.UTC().Truncate(time.Microsecond),
		Status:                   followActive,
	}
	if row.TermsVersion == "" {
		return row, httperror.Unprocessable("terms_version is required")
	}
	if row.RiskDisclosureAcceptedAt.After(store.Now()) {
		return row, httperror.Unprocessable("risk_disclosure_accepted_at must not be in the future")
	}
	if err := checkSizing(row, settings); err != nil {
		return row, err
	}
	var err error
	if row.MaxLeverage, err = capDecimal(leverageRule("max_leverage", req.MaxLeverage), settings.MaxLeverage); err != nil {
		return row, err
	}
	if row.StopLossPct, err = capDecimal(httpapi.PctRule("stop_loss_pct", req.StopLossPct, 100), settings.StopLossPct); err != nil {
		return row, err
	}
	row.MaxSlippageBps, err = capInt("max_slippage_bps", req.MaxSlippageBps, settings.MaxSlippageBps)
	return row, err
}

// checkSizing makes sure the follow's mode is allowed and that its amount or ratio is present, in range and above the minimum.
func checkSizing(row model.CopyFollow, settings model.CopySettings) error {
	allowed := map[string]bool{
		modeProportional: settings.ModeProportional,
		modeRatio:        settings.ModeRatio,
		modeFixed:        settings.ModeFixed,
	}
	if !allowed[row.Mode] {
		return httperror.Unprocessable("this app does not allow the " + row.Mode + " mode")
	}
	if row.Mode == modeRatio && row.Ratio == nil {
		return httperror.Unprocessable("ratio is required in ratio mode")
	}
	if row.Mode != modeRatio && row.AmountUSD == nil {
		return httperror.Unprocessable("amount_usd is required in " + row.Mode + " mode")
	}
	err := httpapi.CheckDecimals(
		httpapi.DecimalRule{Name: "amount_usd", Value: row.AmountUSD, Min: decimal.New(1, -2), Max: decimal.NewFromInt(maxWholeUSD), Places: 2},
		httpapi.DecimalRule{Name: "ratio", Value: row.Ratio, Min: decimal.New(1, -4), Max: decimal.New(maxRatioX10000, -4), Places: 4},
	)
	if err != nil {
		return err
	}
	if row.AmountUSD != nil && row.AmountUSD.LessThan(settings.MinCopyUSD) {
		return httperror.Unprocessable("amount_usd is below the app's minimum of " + settings.MinCopyUSD.String())
	}
	return nil
}

// capDecimal returns the copier's own limit, or the app's when none was given, and refuses one looser than the app's.
func capDecimal(rule httpapi.DecimalRule, limit *decimal.Decimal) (*decimal.Decimal, error) {
	if rule.Value == nil {
		return limit, nil
	}
	if err := httpapi.CheckDecimals(rule); err != nil {
		return nil, err
	}
	if limit != nil && rule.Value.GreaterThan(*limit) {
		return nil, httperror.Unprocessable(rule.Name + " may not exceed the app's limit of " + limit.String())
	}
	return rule.Value, nil
}

// capInt returns the copier's own whole-number limit, or the app's when none was given, and refuses one looser than the app's.
func capInt(name string, wanted, limit *int) (*int, error) {
	if wanted == nil {
		return limit, nil
	}
	if limit != nil && *wanted > *limit {
		return nil, httperror.Unprocessable(name + " may not exceed the app's limit of " + strconv.Itoa(*limit))
	}
	return wanted, nil
}

// stoppedMessages builds one queue message per stopped follow so workers and webhooks hear about each of them.
func stoppedMessages(follows []model.CopyFollow) ([]model.Outbox, error) {
	messages := make([]model.Outbox, 0, len(follows))
	for _, f := range follows {
		payload, err := json.Marshal(toFollowResponse(f))
		if err != nil {
			return nil, fmt.Errorf("copytrading: encoding stopped follow: %w", err)
		}
		messages = append(messages, model.Outbox{
			AppID:     f.AppID,
			ID:        store.NewID(),
			Topic:     topicFollowStopped,
			DedupeKey: dedupeKey(f.ID, topicFollowStopped),
			Payload:   payload,
		})
	}
	return messages, nil
}

// dedupeKey names a follow's message on a topic so the same change is only queued once.
func dedupeKey(id uuid.UUID, topic string) string {
	return id.String() + ":" + topic
}
