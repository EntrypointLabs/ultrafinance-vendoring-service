// Copy order legs from decision to outcome. A leg is planned once per follow and fill and stored as pending or as
// skipped with its reason. A pending leg is sent to routing as an immediate-or-cancel limit order at the band price
// under the key "copy:<leg id>:<attempt>", so a resend of the same attempt replays routing's answer instead of placing
// again. A fill updates the position, the follow's figures and fees in one transaction.

package copytrading

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/outbox"
	"github.com/EntrypointLabs/ultrafinance-kit/worker"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the states of a copy order leg.
const (
	orderPending = "pending"
	orderFilled  = "filled"
	orderSkipped = "skipped"
	orderUnknown = "unknown"
)

// These are the reasons a leg is skipped or left unknown; a leg routing refused carries routing's own code instead.
const (
	reasonProductOff      = "product_off"
	reasonNotSupported    = "market_not_supported"
	reasonPositionUnknown = "position_unknown"
	reasonFollowPaused    = "follow_paused"
	reasonFollowStopped   = "follow_stopped"
	reasonTraderPaused    = "trader_paused"
	reasonLeaderEquity    = "leader_below_min_equity"
	reasonSizing          = "size_unavailable"
	reasonOverAllocation  = "over_allocation"
	reasonCapacity        = "trader_capacity"
	reasonBelowLot        = "below_lot_size"
	reasonNoPosition      = "no_copied_position"
	reasonNoAccount       = "no_account"
	reasonNotFilled       = "not_filled"
	reasonUnavailable     = "venue_unavailable"
	reasonOutcomeUnknown  = "outcome_unknown"
	reasonStopLoss        = "stop_loss"
)

// codeRejected is routing's code for an order the venue turned down, which for an immediate order usually means nothing matched in the band.
const codeRejected = "rejected"

// These are the queue topics of copy order outcomes.
const (
	topicOrderPlaced  = "copy.order.placed"
	topicOrderSkipped = "copy.order.skipped"
)

// These are how soon a leg is tried again after an answer that asks for patience, and the longest wait between tries.
const (
	busyRetry     = 2 * time.Second
	firstRetry    = time.Second
	maxRetryDelay = 15 * time.Second
)

// outcome is what one placement attempt came to.
type outcome int

// These are the outcomes a placement attempt can have.
const (
	outcomeFilled outcome = iota
	outcomeNotFilled
	outcomeBusy
	outcomeTransient
	outcomeNoAnswer
	outcomeUnknown
	outcomeRefused
)

// plan decides every leg of one fill for one follow: pending with a size, or skipped with the reason.
func (p *pass) plan(ctx context.Context, fl model.CopyFollow, t model.CopyTrader, f leaderFill) ([]model.CopyOrder, error) {
	price, _ := decimal.NewFromString(f.Price)
	size, _ := decimal.NewFromString(f.Size)
	side := ""
	if f.Side != nil {
		side = *f.Side
	}
	var start *decimal.Decimal
	if f.StartPosition != nil {
		if v, err := decimal.NewFromString(*f.StartPosition); err == nil {
			start = &v
		}
	}
	legs, known := splitFill(side, size, start)
	reason := p.fillReason(f, known)
	if reason != "" {
		if len(legs) == 0 {
			legs = []leaderLeg{{leg: legGrow, action: actionOpen, side: side}}
		}
		out := make([]model.CopyOrder, 0, len(legs))
		for _, l := range legs {
			out = append(out, p.newLeg(fl, f, l, price, reason))
		}
		return out, nil
	}
	lot, tick, err := p.stepsOf(ctx, f.Venue, f.Symbol)
	if err != nil {
		return nil, err
	}
	bps := capOf(fl.MaxSlippageBps, p.settings.MaxSlippageBps)
	out := make([]model.CopyOrder, 0, len(legs))
	for _, l := range legs {
		o := p.newLeg(fl, f, l, bandPrice(price, l.side, bps, tick), "")
		if l.leg == legShrink {
			err = p.sizeShrink(ctx, fl, l, lot, &o)
		} else {
			err = p.sizeGrow(ctx, fl, t, l, price, lot, &o)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, nil
}

// fillReason says why no leg of a fill can be copied, or nothing when it can.
func (p *pass) fillReason(f leaderFill, known bool) string {
	product := productOfFill(f.Venue, f.Symbol)
	allowed := map[string]bool{productPerps: p.settings.CopyPerps, productSpot: p.settings.CopySpot}
	switch {
	case !allowed[product]:
		return reasonProductOff
	case f.Venue != venueHyperliquid || product != productPerps:
		return reasonNotSupported
	case !known:
		return reasonPositionUnknown
	}
	return ""
}

// newLeg builds a leg of a fill for a follow, pending or skipped with the reason.
func (p *pass) newLeg(fl model.CopyFollow, f leaderFill, l leaderLeg, limit decimal.Decimal, reason string) model.CopyOrder {
	o := model.CopyOrder{
		AppID:          p.appID,
		ID:             store.NewID(),
		FollowID:       fl.ID,
		LeaderFillRef:  f.ExternalRef,
		Leg:            l.leg,
		Action:         l.action,
		Venue:          f.Venue,
		Symbol:         f.Symbol,
		Side:           l.side,
		Size:           decimal.Zero,
		LimitPrice:     limit,
		ReduceOnly:     l.leg == legShrink,
		Status:         orderPending,
		Attempt:        1,
		NextAttemptAt:  p.now,
		RetryUntil:     p.now.Add(p.retryWindow()),
		LeaderFilledAt: f.FilledAt,
	}
	if o.Side == "" {
		o.Side = sideBuy
	}
	if !o.LimitPrice.IsPositive() {
		o.LimitPrice = decimal.New(1, -18)
	}
	if reason != "" {
		o.Status, o.ReasonCode = orderSkipped, &reason
	}
	return o
}

// skip marks a planned leg skipped with the reason.
func skip(o *model.CopyOrder, reason string) {
	o.Status, o.ReasonCode = orderSkipped, &reason
}

// sizeShrink sizes a leg that shrinks the follow's own copied position by the share the leader shrank theirs, counting legs still waiting to be placed.
func (p *pass) sizeShrink(ctx context.Context, fl model.CopyFollow, l leaderLeg, lot decimal.Decimal, o *model.CopyOrder) error {
	position, err := heldPosition(ctx, p.e.db, p.appID, fl.ID, o.Venue, o.Symbol)
	if err != nil {
		return err
	}
	if position.IsZero() || position.IsPositive() != (l.side == sideSell) {
		skip(o, reasonNoPosition)
		return nil
	}
	held := position.Abs()
	size := floorToStep(shrinkSize(l, held), lot)
	if l.action == actionClose {
		size = held
	}
	if !size.IsPositive() {
		skip(o, reasonBelowLot)
		return nil
	}
	o.Size = size
	return nil
}

// sizeGrow sizes a leg that opens or grows a position by the follow's mode, cut to its allocation and leverage and the trader's capacity.
func (p *pass) sizeGrow(ctx context.Context, fl model.CopyFollow, t model.CopyTrader, l leaderLeg, price, lot decimal.Decimal, o *model.CopyOrder) error {
	switch {
	case fl.Status == followPaused:
		skip(o, reasonFollowPaused)
		return nil
	case t.Status == traderPaused:
		skip(o, reasonTraderPaused)
		return nil
	}
	leader, err := p.summaryOf(ctx, t.CustomerID)
	if err != nil {
		return err
	}
	if leader.Equity.LessThan(p.settings.MinEquityUSD) {
		skip(o, reasonLeaderEquity)
		return nil
	}
	want, ok := openSize(fl.Mode, l.size, price, fl.AmountUSD, fl.Ratio, leader.Equity)
	if !ok {
		skip(o, reasonSizing)
		return nil
	}
	copier, err := p.summaryOf(ctx, fl.CopierCustomerID)
	if err != nil {
		return err
	}
	used, err := exposure(ctx, p.e.db, p.appID, exposureOfFollow, fl.ID)
	if err != nil {
		return err
	}
	leverage := decimal.NewFromInt(1)
	if lev := capDecimalOf(fl.MaxLeverage, p.settings.MaxLeverage); lev != nil {
		leverage = *lev
	}
	size := roomFor(want, o.LimitPrice, capitalOf(fl, p.settings, copier.Equity).Mul(leverage).Sub(used))
	if !size.IsPositive() {
		skip(o, reasonOverAllocation)
		return nil
	}
	if p.settings.TraderCapacityUSD != nil {
		taken, err := exposure(ctx, p.e.db, p.appID, exposureOfTrader, t.ID)
		if err != nil {
			return err
		}
		if size = roomFor(size, o.LimitPrice, p.settings.TraderCapacityUSD.Sub(taken)); !size.IsPositive() {
			skip(o, reasonCapacity)
			return nil
		}
	}
	if size = floorToStep(size, lot); !size.IsPositive() {
		skip(o, reasonBelowLot)
		return nil
	}
	o.Size = size
	return nil
}

// capitalOf is the USD a follow copies with: its amount, or the copier's balance in ratio mode, never more than the app's share of the copier's balance.
func capitalOf(fl model.CopyFollow, settings model.CopySettings, equity decimal.Decimal) decimal.Decimal {
	capital := equity
	if fl.Mode != modeRatio && fl.AmountUSD != nil {
		capital = *fl.AmountUSD
	}
	if settings.MaxAllocPct != nil {
		capital = decimal.Min(capital, equity.Mul(*settings.MaxAllocPct).Div(decimal.NewFromInt(100)))
	}
	return decimal.Max(capital, decimal.Zero)
}

// capOf returns the follow's own whole-number limit, or the app's when the follow has none.
func capOf(own, app *int) int {
	if own != nil {
		return *own
	}
	if app != nil {
		return *app
	}
	return 0
}

// capDecimalOf returns the follow's own limit, or the app's when the follow has none.
func capDecimalOf(own, app *decimal.Decimal) *decimal.Decimal {
	if own != nil {
		return own
	}
	return app
}

// placeDue sends every leg whose time has come, oldest first.
func (p *pass) placeDue(ctx context.Context) error {
	orders, err := dueOrders(ctx, p.e.db, p.appID, p.now, maxDueOrders)
	if err != nil {
		return err
	}
	var errs []error
	for _, o := range orders {
		if ctx.Err() != nil {
			break
		}
		errs = append(errs, p.placeOne(ctx, o))
	}
	return errors.Join(errs...)
}

// placeOne sends one leg to routing and records what came of it.
func (p *pass) placeOne(ctx context.Context, o model.CopyOrder) error {
	fl, err := findFollow(ctx, p.e.db, p.appID, o.FollowID, lockNone)
	if err != nil {
		return err
	}
	if fl.Status == followStopped && !o.ReduceOnly {
		return p.finish(ctx, o, orderSkipped, reasonFollowStopped)
	}
	account, err := p.accountOf(ctx, fl.CopierCustomerID)
	if err != nil {
		return err
	}
	if account == "" {
		return p.finish(ctx, o, orderSkipped, reasonNoAccount)
	}
	key := "copy:" + o.ID.String() + ":" + strconv.Itoa(o.Attempt)
	status, res, err := p.e.c.place(ctx, o.Venue, key, placeRequest{
		Account: account, Symbol: o.Symbol, Side: o.Side, Type: orderTypeLimit, Size: o.Size.String(),
		Price: o.LimitPrice.String(), ReduceOnly: o.ReduceOnly, TIF: tifIOC, ClientID: key,
	})
	switch what, code := classify(status, res, err); what {
	case outcomeFilled:
		return p.applyFill(ctx, o, res)
	case outcomeNotFilled:
		if *p.settings.FailureHandling == failureRetry && p.now.Before(o.RetryUntil) {
			return p.later(ctx, o, o.Attempt+1, worker.Backoff(firstRetry, maxRetryDelay, o.Attempt))
		}
		return p.finish(ctx, o, orderSkipped, reasonNotFilled)
	case outcomeBusy:
		return p.later(ctx, o, o.Attempt, busyRetry)
	case outcomeTransient, outcomeNoAnswer:
		if p.now.Before(o.RetryUntil) {
			return p.later(ctx, o, o.Attempt, worker.Backoff(firstRetry, maxRetryDelay, o.Attempt))
		}
		if what == outcomeNoAnswer {
			return p.finish(ctx, o, orderUnknown, reasonOutcomeUnknown)
		}
		return p.finish(ctx, o, orderSkipped, reasonUnavailable)
	case outcomeUnknown:
		return p.finish(ctx, o, orderUnknown, reasonOutcomeUnknown)
	default:
		return p.finish(ctx, o, orderSkipped, code)
	}
}

// classify turns routing's answer into an outcome and, for a refusal, routing's code.
func classify(status int, res placeResult, err error) (outcome, string) {
	if err != nil {
		var ue *url.Error
		var he *httperror.Error
		code := ""
		if errors.As(err, &he) {
			code = he.Code
		}
		switch {
		case errors.As(err, &ue):
			return outcomeNoAnswer, ""
		case status == http.StatusConflict:
			return outcomeBusy, ""
		case status == http.StatusUnprocessableEntity && code == codeRejected:
			return outcomeNotFilled, ""
		case status == http.StatusTooManyRequests || status >= http.StatusInternalServerError:
			return outcomeTransient, ""
		}
		return outcomeRefused, code
	}
	if status == http.StatusAccepted {
		return outcomeUnknown, ""
	}
	if filled, _ := decimal.NewFromString(res.Filled); res.Status == statusFilled || filled.IsPositive() {
		return outcomeFilled, ""
	}
	return outcomeNotFilled, ""
}

// later keeps a leg pending and tries it again after the wait, under the given attempt.
func (p *pass) later(ctx context.Context, o model.CopyOrder, attempt int, wait time.Duration) error {
	o.Attempt, o.NextAttemptAt = attempt, p.now.Add(wait)
	return updateOrder(ctx, p.e.db, &o, "attempt", "next_attempt_at")
}

// finish ends a leg as skipped or unknown with the reason, and announces a skip.
func (p *pass) finish(ctx context.Context, o model.CopyOrder, status, reason string) error {
	if reason == "" {
		reason = reasonUnavailable
	}
	o.Status, o.ReasonCode = status, &reason
	return store.InTx(ctx, p.e.db, func(ctx context.Context, tx bun.Tx) error {
		if err := updateOrder(ctx, tx, &o, "status", "reason_code"); err != nil {
			return err
		}
		if status != orderSkipped {
			return nil
		}
		return outbox.Enqueue(ctx, tx, p.appID, topicOrderSkipped, o.ID.String(), toOrderResponse(o))
	})
}

// applyFill records a filled leg: the position, the follow's figures, a performance fee when a position closes, and the stop loss.
func (p *pass) applyFill(ctx context.Context, o model.CopyOrder, res placeResult) error {
	filled, _ := decimal.NewFromString(res.Filled)
	px, _ := decimal.NewFromString(res.FilledAvg)
	if !filled.IsPositive() || !px.IsPositive() {
		filled, px = o.Size, o.LimitPrice
	}
	return store.InTx(ctx, p.e.db, func(ctx context.Context, tx bun.Tx) error {
		fl, err := findFollow(ctx, tx, p.appID, o.FollowID, lockUpdate)
		if err != nil {
			return err
		}
		pnl, closed, err := movePosition(ctx, tx, o, filled, px)
		if err != nil {
			return err
		}
		now := p.now
		o.Status, o.FilledSize, o.FilledPrice, o.RealizedPnlUSD, o.FilledAt = orderFilled, filled, &px, pnl, &now
		if res.OrderID != "" {
			o.VenueOrderID = &res.OrderID
		}
		if err := updateOrder(ctx, tx, &o, "status", "filled_size", "filled_price", "realized_pnl_usd", "filled_at", "venue_order_id"); err != nil {
			return err
		}
		if err := outbox.Enqueue(ctx, tx, p.appID, topicOrderPlaced, o.ID.String(), toOrderResponse(o)); err != nil {
			return err
		}
		copier, err := p.summaryOf(ctx, fl.CopierCustomerID)
		if err != nil {
			copier = tradingSummary{}
		}
		recordResult(&fl, filled.Mul(px), pnl, capitalOf(fl, p.settings, copier.Equity))
		if closed {
			if err := p.closedPositionFee(ctx, tx, &fl, o); err != nil {
				return err
			}
		}
		if err := saveFollowFigures(ctx, tx, &fl); err != nil {
			return err
		}
		return p.stopLoss(ctx, tx, fl)
	})
}

// recordResult adds one fill to a follow's copied fills, volume and result, and works out its drawdown against its capital.
func recordResult(fl *model.CopyFollow, volume, pnl, capital decimal.Decimal) {
	fl.CopiedFills++
	fl.CopiedVolumeUSD = fl.CopiedVolumeUSD.Add(volume).Round(2)
	fl.RealizedPnlUSD = fl.RealizedPnlUSD.Add(pnl)
	fl.PeakPnlUSD = decimal.Max(fl.PeakPnlUSD, fl.RealizedPnlUSD)
	fl.DrawdownPct = drawdownPct(fl.PeakPnlUSD, fl.RealizedPnlUSD, capital)
	fl.MaxDrawdownPct = decimal.Max(fl.MaxDrawdownPct, fl.DrawdownPct)
}

// drawdownPct is how far a result has fallen from its best, as a share of the money at that best, between 0 and 100.
func drawdownPct(peak, now, base decimal.Decimal) decimal.Decimal {
	at := base.Add(peak)
	if !at.IsPositive() {
		return decimal.Zero
	}
	pct := peak.Sub(now).Div(at).Mul(decimal.NewFromInt(100)).Round(2)
	return decimal.Min(decimal.Max(pct, decimal.Zero), decimal.NewFromInt(100))
}

// stopLoss stops a follow whose drawdown reached its stop loss and announces it.
func (p *pass) stopLoss(ctx context.Context, tx bun.Tx, fl model.CopyFollow) error {
	if fl.StopLossPct == nil || fl.Status == followStopped || fl.DrawdownPct.LessThan(*fl.StopLossPct) {
		return nil
	}
	before := toFollowResponse(fl)
	now, reason := p.now, reasonStopLoss
	fl.Status, fl.StoppedAt, fl.StopReasonCode = followStopped, &now, &reason
	if err := saveFollow(ctx, tx, &fl, before.Status, "status", "stopped_at", "stop_reason_code"); err != nil {
		return err
	}
	who := caller{appID: p.appID, actor: engineActor}
	return announceFollow(ctx, tx, who, "copy_follow.stopped", topicFollowStopped, before, fl)
}

// pauseForRule pauses a listed trader the engine found outside the app's rules, with the rule as the reason.
func pauseForRule(ctx context.Context, tx bun.Tx, t *model.CopyTrader, reason string, now time.Time) error {
	before := toTraderSnapshot(*t)
	t.Status, t.PausedAt, t.PauseReasonCode = traderPaused, &now, &reason
	if err := saveTrader(ctx, tx, t, traderListed, "status", "paused_at", "pause_reason_code"); err != nil {
		return err
	}
	event := audit.App(t.AppID, engineActor, "copy_trader.paused", targetTrader, t.ID.String())
	return audit.Record(ctx, tx, event.With(before, toTraderSnapshot(*t)))
}
