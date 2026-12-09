// Copy fees. Fees follow the terms of the settings version a follow started under. A performance fee is charged only
// on realised result above the follow's high-water mark: when a copied position closes, or at the end of each week or
// month for those schedules. Subscriptions are charged per calendar month and management fees per day on the
// allocation. Each fee is one row keyed by follow, kind and period, posted to the wallet ledger under its own id, and
// paid to the trader and the business once its settle_after time has passed.

package copytrading

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the kinds of copy fee.
const (
	feePerformance  = "performance"
	feeSubscription = "subscription"
	feeManagement   = "management"
)

// These are the fee states.
const (
	feeAccrued  = "accrued"
	feeSettled  = "settled"
	feeUnfunded = "unfunded"
)

// These are the settlement schedules a business can choose.
const (
	settlePerTrade = "per_trade"
	settleWeekly   = "weekly"
	settleMonthly  = "monthly"
)

// These bound the fee work of one pass: days of management fee caught up per follow, and how long a stopped follow still gets its last performance fee.
const (
	maxFeeDays     = 31
	feeLookback    = 62 * 24 * time.Hour
	daysPerYear    = 365
	hundred        = 100
	dayLayout      = time.DateOnly
	monthLayout    = "2006-01"
	maxSettleGroup = 500
)

// settleAfter is when a fee charged at t is paid out under the schedule: at once, at the start of next week, or at the start of next month.
func settleAfter(schedule string, t time.Time) time.Time {
	switch schedule {
	case settleWeekly:
		return weekStart(t).AddDate(0, 0, 7)
	case settleMonthly:
		return monthStart(t).AddDate(0, 1, 0)
	}
	return t
}

// weekStart is the Monday at midnight UTC that starts t's week.
func weekStart(t time.Time) time.Time {
	day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	return day.AddDate(0, 0, -((int(day.Weekday()) + 6) % 7))
}

// monthStart is midnight UTC on the first day of t's month.
func monthStart(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// lastEndedPeriod is the start and end of the most recent week or month that has ended by now.
func lastEndedPeriod(schedule string, now time.Time) (time.Time, time.Time) {
	if schedule == settleMonthly {
		end := monthStart(now)
		return end.AddDate(0, -1, 0), end
	}
	end := weekStart(now)
	return end.AddDate(0, 0, -7), end
}

// performancePct is the performance fee a follow pays: the trader's own when the terms let traders set it, otherwise the app's.
func performancePct(terms model.CopySettings, t model.CopyTrader) decimal.Decimal {
	if terms.TradersSetFee && t.PerformanceFeePct != nil {
		return *t.PerformanceFeePct
	}
	return terms.PerformanceFeePct
}

// newFee builds a fee row with the trader's share of it and when it is paid out.
func newFee(fl model.CopyFollow, terms model.CopySettings, kind, period string, amount decimal.Decimal, at time.Time) model.CopyFee {
	amount = amount.Truncate(usdcDecimals)
	return model.CopyFee{
		AppID:       fl.AppID,
		ID:          store.NewID(),
		FollowID:    fl.ID,
		Kind:        kind,
		Period:      period,
		AmountUSD:   amount,
		TraderUSD:   amount.Mul(terms.TraderSharePct).Div(decimal.NewFromInt(hundred)).Truncate(usdcDecimals),
		Status:      feeAccrued,
		SettleAfter: settleAfter(terms.Settlement, at),
	}
}

// performanceFee charges the share of result above the high-water mark and raises the mark; nothing is charged at or under it.
func performanceFee(ctx context.Context, tx bun.IDB, fl *model.CopyFollow, terms model.CopySettings, t model.CopyTrader, period string, result decimal.Decimal, at time.Time) error {
	pct := performancePct(terms, t)
	gain := result.Sub(fl.HighWaterMarkUSD)
	if !gain.IsPositive() || !pct.IsPositive() {
		return nil
	}
	fee := newFee(*fl, terms, feePerformance, period, gain.Mul(pct).Div(decimal.NewFromInt(hundred)), at)
	if !fee.AmountUSD.IsPositive() {
		return nil
	}
	added, err := insertFee(ctx, tx, &fee)
	if err != nil || !added {
		return err
	}
	fl.HighWaterMarkUSD = result.Round(2)
	return nil
}

// closedPositionFee charges the performance fee of a follow whose copied position just closed, when it pays per closed position.
func (p *pass) closedPositionFee(ctx context.Context, tx bun.Tx, fl *model.CopyFollow, o model.CopyOrder) error {
	terms, err := p.termsOf(ctx, fl.SettingsVersion)
	if err != nil || terms.Settlement != settlePerTrade {
		return err
	}
	t, err := findTrader(ctx, tx, p.appID, fl.CopyTraderID, lockNone)
	if err != nil {
		return err
	}
	return performanceFee(ctx, tx, fl, terms, t, "close:"+o.ID.String(), fl.RealizedPnlUSD, p.now)
}

// chargeFees charges the fees that are due, posts them to the wallet and pays out the ones whose time has come.
func (p *pass) chargeFees(ctx context.Context) error {
	follows, err := feeFollows(ctx, p.e.db, p.appID, p.now.Add(-feeLookback))
	if err != nil {
		return err
	}
	var errs []error
	for _, fl := range follows {
		errs = append(errs, p.chargeFollow(ctx, fl))
	}
	errs = append(errs, p.postAccruals(ctx), p.settleDue(ctx))
	return errors.Join(errs...)
}

// chargeFollow adds the subscription, management and period performance fees one follow owes so far.
func (p *pass) chargeFollow(ctx context.Context, fl model.CopyFollow) error {
	terms, err := p.termsOf(ctx, fl.SettingsVersion)
	if err != nil {
		return err
	}
	return store.InTx(ctx, p.e.db, func(ctx context.Context, tx bun.Tx) error {
		row, err := findFollow(ctx, tx, p.appID, fl.ID, lockUpdate)
		if err != nil {
			return err
		}
		live := row.Status != followStopped
		if live && terms.SubscriptionUSD.IsPositive() {
			fee := newFee(row, terms, feeSubscription, p.now.Format(monthLayout), terms.SubscriptionUSD, p.now)
			if _, err := insertFee(ctx, tx, &fee); err != nil {
				return err
			}
		}
		if live {
			if err := p.managementFees(ctx, tx, &row, terms); err != nil {
				return err
			}
		}
		if terms.Settlement != settlePerTrade {
			if err := p.periodFee(ctx, tx, &row, terms); err != nil {
				return err
			}
		}
		return saveFollowFigures(ctx, tx, &row)
	})
}

// managementFees charges each whole UTC day since the last one charged, at the yearly rate on the follow's allocation.
func (p *pass) managementFees(ctx context.Context, tx bun.Tx, fl *model.CopyFollow, terms model.CopySettings) error {
	if !terms.ManagementFeePct.IsPositive() || fl.Mode == modeRatio || fl.AmountUSD == nil {
		return nil
	}
	today := p.now.Truncate(24 * time.Hour)
	day := fl.StartedAt.UTC().Truncate(24 * time.Hour)
	if fl.FeesChargedThrough != nil {
		day = fl.FeesChargedThrough.UTC().AddDate(0, 0, 1)
	}
	daily := fl.AmountUSD.Mul(terms.ManagementFeePct).Div(decimal.NewFromInt(hundred * daysPerYear))
	for n := 0; day.Before(today) && n < maxFeeDays; n++ {
		fee := newFee(*fl, terms, feeManagement, day.Format(dayLayout), daily, p.now)
		if fee.AmountUSD.IsPositive() {
			if _, err := insertFee(ctx, tx, &fee); err != nil {
				return err
			}
		}
		charged := day
		fl.FeesChargedThrough = &charged
		day = day.AddDate(0, 0, 1)
	}
	return nil
}

// periodFee charges the performance fee for the week or month that ended last, on the result realised by its end.
func (p *pass) periodFee(ctx context.Context, tx bun.Tx, fl *model.CopyFollow, terms model.CopySettings) error {
	start, end := lastEndedPeriod(terms.Settlement, p.now)
	if !fl.StartedAt.Before(end) || (fl.StoppedAt != nil && fl.StoppedAt.Before(start)) {
		return nil
	}
	result, err := resultBefore(ctx, tx, p.appID, fl.ID, end)
	if err != nil {
		return err
	}
	t, err := findTrader(ctx, tx, p.appID, fl.CopyTraderID, lockNone)
	if err != nil {
		return err
	}
	return performanceFee(ctx, tx, fl, terms, t, terms.Settlement+":"+start.Format(dayLayout), result, p.now)
}

// postAccruals posts every fee not yet in the ledger; a copier who cannot cover one leaves it unfunded.
func (p *pass) postAccruals(ctx context.Context) error {
	fees, err := unpostedFees(ctx, p.e.db, p.appID)
	if err != nil {
		return err
	}
	var errs []error
	for _, fee := range fees {
		fl, err := findFollow(ctx, p.e.db, p.appID, fee.FollowID, lockNone)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		err = p.e.c.accrue(ctx, p.appID, accrualRequest{Ref: "fee:" + fee.ID.String(), CustomerID: fl.CopierCustomerID, Amount: toUnits(fee.AmountUSD)})
		var he *httperror.Error
		if errors.As(err, &he) && he.Status == http.StatusPaymentRequired {
			errs = append(errs, markFeeUnfunded(ctx, p.e.db, fee))
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, markFeeAccrued(ctx, p.e.db, fee, p.now))
	}
	return errors.Join(errs...)
}

// settleDue pays out, follow by follow, the posted fees whose settle_after time has passed.
func (p *pass) settleDue(ctx context.Context) error {
	fees, err := dueFees(ctx, p.e.db, p.appID, p.now, maxSettleGroup)
	if err != nil {
		return err
	}
	groups := map[uuid.UUID][]model.CopyFee{}
	for _, fee := range fees {
		groups[fee.FollowID] = append(groups[fee.FollowID], fee)
	}
	var errs []error
	for followID, group := range groups {
		errs = append(errs, p.settleGroup(ctx, followID, group))
	}
	return errors.Join(errs...)
}

// settleGroup pays one follow's due fees to its trader and the business in one posting named by the fees it covers.
func (p *pass) settleGroup(ctx context.Context, followID uuid.UUID, fees []model.CopyFee) error {
	fl, err := findFollow(ctx, p.e.db, p.appID, followID, lockNone)
	if err != nil {
		return err
	}
	t, err := findTrader(ctx, p.e.db, p.appID, fl.CopyTraderID, lockNone)
	if err != nil {
		return err
	}
	total, trader := decimal.Zero, decimal.Zero
	ids := make([]string, 0, len(fees))
	for _, fee := range fees {
		total, trader = total.Add(fee.AmountUSD), trader.Add(fee.TraderUSD)
		ids = append(ids, fee.ID.String())
	}
	slices.Sort(ids)
	sum := sha256.Sum256([]byte(strings.Join(ids, ",")))
	ref := "settle:" + followID.String() + ":" + hex.EncodeToString(sum[:12])
	err = p.e.c.settle(ctx, p.appID, settlementRequest{
		Ref: ref, TraderCustomerID: t.CustomerID, TraderAmount: toUnits(trader), BusinessAmount: toUnits(total.Sub(trader)),
	})
	if err != nil {
		return err
	}
	return markFeesSettled(ctx, p.e.db, fl, t, fees, ref, p.now)
}
