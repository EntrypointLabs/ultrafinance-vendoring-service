// Trader figures. The engine reads each listed or paused trader's summary from the wallet every StatsEvery and keeps
// their balance, realised result and its best, drawdown, 30-day return and volume, products and copy fees earned. A
// listed trader under the app's minimum balance or 30-day volume, or past its drawdown limit, is paused with the rule
// as the reason; the business resumes them.

package copytrading

import (
	"context"
	"errors"
	"time"

	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the reasons the engine pauses a trader.
const (
	reasonBelowMinEquity = "below_min_equity"
	reasonBelowMinVolume = "below_min_volume"
	reasonDrawdown       = "drawdown"
)

// maxReturnPct is the largest return the return column holds, so an extreme figure is shown at the limit.
var maxReturnPct = decimal.New(1, 10)

// refreshTraders refreshes the figures of every listed or paused trader whose figures are older than StatsEvery.
func (p *pass) refreshTraders(ctx context.Context) error {
	traders, err := staleTraders(ctx, p.e.db, p.appID, p.now.Add(-p.e.cfg.StatsEvery))
	if err != nil {
		return err
	}
	var errs []error
	for _, t := range traders {
		s, err := p.summaryOf(ctx, t.CustomerID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, p.saveTraderFigures(ctx, t, s))
	}
	return errors.Join(errs...)
}

// saveTraderFigures stores a trader's figures and pauses a listed trader who breaks one of the app's rules.
func (p *pass) saveTraderFigures(ctx context.Context, t model.CopyTrader, s tradingSummary) error {
	return store.InTx(ctx, p.e.db, func(ctx context.Context, tx bun.Tx) error {
		row, err := findTrader(ctx, tx, p.appID, t.ID, lockUpdate)
		if err != nil {
			return err
		}
		applyTraderFigures(&row, s, p.now)
		if err := saveTraderStats(ctx, tx, &row); err != nil {
			return err
		}
		if row.Status != traderListed {
			return nil
		}
		if reason := p.brokenRule(row); reason != "" {
			return pauseForRule(ctx, tx, &row, reason, p.now)
		}
		return nil
	})
}

// applyTraderFigures fills a trader's figures from their wallet summary.
func applyTraderFigures(t *model.CopyTrader, s tradingSummary, now time.Time) {
	peak := s.RealisedPnl
	if t.PeakPnlUSD != nil {
		peak = decimal.Max(peak, *t.PeakPnlUSD)
	}
	equity, pnl := s.Equity.Round(2), s.RealisedPnl.Round(2)
	peak = peak.Round(2)
	drawdown := drawdownPct(peak, pnl, equity.Sub(pnl))
	volume := s.Volume30d.Round(2)
	t.EquityUSD, t.RealizedPnlUSD, t.PeakPnlUSD, t.DrawdownPct, t.Volume30dUSD = &equity, &pnl, &peak, &drawdown, &volume
	t.Return30dPct = nil
	if base := s.Equity.Sub(s.RealisedPnl30d); base.IsPositive() {
		r := s.RealisedPnl30d.Div(base).Mul(decimal.NewFromInt(hundred)).Round(2)
		r = decimal.Min(decimal.Max(r, maxReturnPct.Neg()), maxReturnPct)
		t.Return30dPct = &r
	}
	t.Products = append([]string{}, s.Products30d...)
	t.FeesEarnedUSD = s.CopyFeesEarned
	t.StatsAt = &now
}

// brokenRule names the first of the app's rules a listed trader breaks, or nothing.
func (p *pass) brokenRule(t model.CopyTrader) string {
	switch {
	case t.EquityUSD != nil && t.EquityUSD.LessThan(p.settings.MinEquityUSD):
		return reasonBelowMinEquity
	case t.Volume30dUSD != nil && t.Volume30dUSD.LessThan(p.settings.MinVolume30dUSD):
		return reasonBelowMinVolume
	case p.settings.PauseDrawdownPct != nil && t.DrawdownPct != nil && p.settings.PauseDrawdownPct.IsPositive() && !t.DrawdownPct.LessThan(*p.settings.PauseDrawdownPct):
		return reasonDrawdown
	}
	return ""
}
