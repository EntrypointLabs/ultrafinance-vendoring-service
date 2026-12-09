// Package dashboard builds the console's Overview and trading Analytics pages from the wallet's trading activity,
// open interest, liquidations, signup cohorts and treasury, the API request logs and the webhook deliveries. Every UTC
// day of a chart is present, empty days included.
package dashboard

import (
	"context"
	"time"

	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/apilog"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/walletapi"
)

// day is one UTC day.
const day = 24 * time.Hour

// service reads the database and the wallet.
type service struct {
	db     bun.IDB
	wallet *upstream.Client
}

// overview builds the Overview page as of now.
func (s *service) overview(ctx context.Context, appID int, now time.Time) (OverviewView, error) {
	last, err := walletapi.TradingActivity(ctx, s.wallet, appID, now.Add(-day), now)
	if err != nil {
		return OverviewView{}, err
	}
	previous, err := walletapi.TradingActivity(ctx, s.wallet, appID, now.Add(-2*day), now.Add(-day))
	if err != nil {
		return OverviewView{}, err
	}
	from, to := dayWindow(now, overviewDays)
	month, err := walletapi.TradingActivity(ctx, s.wallet, appID, from, to)
	if err != nil {
		return OverviewView{}, err
	}
	treasury, err := walletapi.Treasury(ctx, s.wallet, appID)
	if err != nil {
		return OverviewView{}, err
	}
	api, err := apilog.WindowTotals(ctx, s.db, appID, now.Add(-day))
	if err != nil {
		return OverviewView{}, err
	}
	failed, err := failedDeliveries(ctx, s.db, appID, now.Add(-day))
	if err != nil {
		return OverviewView{}, err
	}
	return OverviewView{
		Last24h: windowOf(last), Previous24h: windowOf(previous), Days: everyDay(from, overviewDays, month.Days),
		Venues: month.Venues, Treasury: treasury, Health: HealthView{API: api, FailedWebhooks: failed},
	}, nil
}

// tradingAnalytics builds the trading Analytics page for the named range ending today, and the same length before it.
func (s *service) tradingAnalytics(ctx context.Context, appID int, rangeName string, now time.Time) (TradingAnalyticsView, error) {
	days := ranges[rangeName]
	from, to := dayWindow(now, days)
	current, err := walletapi.TradingActivity(ctx, s.wallet, appID, from, to)
	if err != nil {
		return TradingAnalyticsView{}, err
	}
	previous, err := walletapi.TradingActivity(ctx, s.wallet, appID, from.AddDate(0, 0, -days), from)
	if err != nil {
		return TradingAnalyticsView{}, err
	}
	return TradingAnalyticsView{
		Range: rangeName, Current: windowOf(current), Previous: windowOf(previous), Venues: current.Venues,
		Days: everyDay(from, days, current.Days),
	}, nil
}

// openInterest builds the Analytics page's open interest for the named range ending today.
func (s *service) openInterest(ctx context.Context, appID int, rangeName string, now time.Time) (OpenInterestView, error) {
	days := ranges[rangeName]
	from, to := dayWindow(now, days)
	oi, err := walletapi.OpenInterest(ctx, s.wallet, appID, from, to)
	if err != nil {
		return OpenInterestView{}, err
	}
	read := make([]OpenInterestDay, 0, len(oi.Days))
	for _, d := range oi.Days {
		read = append(read, OpenInterestDay{Read: true, InterestDay: d})
	}
	empty := func(date string) OpenInterestDay {
		zero := walletapi.InterestFigures{Long: "0", Short: "0"}
		return OpenInterestDay{InterestDay: walletapi.InterestDay{Date: date, Venues: []walletapi.InterestVenue{}, InterestFigures: zero}}
	}
	return OpenInterestView{
		Range: rangeName, AsOf: oi.AsOf, Now: oi.Now, Venues: oi.Venues, Markets: oi.Markets,
		Days: fillDays(from, days, read, func(d OpenInterestDay) string { return d.Date }, empty),
	}, nil
}

// liquidations builds the Analytics page's liquidations for the named range ending today.
func (s *service) liquidations(ctx context.Context, appID int, rangeName string, now time.Time) (LiquidationsView, error) {
	days := ranges[rangeName]
	from, to := dayWindow(now, days)
	l, err := walletapi.Liquidations(ctx, s.wallet, appID, from, to)
	if err != nil {
		return LiquidationsView{}, err
	}
	empty := func(date string) walletapi.LiquidationDay {
		return walletapi.LiquidationDay{Date: date, LiquidationFigures: walletapi.LiquidationFigures{Long: "0", Short: "0"}}
	}
	return LiquidationsView{
		Range: rangeName, Total: l.Total, Venues: l.Venues, Markets: l.Markets, Recent: l.Recent,
		Days: fillDays(from, days, l.Days, func(d walletapi.LiquidationDay) string { return d.Date }, empty),
	}, nil
}

// cohorts builds the Analytics page's signup cohorts for the named range ending today, by week or, for a year, by month.
func (s *service) cohorts(ctx context.Context, appID int, rangeName string, now time.Time) (CohortsView, error) {
	from, to := dayWindow(now, ranges[rangeName])
	period := cohortPeriods[rangeName]
	c, err := walletapi.Cohorts(ctx, s.wallet, appID, from, to, period)
	if err != nil {
		return CohortsView{}, err
	}
	return CohortsView{Range: rangeName, Period: period, Cohorts: c.Cohorts}, nil
}

// dayWindow returns the start of the UTC day days-1 before now's and the end of now's UTC day.
func dayWindow(now time.Time, days int) (time.Time, time.Time) {
	today := now.UTC().Truncate(day)
	return today.AddDate(0, 0, -(days - 1)), today.AddDate(0, 0, 1)
}

// everyDay lists every UTC day from from on, using the wallet's figures where the day had trades and an empty day otherwise.
func everyDay(from time.Time, days int, traded []walletapi.ActivityDay) []walletapi.ActivityDay {
	empty := func(date string) walletapi.ActivityDay {
		return walletapi.ActivityDay{Date: date, Products: []walletapi.ProductActivity{}}
	}
	return fillDays(from, days, traded, func(d walletapi.ActivityDay) string { return d.Date }, empty)
}

// fillDays lists every UTC day from from on, using the wallet's row for a day it sent and empty's otherwise.
func fillDays[T any](from time.Time, days int, sent []T, dateOf func(T) string, empty func(string) T) []T {
	byDate := make(map[string]T, len(sent))
	for _, d := range sent {
		byDate[dateOf(d)] = d
	}
	out := make([]T, 0, days)
	for i := range days {
		date := from.AddDate(0, 0, i).Format(time.DateOnly)
		d, ok := byDate[date]
		if !ok {
			d = empty(date)
		}
		out = append(out, d)
	}
	return out
}
