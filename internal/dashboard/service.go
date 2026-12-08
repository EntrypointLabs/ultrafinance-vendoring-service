// Package dashboard builds the console's Overview and trading Analytics pages from the wallet's trading activity and
// treasury, the API request logs and the webhook deliveries. Every UTC day of a chart is present, empty days included.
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

// dayWindow returns the start of the UTC day days-1 before now's and the end of now's UTC day.
func dayWindow(now time.Time, days int) (time.Time, time.Time) {
	today := now.UTC().Truncate(day)
	return today.AddDate(0, 0, -(days - 1)), today.AddDate(0, 0, 1)
}

// everyDay lists every UTC day from from on, using the wallet's figures where the day had trades and an empty day otherwise.
func everyDay(from time.Time, days int, traded []walletapi.ActivityDay) []walletapi.ActivityDay {
	byDate := make(map[string]walletapi.ActivityDay, len(traded))
	for _, d := range traded {
		byDate[d.Date] = d
	}
	out := make([]walletapi.ActivityDay, 0, days)
	for i := range days {
		date := from.AddDate(0, 0, i).Format(time.DateOnly)
		d, ok := byDate[date]
		if !ok {
			d = walletapi.ActivityDay{Date: date, Products: []walletapi.ProductActivity{}}
		}
		out = append(out, d)
	}
	return out
}
