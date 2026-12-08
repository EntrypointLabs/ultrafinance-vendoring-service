// Package apilog logs every request a business's API keys send and serves the Logs and Analytics pages: one page of an
// app's request logs, and daily totals as a series with one entry for every day of the range, empty days included.
package apilog

import (
	"context"
	"time"

	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// service reads request logs and their daily totals.
type service struct {
	db bun.IDB
}

// logs returns one page of the app's request logs that match the filter.
func (s *service) logs(ctx context.Context, appID int, f logFilter, page store.Page) ([]model.APIRequestLog, error) {
	return listLogs(ctx, s.db, appID, f, page)
}

// analytics returns the app's daily request totals for the named range, ending today in UTC.
func (s *service) analytics(ctx context.Context, appID int, rangeName string, now time.Time) (analyticsResponse, error) {
	days := ranges[rangeName]
	today := now.UTC().Truncate(24 * time.Hour)
	from := today.AddDate(0, 0, -(days - 1))
	rows, err := dailyTotals(ctx, s.db, appID, from)
	if err != nil {
		return analyticsResponse{}, err
	}
	return fillDays(rangeName, from, days, rows), nil
}

// fillDays builds the series for every day from the first day on, using zero totals for days with no requests.
func fillDays(rangeName string, from time.Time, days int, rows []dayRow) analyticsResponse {
	byDay := make(map[string]dayRow, len(rows))
	for _, r := range rows {
		byDay[r.Day.UTC().Format(dateLayout)] = r
	}
	out := analyticsResponse{Range: rangeName, Days: make([]dayResponse, 0, days)}
	for i := range days {
		day := from.AddDate(0, 0, i)
		out.Days = append(out.Days, toDayResponse(day, byDay[day.Format(dateLayout)]))
	}
	out.From = from.Format(dateLayout)
	out.To = from.AddDate(0, 0, days-1).Format(dateLayout)
	return out
}

// WindowTotals returns the app's API request totals since the given time, read through db.
func WindowTotals(ctx context.Context, db bun.IDB, appID int, since time.Time) (Totals, error) {
	row, err := windowTotals(ctx, db, appID, since)
	if err != nil {
		return Totals{}, err
	}
	return Totals{Requests: row.Requests, ServerErrors: row.ServerErrors, ErrorRate: errorRate(row.Requests, row.ServerErrors), P50LatencyMS: usToMS(row.P50US)}, nil
}
