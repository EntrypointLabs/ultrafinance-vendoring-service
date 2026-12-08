// Every database query of the apilog package. Inserts skip a request id the app already logged, lists page
// newest first by row id, the daily totals are one plain GROUP BY over the day each request was made, and old
// rows are deleted by primary key, a limited batch of the oldest at a time.

package apilog

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// wrap names the failed step and sorts database errors into not found, conflict and invalid.
func wrap(err error, doing string) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("apilog: %s: %w", doing, store.Wrap(err))
}

// insertLogs saves a batch of request logs and skips any request id the app already has.
func insertLogs(ctx context.Context, db bun.IDB, rows []model.APIRequestLog) error {
	_, err := db.NewInsert().Model(&rows).On("conflict (app_id, request_id) do nothing").Exec(ctx)
	return wrap(err, "saving request logs")
}

// listLogs returns one page of the app's request logs, newest first, with one extra row to name the next page.
func listLogs(ctx context.Context, db bun.IDB, appID int, f logFilter, page store.Page) ([]model.APIRequestLog, error) {
	var rows []model.APIRequestLog
	q := db.NewSelect().Model(&rows).
		Where("app_id = ?", appID).
		Order("id DESC").
		Limit(int64(page.Limit) + 1)
	if f.MinStatus > 0 {
		q = q.Where("status >= ? AND status < ?", f.MinStatus, f.MinStatus+100)
	}
	if f.PathPrefix != "" {
		q = q.Where("starts_with(path, ?)", f.PathPrefix)
	}
	if page.After != uuid.Nil {
		q = q.Where("id < ?", page.After)
	}
	return rows, wrap(q.Scan(ctx), "listing request logs")
}

// deleteOldLogs deletes up to limit of the oldest rows made before the cutoff and reports how many it deleted.
func deleteOldLogs(ctx context.Context, db bun.IDB, cutoff time.Time, limit int) (int64, error) {
	res, err := db.NewRaw(`
		DELETE FROM api_request_logs AS l
		WHERE (l.app_id, l.id) IN (
			SELECT o.app_id, o.id
			FROM api_request_logs AS o
			WHERE o.created_at < ?
			ORDER BY o.created_at
			LIMIT ?)`, cutoff, limit).Exec(ctx)
	if err != nil {
		return 0, wrap(err, "deleting old request logs")
	}
	n, err := res.RowsAffected()
	return n, wrap(err, "counting deleted request logs")
}

// dailyTotals returns, for each UTC day since the given time that had requests, the counts and median time taken.
func dailyTotals(ctx context.Context, db bun.IDB, appID int, since time.Time) ([]dayRow, error) {
	var rows []dayRow
	err := db.NewRaw(`
		SELECT date_trunc('day', l.created_at, 'UTC') AS day,
		       count(*) AS requests,
		       count(*) FILTER (WHERE l.status BETWEEN 400 AND 499) AS client_errors,
		       count(*) FILTER (WHERE l.status >= 500) AS server_errors,
		       percentile_cont(0.5) WITHIN GROUP (ORDER BY l.latency_us) AS p50_us
		FROM api_request_logs AS l
		WHERE l.app_id = ? AND l.created_at >= ?
		GROUP BY day
		ORDER BY day`, appID, since).Scan(ctx, &rows)
	return rows, wrap(err, "reading daily totals")
}

// windowTotals returns the app's request count, server errors and median time taken since the given time.
func windowTotals(ctx context.Context, db bun.IDB, appID int, since time.Time) (totalsRow, error) {
	var row totalsRow
	err := db.NewRaw(`
		SELECT count(*) AS requests,
		       count(*) FILTER (WHERE l.status >= 500) AS server_errors,
		       coalesce(percentile_cont(0.5) WITHIN GROUP (ORDER BY l.latency_us), 0) AS p50_us
		FROM api_request_logs AS l
		WHERE l.app_id = ? AND l.created_at >= ?`, appID, since).Scan(ctx, &row)
	return row, wrap(err, "reading request totals")
}
