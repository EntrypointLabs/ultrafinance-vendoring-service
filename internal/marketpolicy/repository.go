// Database queries for the new market policy, each a plain statement. Listed events are claimed, renewed, finished,
// handed back and parked only while the caller still holds their lease. Decisions are inserted with on conflict do
// nothing. The apps a market may concern are one join of app_product, app_capability and app; ranking, thresholds
// and digests are worked out in Go.

package marketpolicy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// noticeTopics are the webhook events that count toward an app's hourly limit.
var noticeTopics = []string{credential.EventMarketListed, credential.EventMarketTrending, credential.EventMarketListedDigest}

// wrap names the failed query and maps database errors to the store's errors.
func wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("marketpolicy: %s: %w", op, store.Wrap(err))
}

// claimEvents locks up to limit due events no other replica holds, stamps them with the lease and counts the attempt.
func claimEvents(ctx context.Context, db *bun.DB, now, lease time.Time, limit int) ([]model.MarketListedEvent, error) {
	var rows []model.MarketListedEvent
	err := store.InTx(ctx, db, func(ctx context.Context, tx bun.Tx) error {
		err := tx.NewSelect().Model(&rows).
			Where("done_at is null").
			Where("failed_at is null").
			Where("available_at <= ?", now).
			Where("leased_until is null or leased_until < ?", now).
			Order("available_at").
			Limit(int64(limit)).
			For("update skip locked").
			Scan(ctx)
		if err != nil {
			return err
		}
		for i := range rows {
			rows[i].LeasedUntil = &lease
			rows[i].Attempts++
			if _, err := tx.NewUpdate().Model(&rows[i]).Column("leased_until", "attempts").WherePK().Exec(ctx); err != nil {
				return err
			}
		}
		return nil
	})
	return rows, wrap("claim listed events", err)
}

// heldEvent starts an update of one event that only matches while the caller still holds the given lease.
func heldEvent(db bun.IDB, id uuid.UUID, lease time.Time) *bun.UpdateQuery {
	return db.NewUpdate().Model((*model.MarketListedEvent)(nil)).
		Where("id = ?", id).
		Where("leased_until = ?", lease).
		Where("done_at is null")
}

// renewEvent pushes an event's lease to next and reports whether the caller still held it.
func renewEvent(ctx context.Context, db bun.IDB, id uuid.UUID, lease, next time.Time) (bool, error) {
	res, err := heldEvent(db, id, lease).Set("leased_until = ?", next).Exec(ctx)
	if err != nil {
		return false, wrap("renew listed event", err)
	}
	n, err := res.RowsAffected()
	return n == 1, wrap("renew listed event", err)
}

// finishEvent marks an event done.
func finishEvent(ctx context.Context, db bun.IDB, id uuid.UUID, lease, now time.Time) error {
	_, err := heldEvent(db, id, lease).Set("done_at = ?", now).Set("leased_until = null").Set("last_error = null").Exec(ctx)
	return wrap("finish listed event", err)
}

// retryEvent hands an event back with its error, to be tried again at the given time.
func retryEvent(ctx context.Context, db bun.IDB, id uuid.UUID, lease, at time.Time, msg string) error {
	_, err := heldEvent(db, id, lease).Set("available_at = ?", at).Set("leased_until = null").Set("last_error = ?", msg).Exec(ctx)
	return wrap("retry listed event", err)
}

// parkEvent stops trying an event and keeps its last error.
func parkEvent(ctx context.Context, db bun.IDB, id uuid.UUID, lease, now time.Time, msg string) error {
	_, err := heldEvent(db, id, lease).Set("failed_at = ?", now).Set("leased_until = null").Set("last_error = ?", msg).Exec(ctx)
	return wrap("park listed event", err)
}

// unclaimEvent hands back an event that was claimed but never started, undoing its attempt count.
func unclaimEvent(ctx context.Context, db bun.IDB, id uuid.UUID, lease time.Time) error {
	_, err := heldEvent(db, id, lease).Set("leased_until = null").Set("attempts = attempts - 1").Exec(ctx)
	return wrap("hand back listed event", err)
}

// oldestPending returns when the oldest event still waiting to be handled was written, if any is.
func oldestPending(ctx context.Context, db bun.IDB) (*time.Time, error) {
	var row model.MarketListedEvent
	err := db.NewSelect().Model(&row).Column("created_at").
		Where("done_at is null").
		Where("failed_at is null").
		Order("created_at").
		Limit(1).
		Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, wrap("oldest pending listed event", err)
	}
	return &row.CreatedAt, nil
}

// listEvents returns one page of listed events in one state, newest first.
func listEvents(ctx context.Context, db bun.IDB, status string, limit int) ([]model.MarketListedEvent, error) {
	var rows []model.MarketListedEvent
	q := db.NewSelect().Model(&rows).Order("created_at desc").Limit(int64(limit))
	switch status {
	case eventFailed:
		q = q.Where("failed_at is not null")
	case eventDone:
		q = q.Where("done_at is not null")
	default:
		q = q.Where("done_at is null").Where("failed_at is null")
	}
	return rows, wrap("list listed events", q.Scan(ctx))
}

// market loads one catalog row.
func market(ctx context.Context, db bun.IDB, id uuid.UUID) (model.Market, error) {
	var row model.Market
	err := db.NewSelect().Model(&row).Where("id = ?", id).Scan(ctx)
	return row, wrap("market", err)
}

// candidates returns every open app, or only appID when above zero, that has set the product up, with whether it is on and its capability.
func candidates(ctx context.Context, db bun.IDB, product string, appID int) ([]candidate, error) {
	var rows []candidate
	q := db.NewSelect().
		ColumnExpr("a.app_id, a.public_id, a.status").
		ColumnExpr("p.enabled as product_enabled").
		ColumnExpr("c.platform_status as capability_status, c.max_leverage_ceiling as ceiling").
		TableExpr("app_product as p").
		Join("join app_capability as c on c.app_id = p.app_id and c.capability = p.product").
		Join("join app as a on a.app_id = p.app_id").
		Where("p.product = ?", product).
		Where("a.status <> 'closed'").
		Order("a.app_id")
	if appID > 0 {
		q = q.Where("a.app_id = ?", appID)
	}
	return rows, wrap("candidate apps", q.Scan(ctx, &rows))
}

// policies returns the saved policies of one product by app.
func policies(ctx context.Context, db bun.IDB, product string) (map[int]model.AppMarketPolicy, error) {
	var rows []model.AppMarketPolicy
	if err := db.NewSelect().Model(&rows).Where("product = ?", product).Scan(ctx); err != nil {
		return nil, wrap("policies", err)
	}
	out := make(map[int]model.AppMarketPolicy, len(rows))
	for _, r := range rows {
		out[r.AppID] = r
	}
	return out, nil
}

// appPolicies returns every saved policy of one app.
func appPolicies(ctx context.Context, db bun.IDB, appID int) ([]model.AppMarketPolicy, error) {
	var rows []model.AppMarketPolicy
	err := db.NewSelect().Model(&rows).Where("app_id = ?", appID).Order("product").Scan(ctx)
	return rows, wrap("app policies", err)
}

// policyOf returns an app's policy for one product, or the default when it never saved one.
func policyOf(ctx context.Context, db bun.IDB, appID int, product string) (model.AppMarketPolicy, error) {
	row := model.AppMarketPolicy{}
	err := db.NewSelect().Model(&row).Where("app_id = ?", appID).Where("product = ?", product).Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return defaultPolicy(appID, product), nil
	}
	return row, wrap("policy", err)
}

// savePolicy writes an app's policy for one product, adding it the first time.
func savePolicy(ctx context.Context, db bun.IDB, row *model.AppMarketPolicy) error {
	_, err := db.NewInsert().Model(row).
		On("conflict (app_id, product) do update").
		Set("mode = excluded.mode").
		Set("venues = excluded.venues").
		Set("min_volume_24h_usd = excluded.min_volume_24h_usd").
		Set("min_liquidity_usd = excluded.min_liquidity_usd").
		Set("min_open_interest_usd = excluded.min_open_interest_usd").
		Set("notify_min_volume_24h_usd = excluded.notify_min_volume_24h_usd").
		Set("notify_min_liquidity_usd = excluded.notify_min_liquidity_usd").
		Set("notify_min_open_interest_usd = excluded.notify_min_open_interest_usd").
		Set("updated_by = excluded.updated_by").
		Set("updated_by_actor = excluded.updated_by_actor").
		Set("updated_at = excluded.updated_at").
		Exec(ctx)
	return wrap("save policy", err)
}

// decisionsOf returns an app's decisions on one market by reason.
func decisionsOf(ctx context.Context, db bun.IDB, appID int, marketID uuid.UUID) (map[string]model.AppMarketDecision, error) {
	var rows []model.AppMarketDecision
	if err := db.NewSelect().Model(&rows).Where("app_id = ?", appID).Where("market_id = ?", marketID).Scan(ctx); err != nil {
		return nil, wrap("decisions", err)
	}
	return byReason(rows), nil
}

// byReason indexes decisions by their reason.
func byReason(rows []model.AppMarketDecision) map[string]model.AppMarketDecision {
	out := make(map[string]model.AppMarketDecision, len(rows))
	for _, r := range rows {
		out[r.Reason] = r
	}
	return out
}

// marketDecisions returns every decision on the given markets, for one app when appID is above zero.
func marketDecisions(ctx context.Context, db bun.IDB, marketIDs []uuid.UUID, appID int) ([]model.AppMarketDecision, error) {
	var rows []model.AppMarketDecision
	if len(marketIDs) == 0 {
		return nil, nil
	}
	q := db.NewSelect().Model(&rows).Where("market_id in (?)", bun.In(marketIDs))
	if appID > 0 {
		q = q.Where("app_id = ?", appID)
	}
	return rows, wrap("market decisions", q.Scan(ctx))
}

// insertDecision records a decision once; a repeat for the same app, market and reason writes nothing.
func insertDecision(ctx context.Context, db bun.IDB, row *model.AppMarketDecision) error {
	_, err := db.NewInsert().Model(row).On("conflict (app_id, market_id, reason) do nothing").Exec(ctx)
	return wrap("insert decision", err)
}

// appMarketSet reports whether the app already has its own row for the market, listed or not.
func appMarketSet(ctx context.Context, db bun.IDB, appID int, marketID uuid.UUID) (bool, error) {
	n, err := db.NewSelect().Model((*model.AppMarket)(nil)).Where("app_id = ?", appID).Where("market_id = ?", marketID).Count(ctx)
	return n > 0, wrap("app market", err)
}

// appMarkets returns the app's own rows for the given markets by market.
func appMarkets(ctx context.Context, db bun.IDB, appID int, marketIDs []uuid.UUID) (map[uuid.UUID]model.AppMarket, error) {
	out := map[uuid.UUID]model.AppMarket{}
	if len(marketIDs) == 0 {
		return out, nil
	}
	var rows []model.AppMarket
	err := db.NewSelect().Model(&rows).Where("app_id = ?", appID).Where("market_id in (?)", bun.In(marketIDs)).Scan(ctx)
	for _, r := range rows {
		out[r.MarketID] = r
	}
	return out, wrap("app markets", err)
}

// noticesSince counts the market webhooks queued for an app since the given time.
func noticesSince(ctx context.Context, db bun.IDB, appID int, since time.Time) (int, error) {
	n, err := db.NewSelect().Model((*model.Outbox)(nil)).
		Where("app_id = ?", appID).
		Where("topic in (?)", bun.In(noticeTopics)).
		Where("created_at > ?", since).
		Count(ctx)
	return int(n), wrap("recent notices", err)
}

// digestApps returns the apps with notices waiting for a digest.
func digestApps(ctx context.Context, db bun.IDB) ([]int, error) {
	var ids []int
	err := db.NewSelect().Model((*model.AppMarketDecision)(nil)).
		Column("app_id").
		Distinct().
		Where("notice = ?", NoticeDigest).
		Order("app_id").
		Scan(ctx, &ids)
	return ids, wrap("digest apps", err)
}

// waitingDigest locks an app's decisions waiting for a digest.
func waitingDigest(ctx context.Context, db bun.IDB, appID int) ([]model.AppMarketDecision, error) {
	var rows []model.AppMarketDecision
	err := db.NewSelect().Model(&rows).
		Where("app_id = ?", appID).
		Where("notice = ?", NoticeDigest).
		Order("created_at").
		For("update").
		Scan(ctx)
	return rows, wrap("waiting digest", err)
}

// markDigested records that the given decisions went out in a digest.
func markDigested(ctx context.Context, db bun.IDB, appID int, rows []model.AppMarketDecision, now time.Time) error {
	for _, r := range rows {
		_, err := db.NewUpdate().Model((*model.AppMarketDecision)(nil)).
			Set("notice = ?", NoticeDigested).
			Set("digested_at = ?", now).
			Where("app_id = ?", appID).
			Where("market_id = ?", r.MarketID).
			Where("reason = ?", r.Reason).
			Exec(ctx)
		if err != nil {
			return wrap("mark digested", err)
		}
	}
	return nil
}

// unfinishedEvents counts listed events not yet handled and not parked.
func unfinishedEvents(ctx context.Context, db bun.IDB) (int, error) {
	n, err := db.NewSelect().Model((*model.MarketListedEvent)(nil)).Where("done_at is null").Where("failed_at is null").Count(ctx)
	return int(n), wrap("unfinished listed events", err)
}

// marketsByID loads the given catalog rows by id.
func marketsByID(ctx context.Context, db bun.IDB, ids []uuid.UUID) (map[uuid.UUID]model.Market, error) {
	out := map[uuid.UUID]model.Market{}
	if len(ids) == 0 {
		return out, nil
	}
	var rows []model.Market
	err := db.NewSelect().Model(&rows).Where("id in (?)", bun.In(ids)).Scan(ctx)
	for _, r := range rows {
		out[r.ID] = r
	}
	return out, wrap("markets by id", err)
}

// appPublicID returns an app's public id.
func appPublicID(ctx context.Context, db bun.IDB, appID int) (uuid.UUID, error) {
	var row model.App
	err := db.NewSelect().Model(&row).Column("public_id").Where("app_id = ?", appID).Scan(ctx)
	return row.PublicID, wrap("app public id", err)
}

// newMarket is a catalog row with the time the sync first listed it.
type newMarket struct {
	model.Market `bun:",extend"`
	ListedAt     time.Time `bun:"listed_at"`
}

// newFilter narrows the markets the sync listed since a time.
type newFilter struct {
	Since     time.Time
	Venue     string
	Product   string
	MinVolume *string
	Handled   bool
}

// newMarkets returns the markets the sync listed since the filter's time, with the filter's venue, product, smallest volume and, when asked, only those already handled.
func newMarkets(ctx context.Context, db bun.IDB, f newFilter) ([]newMarket, error) {
	var rows []newMarket
	q := db.NewSelect().Model(&rows).
		ColumnExpr("market.*").
		ColumnExpr("e.created_at as listed_at")
	return rows, wrap("new markets", listedSince(q, f).Order("e.created_at desc").Limit(maxNewMarkets).Scan(ctx))
}

// countNewMarkets returns how many markets the filter matches, however many newMarkets would return.
func countNewMarkets(ctx context.Context, db bun.IDB, f newFilter) (int, error) {
	n, err := listedSince(db.NewSelect().Model((*model.Market)(nil)), f).Count(ctx)
	return int(n), wrap("count new markets", err)
}

// listedSince narrows a market query to the markets the sync listed since the filter's time that pass the filter.
func listedSince(q *bun.SelectQuery, f newFilter) *bun.SelectQuery {
	q = q.Join("join market_listed_event as e on e.market_id = market.id").
		Where("e.created_at >= ?", f.Since)
	if f.Venue != "" {
		q = q.Where("market.venue = ?", f.Venue)
	}
	if f.Product != "" {
		q = q.Where("market.product = ?", f.Product)
	}
	if f.MinVolume != nil {
		q = q.Where("market.volume_24h_usd >= ?", *f.MinVolume)
	}
	if f.Handled {
		q = q.Where("e.done_at is not null").Where("market.status <> ?", model.MarketDelisted)
	}
	return q
}
