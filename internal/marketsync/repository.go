// Database queries for the market catalog sync, each a plain statement. Markets are added with insert ... on conflict
// do nothing, saved by id one row at a time, and an app's leverage cap above a market's new venue limit is lowered to it. The
// first add of a market writes its market_listed_event row once. Venue state rows are upserted by venue. Ended markets
// are deleted by id, after the app and event rows that point at them.

package marketsync

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// savedColumns are the market columns a sync run writes on a row it already has.
var savedColumns = []string{
	"status", "venue_max_leverage", "missing_count", "last_seen_at", "first_seen_at", "volume_24h_usd", "liquidity_usd",
	"open_interest_usd", "provider_listed_at", "metrics_updated_at", "metrics_estimated", "asset_class", "updated_at",
}

// wrap names the failed query and maps database errors to the store's errors.
func wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("marketsync: %s: %w", op, store.Wrap(err))
}

// venueMarkets loads every catalog row of one venue.
func venueMarkets(ctx context.Context, db bun.IDB, venue string) ([]model.Market, error) {
	var rows []model.Market
	err := db.NewSelect().Model(&rows).Where("venue = ?", venue).Order("id").Scan(ctx)
	return rows, wrap("venue markets", err)
}

// insertMarket adds a market unless the venue, product and symbol exist and reports whether it was added.
func insertMarket(ctx context.Context, db bun.IDB, row *model.Market) (bool, error) {
	res, err := db.NewInsert().Model(row).On("conflict (venue, product, symbol) do nothing").Exec(ctx)
	if err != nil {
		return false, wrap("insert market", err)
	}
	n, err := res.RowsAffected()
	return n == 1, wrap("insert market", err)
}

// insertListed writes the one market_listed_event row of a newly added market, marked bulk when it came with many others.
func insertListed(ctx context.Context, db bun.IDB, row model.Market, bulk bool) error {
	event := model.MarketListedEvent{
		ID: store.NewID(), MarketID: row.ID, Venue: row.Venue, Product: row.Product, Symbol: row.Symbol,
		Status: row.Status, VenueMaxLeverage: row.VenueMaxLeverage, Bulk: bulk,
	}
	_, err := db.NewInsert().Model(&event).On("conflict (market_id) do nothing").Exec(ctx)
	return wrap("insert market listed event", err)
}

// saveMarkets writes the synced columns of the given rows, one plain update per row.
func saveMarkets(ctx context.Context, db bun.IDB, rows []model.Market) error {
	for i := range rows {
		if _, err := db.NewUpdate().Model(&rows[i]).Column(savedColumns...).WherePK().Exec(ctx); err != nil {
			return wrap("save market", err)
		}
	}
	return nil
}

// loweredCap is an app whose own leverage cap on a market was lowered to the market's new venue limit.
type loweredCap struct {
	AppID       int              `bun:"app_id"`
	MaxLeverage *decimal.Decimal `bun:"max_leverage"`
}

// lowerAppCaps sets every app leverage cap above limit on the market to limit and returns the apps it changed with their old caps.
func lowerAppCaps(ctx context.Context, db bun.IDB, marketID uuid.UUID, limit decimal.Decimal, now time.Time) ([]loweredCap, error) {
	var before []loweredCap
	err := db.NewSelect().Model((*model.AppMarket)(nil)).Column("app_id", "max_leverage").
		Where("market_id = ?", marketID).
		Where("max_leverage > ?", limit).
		Order("app_id").
		For("update").
		Scan(ctx, &before)
	if err != nil || len(before) == 0 {
		return nil, wrap("app caps above limit", err)
	}
	_, err = db.NewUpdate().Model((*model.AppMarket)(nil)).
		Set("max_leverage = ?", limit).
		Set("updated_at = ?", now).
		Where("market_id = ?", marketID).
		Where("max_leverage > ?", limit).
		Exec(ctx)
	return before, wrap("lower app caps", err)
}

// venueStates loads the sync state rows of the given venues.
func venueStates(ctx context.Context, db bun.IDB, venues []string) ([]model.MarketSyncState, error) {
	var rows []model.MarketSyncState
	err := db.NewSelect().Model(&rows).Where("venue IN (?)", bun.In(venues)).Order("venue").Scan(ctx)
	return rows, wrap("venue states", err)
}

// venueState loads one venue's sync state, or an empty one for a venue never synced.
func venueState(ctx context.Context, db bun.IDB, venue string) (model.MarketSyncState, error) {
	rows, err := venueStates(ctx, db, []string{venue})
	if err != nil || len(rows) == 0 {
		return model.MarketSyncState{Venue: venue}, err
	}
	return rows[0], nil
}

// saveState writes the named columns of a venue's sync state, adding the row the first time.
func saveState(ctx context.Context, db bun.IDB, row *model.MarketSyncState, columns ...string) error {
	q := db.NewInsert().Model(row).On("conflict (venue) do update")
	for _, c := range append(columns, "updated_at") {
		q = q.Set("? = excluded.?", bun.Ident(c), bun.Ident(c))
	}
	_, err := q.Exec(ctx)
	return wrap("save venue state", err)
}

// staleVenues counts the given venues that have been failing since before the cutoff.
func staleVenues(ctx context.Context, db bun.IDB, venues []string, cutoff time.Time) (int64, error) {
	n, err := db.NewSelect().Model((*model.MarketSyncState)(nil)).
		Where("venue IN (?)", bun.In(venues)).
		Where("failing_since < ?", cutoff).
		Count(ctx)
	return n, wrap("stale venues", err)
}

// endedMarkets returns up to limit ids of a venue's markets the sync delisted before the cutoff.
func endedMarkets(ctx context.Context, db bun.IDB, venue string, cutoff time.Time, limit int) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	err := db.NewSelect().Model((*model.Market)(nil)).Column("id").
		Where("venue = ?", venue).
		Where("status = ?", model.MarketDelisted).
		Where("status_source = ?", model.MarketSourceSync).
		Where("updated_at < ?", cutoff).
		Order("id").
		Limit(int64(limit)).
		Scan(ctx, &ids)
	return ids, wrap("ended markets", err)
}

// deleteMarkets deletes the given markets after the policy decisions, listed events and app rows that point at them.
func deleteMarkets(ctx context.Context, db bun.IDB, ids []uuid.UUID) error {
	steps := []struct {
		name  string
		model any
		where string
	}{
		{"delete market decisions", (*model.AppMarketDecision)(nil), "market_id IN (?)"},
		{"delete market listed events", (*model.MarketListedEvent)(nil), "market_id IN (?)"},
		{"delete app markets", (*model.AppMarket)(nil), "market_id IN (?)"},
		{"delete markets", (*model.Market)(nil), "id IN (?)"},
	}
	for _, step := range steps {
		if _, err := db.NewDelete().Model(step.model).Where(step.where, bun.In(ids)).Exec(ctx); err != nil {
			return wrap(step.name, err)
		}
	}
	return nil
}
