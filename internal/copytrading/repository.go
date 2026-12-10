// Every database query of the copy trading package. All of them filter by the app's id. Reads can take a row
// lock so two requests cannot decide on the same row at once, inserts skip a row that already exists and say
// whether one was added, and updates only apply while the row still has the status it was read with. Stopping
// all follows of a trader is one statement, and their queue messages are written in batches of 500.

package copytrading

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/outbox"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the row locks a read can take so that two requests cannot decide on the same row at once.
const (
	lockNone   = ""
	lockUpdate = "update"
	lockShare  = "share"
	lockQueue  = "no key update"
)

// outboxBatch is how many queue messages are written in one statement when many follows stop together.
const outboxBatch = 500

// enabledProducts returns the names of the products the app has switched on.
func enabledProducts(ctx context.Context, db bun.IDB, appID int) ([]string, error) {
	var products []string
	err := db.NewSelect().Model((*model.AppProduct)(nil)).
		Column("product").
		Where("app_id = ?", appID).
		Where("enabled").
		Scan(ctx, &products)
	if err != nil {
		return nil, fmt.Errorf("copytrading: reading enabled products: %w", err)
	}
	return products, nil
}

// leverageCeiling returns the highest leverage the platform allows the app on perps, or nil when none is set.
func leverageCeiling(ctx context.Context, db bun.IDB, appID int) (*decimal.Decimal, error) {
	var capability model.AppCapability
	err := db.NewSelect().Model(&capability).
		Where("app_id = ?", appID).
		Where("capability = ?", productPerps).
		Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("copytrading: reading perps capability: %w", err)
	}
	return capability.MaxLeverageCeiling, nil
}

// latestSettings returns the app's settings row with the highest version, whether or not it is in force yet.
func latestSettings(ctx context.Context, db bun.IDB, appID int) (model.CopySettings, error) {
	var row model.CopySettings
	err := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Order("version DESC").
		Limit(1).
		Scan(ctx)
	if err != nil {
		return row, fmt.Errorf("copytrading: reading latest settings: %w", store.Wrap(err))
	}
	return row, nil
}

// settingsInForce returns the app's highest settings version that has already taken effect.
func settingsInForce(ctx context.Context, db bun.IDB, appID int) (model.CopySettings, error) {
	var row model.CopySettings
	err := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("effective_at <= now()").
		Order("version DESC").
		Limit(1).
		Scan(ctx)
	if err != nil {
		return row, fmt.Errorf("copytrading: reading settings in force: %w", store.Wrap(err))
	}
	return row, nil
}

// listSettings returns the app's settings versions from newest to oldest, starting below the given version when it is set.
func listSettings(ctx context.Context, db bun.IDB, appID, before, limit int) ([]model.CopySettings, error) {
	var rows []model.CopySettings
	q := db.NewSelect().Model(&rows).
		Where("app_id = ?", appID).
		Order("version DESC").
		Limit(int64(limit) + 1)
	if before > 0 {
		q = q.Where("version < ?", before)
	}
	if err := q.Scan(ctx); err != nil {
		return nil, fmt.Errorf("copytrading: listing settings: %w", err)
	}
	return rows, nil
}

// insertSettings saves a new settings version and reads back the values the database filled in.
func insertSettings(ctx context.Context, db bun.IDB, row *model.CopySettings) error {
	if _, err := db.NewInsert().Model(row).Returning("*").Exec(ctx); err != nil {
		return fmt.Errorf("copytrading: saving settings: %w", store.Wrap(err))
	}
	return nil
}

// findCustomer returns one of the app's customers, holding the given lock on the row when one is asked for.
func findCustomer(ctx context.Context, db bun.IDB, appID int, id uuid.UUID, lock string) (model.Customer, error) {
	var row model.Customer
	q := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("id = ?", id)
	if lock != lockNone {
		q = q.For(lock)
	}
	if err := q.Scan(ctx); err != nil {
		return row, fmt.Errorf("copytrading: reading customer: %w", store.Wrap(err))
	}
	return row, nil
}

// findTrader returns one of the app's traders, holding the given lock on the row when one is asked for.
func findTrader(ctx context.Context, db bun.IDB, appID int, id uuid.UUID, lock string) (model.CopyTrader, error) {
	var row model.CopyTrader
	q := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("id = ?", id)
	if lock != lockNone {
		q = q.For(lock)
	}
	if err := q.Scan(ctx); err != nil {
		return row, fmt.Errorf("copytrading: reading trader: %w", store.Wrap(err))
	}
	return row, nil
}

// findTraderByCustomer returns the trader row of one of the app's customers.
func findTraderByCustomer(ctx context.Context, db bun.IDB, appID int, customerID uuid.UUID) (model.CopyTrader, error) {
	var row model.CopyTrader
	err := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("customer_id = ?", customerID).
		Scan(ctx)
	if err != nil {
		return row, fmt.Errorf("copytrading: reading trader by customer: %w", store.Wrap(err))
	}
	return row, nil
}

// nameTaken reports whether another trader in the app that is not delisted already uses the name, ignoring case.
func nameTaken(ctx context.Context, db bun.IDB, appID int, name string, except uuid.UUID) (bool, error) {
	taken, err := db.NewSelect().Model((*model.CopyTrader)(nil)).
		Where("app_id = ?", appID).
		Where("lower(public_name) = lower(?)", name).
		Where("status <> ?", traderDelisted).
		Where("id <> ?", except).
		Exists(ctx)
	if err != nil {
		return false, fmt.Errorf("copytrading: checking public name: %w", err)
	}
	return taken, nil
}

// insertTrader saves a new trader unless the customer already has one, and reports whether a row was added.
func insertTrader(ctx context.Context, db bun.IDB, row *model.CopyTrader) (bool, error) {
	res, err := db.NewInsert().Model(row).
		On("conflict (app_id, customer_id) do nothing").
		Returning("*").
		Exec(ctx)
	if err != nil {
		return false, fmt.Errorf("copytrading: saving trader: %w", store.Wrap(err))
	}
	return inserted(res)
}

// saveTrader saves the named columns of a trader, but only while the row still has the status it was read with.
func saveTrader(ctx context.Context, db bun.IDB, row *model.CopyTrader, from string, columns ...string) error {
	row.UpdatedAt = store.Now()
	err := store.Affected(db.NewUpdate().Model(row).
		Column(append(columns, "updated_at")...).
		Where("app_id = ?", row.AppID).
		Where("id = ?", row.ID).
		Where("status = ?", from).
		Exec(ctx))
	if err != nil {
		return fmt.Errorf("copytrading: updating trader: %w", err)
	}
	return nil
}

// listTraders returns one page of the app's traders, newest first.
func listTraders(ctx context.Context, db bun.IDB, appID int, f traderFilter, page store.Page) ([]model.CopyTrader, error) {
	var rows []model.CopyTrader
	q := db.NewSelect().Model(&rows).
		Where("app_id = ?", appID).
		Order("id DESC").
		Limit(int64(page.Limit) + 1)
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	if page.After != uuid.Nil {
		q = q.Where("id < ?", page.After)
	}
	if err := q.Scan(ctx); err != nil {
		return nil, fmt.Errorf("copytrading: listing traders: %w", err)
	}
	return rows, nil
}

// findFollow returns one of the app's follows, holding the given lock on the row when one is asked for.
func findFollow(ctx context.Context, db bun.IDB, appID int, id uuid.UUID, lock string) (model.CopyFollow, error) {
	var row model.CopyFollow
	q := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("id = ?", id)
	if lock != lockNone {
		q = q.For(lock)
	}
	if err := q.Scan(ctx); err != nil {
		return row, fmt.Errorf("copytrading: reading follow: %w", store.Wrap(err))
	}
	return row, nil
}

// findLiveFollow returns the follow of one copier on one trader that has not been stopped.
func findLiveFollow(ctx context.Context, db bun.IDB, appID int, copierID, traderID uuid.UUID) (model.CopyFollow, error) {
	var row model.CopyFollow
	err := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("copier_customer_id = ?", copierID).
		Where("copy_trader_id = ?", traderID).
		Where("status <> ?", followStopped).
		Scan(ctx)
	if err != nil {
		return row, fmt.Errorf("copytrading: reading live follow: %w", store.Wrap(err))
	}
	return row, nil
}

// countLiveFollows returns how many traders a copier is following that have not been stopped.
func countLiveFollows(ctx context.Context, db bun.IDB, appID int, copierID uuid.UUID) (int64, error) {
	n, err := db.NewSelect().Model((*model.CopyFollow)(nil)).
		Where("app_id = ?", appID).
		Where("copier_customer_id = ?", copierID).
		Where("status <> ?", followStopped).
		Count(ctx)
	if err != nil {
		return 0, fmt.Errorf("copytrading: counting follows: %w", err)
	}
	return n, nil
}

// insertFollow saves a new follow unless the copier already has a live one on that trader, and reports whether a row was added.
func insertFollow(ctx context.Context, db bun.IDB, row *model.CopyFollow) (bool, error) {
	res, err := db.NewInsert().Model(row).
		On("conflict (app_id, copier_customer_id, copy_trader_id) where status <> 'stopped' do nothing").
		Returning("*").
		Exec(ctx)
	if err != nil {
		return false, fmt.Errorf("copytrading: saving follow: %w", store.Wrap(err))
	}
	return inserted(res)
}

// saveFollow saves the named columns of a follow, but only while the row still has the status it was read with.
func saveFollow(ctx context.Context, db bun.IDB, row *model.CopyFollow, from string, columns ...string) error {
	row.UpdatedAt = store.Now()
	err := store.Affected(db.NewUpdate().Model(row).
		Column(append(columns, "updated_at")...).
		Where("app_id = ?", row.AppID).
		Where("id = ?", row.ID).
		Where("status = ?", from).
		Exec(ctx))
	if err != nil {
		return fmt.Errorf("copytrading: updating follow: %w", err)
	}
	return nil
}

// stopTraderFollows stops every follow of a trader that is not stopped yet and returns the rows it changed.
func stopTraderFollows(ctx context.Context, db bun.IDB, appID int, traderID uuid.UUID, reason string) ([]model.CopyFollow, error) {
	var rows []model.CopyFollow
	now := store.Now()
	_, err := db.NewUpdate().Model(&rows).
		Set("status = ?", followStopped).
		Set("stopped_at = ?", now).
		Set("stop_reason_code = ?", reason).
		Set("updated_at = ?", now).
		Where("app_id = ?", appID).
		Where("copy_trader_id = ?", traderID).
		Where("status <> ?", followStopped).
		Returning("*").
		Exec(ctx)
	if err != nil {
		return nil, fmt.Errorf("copytrading: stopping follows of trader: %w", store.Wrap(err))
	}
	return rows, nil
}

// listFollows returns one page of the app's follows, newest first.
func listFollows(ctx context.Context, db bun.IDB, appID int, f followFilter, page store.Page) ([]model.CopyFollow, error) {
	var rows []model.CopyFollow
	q := db.NewSelect().Model(&rows).
		Where("app_id = ?", appID).
		Order("id DESC").
		Limit(int64(page.Limit) + 1)
	if f.TraderID != uuid.Nil {
		q = q.Where("copy_trader_id = ?", f.TraderID)
	}
	if f.CopierID != uuid.Nil {
		q = q.Where("copier_customer_id = ?", f.CopierID)
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	if page.After != uuid.Nil {
		q = q.Where("id < ?", page.After)
	}
	if err := q.Scan(ctx); err != nil {
		return nil, fmt.Errorf("copytrading: listing follows: %w", err)
	}
	return rows, nil
}

// enqueueMany adds many queue messages in a few statements; a topic and dedupe key already queued is skipped.
func enqueueMany(ctx context.Context, db bun.IDB, messages []model.Outbox) error {
	for batch := range slices.Chunk(messages, outboxBatch) {
		_, err := db.NewInsert().Model(&batch).
			On("conflict (app_id, topic, dedupe_key) do nothing").
			Exec(ctx)
		if err != nil {
			return fmt.Errorf("copytrading: queueing messages: %w", err)
		}
	}
	return nil
}

// inserted reports whether an insert that skips existing rows actually added one.
func inserted(res sql.Result) (bool, error) {
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("copytrading: reading insert result: %w", err)
	}
	return n == 1, nil
}

// settingsVersion returns one numbered settings version of the app.
func settingsVersion(ctx context.Context, db bun.IDB, appID, version int) (model.CopySettings, error) {
	var row model.CopySettings
	err := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("version = ?", version).
		Scan(ctx)
	if err != nil {
		return row, fmt.Errorf("copytrading: reading settings version: %w", store.Wrap(err))
	}
	return row, nil
}

// copyTradingApps returns the ids of the apps that have copy trading switched on.
func copyTradingApps(ctx context.Context, db bun.IDB) ([]int, error) {
	var ids []int
	err := db.NewSelect().Model((*model.AppProduct)(nil)).
		Column("app_id").
		Where("product = ?", productCopyTrading).
		Where("enabled").
		Order("app_id").
		Scan(ctx, &ids)
	if err != nil {
		return nil, fmt.Errorf("copytrading: listing copy trading apps: %w", err)
	}
	return ids, nil
}

// claimCursor takes the app's engine lease when it is free, expired or already ours, creating the cursor at now the first time, and reports whether it is held.
func claimCursor(ctx context.Context, db bun.IDB, appID int, owner uuid.UUID, now, until time.Time) (model.CopyEngineCursor, bool, error) {
	_, err := db.NewInsert().Model(&model.CopyEngineCursor{AppID: appID, AfterAt: now}).
		On("conflict (app_id) do nothing").
		Exec(ctx)
	if err != nil {
		return model.CopyEngineCursor{}, false, fmt.Errorf("copytrading: creating engine cursor: %w", err)
	}
	var rows []model.CopyEngineCursor
	_, err = db.NewUpdate().Model(&rows).
		Set("lease_owner = ?", owner).
		Set("lease_until = ?", until).
		Set("updated_at = ?", now).
		Where("app_id = ?", appID).
		Where("lease_until IS NULL OR lease_until < ? OR lease_owner = ?", now, owner).
		Returning("*").
		Exec(ctx)
	if err != nil {
		return model.CopyEngineCursor{}, false, fmt.Errorf("copytrading: claiming engine cursor: %w", err)
	}
	if len(rows) == 0 {
		return model.CopyEngineCursor{}, false, nil
	}
	return rows[0], true, nil
}

// moveCursor saves how far the engine has read, while it still holds the lease.
func moveCursor(ctx context.Context, db bun.IDB, appID int, owner uuid.UUID, at time.Time, ref string) error {
	_, err := db.NewUpdate().Model((*model.CopyEngineCursor)(nil)).
		Set("after_at = ?", at).
		Set("after_ref = ?", ref).
		Set("updated_at = now()").
		Where("app_id = ?", appID).
		Where("lease_owner = ?", owner).
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("copytrading: moving engine cursor: %w", err)
	}
	return nil
}

// releaseCursor gives the app's engine lease back.
func releaseCursor(ctx context.Context, db bun.IDB, appID int, owner uuid.UUID) error {
	_, err := db.NewUpdate().Model((*model.CopyEngineCursor)(nil)).
		Set("lease_until = NULL").
		Where("app_id = ?", appID).
		Where("lease_owner = ?", owner).
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("copytrading: releasing engine cursor: %w", err)
	}
	return nil
}

// liveFollowsOf returns a trader's follows that are not stopped.
func liveFollowsOf(ctx context.Context, db bun.IDB, appID int, traderID uuid.UUID) ([]model.CopyFollow, error) {
	var rows []model.CopyFollow
	err := db.NewSelect().Model(&rows).
		Where("app_id = ?", appID).
		Where("copy_trader_id = ?", traderID).
		Where("status <> ?", followStopped).
		Order("id").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("copytrading: listing live follows of trader: %w", err)
	}
	return rows, nil
}

// copiedFollows returns the follows that already have legs for a leader fill.
func copiedFollows(ctx context.Context, db bun.IDB, appID int, fillRef string) (map[uuid.UUID]bool, error) {
	var ids []uuid.UUID
	err := db.NewSelect().Model((*model.CopyOrder)(nil)).
		Distinct().
		Column("follow_id").
		Where("app_id = ?", appID).
		Where("leader_fill_ref = ?", fillRef).
		Scan(ctx, &ids)
	if err != nil {
		return nil, fmt.Errorf("copytrading: reading copied follows: %w", err)
	}
	done := make(map[uuid.UUID]bool, len(ids))
	for _, id := range ids {
		done[id] = true
	}
	return done, nil
}

// recordOrders saves a follow's legs of one fill, skipping legs that already exist, and queues a message for each new skipped leg.
func recordOrders(ctx context.Context, db *bun.DB, orders []model.CopyOrder) error {
	return store.InTx(ctx, db, func(ctx context.Context, tx bun.Tx) error {
		for i := range orders {
			o := &orders[i]
			res, err := tx.NewInsert().Model(o).
				On("conflict (app_id, follow_id, leader_fill_ref, leg) do nothing").
				Exec(ctx)
			if err != nil {
				return fmt.Errorf("copytrading: saving copy order: %w", err)
			}
			added, err := inserted(res)
			if err != nil {
				return err
			}
			if added && o.Status == orderSkipped {
				if err := outbox.Enqueue(ctx, tx, o.AppID, topicOrderSkipped, o.ID.String(), toOrderResponse(*o)); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// dueOrders returns the app's pending legs whose next try is due, oldest first.
func dueOrders(ctx context.Context, db bun.IDB, appID int, now time.Time, limit int) ([]model.CopyOrder, error) {
	var rows []model.CopyOrder
	err := db.NewSelect().Model(&rows).
		Where("app_id = ?", appID).
		Where("status = ?", orderPending).
		Where("next_attempt_at <= ?", now).
		Order("created_at", "leg").
		Limit(int64(limit)).
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("copytrading: listing due copy orders: %w", err)
	}
	return rows, nil
}

// updateOrder saves the named columns of a leg while it is still pending.
func updateOrder(ctx context.Context, db bun.IDB, o *model.CopyOrder, columns ...string) error {
	o.UpdatedAt = store.Now()
	err := store.Affected(db.NewUpdate().Model(o).
		Column(append(columns, "updated_at")...).
		Where("app_id = ?", o.AppID).
		Where("id = ?", o.ID).
		Where("status = ?", orderPending).
		Exec(ctx))
	if err != nil {
		return fmt.Errorf("copytrading: updating copy order: %w", err)
	}
	return nil
}

// These say whose open exposure to add up: one follow's or all of one trader's follows'.
const (
	exposureOfFollow = "follow"
	exposureOfTrader = "trader"
)

// exposure adds up the USD value of open copied positions and of pending opening legs, for one follow or for every follow of one trader.
func exposure(ctx context.Context, db bun.IDB, appID int, of string, id uuid.UUID) (decimal.Decimal, error) {
	var open, pending decimal.Decimal
	positions := db.NewSelect().Model((*model.CopyPosition)(nil)).
		ColumnExpr("coalesce(sum(abs(copy_position.size) * copy_position.entry_price), 0)").
		Where("copy_position.app_id = ?", appID)
	orders := db.NewSelect().Model((*model.CopyOrder)(nil)).
		ColumnExpr("coalesce(sum(copy_order.size * copy_order.limit_price), 0)").
		Where("copy_order.app_id = ?", appID).
		Where("copy_order.status = ?", orderPending).
		Where("NOT copy_order.reduce_only")
	if of == exposureOfFollow {
		positions = positions.Where("copy_position.follow_id = ?", id)
		orders = orders.Where("copy_order.follow_id = ?", id)
	} else {
		positions = positions.Join("JOIN copy_follow AS f ON f.app_id = copy_position.app_id AND f.id = copy_position.follow_id").Where("f.copy_trader_id = ?", id)
		orders = orders.Join("JOIN copy_follow AS f ON f.app_id = copy_order.app_id AND f.id = copy_order.follow_id").Where("f.copy_trader_id = ?", id)
	}
	if err := positions.Scan(ctx, &open); err != nil {
		return decimal.Zero, fmt.Errorf("copytrading: adding up open positions: %w", err)
	}
	if err := orders.Scan(ctx, &pending); err != nil {
		return decimal.Zero, fmt.Errorf("copytrading: adding up pending orders: %w", err)
	}
	return open.Add(pending), nil
}

// findPosition returns a follow's open copied position in one market.
func findPosition(ctx context.Context, db bun.IDB, appID int, followID uuid.UUID, venue, symbol string) (model.CopyPosition, error) {
	var row model.CopyPosition
	err := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("follow_id = ?", followID).
		Where("venue = ?", venue).
		Where("symbol = ?", symbol).
		Scan(ctx)
	if err != nil {
		return row, fmt.Errorf("copytrading: reading copied position: %w", store.Wrap(err))
	}
	return row, nil
}

// heldPosition is a follow's signed copied position in one market as it will be once its pending legs there fill.
func heldPosition(ctx context.Context, db bun.IDB, appID int, followID uuid.UUID, venue, symbol string) (decimal.Decimal, error) {
	held := decimal.Zero
	pos, err := findPosition(ctx, db, appID, followID, venue, symbol)
	if err == nil {
		held = pos.Size
	} else if !errors.Is(err, store.ErrNotFound) {
		return decimal.Zero, err
	}
	var pending decimal.Decimal
	err = db.NewSelect().Model((*model.CopyOrder)(nil)).
		ColumnExpr("coalesce(sum(CASE WHEN side = 'buy' THEN size ELSE -size END), 0)").
		Where("app_id = ?", appID).
		Where("follow_id = ?", followID).
		Where("venue = ?", venue).
		Where("symbol = ?", symbol).
		Where("status = ?", orderPending).
		Scan(ctx, &pending)
	if err != nil {
		return decimal.Zero, fmt.Errorf("copytrading: adding up pending legs: %w", err)
	}
	return held.Add(pending), nil
}

// movePosition applies a filled leg to the follow's position in that market and returns the result it realised and whether the position closed.
func movePosition(ctx context.Context, tx bun.Tx, o model.CopyOrder, filled, px decimal.Decimal) (decimal.Decimal, bool, error) {
	delta := filled
	if o.Side == sideSell {
		delta = filled.Neg()
	}
	pos, err := findPosition(ctx, tx, o.AppID, o.FollowID, o.Venue, o.Symbol)
	if errors.Is(err, store.ErrNotFound) {
		pos = model.CopyPosition{AppID: o.AppID, FollowID: o.FollowID, Venue: o.Venue, Symbol: o.Symbol, Size: delta, EntryPrice: px}
		if _, err := tx.NewInsert().Model(&pos).Exec(ctx); err != nil {
			return decimal.Zero, false, fmt.Errorf("copytrading: opening copied position: %w", err)
		}
		return decimal.Zero, false, nil
	}
	if err != nil {
		return decimal.Zero, false, err
	}
	pnl, size, entry := positionAfter(pos.Size, pos.EntryPrice, delta, px)
	if size.IsZero() {
		_, err := tx.NewDelete().Model(&pos).WherePK().Exec(ctx)
		if err != nil {
			return decimal.Zero, false, fmt.Errorf("copytrading: closing copied position: %w", err)
		}
		return pnl, true, nil
	}
	pos.Size, pos.EntryPrice, pos.UpdatedAt = size, entry, store.Now()
	if _, err := tx.NewUpdate().Model(&pos).Column("size", "entry_price", "updated_at").WherePK().Exec(ctx); err != nil {
		return decimal.Zero, false, fmt.Errorf("copytrading: updating copied position: %w", err)
	}
	return pnl, false, nil
}

// saveFollowFigures saves a follow's copied figures, fee totals and high-water mark.
func saveFollowFigures(ctx context.Context, db bun.IDB, fl *model.CopyFollow) error {
	fl.UpdatedAt = store.Now()
	_, err := db.NewUpdate().Model(fl).
		Column("copied_fills", "copied_volume_usd", "realized_pnl_usd", "peak_pnl_usd", "drawdown_pct", "max_drawdown_pct",
			"high_water_mark_usd", "fees_charged_through", "updated_at").
		WherePK().
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("copytrading: saving follow figures: %w", err)
	}
	return nil
}

// insertFee saves a fee unless the follow already has one of that kind for that period, and reports whether it was added.
func insertFee(ctx context.Context, db bun.IDB, fee *model.CopyFee) (bool, error) {
	res, err := db.NewInsert().Model(fee).
		On("conflict (app_id, follow_id, kind, period) do nothing").
		Exec(ctx)
	if err != nil {
		return false, fmt.Errorf("copytrading: saving copy fee: %w", err)
	}
	return inserted(res)
}

// feeFollows returns the app's follows that are live or stopped since the given time, which may still owe fees.
func feeFollows(ctx context.Context, db bun.IDB, appID int, since time.Time) ([]model.CopyFollow, error) {
	var rows []model.CopyFollow
	err := db.NewSelect().Model(&rows).
		Where("app_id = ?", appID).
		Where("status <> ? OR stopped_at >= ?", followStopped, since).
		Order("id").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("copytrading: listing follows owing fees: %w", err)
	}
	return rows, nil
}

// resultBefore adds up the result a follow's filled legs realised before the given time.
func resultBefore(ctx context.Context, db bun.IDB, appID int, followID uuid.UUID, before time.Time) (decimal.Decimal, error) {
	var total decimal.Decimal
	err := db.NewSelect().Model((*model.CopyOrder)(nil)).
		ColumnExpr("coalesce(sum(realized_pnl_usd), 0)").
		Where("app_id = ?", appID).
		Where("follow_id = ?", followID).
		Where("status = ?", orderFilled).
		Where("filled_at < ?", before).
		Scan(ctx, &total)
	if err != nil {
		return decimal.Zero, fmt.Errorf("copytrading: adding up realised result: %w", err)
	}
	return total, nil
}

// unpostedFees returns the app's fees that are not in the wallet ledger yet.
func unpostedFees(ctx context.Context, db bun.IDB, appID int) ([]model.CopyFee, error) {
	var rows []model.CopyFee
	err := db.NewSelect().Model(&rows).
		Where("app_id = ?", appID).
		Where("status = ?", feeAccrued).
		Where("accrued_at IS NULL").
		Order("created_at").
		Limit(maxSettleGroup).
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("copytrading: listing unposted fees: %w", err)
	}
	return rows, nil
}

// markFeeAccrued records that a fee is in the wallet ledger and adds it to the follow's accrued total.
func markFeeAccrued(ctx context.Context, db *bun.DB, fee model.CopyFee, now time.Time) error {
	return store.InTx(ctx, db, func(ctx context.Context, tx bun.Tx) error {
		res, err := tx.NewUpdate().Model((*model.CopyFee)(nil)).
			Set("accrued_at = ?", now).
			Where("app_id = ?", fee.AppID).
			Where("id = ?", fee.ID).
			Where("accrued_at IS NULL").
			Exec(ctx)
		if err != nil {
			return fmt.Errorf("copytrading: marking fee accrued: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		_, err = tx.NewUpdate().Model((*model.CopyFollow)(nil)).
			Set("fees_accrued_usd = fees_accrued_usd + ?", fee.AmountUSD).
			Where("app_id = ?", fee.AppID).
			Where("id = ?", fee.FollowID).
			Exec(ctx)
		if err != nil {
			return fmt.Errorf("copytrading: adding accrued fee to follow: %w", err)
		}
		return nil
	})
}

// markFeeUnfunded records that the copier's balance could not cover a fee.
func markFeeUnfunded(ctx context.Context, db bun.IDB, fee model.CopyFee) error {
	_, err := db.NewUpdate().Model((*model.CopyFee)(nil)).
		Set("status = ?", feeUnfunded).
		Where("app_id = ?", fee.AppID).
		Where("id = ?", fee.ID).
		Where("status = ?", feeAccrued).
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("copytrading: marking fee unfunded: %w", err)
	}
	return nil
}

// dueFees returns the app's posted fees whose time to be paid out has come.
func dueFees(ctx context.Context, db bun.IDB, appID int, now time.Time, limit int) ([]model.CopyFee, error) {
	var rows []model.CopyFee
	err := db.NewSelect().Model(&rows).
		Where("app_id = ?", appID).
		Where("status = ?", feeAccrued).
		Where("accrued_at IS NOT NULL").
		Where("settle_after <= ?", now).
		Order("follow_id", "id").
		Limit(int64(limit)).
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("copytrading: listing due fees: %w", err)
	}
	return rows, nil
}

// markFeesSettled records that a group of fees was paid out and adds them to the follow's and the trader's totals.
func markFeesSettled(ctx context.Context, db *bun.DB, fl model.CopyFollow, t model.CopyTrader, fees []model.CopyFee, ref string, now time.Time) error {
	return store.InTx(ctx, db, func(ctx context.Context, tx bun.Tx) error {
		total, trader := decimal.Zero, decimal.Zero
		for _, fee := range fees {
			res, err := tx.NewUpdate().Model((*model.CopyFee)(nil)).
				Set("status = ?", feeSettled).
				Set("settlement_ref = ?", ref).
				Set("settled_at = ?", now).
				Where("app_id = ?", fee.AppID).
				Where("id = ?", fee.ID).
				Where("status = ?", feeAccrued).
				Exec(ctx)
			if err != nil {
				return fmt.Errorf("copytrading: marking fee settled: %w", err)
			}
			if n, _ := res.RowsAffected(); n == 1 {
				total, trader = total.Add(fee.AmountUSD), trader.Add(fee.TraderUSD)
			}
		}
		_, err := tx.NewUpdate().Model((*model.CopyFollow)(nil)).
			Set("fees_settled_usd = fees_settled_usd + ?", total).
			Where("app_id = ?", fl.AppID).
			Where("id = ?", fl.ID).
			Exec(ctx)
		if err != nil {
			return fmt.Errorf("copytrading: adding settled fees to follow: %w", err)
		}
		_, err = tx.NewUpdate().Model((*model.CopyTrader)(nil)).
			Set("fees_earned_usd = fees_earned_usd + ?", trader).
			Where("app_id = ?", t.AppID).
			Where("id = ?", t.ID).
			Exec(ctx)
		if err != nil {
			return fmt.Errorf("copytrading: adding earned fees to trader: %w", err)
		}
		return nil
	})
}

// staleTraders returns the app's listed and paused traders whose figures were last read before the given time.
func staleTraders(ctx context.Context, db bun.IDB, appID int, before time.Time) ([]model.CopyTrader, error) {
	var rows []model.CopyTrader
	err := db.NewSelect().Model(&rows).
		Where("app_id = ?", appID).
		Where("status IN (?)", bun.In([]string{traderListed, traderPaused})).
		Where("stats_at IS NULL OR stats_at < ?", before).
		Order("id").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("copytrading: listing traders to refresh: %w", err)
	}
	return rows, nil
}

// saveTraderStats saves a trader's figures from the wallet.
func saveTraderStats(ctx context.Context, db bun.IDB, t *model.CopyTrader) error {
	_, err := db.NewUpdate().Model(t).
		Column("equity_usd", "realized_pnl_usd", "peak_pnl_usd", "return_30d_pct", "drawdown_pct", "volume_30d_usd", "products", "fees_earned_usd", "stats_at").
		WherePK().
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("copytrading: saving trader figures: %w", err)
	}
	return nil
}

// liveAllocation adds up the amounts of a trader's follows that are not stopped.
func liveAllocation(ctx context.Context, db bun.IDB, appID int, traderID uuid.UUID) (decimal.Decimal, error) {
	var total decimal.Decimal
	err := db.NewSelect().Model((*model.CopyFollow)(nil)).
		ColumnExpr("coalesce(sum(amount_usd), 0)").
		Where("app_id = ?", appID).
		Where("copy_trader_id = ?", traderID).
		Where("status <> ?", followStopped).
		Scan(ctx, &total)
	if err != nil {
		return decimal.Zero, fmt.Errorf("copytrading: adding up trader allocation: %w", err)
	}
	return total, nil
}

// listOrders returns one page of the app's copy order legs, newest first, for one follow or status when given.
func listOrders(ctx context.Context, db bun.IDB, appID int, f orderFilter, page store.Page) ([]model.CopyOrder, error) {
	var rows []model.CopyOrder
	q := db.NewSelect().Model(&rows).
		Where("app_id = ?", appID).
		Order("id DESC").
		Limit(int64(page.Limit) + 1)
	if f.FollowID != uuid.Nil {
		q = q.Where("follow_id = ?", f.FollowID)
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	if page.After != uuid.Nil {
		q = q.Where("id < ?", page.After)
	}
	if err := q.Scan(ctx); err != nil {
		return nil, fmt.Errorf("copytrading: listing copy orders: %w", err)
	}
	return rows, nil
}

// orderTotalsQuery adds up the app's copied volume, fills, skips and unknown legs since the given time.
func orderTotalsQuery(db bun.IDB, appID int, since time.Time) *bun.SelectQuery {
	return db.NewSelect().Model((*model.CopyOrder)(nil)).
		ColumnExpr("coalesce(sum(copy_order.filled_size * copy_order.filled_price) FILTER (WHERE copy_order.status = 'filled'), 0) AS copied_volume_30d_usd").
		ColumnExpr("count(*) FILTER (WHERE copy_order.status = 'filled') AS copied_fills_30d").
		ColumnExpr("count(*) FILTER (WHERE copy_order.status = 'skipped') AS skipped_30d").
		ColumnExpr("count(*) FILTER (WHERE copy_order.status = 'unknown') AS unknown_30d").
		Where("copy_order.app_id = ?", appID).
		Where("copy_order.created_at >= ?", since)
}

// copyTotals adds up the app's copied volume, fills and skips since the given time, and its fees.
func copyTotals(ctx context.Context, db bun.IDB, appID int, since time.Time) (statsResponse, error) {
	var out statsResponse
	err := orderTotalsQuery(db, appID, since).
		Scan(ctx, &out.CopiedVolume30dUSD, &out.CopiedFills30d, &out.Skipped30d, &out.Unknown30d)
	if err != nil {
		return out, fmt.Errorf("copytrading: adding up copied orders: %w", err)
	}
	err = db.NewSelect().Model((*model.CopyFee)(nil)).
		ColumnExpr("coalesce(sum(amount_usd) FILTER (WHERE accrued_at IS NOT NULL), 0)").
		ColumnExpr("coalesce(sum(amount_usd) FILTER (WHERE status = 'settled'), 0)").
		ColumnExpr("coalesce(sum(amount_usd) FILTER (WHERE status = 'unfunded'), 0)").
		Where("app_id = ?", appID).
		Scan(ctx, &out.FeesAccruedUSD, &out.FeesSettledUSD, &out.FeesUnfundedUSD)
	if err != nil {
		return out, fmt.Errorf("copytrading: adding up copy fees: %w", err)
	}
	out.CopiedVolume30dUSD = out.CopiedVolume30dUSD.Round(2)
	return out, nil
}

// traderOrderTotals adds up, per trader, the volume, fills, skips and unknown legs copied from them since the given time.
func traderOrderTotals(ctx context.Context, db bun.IDB, appID int, traderIDs []uuid.UUID, since time.Time) ([]traderOrderTotal, error) {
	var rows []traderOrderTotal
	if len(traderIDs) == 0 {
		return rows, nil
	}
	err := orderTotalsQuery(db, appID, since).
		ColumnExpr("copy_follow.copy_trader_id").
		Join("JOIN copy_follow ON copy_follow.app_id = copy_order.app_id AND copy_follow.id = copy_order.follow_id").
		Where("copy_follow.copy_trader_id IN (?)", bun.In(traderIDs)).
		Group("copy_follow.copy_trader_id").
		Scan(ctx, &rows)
	if err != nil {
		return nil, fmt.Errorf("copytrading: adding up copied orders per trader: %w", err)
	}
	return rows, nil
}

// traderFollowTotals counts, per trader, the live follows copying them and the dollar amounts those follows copy with.
func traderFollowTotals(ctx context.Context, db bun.IDB, appID int, traderIDs []uuid.UUID) ([]traderFollowTotal, error) {
	var rows []traderFollowTotal
	if len(traderIDs) == 0 {
		return rows, nil
	}
	err := db.NewSelect().Model((*model.CopyFollow)(nil)).
		ColumnExpr("copy_trader_id").
		ColumnExpr("count(*) AS copiers").
		ColumnExpr("coalesce(sum(amount_usd), 0) AS copied_amount_usd").
		Where("app_id = ?", appID).
		Where("status = ?", followActive).
		Where("copy_trader_id IN (?)", bun.In(traderIDs)).
		Group("copy_trader_id").
		Scan(ctx, &rows)
	if err != nil {
		return nil, fmt.Errorf("copytrading: adding up follows per trader: %w", err)
	}
	return rows, nil
}
