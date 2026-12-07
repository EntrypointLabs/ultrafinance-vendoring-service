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
