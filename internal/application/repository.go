// Holds every database query of this package. Inserts skip a row that already exists and report whether
// they added one, which is how repeated requests are noticed. Updates filter by app id (and organization id
// for the app row itself), and pause, resume and reopen only touch a row still in the expected state.
// wrap names the failed step and sorts database errors into the shared not found, conflict and invalid.

package application

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// dateLayout is how a calendar day is written when it is compared with a date column.
const dateLayout = "2006-01-02"

// repository holds every database query this package runs.
type repository struct{}

// insertApp adds an app unless the organization already has one with that slug, and reports whether it was added.
func (repository) insertApp(ctx context.Context, db bun.IDB, app *model.App) (bool, error) {
	res, err := db.NewInsert().Model(app).On("conflict (organization_id, slug) do nothing").Exec(ctx)
	return inserted(res, err, "insert app")
}

// appBySlug returns the organization's app with the given slug.
func (repository) appBySlug(ctx context.Context, db bun.IDB, orgID int, slug string) (model.App, error) {
	var app model.App
	err := db.NewSelect().Model(&app).
		Where("organization_id = ?", orgID).
		Where("slug = ?", slug).
		Scan(ctx)
	return app, wrap(err, "load app by slug")
}

// apps returns one page of the organization's apps, newest first.
func (repository) apps(ctx context.Context, db bun.IDB, orgID int, page store.Page) ([]model.App, error) {
	var rows []model.App
	q := db.NewSelect().Model(&rows).Where("organization_id = ?", orgID)
	if page.After != uuid.Nil {
		q = q.Where("public_id < ?", page.After)
	}
	err := q.Order("public_id desc").Limit(int64(page.Limit) + 1).Scan(ctx)
	return rows, wrap(err, "list apps")
}

// lockApp returns the organization's app and holds its row until the transaction ends.
func (repository) lockApp(ctx context.Context, tx bun.IDB, orgID, appID int) (model.App, error) {
	var app model.App
	err := tx.NewSelect().Model(&app).
		Where("app_id = ?", appID).
		Where("organization_id = ?", orgID).
		For("update").
		Scan(ctx)
	return app, wrap(err, "lock app")
}

// updateAppSettings saves an app's name.
func (repository) updateAppSettings(ctx context.Context, tx bun.IDB, app model.App) error {
	res, err := tx.NewUpdate().Model((*model.App)(nil)).
		Set("name = ?", app.Name).
		Set("updated_at = ?", app.UpdatedAt).
		Where("app_id = ?", app.AppID).
		Where("organization_id = ?", app.OrganizationID).
		Exec(ctx)
	return wrap(store.Affected(res, err), "update app")
}

// saveAccess saves an app's trusted networks and websites.
func (repository) saveAccess(ctx context.Context, tx bun.IDB, app model.App) error {
	res, err := tx.NewUpdate().Model((*model.App)(nil)).
		Set("allowed_ips = ?::cidr[]", listOrNull(app.AllowedIPs)).
		Set("allowed_origins = ?::text[]", listOrNull(app.AllowedOrigins)).
		Set("updated_at = ?", app.UpdatedAt).
		Where("app_id = ?", app.AppID).
		Where("organization_id = ?", app.OrganizationID).
		Exec(ctx)
	return wrap(store.Affected(res, err), "save app access")
}

// listOrNull returns a list for the database, or nil so an empty list is stored as no list at all.
func listOrNull(items []string) any {
	if len(items) == 0 {
		return nil
	}
	return pgdialect.Array(items)
}

// pauseSigning marks an app's signing as paused, only if it is not paused already.
func (repository) pauseSigning(ctx context.Context, tx bun.IDB, app model.App) error {
	res, err := tx.NewUpdate().Model((*model.App)(nil)).
		Set("signing_paused_at = ?", app.SigningPausedAt).
		Set("signing_paused_actor_type = ?", app.SigningPausedActorType).
		Set("signing_paused_actor_id = ?", app.SigningPausedActorID).
		Set("signing_paused_reason = ?", app.SigningPausedReason).
		Set("updated_at = ?", app.UpdatedAt).
		Where("app_id = ?", app.AppID).
		Where("organization_id = ?", app.OrganizationID).
		Where("signing_paused_at is null").
		Exec(ctx)
	return wrap(store.Affected(res, err), "pause signing")
}

// resumeSigning clears an app's pause, only if one of the business's console users or API keys set it.
func (repository) resumeSigning(ctx context.Context, tx bun.IDB, app model.App) error {
	res, err := tx.NewUpdate().Model((*model.App)(nil)).
		Set("signing_paused_at = null").
		Set("signing_paused_actor_type = null").
		Set("signing_paused_actor_id = null").
		Set("signing_paused_reason = null").
		Set("updated_at = ?", app.UpdatedAt).
		Where("app_id = ?", app.AppID).
		Where("organization_id = ?", app.OrganizationID).
		Where("signing_paused_actor_type in (?)", bun.List(businessPausers)).
		Exec(ctx)
	return wrap(store.Affected(res, err), "resume signing")
}

// capabilities returns every capability row of an app.
func (repository) capabilities(ctx context.Context, db bun.IDB, appID int) ([]model.AppCapability, error) {
	var rows []model.AppCapability
	err := db.NewSelect().Model(&rows).Where("app_id = ?", appID).Order("capability").Scan(ctx)
	return rows, wrap(err, "list capabilities")
}

// capability returns one capability row of an app, holding it against changes when lock is set.
func (repository) capability(ctx context.Context, db bun.IDB, appID int, name string, lock bool) (model.AppCapability, error) {
	var row model.AppCapability
	q := db.NewSelect().Model(&row).Where("app_id = ?", appID).Where("capability = ?", name)
	if lock {
		q = q.For("update")
	}
	return row, wrap(q.Scan(ctx), "load capability")
}

// ensureCapability adds the app's active capability row for a product unless it already has one.
func (repository) ensureCapability(ctx context.Context, tx bun.IDB, row *model.AppCapability) error {
	_, err := tx.NewInsert().Model(row).On("conflict (app_id, capability) do nothing").Exec(ctx)
	return wrap(err, "ensure capability")
}

// products returns every product row of an app.
func (repository) products(ctx context.Context, db bun.IDB, appID int) ([]model.AppProduct, error) {
	var rows []model.AppProduct
	err := db.NewSelect().Model(&rows).Where("app_id = ?", appID).Order("product").Scan(ctx)
	return rows, wrap(err, "list products")
}

// product returns one product row of an app, holding it against changes when lock is set.
func (repository) product(ctx context.Context, db bun.IDB, appID int, name string, lock bool) (model.AppProduct, error) {
	var row model.AppProduct
	q := db.NewSelect().Model(&row).Where("app_id = ?", appID).Where("product = ?", name)
	if lock {
		q = q.For("update")
	}
	return row, wrap(q.Scan(ctx), "load product")
}

// insertProduct adds a product row unless the app already has one, and reports whether it was added.
func (repository) insertProduct(ctx context.Context, tx bun.IDB, row *model.AppProduct) (bool, error) {
	res, err := tx.NewInsert().Model(row).On("conflict (app_id, product) do nothing").Exec(ctx)
	return inserted(res, err, "insert product")
}

// updateProduct saves whether a product is switched on, and who switched it on and when.
func (repository) updateProduct(ctx context.Context, tx bun.IDB, row model.AppProduct) error {
	res, err := tx.NewUpdate().Model((*model.AppProduct)(nil)).
		Set("enabled = ?", row.Enabled).
		Set("enabled_at = ?", row.EnabledAt).
		Set("enabled_by = ?", row.EnabledBy).
		Set("enabled_by_actor = ?", row.EnabledByActor).
		Set("updated_at = ?", row.UpdatedAt).
		Where("app_id = ?", row.AppID).
		Where("product = ?", row.Product).
		Exec(ctx)
	return wrap(store.Affected(res, err), "update product")
}

// catalog returns one page of the global market catalog, newest first, narrowed by the filters that are set.
func (repository) catalog(ctx context.Context, db bun.IDB, f marketFilter, page store.Page) ([]model.Market, error) {
	var rows []model.Market
	q := db.NewSelect().Model(&rows)
	if f.Venue != "" {
		q = q.Where("venue = ?", f.Venue)
	}
	if f.Product != "" {
		q = q.Where("product = ?", f.Product)
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	if page.After != uuid.Nil {
		q = q.Where("id < ?", page.After)
	}
	err := q.Order("id desc").Limit(int64(page.Limit) + 1).Scan(ctx)
	return rows, wrap(err, "list markets")
}

// market returns one row of the global market catalog.
func (repository) market(ctx context.Context, db bun.IDB, id uuid.UUID) (model.Market, error) {
	var row model.Market
	err := db.NewSelect().Model(&row).Where("id = ?", id).Scan(ctx)
	return row, wrap(err, "load market")
}

// marketsByID returns the catalog rows with the given ids, keyed by id.
func (repository) marketsByID(ctx context.Context, db bun.IDB, ids []uuid.UUID) (map[uuid.UUID]model.Market, error) {
	byID := make(map[uuid.UUID]model.Market, len(ids))
	if len(ids) == 0 {
		return byID, nil
	}
	var rows []model.Market
	if err := db.NewSelect().Model(&rows).Where("id in (?)", bun.List(ids)).Scan(ctx); err != nil {
		return nil, wrap(err, "load markets by id")
	}
	for _, row := range rows {
		byID[row.ID] = row
	}
	return byID, nil
}

// appMarkets returns one page of the markets an app lists, newest market first.
func (repository) appMarkets(ctx context.Context, db bun.IDB, appID int, page store.Page) ([]model.AppMarket, error) {
	var rows []model.AppMarket
	q := db.NewSelect().Model(&rows).Where("app_id = ?", appID)
	if page.After != uuid.Nil {
		q = q.Where("market_id < ?", page.After)
	}
	err := q.Order("market_id desc").Limit(int64(page.Limit) + 1).Scan(ctx)
	return rows, wrap(err, "list app markets")
}

// appMarket returns one market row of an app and holds it until the transaction ends.
func (repository) appMarket(ctx context.Context, tx bun.IDB, appID int, marketID uuid.UUID) (model.AppMarket, error) {
	var row model.AppMarket
	err := tx.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("market_id = ?", marketID).
		For("update").
		Scan(ctx)
	return row, wrap(err, "load app market")
}

// insertAppMarket adds a market to an app unless the app already lists it, and reports whether it was added.
func (repository) insertAppMarket(ctx context.Context, tx bun.IDB, row *model.AppMarket) (bool, error) {
	res, err := tx.NewInsert().Model(row).On("conflict (app_id, market_id) do nothing").Exec(ctx)
	return inserted(res, err, "insert app market")
}

// updateAppMarket saves whether an app lists a market and the app's own leverage cap for it.
func (repository) updateAppMarket(ctx context.Context, tx bun.IDB, row model.AppMarket) error {
	res, err := tx.NewUpdate().Model((*model.AppMarket)(nil)).
		Set("enabled = ?", row.Enabled).
		Set("max_leverage = ?", row.MaxLeverage).
		Set("updated_at = ?", row.UpdatedAt).
		Where("app_id = ?", row.AppID).
		Where("market_id = ?", row.MarketID).
		Exec(ctx)
	return wrap(store.Affected(res, err), "update app market")
}

// tierLimits returns every saved tier limit of an app, by tier and then newest version first.
func (repository) tierLimits(ctx context.Context, db bun.IDB, appID int) ([]model.TierLimit, error) {
	var rows []model.TierLimit
	err := db.NewSelect().Model(&rows).Where("app_id = ?", appID).Order("tier", "version desc").Scan(ctx)
	return rows, wrap(err, "list tier limits")
}

// tierVersions returns one page of the saved versions of one tier, newest first.
func (repository) tierVersions(ctx context.Context, db bun.IDB, appID int, tier int16, page store.Page) ([]model.TierLimit, error) {
	var rows []model.TierLimit
	q := db.NewSelect().Model(&rows).Where("app_id = ?", appID).Where("tier = ?", tier)
	if page.After != uuid.Nil {
		q = q.Where("id < ?", page.After)
	}
	err := q.Order("id desc").Limit(int64(page.Limit) + 1).Scan(ctx)
	return rows, wrap(err, "list tier versions")
}

// latestTierVersion returns the highest saved version number of one tier, or zero when none is saved.
func (repository) latestTierVersion(ctx context.Context, db bun.IDB, appID int, tier int16) (int, error) {
	var versions []int
	err := db.NewSelect().Model((*model.TierLimit)(nil)).
		Column("version").
		Where("app_id = ?", appID).
		Where("tier = ?", tier).
		Order("version desc").
		Limit(1).
		Scan(ctx, &versions)
	if err != nil {
		return 0, wrap(err, "load latest tier version")
	}
	if len(versions) == 0 {
		return 0, nil
	}
	return versions[0], nil
}

// insertTierLimit adds a tier limit version unless that version number was taken meanwhile, and reports whether it was added.
func (repository) insertTierLimit(ctx context.Context, tx bun.IDB, row *model.TierLimit) (bool, error) {
	res, err := tx.NewInsert().Model(row).On("conflict (app_id, tier, version) do nothing").Exec(ctx)
	return inserted(res, err, "insert tier limit")
}

// latestTradingPolicy returns the app's trading policy version with the highest number.
func (repository) latestTradingPolicy(ctx context.Context, db bun.IDB, appID int) (model.AppTradingPolicy, error) {
	var row model.AppTradingPolicy
	err := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Order("version desc").
		Limit(1).
		Scan(ctx)
	return row, wrap(err, "load latest trading policy")
}

// insertTradingPolicy adds a trading policy version.
func (repository) insertTradingPolicy(ctx context.Context, tx bun.IDB, row *model.AppTradingPolicy) error {
	_, err := tx.NewInsert().Model(row).Exec(ctx)
	return wrap(err, "insert trading policy")
}

// venueHasMarket reports whether the catalog holds at least one market of the product on the venue.
func (repository) venueHasMarket(ctx context.Context, db bun.IDB, venue, product string) (bool, error) {
	found, err := db.NewSelect().Model((*model.Market)(nil)).
		Where("venue = ?", venue).
		Where("product = ?", product).
		Exists(ctx)
	return found, wrap(err, "look for a venue market")
}

// latestTradingFee returns the app's trading fee version with the highest number, in force or not.
func (repository) latestTradingFee(ctx context.Context, db bun.IDB, appID int) (model.AppTradingFee, error) {
	var row model.AppTradingFee
	err := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Order("version desc").
		Limit(1).
		Scan(ctx)
	return row, wrap(err, "load latest trading fee")
}

// tradingFeeInForce returns the app's highest trading fee version that has already taken effect.
func (repository) tradingFeeInForce(ctx context.Context, db bun.IDB, appID int) (model.AppTradingFee, error) {
	var row model.AppTradingFee
	err := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("effective_at <= now()").
		Order("version desc").
		Limit(1).
		Scan(ctx)
	return row, wrap(err, "load trading fee in force")
}

// tradingFeeVersions returns the app's trading fee versions from newest to oldest, below the given version when it is set.
func (repository) tradingFeeVersions(ctx context.Context, db bun.IDB, appID, before, limit int) ([]model.AppTradingFee, error) {
	var rows []model.AppTradingFee
	q := db.NewSelect().Model(&rows).
		Where("app_id = ?", appID).
		Order("version desc").
		Limit(int64(limit) + 1)
	if before > 0 {
		q = q.Where("version < ?", before)
	}
	return rows, wrap(q.Scan(ctx), "list trading fee versions")
}

// insertTradingFee saves a new trading fee version and reads back the values the database filled in.
func (repository) insertTradingFee(ctx context.Context, tx bun.IDB, row *model.AppTradingFee) error {
	_, err := tx.NewInsert().Model(row).Returning("*").Exec(ctx)
	return wrap(err, "insert trading fee")
}

// usage returns an app's metered quantities for the month that starts on the given day.
func (repository) usage(ctx context.Context, db bun.IDB, appID int, periodStart time.Time) ([]model.UsageMeter, error) {
	var rows []model.UsageMeter
	err := db.NewSelect().Model(&rows).
		Where("app_id = ?", appID).
		Where("period_start = ?", periodStart.Format(dateLayout)).
		Order("metric").
		Scan(ctx)
	return rows, wrap(err, "list usage")
}

// accessGrants returns one page of the staff access grants on an app, newest first.
func (repository) accessGrants(ctx context.Context, db bun.IDB, appID int, page store.Page) ([]model.PlatformAccessGrant, error) {
	var rows []model.PlatformAccessGrant
	q := db.NewSelect().Model(&rows).Where("app_id = ?", appID)
	if page.After != uuid.Nil {
		q = q.Where("id < ?", page.After)
	}
	err := q.Order("id desc").Limit(int64(page.Limit) + 1).Scan(ctx)
	return rows, wrap(err, "list access grants")
}

// staffByID returns the platform staff with the given ids, keyed by id.
func (repository) staffByID(ctx context.Context, db bun.IDB, ids []uuid.UUID) (map[uuid.UUID]model.PlatformUser, error) {
	byID := make(map[uuid.UUID]model.PlatformUser, len(ids))
	if len(ids) == 0 {
		return byID, nil
	}
	var rows []model.PlatformUser
	if err := db.NewSelect().Model(&rows).Where("id in (?)", bun.List(ids)).Scan(ctx); err != nil {
		return nil, wrap(err, "load staff by id")
	}
	for _, row := range rows {
		byID[row.ID] = row
	}
	return byID, nil
}

// inserted reports whether an insert that skips existing rows actually added one.
func inserted(res sql.Result, err error, doing string) (bool, error) {
	if err != nil {
		return false, wrap(err, doing)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, wrap(err, doing)
	}
	return n > 0, nil
}

// wrap names the failed step and sorts database errors into not found, conflict and invalid.
func wrap(err error, doing string) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("application: %s: %w", doing, store.Wrap(err))
}
