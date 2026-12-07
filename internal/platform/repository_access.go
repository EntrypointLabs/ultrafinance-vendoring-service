// Database queries for the market catalog, access grants, audit trails and usage meters. Markets are inserted
// once per venue, product and symbol. The live grant filter keeps grants that are neither revoked nor expired.
// Audit events are read newest first for lists and oldest first for rechecking a chain, always for one trail.

package platform

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// marketFilter narrows the market list by venue, product and status.
type marketFilter struct {
	Venue   string
	Product string
	Status  string
}

// grantFilter narrows the access grant list by app, staff member and whether the grant still works.
type grantFilter struct {
	AppID          *int
	PlatformUserID uuid.UUID
	Live           bool
}

// auditFilter narrows an audit trail by action and target.
type auditFilter struct {
	Action     string
	TargetType string
	TargetID   string
}

// insertMarket adds a market unless the same venue, product and symbol exists and reports whether a row was written.
func (repository) insertMarket(ctx context.Context, db bun.IDB, row *model.Market) (bool, error) {
	ok, err := changed(db.NewInsert().Model(row).On("conflict (venue, product, symbol) do nothing").Exec(ctx))
	return ok, wrap("insert market", err)
}

// marketByKey loads the market with the given venue, product and symbol.
func (repository) marketByKey(ctx context.Context, db bun.IDB, venue, product, symbol string) (model.Market, error) {
	var row model.Market
	err := db.NewSelect().Model(&row).
		Where("venue = ?", venue).
		Where("product = ?", product).
		Where("symbol = ?", symbol).
		Scan(ctx)
	return row, wrap("market by key", err)
}

// marketByID loads one market, optionally locking the row.
func (repository) marketByID(ctx context.Context, db bun.IDB, id uuid.UUID, lock bool) (model.Market, error) {
	var row model.Market
	err := locked(db.NewSelect().Model(&row).Where("id = ?", id), lock).Scan(ctx)
	return row, wrap("market by id", err)
}

// listMarkets returns one page of the market catalog, newest first.
func (repository) listMarkets(ctx context.Context, db bun.IDB, f marketFilter, page store.Page) ([]model.Market, error) {
	var rows []model.Market
	q := db.NewSelect().Model(&rows).Order("id desc").Limit(int64(page.Limit) + 1)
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
	return rows, wrap("list markets", q.Scan(ctx))
}

// updateMarket saves a market's status, venue leverage limit, owner and missed sync count.
func (repository) updateMarket(ctx context.Context, db bun.IDB, row *model.Market) error {
	return wrap("update market", store.Affected(db.NewUpdate().Model(row).Column("status", "venue_max_leverage", "status_source", "missing_count", "updated_at").WherePK().Exec(ctx)))
}

// insertGrant adds a break-glass access grant.
func (repository) insertGrant(ctx context.Context, db bun.IDB, row *model.PlatformAccessGrant) error {
	_, err := db.NewInsert().Model(row).Returning("*").Exec(ctx)
	return wrap("insert grant", err)
}

// grantByID loads one access grant, optionally locking the row.
func (repository) grantByID(ctx context.Context, db bun.IDB, id uuid.UUID, lock bool) (model.PlatformAccessGrant, error) {
	var row model.PlatformAccessGrant
	err := locked(db.NewSelect().Model(&row).Where("id = ?", id), lock).Scan(ctx)
	return row, wrap("grant by id", err)
}

// listGrants returns one page of access grants, newest first.
func (repository) listGrants(ctx context.Context, db bun.IDB, f grantFilter, page store.Page) ([]model.PlatformAccessGrant, error) {
	var rows []model.PlatformAccessGrant
	q := db.NewSelect().Model(&rows).Order("id desc").Limit(int64(page.Limit) + 1)
	if f.AppID != nil {
		q = q.Where("app_id = ?", *f.AppID)
	}
	if f.PlatformUserID != uuid.Nil {
		q = q.Where("platform_user_id = ?", f.PlatformUserID)
	}
	if f.Live {
		q = q.Where("revoked_at is null").Where("expires_at > now()")
	}
	if page.After != uuid.Nil {
		q = q.Where("id < ?", page.After)
	}
	return rows, wrap("list grants", q.Scan(ctx))
}

// revokeGrant ends a grant that has not been revoked yet.
func (repository) revokeGrant(ctx context.Context, db bun.IDB, id uuid.UUID, now time.Time) error {
	return wrap("revoke grant", store.Affected(db.NewUpdate().Model((*model.PlatformAccessGrant)(nil)).
		Set("revoked_at = ?", now).
		Where("id = ?", id).
		Where("revoked_at is null").
		Exec(ctx)))
}

// listAuditEvents returns up to limit events of one trail with a sequence number below before, newest first; before zero starts from the newest.
func (repository) listAuditEvents(ctx context.Context, db bun.IDB, scopeType string, scopeID int, f auditFilter, before int64, limit int) ([]model.AuditEvent, error) {
	var rows []model.AuditEvent
	q := db.NewSelect().Model(&rows).
		Where("scope_type = ?", scopeType).
		Where("scope_id = ?", scopeID).
		Order("seq desc").
		Limit(int64(limit))
	if f.Action != "" {
		q = q.Where("action = ?", f.Action)
	}
	if f.TargetType != "" {
		q = q.Where("target_type = ?", f.TargetType)
	}
	if f.TargetID != "" {
		q = q.Where("target_id = ?", f.TargetID)
	}
	if before > 0 {
		q = q.Where("seq < ?", before)
	}
	return rows, wrap("list audit events", q.Scan(ctx))
}

// auditDetails loads the detail rows of the given events of one trail.
func (repository) auditDetails(ctx context.Context, db bun.IDB, scopeType string, scopeID int, seqs []int64) ([]model.AuditEventDetail, error) {
	var rows []model.AuditEventDetail
	if len(seqs) == 0 {
		return rows, nil
	}
	err := db.NewSelect().Model(&rows).
		Where("scope_type = ?", scopeType).
		Where("scope_id = ?", scopeID).
		Where("seq in (?)", bun.List(seqs)).
		Scan(ctx)
	return rows, wrap("audit details", err)
}

// auditRange returns up to limit events of one trail starting at a sequence number, oldest first.
func (repository) auditRange(ctx context.Context, db bun.IDB, scopeType string, scopeID int, fromSeq int64, limit int) ([]model.AuditEvent, error) {
	var rows []model.AuditEvent
	err := db.NewSelect().Model(&rows).
		Where("scope_type = ?", scopeType).
		Where("scope_id = ?", scopeID).
		Where("seq >= ?", fromSeq).
		Order("seq").
		Limit(int64(limit)).
		Scan(ctx)
	return rows, wrap("audit range", err)
}

// auditEvent loads one event of a trail by its sequence number.
func (repository) auditEvent(ctx context.Context, db bun.IDB, scopeType string, scopeID int, seq int64) (model.AuditEvent, error) {
	var row model.AuditEvent
	err := db.NewSelect().Model(&row).
		Where("scope_type = ?", scopeType).
		Where("scope_id = ?", scopeID).
		Where("seq = ?", seq).
		Scan(ctx)
	return row, wrap("audit event", err)
}

// chainHead loads the recorded end of one trail's hash chain.
func (repository) chainHead(ctx context.Context, db bun.IDB, scopeType string, scopeID int) (model.AuditChainHead, error) {
	var row model.AuditChainHead
	err := db.NewSelect().Model(&row).
		Where("scope_type = ?", scopeType).
		Where("scope_id = ?", scopeID).
		Scan(ctx)
	return row, wrap("chain head", err)
}

// usage returns everything metered for one app in the month starting on the given day.
func (repository) usage(ctx context.Context, db bun.IDB, appID int, periodStart string) ([]model.UsageMeter, error) {
	var rows []model.UsageMeter
	err := db.NewSelect().Model(&rows).
		Where("app_id = ?", appID).
		Where("period_start = ?", periodStart).
		Order("metric").
		Scan(ctx)
	return rows, wrap("usage", err)
}
