// Database queries for staff members, organizations, apps and capabilities. Loads can lock the row for the
// rest of the transaction, status moves only apply while the row is still in the status it was read in, and
// inserts skip existing rows and report whether one was written. Locking every active admin row is what stops
// two changes removing the last admin at once. Database errors become the store's shared errors.

package platform

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// repository holds every database query the staff routes run.
type repository struct{}

// staffFilter narrows the staff list by role and status.
type staffFilter struct {
	Role   string
	Status string
}

// orgFilter narrows the organization list by status and business check status.
type orgFilter struct {
	Status    string
	KYBStatus string
}

// appFilter narrows the app list by status and owning organization.
type appFilter struct {
	Status         string
	OrganizationID *int
}

// queueCursor names the last capability row of a page of the review queue.
type queueCursor struct {
	RequestedAt time.Time
	AppID       int
	Capability  string
}

// locked adds a row lock to a query when asked, so the row cannot change until the transaction ends.
func locked(q *bun.SelectQuery, lock bool) *bun.SelectQuery {
	if lock {
		return q.For("update")
	}
	return q
}

// changed reports whether a write that may match nothing actually wrote a row.
func changed(res sql.Result, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("platform: rows affected: %w", err)
	}
	return n > 0, nil
}

// wrap says which query failed and turns database errors into the store's not found, conflict and invalid errors.
func wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("platform: %s: %w", op, store.Wrap(err))
}

// found turns a missing row into a false answer and leaves other errors as they are.
func found(err error) (bool, error) {
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// insertStaff adds a staff member unless the id or email is already taken and reports whether a row was written.
func (repository) insertStaff(ctx context.Context, db bun.IDB, row *model.PlatformUser) (bool, error) {
	ok, err := changed(db.NewInsert().Model(row).On("conflict do nothing").Exec(ctx))
	return ok, wrap("insert staff", err)
}

// staffByID loads one staff member, optionally locking the row.
func (repository) staffByID(ctx context.Context, db bun.IDB, id uuid.UUID, lock bool) (model.PlatformUser, error) {
	var row model.PlatformUser
	err := locked(db.NewSelect().Model(&row).Where("id = ?", id), lock).Scan(ctx)
	return row, wrap("staff by id", err)
}

// listStaff returns one page of staff members, newest first.
func (repository) listStaff(ctx context.Context, db bun.IDB, f staffFilter, page store.Page) ([]model.PlatformUser, error) {
	var rows []model.PlatformUser
	q := db.NewSelect().Model(&rows).Order("id desc").Limit(int64(page.Limit) + 1)
	if f.Role != "" {
		q = q.Where("role = ?", f.Role)
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	if page.After != uuid.Nil {
		q = q.Where("id < ?", page.After)
	}
	return rows, wrap("list staff", q.Scan(ctx))
}

// lockActiveAdmins locks every active admin row and returns their ids, so two changes cannot remove the last admin at once.
func (repository) lockActiveAdmins(ctx context.Context, db bun.IDB) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	err := db.NewSelect().Model((*model.PlatformUser)(nil)).Column("id").
		Where("role = ?", authn.StaffAdmin).
		Where("status = ?", statusActive).
		Order("id").
		For("update").
		Scan(ctx, &ids)
	return ids, wrap("lock active admins", err)
}

// updateStaff saves a staff member's name, role and status.
func (repository) updateStaff(ctx context.Context, db bun.IDB, row *model.PlatformUser) error {
	return wrap("update staff", store.Affected(db.NewUpdate().Model(row).Column("full_name", "role", "status", "updated_at").WherePK().Exec(ctx)))
}

// orgByPublicID loads one organization by its public id, optionally locking the row.
func (repository) orgByPublicID(ctx context.Context, db bun.IDB, publicID uuid.UUID, lock bool) (model.Organization, error) {
	var row model.Organization
	err := locked(db.NewSelect().Model(&row).Where("public_id = ?", publicID), lock).Scan(ctx)
	return row, wrap("org by public id", err)
}

// orgByID loads one organization by its internal id.
func (repository) orgByID(ctx context.Context, db bun.IDB, id int) (model.Organization, error) {
	var row model.Organization
	err := db.NewSelect().Model(&row).Where("id = ?", id).Scan(ctx)
	return row, wrap("org by id", err)
}

// orgsByIDs loads the organizations with the given internal ids.
func (repository) orgsByIDs(ctx context.Context, db bun.IDB, ids []int) ([]model.Organization, error) {
	var rows []model.Organization
	if len(ids) == 0 {
		return rows, nil
	}
	err := db.NewSelect().Model(&rows).Where("id in (?)", bun.List(ids)).Scan(ctx)
	return rows, wrap("orgs by ids", err)
}

// listOrgs returns up to limit organizations with an id below after, newest first; after zero starts from the newest.
func (repository) listOrgs(ctx context.Context, db bun.IDB, f orgFilter, after, limit int) ([]model.Organization, error) {
	var rows []model.Organization
	q := db.NewSelect().Model(&rows).Order("id desc").Limit(int64(limit))
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	if f.KYBStatus != "" {
		q = q.Where("kyb_status = ?", f.KYBStatus)
	}
	if after > 0 {
		q = q.Where("id < ?", after)
	}
	return rows, wrap("list orgs", q.Scan(ctx))
}

// countMembers counts the live seats in one organization.
func (repository) countMembers(ctx context.Context, db bun.IDB, orgID int) (int, error) {
	n, err := db.NewSelect().Model((*model.OrgMember)(nil)).
		Where("organization_id = ?", orgID).
		Where("removed_at is null").
		Count(ctx)
	return int(n), wrap("count members", err)
}

// appsOfOrg returns every app of one organization, oldest first.
func (repository) appsOfOrg(ctx context.Context, db bun.IDB, orgID int) ([]model.App, error) {
	var rows []model.App
	err := db.NewSelect().Model(&rows).Where("organization_id = ?", orgID).Order("app_id").Scan(ctx)
	return rows, wrap("apps of org", err)
}

// setOrgStatus moves an organization from one status to another and fails if it is no longer in the first.
func (repository) setOrgStatus(ctx context.Context, db bun.IDB, id int, from, to string, now time.Time) error {
	return wrap("set org status", store.Affected(db.NewUpdate().Model((*model.Organization)(nil)).
		Set("status = ?", to).
		Set("updated_at = ?", now).
		Where("id = ?", id).
		Where("status = ?", from).
		Exec(ctx)))
}

// setOrgKYB saves the business check status and case reference of an organization.
func (repository) setOrgKYB(ctx context.Context, db bun.IDB, id int, status string, caseRef *string, now time.Time) error {
	return wrap("set org kyb", store.Affected(db.NewUpdate().Model((*model.Organization)(nil)).
		Set("kyb_status = ?", status).
		Set("kyb_case_ref = ?", caseRef).
		Set("updated_at = ?", now).
		Where("id = ?", id).
		Exec(ctx)))
}

// appByID loads one app by its internal id, optionally locking the row.
func (repository) appByID(ctx context.Context, db bun.IDB, appID int, lock bool) (model.App, error) {
	var row model.App
	err := locked(db.NewSelect().Model(&row).Where("app_id = ?", appID), lock).Scan(ctx)
	return row, wrap("app by id", err)
}

// appByPublicID loads one app by its public id.
func (repository) appByPublicID(ctx context.Context, db bun.IDB, publicID uuid.UUID) (model.App, error) {
	var row model.App
	err := db.NewSelect().Model(&row).Where("public_id = ?", publicID).Scan(ctx)
	return row, wrap("app by public id", err)
}

// appsByIDs loads the apps with the given internal ids.
func (repository) appsByIDs(ctx context.Context, db bun.IDB, ids []int) ([]model.App, error) {
	var rows []model.App
	if len(ids) == 0 {
		return rows, nil
	}
	err := db.NewSelect().Model(&rows).Where("app_id in (?)", bun.List(ids)).Scan(ctx)
	return rows, wrap("apps by ids", err)
}

// listApps returns up to limit apps with an id below after, newest first; after zero starts from the newest.
func (repository) listApps(ctx context.Context, db bun.IDB, f appFilter, after, limit int) ([]model.App, error) {
	var rows []model.App
	q := db.NewSelect().Model(&rows).Order("app_id desc").Limit(int64(limit))
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	if f.OrganizationID != nil {
		q = q.Where("organization_id = ?", *f.OrganizationID)
	}
	if after > 0 {
		q = q.Where("app_id < ?", after)
	}
	return rows, wrap("list apps", q.Scan(ctx))
}

// setAppStatus moves an app from one status to another and fails if it is no longer in the first.
func (repository) setAppStatus(ctx context.Context, db bun.IDB, appID int, from, to string, now time.Time) error {
	return wrap("set app status", store.Affected(db.NewUpdate().Model((*model.App)(nil)).
		Set("status = ?", to).
		Set("updated_at = ?", now).
		Where("app_id = ?", appID).
		Where("status = ?", from).
		Exec(ctx)))
}

// setAppLive moves a draft app to live and stamps when it went live.
func (repository) setAppLive(ctx context.Context, db bun.IDB, appID int, now time.Time) error {
	return wrap("set app live", store.Affected(db.NewUpdate().Model((*model.App)(nil)).
		Set("status = ?", statusLive).
		Set("live_at = ?", now).
		Set("updated_at = ?", now).
		Where("app_id = ?", appID).
		Where("status = ?", statusDraft).
		Exec(ctx)))
}

// pauseSigning switches on the kill switch of an app that is not paused yet, naming the staff member who did it.
func (repository) pauseSigning(ctx context.Context, db bun.IDB, appID int, staffID uuid.UUID, reason string, now time.Time) error {
	return wrap("pause signing", store.Affected(db.NewUpdate().Model((*model.App)(nil)).
		Set("signing_paused_at = ?", now).
		Set("signing_paused_actor_type = ?", audit.ActorPlatformUser).
		Set("signing_paused_actor_id = ?", staffID).
		Set("signing_paused_reason = ?", reason).
		Set("updated_at = ?", now).
		Where("app_id = ?", appID).
		Where("signing_paused_at is null").
		Exec(ctx)))
}

// resumeSigning switches off the kill switch of a paused app.
func (repository) resumeSigning(ctx context.Context, db bun.IDB, appID int, now time.Time) error {
	return wrap("resume signing", store.Affected(db.NewUpdate().Model((*model.App)(nil)).
		Set("signing_paused_at = null").
		Set("signing_paused_actor_type = null").
		Set("signing_paused_actor_id = null").
		Set("signing_paused_reason = null").
		Set("updated_at = ?", now).
		Where("app_id = ?", appID).
		Where("signing_paused_at is not null").
		Exec(ctx)))
}

// ensureCapability creates an undecided capability row for an app if the business never asked for it.
func (repository) ensureCapability(ctx context.Context, db bun.IDB, appID int, capability string) error {
	row := model.AppCapability{AppID: appID, Capability: capability}
	_, err := db.NewInsert().Model(&row).On("conflict (app_id, capability) do nothing").Exec(ctx)
	return wrap("ensure capability", err)
}

// capability loads one capability row of an app, optionally locking it.
func (repository) capability(ctx context.Context, db bun.IDB, appID int, capability string, lock bool) (model.AppCapability, error) {
	var row model.AppCapability
	q := db.NewSelect().Model(&row).Where("app_id = ?", appID).Where("capability = ?", capability)
	return row, wrap("capability", locked(q, lock).Scan(ctx))
}

// listCapabilities returns every capability row of one app.
func (repository) listCapabilities(ctx context.Context, db bun.IDB, appID int) ([]model.AppCapability, error) {
	var rows []model.AppCapability
	err := db.NewSelect().Model(&rows).Where("app_id = ?", appID).Order("capability").Scan(ctx)
	return rows, wrap("list capabilities", err)
}

// listCapabilityQueue returns up to limit capability rows in one status across all apps, oldest request first, after the cursor row.
func (repository) listCapabilityQueue(ctx context.Context, db bun.IDB, status string, after *queueCursor, limit int) ([]model.AppCapability, error) {
	var rows []model.AppCapability
	q := db.NewSelect().Model(&rows).
		Where("platform_status = ?", status).
		Order("requested_at", "app_id", "capability").
		Limit(int64(limit))
	if after != nil {
		q = q.Where("(requested_at, app_id, capability) > (?, ?, ?)", after.RequestedAt, after.AppID, after.Capability)
	}
	return rows, wrap("list capability queue", q.Scan(ctx))
}

// saveDecision writes the decision columns of one capability row.
func (repository) saveDecision(ctx context.Context, db bun.IDB, row *model.AppCapability) error {
	return wrap("save decision", store.Affected(db.NewUpdate().Model(row).
		Column("platform_status", "max_leverage_ceiling", "jurisdictions", "evidence_ref", "decided_by", "decided_at", "reason", "updated_at").
		Where("app_id = ?", row.AppID).
		Where("capability = ?", row.Capability).
		Exec(ctx)))
}

// disableProduct switches off an app's product if it is on and reports whether it was.
func (repository) disableProduct(ctx context.Context, db bun.IDB, appID int, product string, now time.Time) (bool, error) {
	ok, err := changed(db.NewUpdate().Model((*model.AppProduct)(nil)).
		Set("enabled = ?", false).
		Set("updated_at = ?", now).
		Where("app_id = ?", appID).
		Where("product = ?", product).
		Where("enabled = ?", true).
		Exec(ctx))
	return ok, wrap("disable product", err)
}
