// Reads and writes the business_check and business_check_document tables. Every write runs on the caller's
// transaction; nothing is deleted, a removed document only gets its removal time.

package businesscheck

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// wrap names the failed step of a database call and maps database errors to the store's errors.
func wrap(step string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("businesscheck: %s: %w", step, store.Wrap(err))
}

// lockOrganization loads an organization and locks its row, so one change to its business check runs at a time.
func lockOrganization(ctx context.Context, tx bun.IDB, id int) (model.Organization, error) {
	var row model.Organization
	err := tx.NewSelect().Model(&row).Where("id = ?", id).For("update").Scan(ctx)
	return row, wrap("lock organization", err)
}

// Find returns an organization's business check and whether it has started one.
func Find(ctx context.Context, db bun.IDB, organizationID int) (model.BusinessCheck, bool, error) {
	var row model.BusinessCheck
	err := db.NewSelect().Model(&row).Where("organization_id = ?", organizationID).Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return row, false, nil
	}
	return row, err == nil, wrap("find check", err)
}

// List returns up to limit business checks with an organization id below after, newest organization first, optionally only those in one status.
func List(ctx context.Context, db bun.IDB, status string, after, limit int) ([]model.BusinessCheck, error) {
	rows := []model.BusinessCheck{}
	q := db.NewSelect().Model(&rows).Order("organization_id desc").Limit(int64(limit))
	if status != "" {
		q = q.Where("status = ?", status)
	}
	if after > 0 {
		q = q.Where("organization_id < ?", after)
	}
	return rows, wrap("list checks", q.Scan(ctx))
}

// LiveDocuments returns the documents of the given organizations that were not removed, oldest first.
func LiveDocuments(ctx context.Context, db bun.IDB, organizationIDs ...int) ([]model.BusinessCheckDocument, error) {
	rows := []model.BusinessCheckDocument{}
	if len(organizationIDs) == 0 {
		return rows, nil
	}
	err := db.NewSelect().Model(&rows).
		Where("organization_id in (?)", bun.List(organizationIDs)).
		Where("removed_at is null").
		Order("id").
		Scan(ctx)
	return rows, wrap("list documents", err)
}

// DocumentOf returns one document of an organization by its id, removed or not, or a not found reply when the organization has no such document.
func DocumentOf(ctx context.Context, db bun.IDB, organizationID int, id uuid.UUID) (model.BusinessCheckDocument, error) {
	row, err := documentByID(ctx, db, id)
	if err == nil && row.OrganizationID != organizationID {
		return row, errNoDocument
	}
	return row, err
}

// LiveDocument returns one document by its id, or a not found reply when there is none or it was removed.
func LiveDocument(ctx context.Context, db bun.IDB, id uuid.UUID) (model.BusinessCheckDocument, error) {
	row, err := documentByID(ctx, db, id)
	if err == nil && row.RemovedAt != nil {
		return row, errNoDocument
	}
	return row, err
}

// documentByID loads one document row, turning a missing one into a not found reply.
func documentByID(ctx context.Context, db bun.IDB, id uuid.UUID) (model.BusinessCheckDocument, error) {
	var row model.BusinessCheckDocument
	err := db.NewSelect().Model(&row).Where("id = ?", id).Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return row, errNoDocument
	}
	return row, wrap("document by id", err)
}

// insertCheck adds a business check for an organization that has none.
func insertCheck(ctx context.Context, tx bun.IDB, row *model.BusinessCheck) error {
	_, err := tx.NewInsert().Model(row).Exec(ctx)
	return wrap("insert check", err)
}

// saveCheck writes the named columns of a business check.
func saveCheck(ctx context.Context, tx bun.IDB, row *model.BusinessCheck, columns ...string) error {
	return wrap("save check", store.Affected(tx.NewUpdate().Model(row).Column(columns...).WherePK().Exec(ctx)))
}

// insertDocument adds one document row.
func insertDocument(ctx context.Context, tx bun.IDB, row *model.BusinessCheckDocument) error {
	_, err := tx.NewInsert().Model(row).Exec(ctx)
	return wrap("insert document", err)
}

// removeDocument stamps a live document as removed.
func removeDocument(ctx context.Context, tx bun.IDB, id uuid.UUID, now time.Time) error {
	return wrap("remove document", store.Affected(tx.NewUpdate().Model((*model.BusinessCheckDocument)(nil)).
		Set("removed_at = ?", now).
		Where("id = ?", id).
		Where("removed_at is null").
		Exec(ctx)))
}

// setOrganizationKYB saves an organization's business check status.
func setOrganizationKYB(ctx context.Context, tx bun.IDB, id int, status string, now time.Time) error {
	return wrap("set organization kyb", store.Affected(tx.NewUpdate().Model((*model.Organization)(nil)).
		Set("kyb_status = ?", status).
		Set("updated_at = ?", now).
		Where("id = ?", id).
		Exec(ctx)))
}
