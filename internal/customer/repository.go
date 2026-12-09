// Holds every database query of this package for customers. Every query on an app's rows filters by app id.
// Inserts skip a clashing row and report whether they added one, and updates only touch a row still in the
// state it was read in.

package customer

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// appByPublicID loads the app with the given public id.
func appByPublicID(ctx context.Context, db bun.IDB, publicID uuid.UUID) (model.App, error) {
	var app model.App
	err := db.NewSelect().Model(&app).Where("public_id = ?", publicID).Scan(ctx)
	if err != nil {
		return app, fmt.Errorf("customer: load app: %w", store.Wrap(err))
	}
	return app, nil
}

// paged adds the keyset paging rules to a list query: newest first, one row more than the page size.
func paged(q *bun.SelectQuery, page store.Page) *bun.SelectQuery {
	if page.After != uuid.Nil {
		q = q.Where("id < ?", page.After)
	}
	return q.Order("id desc").Limit(int64(page.Limit) + 1)
}

// locked makes a select hold its row until the transaction ends when lock is set.
func locked(q *bun.SelectQuery, lock bool) *bun.SelectQuery {
	if lock {
		return q.For("update")
	}
	return q
}

// inserted reports whether an insert that skips conflicts actually added its row.
func inserted(res sql.Result, err error) (bool, error) {
	if err != nil {
		return false, store.Wrap(err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// findCustomer loads one customer of an app, holding the row for the rest of the transaction when lock is set.
func findCustomer(ctx context.Context, db bun.IDB, appID int, id uuid.UUID, lock bool) (model.Customer, error) {
	var row model.Customer
	q := db.NewSelect().Model(&row).Where("app_id = ?", appID).Where("id = ?", id)
	if err := locked(q, lock).Scan(ctx); err != nil {
		return row, fmt.Errorf("customer: load customer: %w", store.Wrap(err))
	}
	return row, nil
}

// openCustomerByRef loads the app's customer that is not closed and carries one of the reference fingerprints.
func openCustomerByRef(ctx context.Context, db bun.IDB, appID int, macs [][]byte) (model.Customer, error) {
	var row model.Customer
	err := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("ref_hmac in (?)", bun.List(macs)).
		Where("closed_at is null").
		Scan(ctx)
	if err != nil {
		return row, fmt.Errorf("customer: load customer by reference: %w", store.Wrap(err))
	}
	return row, nil
}

// insertCustomer adds a customer unless the app already has an open one with the same reference fingerprint.
func insertCustomer(ctx context.Context, db bun.IDB, row *model.Customer) (bool, error) {
	ok, err := inserted(db.NewInsert().Model(row).
		On("conflict (app_id, ref_hmac) where closed_at is null do nothing").
		Exec(ctx))
	if err != nil {
		return false, fmt.Errorf("customer: insert customer: %w", err)
	}
	return ok, nil
}

// listCustomers returns one page of an app's customers, narrowed by status, risk state and reference fingerprints.
func listCustomers(ctx context.Context, db bun.IDB, appID int, f Filter, macs [][]byte, page store.Page) ([]model.Customer, error) {
	var rows []model.Customer
	q := db.NewSelect().Model(&rows).Where("app_id = ?", appID)
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	if f.RiskState != "" {
		q = q.Where("risk_state = ?", f.RiskState)
	}
	if len(macs) > 0 {
		q = q.Where("ref_hmac in (?)", bun.List(macs))
	}
	if err := paged(q, page).Scan(ctx); err != nil {
		return nil, fmt.Errorf("customer: list customers: %w", store.Wrap(err))
	}
	return rows, nil
}

// saveCustomer writes the named columns of a customer that is still in the status it was read in.
func saveCustomer(ctx context.Context, db bun.IDB, row *model.Customer, fromStatus string, columns ...string) error {
	row.UpdatedAt = store.Now()
	err := store.Affected(db.NewUpdate().Model(row).
		Column(append(columns, "updated_at")...).
		Where("app_id = ?", row.AppID).
		Where("id = ?", row.ID).
		Where("status = ?", fromStatus).
		Exec(ctx))
	if err != nil {
		return fmt.Errorf("customer: update customer: %w", err)
	}
	return nil
}

// blockedCountries returns the countries the app's newest trading policy blocks from everything, or none when no policy was saved.
func blockedCountries(ctx context.Context, db bun.IDB, appID int) ([]string, error) {
	var policy model.AppTradingPolicy
	err := db.NewSelect().Model(&policy).
		Column("blocked_countries").
		Where("app_id = ?", appID).
		Order("version desc").
		Limit(1).
		Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("customer: reading blocked countries: %w", err)
	}
	return policy.BlockedCountries, nil
}

// clearTraderName removes the public name a customer chose as a copy trader, because it is personal data.
func clearTraderName(ctx context.Context, db bun.IDB, appID int, customerID uuid.UUID) error {
	_, err := db.NewUpdate().Model((*model.CopyTrader)(nil)).
		Set("public_name = null").
		Set("updated_at = ?", store.Now()).
		Where("app_id = ?", appID).
		Where("customer_id = ?", customerID).
		Where("public_name is not null").
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("customer: clear copy trader name: %w", store.Wrap(err))
	}
	return nil
}

// clearReferralSignals drops the sign-up address and device fingerprints kept on the customer's referral.
func clearReferralSignals(ctx context.Context, db bun.IDB, appID int, customerID uuid.UUID) error {
	_, err := db.NewUpdate().Model((*model.Referral)(nil)).
		Set("signup_ip_hash = null").
		Set("device_id_hash = null").
		Where("app_id = ?", appID).
		Where("referee_customer_id = ?", customerID).
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("customer: clear referral signals: %w", store.Wrap(err))
	}
	return nil
}
