// Every database query of the referral package. All of them filter by the app's id. Reads can lock a row so two
// requests cannot decide on it at once, inserts skip a row that already exists and say whether one was added,
// and updates only apply while the row still has the status it was read with.

package referral

import (
	"context"
	"fmt"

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
	return fmt.Errorf("referral: %s: %w", doing, store.Wrap(err))
}

// added reports whether an insert that skips existing rows added one.
func added(res interface{ RowsAffected() (int64, error) }, err error, doing string) (bool, error) {
	if err != nil {
		return false, wrap(err, doing)
	}
	n, err := res.RowsAffected()
	return n > 0, wrap(err, doing)
}

// latestSettings returns the app's settings version with the highest number, in force or not.
func latestSettings(ctx context.Context, db bun.IDB, appID int) (model.ReferralSettings, error) {
	var row model.ReferralSettings
	err := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Order("version DESC").
		Limit(1).
		Scan(ctx)
	return row, wrap(err, "reading latest settings")
}

// settingsInForce returns the app's highest settings version that has already taken effect.
func settingsInForce(ctx context.Context, db bun.IDB, appID int) (model.ReferralSettings, error) {
	var row model.ReferralSettings
	err := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("effective_at <= now()").
		Order("version DESC").
		Limit(1).
		Scan(ctx)
	return row, wrap(err, "reading settings in force")
}

// listSettings returns the app's settings versions from newest to oldest, below the given version when it is set.
func listSettings(ctx context.Context, db bun.IDB, appID, before, limit int) ([]model.ReferralSettings, error) {
	var rows []model.ReferralSettings
	q := db.NewSelect().Model(&rows).
		Where("app_id = ?", appID).
		Order("version DESC").
		Limit(int64(limit) + 1)
	if before > 0 {
		q = q.Where("version < ?", before)
	}
	return rows, wrap(q.Scan(ctx), "listing settings")
}

// insertSettings saves a new settings version unless that number was taken meanwhile, and says whether it was added.
func insertSettings(ctx context.Context, db bun.IDB, row *model.ReferralSettings) (bool, error) {
	res, err := db.NewInsert().Model(row).On("conflict (app_id, version) do nothing").Returning("*").Exec(ctx)
	return added(res, err, "saving settings")
}

// findCustomer returns one of the app's customers.
func findCustomer(ctx context.Context, db bun.IDB, appID int, id uuid.UUID) (model.Customer, error) {
	var row model.Customer
	err := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("id = ?", id).
		Scan(ctx)
	return row, wrap(err, "reading customer")
}

// findCode returns one of the app's codes by id, locked for the change when asked.
func findCode(ctx context.Context, db bun.IDB, appID int, id uuid.UUID, lock bool) (model.ReferralCode, error) {
	var row model.ReferralCode
	q := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("id = ?", id)
	if lock {
		q = q.For("update")
	}
	return row, wrap(q.Scan(ctx), "reading code")
}

// findCodeByText returns one of the app's codes by its text, ignoring case, locked for the change when asked.
func findCodeByText(ctx context.Context, db bun.IDB, appID int, code string, lock bool) (model.ReferralCode, error) {
	var row model.ReferralCode
	q := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("code_lower = lower(?)", code)
	if lock {
		q = q.For("update")
	}
	return row, wrap(q.Scan(ctx), "reading code by text")
}

// findAutoCode returns the auto code of one customer.
func findAutoCode(ctx context.Context, db bun.IDB, appID int, customerID uuid.UUID) (model.ReferralCode, error) {
	var row model.ReferralCode
	err := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("customer_id = ?", customerID).
		Where("kind = ?", codeAuto).
		Scan(ctx)
	return row, wrap(err, "reading auto code")
}

// insertCode adds a code unless its text or the customer's auto code already exists, and says whether it was added.
func insertCode(ctx context.Context, db bun.IDB, row *model.ReferralCode) (bool, error) {
	res, err := db.NewInsert().Model(row).On("conflict do nothing").Returning("*").Exec(ctx)
	return added(res, err, "adding code")
}

// saveCodeStatus saves a code's status while it still has the status it was read with.
func saveCodeStatus(ctx context.Context, db bun.IDB, row model.ReferralCode, from string) error {
	res, err := db.NewUpdate().Model((*model.ReferralCode)(nil)).
		Set("status = ?", row.Status).
		Set("disabled_at = ?", row.DisabledAt).
		Where("app_id = ?", row.AppID).
		Where("id = ?", row.ID).
		Where("status = ?", from).
		Exec(ctx)
	return wrap(store.Affected(res, err), "saving code status")
}

// countUse adds one to the number of times a code was used.
func countUse(ctx context.Context, db bun.IDB, row model.ReferralCode) error {
	res, err := db.NewUpdate().Model((*model.ReferralCode)(nil)).
		Set("uses = uses + 1").
		Where("app_id = ?", row.AppID).
		Where("id = ?", row.ID).
		Exec(ctx)
	return wrap(store.Affected(res, err), "counting code use")
}

// listCodes returns one page of the app's codes that match the filter, newest first.
func listCodes(ctx context.Context, db bun.IDB, appID int, f codeFilter, page store.Page) ([]model.ReferralCode, error) {
	var rows []model.ReferralCode
	q := db.NewSelect().Model(&rows).
		Where("app_id = ?", appID).
		Order("id DESC").
		Limit(int64(page.Limit) + 1)
	if f.CustomerID != uuid.Nil {
		q = q.Where("customer_id = ?", f.CustomerID)
	}
	if f.Kind != "" {
		q = q.Where("kind = ?", f.Kind)
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	if page.After != uuid.Nil {
		q = q.Where("id < ?", page.After)
	}
	return rows, wrap(q.Scan(ctx), "listing codes")
}

// findReferral returns one of the app's referrals by id, locked for the change when asked.
func findReferral(ctx context.Context, db bun.IDB, appID int, id uuid.UUID, lock bool) (model.Referral, error) {
	var row model.Referral
	q := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("id = ?", id)
	if lock {
		q = q.For("update")
	}
	return row, wrap(q.Scan(ctx), "reading referral")
}

// findReferralOf returns the referral that made the customer a referee.
func findReferralOf(ctx context.Context, db bun.IDB, appID int, refereeID uuid.UUID) (model.Referral, error) {
	var row model.Referral
	err := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("referee_customer_id = ?", refereeID).
		Scan(ctx)
	return row, wrap(err, "reading referral of referee")
}

// linkedBetween reports whether the first customer already referred the second and the link is not void.
func linkedBetween(ctx context.Context, db bun.IDB, appID int, referrerID, refereeID uuid.UUID) (bool, error) {
	exists, err := db.NewSelect().Model((*model.Referral)(nil)).
		Where("app_id = ?", appID).
		Where("referrer_customer_id = ?", referrerID).
		Where("referee_customer_id = ?", refereeID).
		Where("status <> ?", referralVoid).
		Exists(ctx)
	return exists, wrap(err, "checking reverse referral")
}

// signalSeen reports whether the referrer, or another referee of the same referrer, signed up with the same address or device.
func signalSeen(ctx context.Context, db bun.IDB, appID int, referrerID uuid.UUID, ipHash, deviceHash []byte) (bool, error) {
	if ipHash == nil && deviceHash == nil {
		return false, nil
	}
	exists, err := db.NewSelect().Model((*model.Referral)(nil)).
		Where("app_id = ?", appID).
		WhereGroup(" AND ", func(q *bun.SelectQuery) *bun.SelectQuery {
			return q.Where("referrer_customer_id = ?", referrerID).WhereOr("referee_customer_id = ?", referrerID)
		}).
		WhereGroup(" AND ", func(q *bun.SelectQuery) *bun.SelectQuery {
			return q.Where("signup_ip_hash = ?", ipHash).WhereOr("device_id_hash = ?", deviceHash)
		}).
		Exists(ctx)
	return exists, wrap(err, "checking shared signals")
}

// insertReferral adds a referral unless the referee already has one, and says whether it was added.
func insertReferral(ctx context.Context, db bun.IDB, row *model.Referral) (bool, error) {
	res, err := db.NewInsert().Model(row).On("conflict (app_id, referee_customer_id) do nothing").Returning("*").Exec(ctx)
	return added(res, err, "adding referral")
}

// saveReferralStatus saves a referral's status columns while it still has the status it was read with.
func saveReferralStatus(ctx context.Context, db bun.IDB, row model.Referral, from string) error {
	res, err := db.NewUpdate().Model((*model.Referral)(nil)).
		Set("status = ?", row.Status).
		Set("voided_at = ?", row.VoidedAt).
		Set("void_reason = ?", row.VoidReason).
		Where("app_id = ?", row.AppID).
		Where("id = ?", row.ID).
		Where("status = ?", from).
		Exec(ctx)
	return wrap(store.Affected(res, err), "saving referral status")
}

// listReferrals returns one page of the app's referrals that match the filter, newest first.
func listReferrals(ctx context.Context, db bun.IDB, appID int, f referralFilter, page store.Page) ([]model.Referral, error) {
	var rows []model.Referral
	q := db.NewSelect().Model(&rows).
		Where("app_id = ?", appID).
		Order("id DESC").
		Limit(int64(page.Limit) + 1)
	if f.ReferrerID != uuid.Nil {
		q = q.Where("referrer_customer_id = ?", f.ReferrerID)
	}
	if f.RefereeID != uuid.Nil {
		q = q.Where("referee_customer_id = ?", f.RefereeID)
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	if page.After != uuid.Nil {
		q = q.Where("id < ?", page.After)
	}
	return rows, wrap(q.Scan(ctx), "listing referrals")
}
