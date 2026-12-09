// Every database query of the identity package: users, passkeys, sessions, seats, organizations and second
// factor rows. Each query is one plain statement, and every change to a session, passkey or second factor
// also filters by the owning user, so one user can never change another's rows. Rows are revoked by setting
// a timestamp, never deleted, and updates are guarded on the current state so repeating one changes nothing.

package identity

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// repository holds every database query of the identity package, run on a connection or inside a transaction.
type repository struct {
	db bun.IDB
}

// insertUserOnce stores a new console user unless the email already has one, and reports whether it was stored.
func (r repository) insertUserOnce(ctx context.Context, user *model.ConsoleUser) (bool, error) {
	res, err := r.db.NewInsert().Model(user).On("conflict (email) do nothing").Exec(ctx)
	if err != nil {
		return false, store.Wrap(err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// userByEmail loads the console user with the given lowercase email.
func (r repository) userByEmail(ctx context.Context, email string) (model.ConsoleUser, error) {
	var user model.ConsoleUser
	err := r.db.NewSelect().Model(&user).Where("email = ?", email).Scan(ctx)
	return user, store.Wrap(err)
}

// userByID loads one console user.
func (r repository) userByID(ctx context.Context, id uuid.UUID) (model.ConsoleUser, error) {
	var user model.ConsoleUser
	err := r.db.NewSelect().Model(&user).Where("id = ?", id).Scan(ctx)
	return user, store.Wrap(err)
}

// lockUser locks one console user's row until the transaction ends so their security changes happen one at a time.
func (r repository) lockUser(ctx context.Context, id uuid.UUID) error {
	var user model.ConsoleUser
	err := r.db.NewSelect().Model(&user).Column("id").Where("id = ?", id).For("update").Scan(ctx)
	return store.Wrap(err)
}

// touchLogin records the time an active user last signed in, and that they proved their email when they did, and returns the updated user.
func (r repository) touchLogin(ctx context.Context, id uuid.UUID, now time.Time, emailProven bool) (model.ConsoleUser, error) {
	var user model.ConsoleUser
	q := r.db.NewUpdate().Model(&user).
		Set("last_login_at = ?", now).
		Set("updated_at = ?", now).
		Where("id = ?", id).
		Where("status = ?", statusActive).
		Returning("*")
	if emailProven {
		q = q.Set("email_verified_at = ?", now)
	}
	_, err := q.Exec(ctx)
	if err != nil {
		return user, store.Wrap(err)
	}
	if user.ID == uuid.Nil {
		return user, store.ErrNotFound
	}
	return user, nil
}

// insertPasskey stores a passkey unless one with the same credential id exists, and reports whether it was stored.
func (r repository) insertPasskey(ctx context.Context, passkey *model.ConsolePasskey) (bool, error) {
	res, err := r.db.NewInsert().Model(passkey).On("conflict (credential_id) do nothing").Exec(ctx)
	if err != nil {
		return false, store.Wrap(err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// passkeyByCredential loads the passkey with the given credential id, whoever owns it.
func (r repository) passkeyByCredential(ctx context.Context, credentialID []byte) (model.ConsolePasskey, error) {
	var passkey model.ConsolePasskey
	err := r.db.NewSelect().Model(&passkey).Where("credential_id = ?", credentialID).Scan(ctx)
	return passkey, store.Wrap(err)
}

// passkeyOfUser loads one passkey only if it belongs to the given user.
func (r repository) passkeyOfUser(ctx context.Context, userID, id uuid.UUID) (model.ConsolePasskey, error) {
	var passkey model.ConsolePasskey
	err := r.db.NewSelect().Model(&passkey).Where("id = ?", id).Where("console_user_id = ?", userID).Scan(ctx)
	return passkey, store.Wrap(err)
}

// livePasskeys lists every passkey of a user that has not been revoked.
func (r repository) livePasskeys(ctx context.Context, userID uuid.UUID) ([]model.ConsolePasskey, error) {
	var passkeys []model.ConsolePasskey
	err := r.db.NewSelect().Model(&passkeys).
		Where("console_user_id = ?", userID).
		Where("revoked_at is null").
		Order("id").
		Scan(ctx)
	return passkeys, store.Wrap(err)
}

// pagePasskeys lists one page of a user's live passkeys, newest first.
func (r repository) pagePasskeys(ctx context.Context, userID uuid.UUID, page store.Page) ([]model.ConsolePasskey, error) {
	var passkeys []model.ConsolePasskey
	q := r.db.NewSelect().Model(&passkeys).
		Where("console_user_id = ?", userID).
		Where("revoked_at is null").
		Order("id desc").
		Limit(int64(page.Limit) + 1)
	if page.After != uuid.Nil {
		q = q.Where("id < ?", page.After)
	}
	return passkeys, store.Wrap(q.Scan(ctx))
}

// usePasskey saves the new sign count and use time, unless the passkey was revoked or used after the given time.
func (r repository) usePasskey(ctx context.Context, id uuid.UUID, signCount int64, begun, now time.Time) error {
	return store.Affected(r.db.NewUpdate().Model((*model.ConsolePasskey)(nil)).
		Set("sign_count = ?", signCount).
		Set("last_used_at = ?", now).
		Where("id = ?", id).
		Where("revoked_at is null").
		Where("last_used_at is null or last_used_at < ?", begun).
		Exec(ctx))
}

// revokePasskey marks a live passkey of the given user as revoked.
func (r repository) revokePasskey(ctx context.Context, userID, id uuid.UUID, now time.Time) error {
	return store.Affected(r.db.NewUpdate().Model((*model.ConsolePasskey)(nil)).
		Set("revoked_at = ?", now).
		Where("id = ?", id).
		Where("console_user_id = ?", userID).
		Where("revoked_at is null").
		Exec(ctx))
}

// renamePasskey gives a live passkey of the given user a new label.
func (r repository) renamePasskey(ctx context.Context, userID, id uuid.UUID, label string) error {
	return store.Affected(r.db.NewUpdate().Model((*model.ConsolePasskey)(nil)).
		Set("label = ?", label).
		Where("id = ?", id).
		Where("console_user_id = ?", userID).
		Where("revoked_at is null").
		Exec(ctx))
}

// insertSession stores a new signed-in session and reads back the values the database filled in.
func (r repository) insertSession(ctx context.Context, session *model.ConsoleSession) error {
	_, err := r.db.NewInsert().Model(session).Returning("*").Exec(ctx)
	return store.Wrap(err)
}

// earlierSessions lists where a user's most recent sessions came from, ended ones included, newest first.
func (r repository) earlierSessions(ctx context.Context, userID uuid.UUID) ([]model.ConsoleSession, error) {
	var sessions []model.ConsoleSession
	err := r.db.NewSelect().Model(&sessions).
		Column("ip", "user_agent", "device_id").
		Where("console_user_id = ?", userID).
		Order("id desc").
		Limit(earlierSessions).
		Scan(ctx)
	return sessions, store.Wrap(err)
}

// sessionOfUser loads one session only if it belongs to the given user.
func (r repository) sessionOfUser(ctx context.Context, userID, id uuid.UUID) (model.ConsoleSession, error) {
	var session model.ConsoleSession
	err := r.db.NewSelect().Model(&session).Where("id = ?", id).Where("console_user_id = ?", userID).Scan(ctx)
	return session, store.Wrap(err)
}

// pageSessions lists one page of a user's live sessions, newest first.
func (r repository) pageSessions(ctx context.Context, userID uuid.UUID, now time.Time, page store.Page) ([]model.ConsoleSession, error) {
	var sessions []model.ConsoleSession
	q := r.db.NewSelect().Model(&sessions).
		Where("console_user_id = ?", userID).
		Where("revoked_at is null").
		Where("expires_at > ?", now).
		Order("id desc").
		Limit(int64(page.Limit) + 1)
	if page.After != uuid.Nil {
		q = q.Where("id < ?", page.After)
	}
	return sessions, store.Wrap(q.Scan(ctx))
}

// sessionRevocation builds the update that marks the given user's live sessions as revoked with a reason.
func (r repository) sessionRevocation(userID uuid.UUID, reason string, now time.Time) *bun.UpdateQuery {
	return r.db.NewUpdate().Model((*model.ConsoleSession)(nil)).
		Set("revoked_at = ?", now).
		Set("revoked_reason = ?", reason).
		Where("console_user_id = ?", userID).
		Where("revoked_at is null")
}

// revokeSession marks a live session of the given user as revoked and reports whether it changed anything.
func (r repository) revokeSession(ctx context.Context, userID, id uuid.UUID, reason string, now time.Time) (bool, error) {
	res, err := r.sessionRevocation(userID, reason, now).Where("id = ?", id).Exec(ctx)
	if err != nil {
		return false, store.Wrap(err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// revokeSessions marks every live session of the given user as revoked and returns how many there were.
func (r repository) revokeSessions(ctx context.Context, userID uuid.UUID, reason string, now time.Time) (int64, error) {
	res, err := r.sessionRevocation(userID, reason, now).Exec(ctx)
	if err != nil {
		return 0, store.Wrap(err)
	}
	return res.RowsAffected()
}

// revokeOtherSessions marks every live session of the given user except one as revoked and returns the ids it revoked.
func (r repository) revokeOtherSessions(ctx context.Context, userID, keep uuid.UUID, reason string, now time.Time) ([]uuid.UUID, error) {
	ids := []uuid.UUID{}
	err := r.sessionRevocation(userID, reason, now).Where("id <> ?", keep).Returning("id").Scan(ctx, &ids)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, store.Wrap(err)
	}
	return ids, nil
}

// pinSession sets or clears the organization a live session of the given user is pinned to.
func (r repository) pinSession(ctx context.Context, userID, id uuid.UUID, organizationID *int) error {
	return store.Affected(r.db.NewUpdate().Model((*model.ConsoleSession)(nil)).
		Set("organization_id = ?", organizationID).
		Where("id = ?", id).
		Where("console_user_id = ?", userID).
		Where("revoked_at is null").
		Exec(ctx))
}

// satisfyMFA records that a live session of the given user passed a second factor check at the given time.
func (r repository) satisfyMFA(ctx context.Context, userID, id uuid.UUID, now time.Time) error {
	return store.Affected(r.db.NewUpdate().Model((*model.ConsoleSession)(nil)).
		Set("mfa_satisfied_at = ?", now).
		Where("id = ?", id).
		Where("console_user_id = ?", userID).
		Where("revoked_at is null").
		Exec(ctx))
}

// liveMemberships lists the seats a user currently holds, in organization order.
func (r repository) liveMemberships(ctx context.Context, userID uuid.UUID) ([]model.OrgMember, error) {
	var members []model.OrgMember
	err := r.db.NewSelect().Model(&members).
		Where("console_user_id = ?", userID).
		Where("removed_at is null").
		Order("organization_id").
		Scan(ctx)
	return members, store.Wrap(err)
}

// isLiveMember reports whether a user currently holds a seat in an organization.
func (r repository) isLiveMember(ctx context.Context, organizationID int, userID uuid.UUID) (bool, error) {
	ok, err := r.db.NewSelect().Model((*model.OrgMember)(nil)).
		Where("organization_id = ?", organizationID).
		Where("console_user_id = ?", userID).
		Where("removed_at is null").
		Exists(ctx)
	return ok, store.Wrap(err)
}

// organizationsByID loads the organizations with the given internal ids.
func (r repository) organizationsByID(ctx context.Context, ids []int) ([]model.Organization, error) {
	var orgs []model.Organization
	if len(ids) == 0 {
		return orgs, nil
	}
	err := r.db.NewSelect().Model(&orgs).Where("id in (?)", bun.List(ids)).Scan(ctx)
	return orgs, store.Wrap(err)
}

// organizationByPublicID loads one organization by the id shown to callers.
func (r repository) organizationByPublicID(ctx context.Context, publicID uuid.UUID) (model.Organization, error) {
	var org model.Organization
	err := r.db.NewSelect().Model(&org).Where("public_id = ?", publicID).Scan(ctx)
	return org, store.Wrap(err)
}

// liveMFA lists a user's second factor rows that have not been revoked.
func (r repository) liveMFA(ctx context.Context, userID uuid.UUID) ([]model.ConsoleMFA, error) {
	var rows []model.ConsoleMFA
	err := r.db.NewSelect().Model(&rows).
		Where("console_user_id = ?", userID).
		Where("revoked_at is null").
		Scan(ctx)
	return rows, store.Wrap(err)
}

// liveMFAOfKind loads a user's live second factor row of one kind.
func (r repository) liveMFAOfKind(ctx context.Context, userID uuid.UUID, kind string) (model.ConsoleMFA, error) {
	var row model.ConsoleMFA
	err := r.db.NewSelect().Model(&row).
		Where("console_user_id = ?", userID).
		Where("kind = ?", kind).
		Where("revoked_at is null").
		Scan(ctx)
	return row, store.Wrap(err)
}

// insertMFA stores a new second factor row.
func (r repository) insertMFA(ctx context.Context, row *model.ConsoleMFA) error {
	_, err := r.db.NewInsert().Model(row).Returning("*").Exec(ctx)
	return store.Wrap(err)
}

// revokeMFA marks a user's live second factor row of one kind as revoked and reports whether there was one.
func (r repository) revokeMFA(ctx context.Context, userID uuid.UUID, kind string, now time.Time) (bool, error) {
	res, err := r.db.NewUpdate().Model((*model.ConsoleMFA)(nil)).
		Set("revoked_at = ?", now).
		Where("console_user_id = ?", userID).
		Where("kind = ?", kind).
		Where("revoked_at is null").
		Exec(ctx)
	if err != nil {
		return false, store.Wrap(err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// resealMFA replaces the encrypted content of a live second factor row.
func (r repository) resealMFA(ctx context.Context, userID, id uuid.UUID, secretEnc []byte, keyRef string) error {
	return store.Affected(r.db.NewUpdate().Model((*model.ConsoleMFA)(nil)).
		Set("secret_enc = ?", secretEnc).
		Set("kms_key_ref = ?", keyRef).
		Where("id = ?", id).
		Where("console_user_id = ?", userID).
		Where("revoked_at is null").
		Exec(ctx))
}

// confirmMFA marks a live, not yet confirmed second factor row as confirmed.
func (r repository) confirmMFA(ctx context.Context, userID, id uuid.UUID, now time.Time) error {
	return store.Affected(r.db.NewUpdate().Model((*model.ConsoleMFA)(nil)).
		Set("confirmed_at = ?", now).
		Where("id = ?", id).
		Where("console_user_id = ?", userID).
		Where("revoked_at is null").
		Where("confirmed_at is null").
		Exec(ctx))
}
