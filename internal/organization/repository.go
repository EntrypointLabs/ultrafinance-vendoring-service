// Every database query of this package: organizations, seats, users, sessions, invites, sign-on settings, legal
// acceptances, audit rows and the invite email queue. Queries filter by organization except the sign-in lookups, the
// caller's own invites, the domain and connection limit checks and the email worker. Lists are newest first with one
// extra row, and updates only touch a row still in the expected state.

package organization

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// memberStatusRemoved is the status of a seat that has been given up or taken away.
const memberStatusRemoved = "removed"

// userStatusActive is the status of a console user who may sign in.
const userStatusActive = "active"

// AuditFilter says which part of one audit trail to read.
type AuditFilter struct {
	ScopeType  string
	ScopeID    int
	Before     int64
	Limit      int
	Action     string
	TargetType string
	TargetID   string
}

// paged orders a list newest first and limits it to one page plus one extra row.
func paged(q *bun.SelectQuery, page store.Page) *bun.SelectQuery {
	if page.After != uuid.Nil {
		q = q.Where("id < ?", page.After)
	}
	return q.Order("id desc").Limit(int64(page.Limit) + 1)
}

// insertRow stores one new row and reads back the values the database filled in.
func insertRow(ctx context.Context, db bun.IDB, row any) error {
	_, err := db.NewInsert().Model(row).Returning("*").Exec(ctx)
	return store.Wrap(err)
}

// organizationByID reads one organization by its internal id.
func organizationByID(ctx context.Context, db bun.IDB, orgID int) (model.Organization, error) {
	var org model.Organization
	err := db.NewSelect().Model(&org).Where("id = ?", orgID).Scan(ctx)
	return org, store.Wrap(err)
}

// lockOrganization reads one organization and holds it so that changes to it and its seats happen one at a time.
func lockOrganization(ctx context.Context, db bun.IDB, orgID int) (model.Organization, error) {
	var org model.Organization
	err := db.NewSelect().Model(&org).Where("id = ?", orgID).For("no key update").Scan(ctx)
	return org, store.Wrap(err)
}

// organizationsByIDs reads the organizations with the given internal ids.
func organizationsByIDs(ctx context.Context, db bun.IDB, ids []int) ([]model.Organization, error) {
	var orgs []model.Organization
	if len(ids) == 0 {
		return orgs, nil
	}
	err := db.NewSelect().Model(&orgs).Where("id in (?)", bun.List(ids)).Scan(ctx)
	return orgs, store.Wrap(err)
}

// setDisplayName changes the display name of one organization.
func setDisplayName(ctx context.Context, db bun.IDB, orgID int, name string, now time.Time) error {
	return store.Affected(db.NewUpdate().Model((*model.Organization)(nil)).
		Set("display_name = ?", name).
		Set("updated_at = ?", now).
		Where("id = ?", orgID).
		Exec(ctx))
}

// liveSeatsOfUser lists one page of the live seats a console user holds, across organizations or only in the one given.
func liveSeatsOfUser(ctx context.Context, db bun.IDB, userID uuid.UUID, onlyOrgID *int, page store.Page) ([]model.OrgMember, error) {
	var seats []model.OrgMember
	q := db.NewSelect().Model(&seats).Where("console_user_id = ?", userID).Where("removed_at is null")
	if onlyOrgID != nil {
		q = q.Where("organization_id = ?", *onlyOrgID)
	}
	err := paged(q, page).Scan(ctx)
	return seats, store.Wrap(err)
}

// liveSeats lists one page of the live seats in an organization.
func liveSeats(ctx context.Context, db bun.IDB, orgID int, page store.Page) ([]model.OrgMember, error) {
	var seats []model.OrgMember
	q := db.NewSelect().Model(&seats).Where("organization_id = ?", orgID).Where("removed_at is null")
	err := paged(q, page).Scan(ctx)
	return seats, store.Wrap(err)
}

// seatByID reads one seat of an organization, live or removed.
func seatByID(ctx context.Context, db bun.IDB, orgID int, id uuid.UUID) (model.OrgMember, error) {
	var seat model.OrgMember
	err := db.NewSelect().Model(&seat).Where("organization_id = ?", orgID).Where("id = ?", id).Scan(ctx)
	return seat, store.Wrap(err)
}

// liveSeatOfUser reads the live seat a console user holds in an organization.
func liveSeatOfUser(ctx context.Context, db bun.IDB, orgID int, userID uuid.UUID) (model.OrgMember, error) {
	var seat model.OrgMember
	err := db.NewSelect().Model(&seat).
		Where("organization_id = ?", orgID).
		Where("console_user_id = ?", userID).
		Where("removed_at is null").
		Scan(ctx)
	return seat, store.Wrap(err)
}

// insertSeatIfNone gives a user a seat unless they already hold a live one in that organization.
func insertSeatIfNone(ctx context.Context, db bun.IDB, seat *model.OrgMember) error {
	_, err := db.NewInsert().Model(seat).
		On("conflict (organization_id, console_user_id) where removed_at is null do nothing").
		Exec(ctx)
	return store.Wrap(err)
}

// countLiveOwners counts the live owner seats of an organization.
func countLiveOwners(ctx context.Context, db bun.IDB, orgID int) (int64, error) {
	n, err := db.NewSelect().Model((*model.OrgMember)(nil)).
		Where("organization_id = ?", orgID).
		Where("role = ?", authn.RoleOwner).
		Where("removed_at is null").
		Count(ctx)
	return n, store.Wrap(err)
}

// setSeatRole changes the role of one live seat.
func setSeatRole(ctx context.Context, db bun.IDB, orgID int, id uuid.UUID, role string, now time.Time) error {
	return store.Affected(db.NewUpdate().Model((*model.OrgMember)(nil)).
		Set("role = ?", role).
		Set("updated_at = ?", now).
		Where("organization_id = ?", orgID).
		Where("id = ?", id).
		Where("removed_at is null").
		Exec(ctx))
}

// markSeatRemoved marks one live seat as removed.
func markSeatRemoved(ctx context.Context, db bun.IDB, orgID int, id uuid.UUID, now time.Time) error {
	return store.Affected(db.NewUpdate().Model((*model.OrgMember)(nil)).
		Set("status = ?", memberStatusRemoved).
		Set("removed_at = ?", now).
		Set("updated_at = ?", now).
		Where("organization_id = ?", orgID).
		Where("id = ?", id).
		Where("removed_at is null").
		Exec(ctx))
}

// revokePinnedSessions ends a user's live sessions that are tied to one organization and returns how many it ended.
func revokePinnedSessions(ctx context.Context, db bun.IDB, orgID int, userID uuid.UUID, reason string, now time.Time) (int64, error) {
	res, err := db.NewUpdate().Model((*model.ConsoleSession)(nil)).
		Set("revoked_at = ?", now).
		Set("revoked_reason = ?", reason).
		Where("console_user_id = ?", userID).
		Where("organization_id = ?", orgID).
		Where("revoked_at is null").
		Exec(ctx)
	if err != nil {
		return 0, store.Wrap(err)
	}
	return res.RowsAffected()
}

// consoleUsersByIDs reads the console users with the given ids.
func consoleUsersByIDs(ctx context.Context, db bun.IDB, ids []uuid.UUID) ([]model.ConsoleUser, error) {
	var users []model.ConsoleUser
	if len(ids) == 0 {
		return users, nil
	}
	err := db.NewSelect().Model(&users).Where("id in (?)", bun.List(ids)).Scan(ctx)
	return users, store.Wrap(err)
}

// userLastSeen is when any session of one console user was last used.
type userLastSeen struct {
	ConsoleUserID uuid.UUID  `bun:"console_user_id"`
	LastSeenAt    *time.Time `bun:"last_seen_at"`
}

// lastSeenByUser returns when each of the given console users last used any of their sessions; a user who never did is left out.
func lastSeenByUser(ctx context.Context, db bun.IDB, ids []uuid.UUID) (map[uuid.UUID]*time.Time, error) {
	out := make(map[uuid.UUID]*time.Time, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	var rows []userLastSeen
	err := db.NewSelect().Model((*model.ConsoleSession)(nil)).
		Column("console_user_id").
		ColumnExpr("max(last_seen_at) as last_seen_at").
		Where("console_user_id in (?)", bun.List(ids)).
		Where("last_seen_at is not null").
		Group("console_user_id").
		Scan(ctx, &rows)
	if err != nil {
		return nil, store.Wrap(err)
	}
	for _, row := range rows {
		out[row.ConsoleUserID] = row.LastSeenAt
	}
	return out, nil
}

// consoleUserByEmail reads the console user with the given lowercase email.
func consoleUserByEmail(ctx context.Context, db bun.IDB, email string) (model.ConsoleUser, error) {
	var user model.ConsoleUser
	err := db.NewSelect().Model(&user).Where("email = ?", email).Scan(ctx)
	return user, store.Wrap(err)
}

// inviteByTokenHash reads the invite whose token has the given fingerprint.
func inviteByTokenHash(ctx context.Context, db bun.IDB, hash []byte) (model.OrgInvite, error) {
	var invite model.OrgInvite
	err := db.NewSelect().Model(&invite).Where("token_hash = ?", hash).Scan(ctx)
	return invite, store.Wrap(err)
}

// lockInvite reads one invite of an organization and holds it until the transaction ends.
func lockInvite(ctx context.Context, db bun.IDB, orgID int, id uuid.UUID) (model.OrgInvite, error) {
	var invite model.OrgInvite
	err := db.NewSelect().Model(&invite).
		Where("organization_id = ?", orgID).
		Where("id = ?", id).
		For("update").
		Scan(ctx)
	return invite, store.Wrap(err)
}

// unsettledInvite reads the invite for an email that is neither accepted nor revoked, whether or not it has expired.
func unsettledInvite(ctx context.Context, db bun.IDB, orgID int, email string) (model.OrgInvite, error) {
	var invite model.OrgInvite
	err := db.NewSelect().Model(&invite).
		Where("organization_id = ?", orgID).
		Where("email = ?", email).
		Where("accepted_at is null").
		Where("revoked_at is null").
		For("update").
		Scan(ctx)
	return invite, store.Wrap(err)
}

// invites lists one page of the invites of an organization.
func invites(ctx context.Context, db bun.IDB, orgID int, page store.Page) ([]model.OrgInvite, error) {
	var rows []model.OrgInvite
	q := db.NewSelect().Model(&rows).Where("organization_id = ?", orgID)
	err := paged(q, page).Scan(ctx)
	return rows, store.Wrap(err)
}

// markInviteAccepted stamps an invite as accepted if it is still neither accepted nor revoked.
func markInviteAccepted(ctx context.Context, db bun.IDB, orgID int, id uuid.UUID, now time.Time) error {
	return store.Affected(db.NewUpdate().Model((*model.OrgInvite)(nil)).
		Set("accepted_at = ?", now).
		Where("organization_id = ?", orgID).
		Where("id = ?", id).
		Where("accepted_at is null").
		Where("revoked_at is null").
		Exec(ctx))
}

// markInviteRevoked stamps an invite as revoked if it is still neither accepted nor revoked.
func markInviteRevoked(ctx context.Context, db bun.IDB, orgID int, id uuid.UUID, now time.Time) error {
	return store.Affected(db.NewUpdate().Model((*model.OrgInvite)(nil)).
		Set("revoked_at = ?", now).
		Where("organization_id = ?", orgID).
		Where("id = ?", id).
		Where("accepted_at is null").
		Where("revoked_at is null").
		Exec(ctx))
}

// saveInviteToken stores a fresh token fingerprint and expiry on an invite that is still neither accepted nor revoked.
func saveInviteToken(ctx context.Context, db bun.IDB, invite *model.OrgInvite) error {
	return store.Affected(db.NewUpdate().Model(invite).
		Column("token_hash", "expires_at").
		Where("organization_id = ?", invite.OrganizationID).
		Where("id = ?", invite.ID).
		Where("accepted_at is null").
		Where("revoked_at is null").
		Exec(ctx))
}

// ssoConnections lists one page of the single sign-on configurations of an organization.
func ssoConnections(ctx context.Context, db bun.IDB, orgID int, page store.Page) ([]model.SSOConnection, error) {
	var rows []model.SSOConnection
	q := db.NewSelect().Model(&rows).Where("organization_id = ?", orgID)
	err := paged(q, page).Scan(ctx)
	return rows, store.Wrap(err)
}

// ssoConnectionQuery builds the read of one single sign-on configuration of an organization into conn.
func ssoConnectionQuery(db bun.IDB, conn *model.SSOConnection, orgID int, id uuid.UUID) *bun.SelectQuery {
	return db.NewSelect().Model(conn).Where("organization_id = ?", orgID).Where("id = ?", id)
}

// ssoConnection reads one single sign-on configuration of an organization without holding it.
func ssoConnection(ctx context.Context, db bun.IDB, orgID int, id uuid.UUID) (model.SSOConnection, error) {
	var conn model.SSOConnection
	err := ssoConnectionQuery(db, &conn, orgID, id).Scan(ctx)
	return conn, store.Wrap(err)
}

// lockSSOConnection reads one single sign-on configuration of an organization and holds it until the transaction ends.
func lockSSOConnection(ctx context.Context, db bun.IDB, orgID int, id uuid.UUID) (model.SSOConnection, error) {
	var conn model.SSOConnection
	err := ssoConnectionQuery(db, &conn, orgID, id).For("update").Scan(ctx)
	return conn, store.Wrap(err)
}

// saveSSOConnection writes the editable fields of one single sign-on configuration.
func saveSSOConnection(ctx context.Context, db bun.IDB, conn *model.SSOConnection) error {
	return store.Affected(db.NewUpdate().Model(conn).
		Column("protocol", "entity_id", "sso_url", "certificate", "domains", "enforced", "disabled_at", "updated_at").
		Where("organization_id = ?", conn.OrganizationID).
		Where("id = ?", conn.ID).
		Exec(ctx))
}

// ssoPublishLock is the number of the database lock that makes changes at the identity provider happen one at a time.
const ssoPublishLock int64 = 7350001

// lockSSOPublishing waits for the service-wide lock on publishing sign-on settings and holds it until the transaction ends.
func lockSSOPublishing(ctx context.Context, db bun.IDB) error {
	_, err := db.NewRaw("select pg_advisory_xact_lock(?)", ssoPublishLock).Exec(ctx)
	return store.Wrap(err)
}

// organizationBySlug reads one organization by its slug.
func organizationBySlug(ctx context.Context, db bun.IDB, slug string) (model.Organization, error) {
	var org model.Organization
	err := db.NewSelect().Model(&org).Where("slug = ?", slug).Scan(ctx)
	return org, store.Wrap(err)
}

// setStytchOrganizationID records the provider's id for an organization that has none yet.
func setStytchOrganizationID(ctx context.Context, db bun.IDB, orgID int, providerID string) error {
	return store.Affected(db.NewUpdate().Model((*model.Organization)(nil)).
		Set("stytch_organization_id = ?", providerID).
		Where("id = ?", orgID).
		Where("stytch_organization_id is null").
		Exec(ctx))
}

// openSSOConnection reads and holds the one sign-on configuration of an organization that is not disabled.
func openSSOConnection(ctx context.Context, db bun.IDB, orgID int) (model.SSOConnection, error) {
	var conn model.SSOConnection
	err := db.NewSelect().Model(&conn).
		Where("organization_id = ?", orgID).
		Where("disabled_at is null").
		Order("id desc").
		Limit(1).
		For("update").
		Scan(ctx)
	return conn, store.Wrap(err)
}

// liveSSOConnection reads the sign-on configuration of an organization that people can sign in through right now.
func liveSSOConnection(ctx context.Context, db bun.IDB, orgID int) (model.SSOConnection, error) {
	var conn model.SSOConnection
	err := db.NewSelect().Model(&conn).
		Where("organization_id = ?", orgID).
		Where("disabled_at is null").
		Where("stytch_connection_id is not null").
		Order("id desc").
		Limit(1).
		Scan(ctx)
	return conn, store.Wrap(err)
}

// liveSSOConnectionsForDomain reads up to two live sign-on configurations, in any organization, that list the domain.
func liveSSOConnectionsForDomain(ctx context.Context, db bun.IDB, domain string) ([]model.SSOConnection, error) {
	var rows []model.SSOConnection
	err := db.NewSelect().Model(&rows).
		Where("disabled_at is null").
		Where("stytch_connection_id is not null").
		Where("? = any (domains)", domain).
		Limit(2).
		Scan(ctx)
	return rows, store.Wrap(err)
}

// ssoConnectionByProviderID reads the sign-on configuration that holds the given id at the identity provider.
func ssoConnectionByProviderID(ctx context.Context, db bun.IDB, providerID string) (model.SSOConnection, error) {
	var conn model.SSOConnection
	err := db.NewSelect().Model(&conn).Where("stytch_connection_id = ?", providerID).Scan(ctx)
	return conn, store.Wrap(err)
}

// domainLiveElsewhere reports whether a live sign-on configuration of another organization lists one of the domains.
func domainLiveElsewhere(ctx context.Context, db bun.IDB, orgID int, domains []string) (bool, error) {
	found, err := db.NewSelect().Model((*model.SSOConnection)(nil)).
		Where("organization_id <> ?", orgID).
		Where("disabled_at is null").
		Where("stytch_connection_id is not null").
		Where("domains && ?", pgdialect.Array(domains)).
		Exists(ctx)
	return found, store.Wrap(err)
}

// countProviderConnections counts the sign-on configurations, in every organization, that exist at the identity provider.
func countProviderConnections(ctx context.Context, db bun.IDB) (int64, error) {
	n, err := db.NewSelect().Model((*model.SSOConnection)(nil)).Where("stytch_connection_id is not null").Count(ctx)
	return n, store.Wrap(err)
}

// setStytchConnectionID records the provider's id for one sign-on configuration.
func setStytchConnectionID(ctx context.Context, db bun.IDB, orgID int, id uuid.UUID, providerID string) error {
	return store.Affected(db.NewUpdate().Model((*model.SSOConnection)(nil)).
		Set("stytch_connection_id = ?", providerID).
		Where("organization_id = ?", orgID).
		Where("id = ?", id).
		Exec(ctx))
}

// clearStytchConnectionID forgets the provider's id of one sign-on configuration if it still holds the given one.
func clearStytchConnectionID(ctx context.Context, db bun.IDB, orgID int, id uuid.UUID, providerID string) error {
	_, err := db.NewUpdate().Model((*model.SSOConnection)(nil)).
		Set("stytch_connection_id = null").
		Where("organization_id = ?", orgID).
		Where("id = ?", id).
		Where("stytch_connection_id = ?", providerID).
		Exec(ctx)
	return store.Wrap(err)
}

// signedInThrough reports whether anybody has ever signed in through one sign-on configuration.
func signedInThrough(ctx context.Context, db bun.IDB, orgID int, id uuid.UUID) (bool, error) {
	found, err := db.NewSelect().Model((*model.ConsoleSession)(nil)).
		Where("organization_id = ?", orgID).
		Where("sso_connection_id = ?", id).
		Exists(ctx)
	return found, store.Wrap(err)
}

// revokeSSOSessions ends every live session that was started through one sign-on configuration and returns how many it ended.
func revokeSSOSessions(ctx context.Context, db bun.IDB, orgID int, id uuid.UUID, reason string, now time.Time) (int64, error) {
	res, err := db.NewUpdate().Model((*model.ConsoleSession)(nil)).
		Set("revoked_at = ?", now).
		Set("revoked_reason = ?", reason).
		Where("organization_id = ?", orgID).
		Where("sso_connection_id = ?", id).
		Where("revoked_at is null").
		Exec(ctx)
	if err != nil {
		return 0, store.Wrap(err)
	}
	return res.RowsAffected()
}

// memberProvedDomain reports whether an active member of the organization has a verified email on the domain.
func memberProvedDomain(ctx context.Context, db bun.IDB, orgID int, domain string) (bool, error) {
	found, err := db.NewSelect().Model((*model.ConsoleUser)(nil)).
		Join("join org_member as m on m.console_user_id = console_user.id").
		Where("m.organization_id = ?", orgID).
		Where("m.removed_at is null").
		Where("console_user.status = ?", userStatusActive).
		Where("console_user.email_verified_at is not null").
		Where("console_user.email like ?", "%@"+domain).
		Exists(ctx)
	return found, store.Wrap(err)
}

// inviteByID reads one invite by its id alone, in whichever organization it belongs to.
func inviteByID(ctx context.Context, db bun.IDB, id uuid.UUID) (model.OrgInvite, error) {
	var invite model.OrgInvite
	err := db.NewSelect().Model(&invite).Where("id = ?", id).Scan(ctx)
	return invite, store.Wrap(err)
}

// openInvitesForEmail lists one page of the invites sent to an email that can still be accepted at the given time.
func openInvitesForEmail(ctx context.Context, db bun.IDB, email string, now time.Time, page store.Page) ([]model.OrgInvite, error) {
	var rows []model.OrgInvite
	q := db.NewSelect().Model(&rows).
		Where("email = ?", email).
		Where("accepted_at is null").
		Where("revoked_at is null").
		Where("expires_at > ?", now)
	err := paged(q, page).Scan(ctx)
	return rows, store.Wrap(err)
}

// insertLegalAcceptance stores an acceptance unless that document version is already accepted, and reports whether it stored one.
func insertLegalAcceptance(ctx context.Context, db bun.IDB, row *model.LegalAcceptance) (bool, error) {
	res, err := db.NewInsert().Model(row).
		On("conflict (organization_id, document, version) do nothing").
		Exec(ctx)
	if err != nil {
		return false, store.Wrap(err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// legalAcceptance reads the acceptance of one document version by an organization.
func legalAcceptance(ctx context.Context, db bun.IDB, orgID int, document, version string) (model.LegalAcceptance, error) {
	var row model.LegalAcceptance
	err := db.NewSelect().Model(&row).
		Where("organization_id = ?", orgID).
		Where("document = ?", document).
		Where("version = ?", version).
		Scan(ctx)
	return row, store.Wrap(err)
}

// legalAcceptances lists one page of the legal acceptances of an organization.
func legalAcceptances(ctx context.Context, db bun.IDB, orgID int, page store.Page) ([]model.LegalAcceptance, error) {
	var rows []model.LegalAcceptance
	q := db.NewSelect().Model(&rows).Where("organization_id = ?", orgID)
	err := paged(q, page).Scan(ctx)
	return rows, store.Wrap(err)
}

// auditEvents reads one page of an audit trail, newest first, with one extra row to show whether more follow.
func auditEvents(ctx context.Context, db bun.IDB, f AuditFilter) ([]model.AuditEvent, error) {
	var events []model.AuditEvent
	q := db.NewSelect().Model(&events).
		Where("scope_type = ?", f.ScopeType).
		Where("scope_id = ?", f.ScopeID)
	if f.Before > 0 {
		q = q.Where("seq < ?", f.Before)
	}
	if f.Action != "" {
		q = q.Where("action = ?", f.Action)
	}
	if f.TargetType != "" {
		q = q.Where("target_type = ?", f.TargetType).Where("target_id = ?", f.TargetID)
	}
	err := q.Order("seq desc").Limit(int64(f.Limit) + 1).Scan(ctx)
	return events, store.Wrap(err)
}

// auditDetails reads the detail rows of the given entries of one audit trail.
func auditDetails(ctx context.Context, db bun.IDB, scopeType string, scopeID int, seqs []int64) ([]model.AuditEventDetail, error) {
	var details []model.AuditEventDetail
	if len(seqs) == 0 {
		return details, nil
	}
	err := db.NewSelect().Model(&details).
		Where("scope_type = ?", scopeType).
		Where("scope_id = ?", scopeID).
		Where("seq in (?)", bun.List(seqs)).
		Scan(ctx)
	return details, store.Wrap(err)
}

// countInviteEmails counts the emails queued for an invite since the given time; the zero time counts them all.
func countInviteEmails(ctx context.Context, db bun.IDB, inviteID uuid.UUID, since time.Time) (int, error) {
	n, err := db.NewSelect().Model((*model.OrgInviteEmail)(nil)).
		Where("invite_id = ?", inviteID).
		Where("created_at >= ?", since).
		Count(ctx)
	return int(n), store.Wrap(err)
}

// insertInviteEmail queues one invite email and does nothing when that send of the invite is already queued.
func insertInviteEmail(ctx context.Context, db bun.IDB, row *model.OrgInviteEmail) error {
	_, err := db.NewInsert().Model(row).On("conflict (invite_id, send_no) do nothing").Exec(ctx)
	return store.Wrap(err)
}

// claimInviteEmails locks up to limit due invite emails no other replica holds, stamps them with the lease and counts the attempt.
func claimInviteEmails(ctx context.Context, db *bun.DB, now, lease time.Time, limit int) ([]model.OrgInviteEmail, error) {
	var rows []model.OrgInviteEmail
	err := store.InTx(ctx, db, func(ctx context.Context, tx bun.Tx) error {
		err := tx.NewSelect().Model(&rows).
			Where("done_at is null").
			Where("failed_at is null").
			Where("available_at <= ?", now).
			Where("leased_until is null or leased_until < ?", now).
			Order("available_at").
			Limit(int64(limit)).
			For("update skip locked").
			Scan(ctx)
		if err != nil {
			return err
		}
		for i := range rows {
			rows[i].LeasedUntil = &lease
			rows[i].Attempts++
			if _, err := tx.NewUpdate().Model(&rows[i]).Column("leased_until", "attempts").WherePK().Exec(ctx); err != nil {
				return err
			}
		}
		return nil
	})
	return rows, store.Wrap(err)
}

// heldInviteEmail starts an update of one invite email that only matches while the caller still holds the given lease.
func heldInviteEmail(db bun.IDB, row model.OrgInviteEmail, lease time.Time) *bun.UpdateQuery {
	return db.NewUpdate().Model((*model.OrgInviteEmail)(nil)).
		Set("leased_until = null").
		Where("organization_id = ?", row.OrganizationID).
		Where("id = ?", row.ID).
		Where("leased_until = ?", lease).
		Where("done_at is null")
}

// closeInviteEmail finishes an invite email as done or as failed, keeps the note and erases the sealed token.
func closeInviteEmail(ctx context.Context, db bun.IDB, row model.OrgInviteEmail, lease time.Time, column string, now time.Time, note *string) error {
	_, err := heldInviteEmail(db, row, lease).
		Set("? = ?", bun.Ident(column), now).
		Set("last_error = ?", note).
		Set("token_sealed = null").
		Set("token_key = null").
		Exec(ctx)
	return store.Wrap(err)
}

// retryInviteEmail hands an invite email back with its error, to be tried again at the given time.
func retryInviteEmail(ctx context.Context, db bun.IDB, row model.OrgInviteEmail, lease, at time.Time, msg string) error {
	_, err := heldInviteEmail(db, row, lease).Set("available_at = ?", at).Set("last_error = ?", msg).Exec(ctx)
	return store.Wrap(err)
}

// saveSignInRule stores an organization's sign-in rules, replacing the ones it had.
func saveSignInRule(ctx context.Context, db bun.IDB, rule *model.OrgSignInRule) error {
	_, err := db.NewInsert().Model(rule).
		On("conflict (organization_id) do update").
		Set("allow_email_code = excluded.allow_email_code").
		Set("allow_google = excluded.allow_google").
		Set("allow_passkey = excluded.allow_passkey").
		Set("require_mfa = excluded.require_mfa").
		Set("updated_by = excluded.updated_by").
		Set("updated_at = excluded.updated_at").
		Returning("*").
		Exec(ctx)
	return store.Wrap(err)
}

// saveSessionLimit stores an organization's session limits, replacing the ones it had.
func saveSessionLimit(ctx context.Context, db bun.IDB, limit *model.OrgSessionLimit) error {
	_, err := db.NewInsert().Model(limit).
		On("conflict (organization_id) do update").
		Set("idle_minutes = excluded.idle_minutes").
		Set("max_hours = excluded.max_hours").
		Set("updated_by = excluded.updated_by").
		Set("updated_at = excluded.updated_at").
		Returning("*").
		Exec(ctx)
	return store.Wrap(err)
}
