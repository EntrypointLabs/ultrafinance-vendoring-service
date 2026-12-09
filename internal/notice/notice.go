// Package notice queues and sends the emails that belong to no app: one to a console user about their own account, or
// one to every active owner of an organization. ToUser and ToOwners write a row in the caller's transaction, once per
// name and key. Every replica's Mailer claims due rows with a lease and sends under a key made of the row and the
// person, so a retry never emails anyone twice; a failed send waits twice as long each time and is parked after the last try.
package notice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/email"
	"github.com/EntrypointLabs/ultrafinance-kit/worker"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the member roles and the status that decide who is emailed.
const (
	RoleOwner    = "owner"
	RoleAdmin    = "admin"
	statusActive = "active"
)

// These set how the worker claims, retries and gives up on rows.
const (
	mailBatch       = 10
	mailLease       = 2 * time.Minute
	mailEvery       = 2 * time.Second
	mailGrace       = 5 * time.Second
	mailSendTimeout = 30 * time.Second
	mailMaxAttempts = 10
	mailFirstWait   = 30 * time.Second
	mailMaxWait     = time.Hour
	mailMaxError    = 500
)

var ErrNoRecipients = errors.New("notice: nobody to email")

// Recipient is one person to email: their user id and address.
type Recipient struct {
	ID    uuid.UUID `bun:"id"`
	Email string    `bun:"email"`
}

// Mailer sends the emails queued by ToUser and ToOwners.
type Mailer struct {
	db   *bun.DB
	mail *email.Mailer
	log  *zap.Logger
	now  func() time.Time
}

// NewMailer returns a worker reading the queue through db and sending through mail.
func NewMailer(db *bun.DB, mail *email.Mailer, log *zap.Logger) *Mailer {
	return &Mailer{db: db, mail: mail, log: log, now: time.Now}
}

// ToUser queues the named email for one console user inside the caller's transaction; the same name and key is only queued once.
func ToUser(ctx context.Context, tx bun.IDB, userID uuid.UUID, name, key string, data map[string]any) error {
	return queue(ctx, tx, model.ConsoleEmail{ConsoleUserID: &userID, Name: name, DedupeKey: key}, data)
}

// ToOwners queues the named email for every active owner of an organization inside the caller's transaction; the same name and key is only queued once.
func ToOwners(ctx context.Context, tx bun.IDB, organizationID int, name, key string, data map[string]any) error {
	return queue(ctx, tx, model.ConsoleEmail{OrganizationID: &organizationID, Name: name, DedupeKey: key}, data)
}

// queue stores one email row with its data and does nothing when that name and key is already queued.
func queue(ctx context.Context, tx bun.IDB, row model.ConsoleEmail, data map[string]any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("notice: encoding %s: %w", row.Name, err)
	}
	row.ID, row.Data = store.NewID(), raw
	if _, err := tx.NewInsert().Model(&row).On("conflict (name, dedupe_key) do nothing").Exec(ctx); err != nil {
		return fmt.Errorf("notice: queueing %s: %w", row.Name, err)
	}
	return nil
}

// Members returns the organization's active members holding one of roles who can still sign in, or ErrNoRecipients when there are none.
func Members(ctx context.Context, db bun.IDB, organizationID int, roles ...string) ([]Recipient, error) {
	var out []Recipient
	err := db.NewSelect().
		TableExpr("org_member AS m").
		Join("JOIN console_user AS u ON u.id = m.console_user_id").
		ColumnExpr("u.id, u.email").
		Where("m.organization_id = ?", organizationID).
		Where("m.role in (?)", bun.In(roles)).
		Where("m.status = ?", statusActive).
		Where("u.status = ?", statusActive).
		OrderExpr("u.id").
		Scan(ctx, &out)
	if err != nil {
		return nil, fmt.Errorf("notice: listing members: %w", err)
	}
	if len(out) == 0 {
		return nil, ErrNoRecipients
	}
	return out, nil
}

// User returns one console user as the only person to email, or ErrNoRecipients when there is no such user.
func User(ctx context.Context, db bun.IDB, id uuid.UUID) ([]Recipient, error) {
	var out []Recipient
	err := db.NewSelect().Table("console_user").Column("id", "email").Where("id = ?", id).Scan(ctx, &out)
	if err != nil {
		return nil, fmt.Errorf("notice: loading the person to email: %w", err)
	}
	if len(out) == 0 {
		return nil, ErrNoRecipients
	}
	return out, nil
}

// Run sends due emails on a loop until ctx ends, letting a started send finish.
func (m *Mailer) Run(ctx context.Context) {
	loop := worker.Loop{Name: "console-email", Every: mailEvery, MaxBackoff: time.Minute, Grace: mailGrace, Log: m.log}
	loop.Run(ctx, func(ctx context.Context) error {
		_, err := m.RunOnce(ctx)
		return err
	})
}

// RunOnce claims one batch of due emails, sends and finishes each, and reports how many it claimed.
func (m *Mailer) RunOnce(ctx context.Context) (int, error) {
	now := m.now().UTC().Truncate(time.Microsecond)
	lease := now.Add(mailLease)
	rows, err := m.claim(ctx, now, lease)
	if err != nil {
		return 0, fmt.Errorf("notice: claiming emails: %w", err)
	}
	var errs []error
	for _, row := range rows {
		errs = append(errs, m.finish(ctx, row, lease, m.send(ctx, row)))
	}
	return len(rows), errors.Join(errs...)
}

// claim locks due rows no other replica holds, stamps them with the lease and counts the attempt.
func (m *Mailer) claim(ctx context.Context, now, lease time.Time) ([]model.ConsoleEmail, error) {
	var rows []model.ConsoleEmail
	err := store.InTx(ctx, m.db, func(ctx context.Context, tx bun.Tx) error {
		err := tx.NewSelect().Model(&rows).
			Where("done_at is null").
			Where("failed_at is null").
			Where("available_at <= ?", now).
			Where("leased_until is null or leased_until < ?", now).
			Order("available_at").
			Limit(mailBatch).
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
	return rows, err
}

// send emails one row to its console user or to each owner of its organization, keyed by the row and the person.
func (m *Mailer) send(ctx context.Context, row model.ConsoleEmail) error {
	var data map[string]any
	if err := json.Unmarshal(row.Data, &data); err != nil {
		return fmt.Errorf("notice: reading email data: %w", err)
	}
	people, err := m.recipients(ctx, row)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, mailSendTimeout)
	defer cancel()
	var errs []error
	for _, p := range people {
		key := fmt.Sprintf("console_email:%s:%s", row.ID, p.ID)
		if _, err := m.mail.Send(ctx, p.Email, key, row.Name, data); err != nil {
			errs = append(errs, fmt.Errorf("notice: sending %s to %s: %w", row.Name, p.ID, err))
		}
	}
	return errors.Join(errs...)
}

// recipients returns who a row is for: its console user, or the active owners of its organization.
func (m *Mailer) recipients(ctx context.Context, row model.ConsoleEmail) ([]Recipient, error) {
	if row.OrganizationID != nil {
		return Members(ctx, m.db, *row.OrganizationID, RoleOwner)
	}
	return User(ctx, m.db, *row.ConsoleUserID)
}

// held starts an update of one row that only matches while the caller still holds the given lease.
func (m *Mailer) held(row model.ConsoleEmail, lease time.Time) *bun.UpdateQuery {
	return m.db.NewUpdate().Model((*model.ConsoleEmail)(nil)).
		Set("leased_until = null").
		Where("id = ?", row.ID).
		Where("leased_until = ?", lease).
		Where("done_at is null")
}

// finish closes a sent row, offers a failed one again after a doubling wait, or parks it after its last attempt.
func (m *Mailer) finish(ctx context.Context, row model.ConsoleEmail, lease time.Time, sendErr error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mailGrace)
	defer cancel()
	now := m.now().UTC()
	q := m.held(row, lease)
	switch {
	case sendErr == nil:
		q = q.Set("done_at = ?", now).Set("last_error = null")
	case row.Attempts >= mailMaxAttempts:
		m.log.Error("console email gave up", zap.Stringer("id", row.ID), zap.String("name", row.Name), zap.Int("attempts", row.Attempts), zap.Error(sendErr))
		q = q.Set("failed_at = ?", now).Set("last_error = ?", clip("gave up: "+sendErr.Error()))
	default:
		m.log.Warn("console email failed; it is tried again", zap.Stringer("id", row.ID), zap.String("name", row.Name), zap.Int("attempts", row.Attempts), zap.Error(sendErr))
		wait := worker.Backoff(mailFirstWait, mailMaxWait, row.Attempts)
		q = q.Set("available_at = ?", now.Add(wait)).Set("last_error = ?", clip(sendErr.Error()))
	}
	if _, err := q.Exec(ctx); err != nil {
		return fmt.Errorf("notice: finishing email %s: %w", row.ID, err)
	}
	return nil
}

// clip shortens an error message to what is worth keeping on the row.
func clip(msg string) string {
	if len(msg) > mailMaxError {
		return msg[:mailMaxError]
	}
	return msg
}
