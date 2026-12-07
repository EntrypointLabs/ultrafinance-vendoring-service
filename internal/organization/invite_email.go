// Sends the queued invite emails. Every replica runs an InviteMailer on a worker loop; each round claims a batch
// of due rows with a lease, so no two replicas hold the same row, opens the sealed token and sends the kit's
// Invitation email with the accept link. The row id is the send's idempotency key, so a retried row never emails
// the person twice. A row whose invite was since accepted, revoked, expired or resent is closed without sending.
// A failed send is tried again after a doubling wait and parked after the last attempt; the token is erased either way.

package organization

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/email"
	"github.com/EntrypointLabs/ultrafinance-kit/worker"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These set how the invite email worker claims, retries and gives up on rows.
const (
	inviteMailBatch       = 10
	inviteMailLease       = 2 * time.Minute
	inviteMailEvery       = 2 * time.Second
	inviteMailGrace       = 5 * time.Second
	inviteMailSendTimeout = 30 * time.Second
	inviteMailMaxAttempts = 10
	inviteMailFirstWait   = 30 * time.Second
	inviteMailMaxWait     = time.Hour
	inviteMailMaxError    = 500
	inviteDateLayout      = "2 Jan 2006 15:04 MST"
	inviteTokenQuery      = "token"
	columnDoneAt          = "done_at"
	columnFailedAt        = "failed_at"
	noteSuperseded        = "not sent: the invite was accepted, revoked, expired or resent before this email went out"
)

var errInviteSuperseded = errors.New("organization: invite email superseded")

// InviteMailer sends the invite emails queued by create and resend.
type InviteMailer struct {
	db        *bun.DB
	sealer    secret.Sealer
	mail      *email.Mailer
	log       *zap.Logger
	acceptURL string
	now       func() time.Time
}

// NewInviteMailer returns a worker reading the queue through db, opening tokens with sealer and sending through mail with links to acceptURL.
func NewInviteMailer(db *bun.DB, sealer secret.Sealer, mail *email.Mailer, log *zap.Logger, acceptURL string) *InviteMailer {
	return &InviteMailer{db: db, sealer: sealer, mail: mail, log: log, acceptURL: acceptURL, now: time.Now}
}

// Run sends due invite emails on a loop until ctx ends, letting a started send finish.
func (m *InviteMailer) Run(ctx context.Context) {
	loop := worker.Loop{Name: "invite-email", Every: inviteMailEvery, MaxBackoff: time.Minute, Grace: inviteMailGrace, Log: m.log}
	loop.Run(ctx, func(ctx context.Context) error {
		_, err := m.RunOnce(ctx)
		return err
	})
}

// RunOnce claims one batch of due invite emails, sends and finishes each, and reports how many it claimed.
func (m *InviteMailer) RunOnce(ctx context.Context) (int, error) {
	now := m.now().UTC().Truncate(time.Microsecond)
	lease := now.Add(inviteMailLease)
	rows, err := claimInviteEmails(ctx, m.db, now, lease, inviteMailBatch)
	if err != nil {
		return 0, fmt.Errorf("organization: claiming invite emails: %w", err)
	}
	var errs []error
	for _, row := range rows {
		errs = append(errs, m.finish(ctx, row, lease, m.send(ctx, row)))
	}
	return len(rows), errors.Join(errs...)
}

// send emails the invite link of one row, or reports errInviteSuperseded when the row's token no longer opens the invite.
func (m *InviteMailer) send(ctx context.Context, row model.OrgInviteEmail) error {
	if row.TokenKey == nil {
		return errInviteSuperseded
	}
	token, err := m.sealer.Open(row.TokenSealed, *row.TokenKey)
	if err != nil {
		return fmt.Errorf("organization: opening an invite token: %w", err)
	}
	invite, err := inviteByID(ctx, m.db, row.InviteID)
	if err != nil {
		return fmt.Errorf("organization: reading an invite: %w", err)
	}
	if !open(invite, m.now()) || !secret.Equal(invite.TokenHash, secret.Hash(string(token))) {
		return errInviteSuperseded
	}
	org, err := organizationByID(ctx, m.db, invite.OrganizationID)
	if err != nil {
		return fmt.Errorf("organization: reading an organization: %w", err)
	}
	senders, err := consoleUsersByIDs(ctx, m.db, []uuid.UUID{row.SentBy})
	if err != nil {
		return fmt.Errorf("organization: reading who sent an invite: %w", err)
	}
	if len(senders) == 0 {
		return fmt.Errorf("organization: reading who sent an invite: %w", store.ErrNotFound)
	}
	link, err := url.Parse(m.acceptURL)
	if err != nil {
		return fmt.Errorf("organization: invite link: %w", err)
	}
	link.RawQuery = url.Values{inviteTokenQuery: {string(token)}}.Encode()
	data := map[string]any{
		"Inviter":      cmp.Or(senders[0].FullName, senders[0].Email),
		"InviterEmail": senders[0].Email,
		"Org":          org.DisplayName,
		"Role":         invite.Role,
		"URL":          link.String(),
		"ExpiresOn":    invite.ExpiresAt.UTC().Format(inviteDateLayout),
	}
	sendCtx, cancel := context.WithTimeout(ctx, inviteMailSendTimeout)
	defer cancel()
	if _, err := m.mail.Send(sendCtx, invite.Email, "org_invite_email:"+row.ID.String(), email.Invitation, data); err != nil {
		return fmt.Errorf("organization: sending an invite email: %w", err)
	}
	return nil
}

// finish closes a sent or superseded row, offers a failed one again after a doubling wait, or parks it after its last attempt.
func (m *InviteMailer) finish(ctx context.Context, row model.OrgInviteEmail, lease time.Time, sendErr error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), inviteMailGrace)
	defer cancel()
	now := m.now().UTC()
	var err error
	switch {
	case sendErr == nil:
		err = closeInviteEmail(ctx, m.db, row, lease, columnDoneAt, now, nil)
	case errors.Is(sendErr, errInviteSuperseded):
		note := noteSuperseded
		err = closeInviteEmail(ctx, m.db, row, lease, columnDoneAt, now, &note)
	case row.Attempts >= inviteMailMaxAttempts:
		note := clipNote("gave up: " + sendErr.Error())
		m.log.Error("invite email gave up", zap.Stringer("invite_id", row.InviteID), zap.Int("attempts", row.Attempts), zap.Error(sendErr))
		err = closeInviteEmail(ctx, m.db, row, lease, columnFailedAt, now, &note)
	default:
		m.log.Warn("invite email failed; it is tried again", zap.Stringer("invite_id", row.InviteID), zap.Int("attempts", row.Attempts), zap.Error(sendErr))
		err = retryInviteEmail(ctx, m.db, row, lease, now.Add(inviteMailWait(row.Attempts)), clipNote(sendErr.Error()))
	}
	if err != nil {
		return fmt.Errorf("organization: finishing invite email %s: %w", row.ID, err)
	}
	return nil
}

// inviteMailWait is the wait before a row's next try: 30 seconds doubled per earlier attempt, at most an hour.
func inviteMailWait(attempts int) time.Duration {
	return worker.Backoff(inviteMailFirstWait, inviteMailMaxWait, attempts)
}

// clipNote shortens an error message to what is worth keeping on the row.
func clipNote(msg string) string {
	if len(msg) > inviteMailMaxError {
		return msg[:inviteMailMaxError]
	}
	return msg
}
