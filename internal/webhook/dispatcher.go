// Package webhook claims due outbox rows under a lease, hands each to the webhook or email sender by topic, and finishes
// the row only while it still holds the lease: done when every target was reached, otherwise retried after a growing
// wait and given up after the last attempt. The lease is renewed before each row and send; on shutdown the current
// row is finished and rows not yet started are handed back.
package webhook

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/email"
	"github.com/EntrypointLabs/ultrafinance-kit/worker"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
)

// These are the topics this package handles besides webhook events: a new payout destination emailed to owners, and an endpoint turned off for failing.
const (
	TopicPayoutDestinationAdded = "payout_destination.added"
	TopicEndpointDisabled       = "webhook_endpoint.disabled"
)

// These are the defaults used when a Config field is left at zero.
const (
	defaultBatch        = 10
	defaultLease        = 5 * time.Minute
	defaultInterval     = 2 * time.Second
	defaultTimeout      = 10 * time.Second
	defaultMaxAttempts  = 15
	defaultDisableAfter = 50
	defaultUnusedAfter  = time.Hour
	unusedBatch         = 500
	maxBackoff          = 6 * time.Hour
	maxErrorLength      = 500
	errNoConsumer       = "no consumer"
	settleTimeout       = 5 * time.Second
)

var errLeaseLost = errors.New("webhook: lease on outbox row lost")

// Config holds the batch size, claim length, pass interval, request timeout, attempt limit, failures before an endpoint is turned off, and the outbox topics another consumer reads.
type Config struct {
	Batch        int
	Lease        time.Duration
	Interval     time.Duration
	Timeout      time.Duration
	MaxAttempts  int
	DisableAfter int
	KeepTopics   []string
}

// Mailer sends one named email to one person under a retry key.
type Mailer interface {
	Send(ctx context.Context, to, idempotencyKey, name string, data map[string]any, attachments ...email.Attachment) (string, error)
}

// Dispatcher delivers outbox rows; every replica may run one.
type Dispatcher struct {
	db     *bun.DB
	sealer secret.Sealer
	sender *sender
	mail   Mailer
	log    *zap.Logger
	cfg    Config
	topics []string
	keep   []string
	now    func() time.Time
}

// New returns a dispatcher reading the outbox through db, opening endpoint secrets with sealer and emailing owners through mail.
func New(db *bun.DB, sealer secret.Sealer, mail Mailer, log *zap.Logger, cfg Config) *Dispatcher {
	cfg = cfg.withDefaults()
	return &Dispatcher{
		db:     db,
		sealer: sealer,
		sender: newSender(cfg.Timeout),
		mail:   mail,
		log:    log,
		cfg:    cfg,
		topics: Topics(),
		keep:   append(Topics(), cfg.KeepTopics...),
		now:    time.Now,
	}
}

// withDefaults fills every zero field with its default.
func (c Config) withDefaults() Config {
	if c.Batch <= 0 {
		c.Batch = defaultBatch
	}
	if c.Lease <= 0 {
		c.Lease = defaultLease
	}
	if c.Interval <= 0 {
		c.Interval = defaultInterval
	}
	if c.Timeout <= 0 {
		c.Timeout = defaultTimeout
	}
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = defaultMaxAttempts
	}
	if c.DisableAfter <= 0 {
		c.DisableAfter = defaultDisableAfter
	}
	return c
}

// Topics lists every outbox topic this package delivers: each webhook event name, the emails, test pings, test events and resends.
func Topics() []string {
	topics := slices.DeleteFunc(credential.EventTypes(), func(t string) bool { return t == credential.EventAll })
	topics = append(topics, TopicPayoutDestinationAdded, TopicEndpointDisabled, credential.AccessEmailTopic, credential.TradingFeeEmailTopic)
	topics = append(topics, credential.KeyCreatedEmailTopic, credential.KeyRevokedEmailTopic, credential.SigningPausedEmailTopic, credential.SigningResumedEmailTopic)
	topics = append(topics, credential.SuspendedEmailTopic, credential.CapabilityEmailTopic, credential.StaffAccessEmailTopic)
	topics = append(topics, TopicPayoutApprovalRequested, TopicPayoutApprovalDecided)
	return append(topics, credential.TopicTestPing, credential.TopicTestEvent, credential.TopicDeliveryResend)
}

// Run delivers due rows on a timer until ctx ends.
func (d *Dispatcher) Run(ctx context.Context) {
	ticker := time.NewTicker(d.cfg.Interval)
	defer ticker.Stop()
	for {
		if _, err := d.RunOnce(ctx); err != nil && ctx.Err() == nil {
			d.log.Error("webhook dispatch pass failed", zap.Error(err))
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// RunOnce closes rows nobody reads, claims one batch of due rows, delivers each and reports how many it claimed.
func (d *Dispatcher) RunOnce(ctx context.Context) (int, error) {
	if err := d.closeUnconsumed(ctx); err != nil {
		return 0, err
	}
	rows, lease, err := d.claim(ctx)
	if err != nil {
		return 0, err
	}
	var errs []error
	for i, row := range rows {
		if ctx.Err() != nil {
			errs = append(errs, d.unclaim(ctx, rows[i:], lease))
			break
		}
		held := lease
		if err := d.handle(ctx, row, &held); err != nil {
			errs = append(errs, err)
		}
	}
	return len(rows), errors.Join(errs...)
}

// settle returns a context that outlives shutdown for a few seconds, so a started row is still recorded and finished.
func settle(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), settleTimeout)
}

// unclaim hands rows that were claimed but never started back to the outbox, undoing their attempt count.
func (d *Dispatcher) unclaim(ctx context.Context, rows []model.Outbox, lease time.Time) error {
	ctx, cancel := settle(ctx)
	defer cancel()
	var errs []error
	for _, row := range rows {
		_, err := d.db.NewUpdate().Model((*model.Outbox)(nil)).
			Set("leased_until = null").
			Set("attempts = attempts - 1").
			Where("app_id = ?", row.AppID).
			Where("id = ?", row.ID).
			Where("leased_until = ?", lease).
			Where("done_at is null").
			Exec(ctx)
		if err != nil {
			errs = append(errs, fmt.Errorf("webhook: handing back outbox row %s: %w", row.ID, err))
		}
	}
	return errors.Join(errs...)
}

// renew pushes the row's lease forward, but only while it still holds the lease it had; it reports errLeaseLost otherwise.
func (d *Dispatcher) renew(ctx context.Context, row model.Outbox, lease *time.Time) error {
	next := d.now().UTC().Truncate(time.Microsecond).Add(d.cfg.Lease)
	res, err := d.db.NewUpdate().Model((*model.Outbox)(nil)).
		Set("leased_until = ?", next).
		Where("app_id = ?", row.AppID).
		Where("id = ?", row.ID).
		Where("leased_until = ?", *lease).
		Where("done_at is null").
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("webhook: renewing lease on outbox row %s: %w", row.ID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errLeaseLost
	}
	*lease = next
	return nil
}

// claim locks due rows no other replica holds, stamps them with a lease and returns them with the lease time.
func (d *Dispatcher) claim(ctx context.Context) ([]model.Outbox, time.Time, error) {
	now := d.now().UTC().Truncate(time.Microsecond)
	lease := now.Add(d.cfg.Lease)
	var rows []model.Outbox
	err := d.db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		err := tx.NewSelect().Model(&rows).
			Where("done_at is null").
			Where("available_at <= ?", now).
			Where("leased_until is null or leased_until < ?", now).
			Where("topic in (?)", bun.In(d.topics)).
			Order("available_at").
			Limit(int64(d.cfg.Batch)).
			For("update skip locked").
			Scan(ctx)
		if err != nil || len(rows) == 0 {
			return err
		}
		for i := range rows {
			rows[i].LeasedUntil = &lease
			rows[i].Attempts++
			_, err := tx.NewUpdate().Model(&rows[i]).Column("leased_until", "attempts").WherePK().Exec(ctx)
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("webhook: claiming outbox rows: %w", err)
	}
	return rows, lease, nil
}

// handle renews the row's lease, delivers it by its topic and then finishes it, skipping a row another replica took.
func (d *Dispatcher) handle(ctx context.Context, row model.Outbox, lease *time.Time) error {
	err := d.renew(ctx, row, lease)
	if err == nil {
		switch row.Topic {
		case TopicPayoutDestinationAdded:
			err = d.emailOwners(ctx, row)
		case TopicEndpointDisabled:
			err = d.emailDisabled(ctx, row)
		case credential.AccessEmailTopic:
			err = d.emailAccessChanged(ctx, row)
		case credential.TradingFeeEmailTopic:
			err = d.emailTradingFeeChanged(ctx, row)
		case credential.KeyCreatedEmailTopic, credential.KeyRevokedEmailTopic:
			err = d.emailKey(ctx, row)
		case credential.SigningPausedEmailTopic, credential.SigningResumedEmailTopic, credential.SuspendedEmailTopic:
			err = d.emailAppChange(ctx, row)
		case credential.CapabilityEmailTopic:
			err = d.emailCapability(ctx, row)
		case credential.StaffAccessEmailTopic:
			err = d.emailStaffAccess(ctx, row)
		case TopicPayoutApprovalRequested:
			err = d.emailApprovalRequested(ctx, row)
		case TopicPayoutApprovalDecided:
			err = d.emailApprovalDecided(ctx, row)
		case credential.TopicTestPing:
			err = d.sendTestPing(ctx, row, lease)
		case credential.TopicTestEvent:
			err = d.sendTestEvent(ctx, row, lease)
		case credential.TopicDeliveryResend:
			err = d.sendResend(ctx, row, lease)
		default:
			err = d.deliver(ctx, row, lease)
		}
	}
	if errors.Is(err, errLeaseLost) {
		d.log.Warn("webhook lease lost, leaving the row to its new holder", zap.Stringer("event_id", row.ID))
		return nil
	}
	ctx, cancel := settle(ctx)
	defer cancel()
	return d.finish(ctx, row, *lease, err)
}

// closeUnconsumed marks done, as "no consumer", rows older than an hour whose topic no service reads, a batch at a time.
func (d *Dispatcher) closeUnconsumed(ctx context.Context) error {
	now := d.now().UTC()
	stale := d.db.NewSelect().Model((*model.Outbox)(nil)).
		Column("app_id", "id").
		Where("done_at is null").
		Where("created_at < ?", now.Add(-defaultUnusedAfter)).
		Where("topic not in (?)", bun.In(d.keep)).
		Limit(unusedBatch).
		For("update skip locked")
	_, err := d.db.NewUpdate().Model((*model.Outbox)(nil)).
		Set("done_at = ?", now).
		Set("last_error = ?", errNoConsumer).
		Where("(app_id, id) in (?)", stale).
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("webhook: closing unread outbox rows: %w", err)
	}
	return nil
}

// finish marks the row done, schedules it again or gives up, but only while the lease taken for it is still in place.
func (d *Dispatcher) finish(ctx context.Context, row model.Outbox, lease time.Time, deliveryErr error) error {
	now := d.now().UTC()
	q := d.db.NewUpdate().Model((*model.Outbox)(nil)).
		Set("leased_until = null").
		Where("app_id = ?", row.AppID).
		Where("id = ?", row.ID).
		Where("leased_until = ?", lease).
		Where("done_at is null")
	switch {
	case deliveryErr == nil:
		q = q.Set("done_at = ?", now).Set("last_error = null")
	case row.Attempts >= d.cfg.MaxAttempts:
		q = q.Set("done_at = ?", now).Set("last_error = ?", clip("gave up: "+deliveryErr.Error()))
		d.log.Error("webhook delivery gave up", zap.Int("app_id", row.AppID), zap.Stringer("event_id", row.ID), zap.String("topic", row.Topic), zap.Error(deliveryErr))
	default:
		q = q.Set("available_at = ?", now.Add(backoff(row.Attempts))).Set("last_error = ?", clip(deliveryErr.Error()))
	}
	res, err := q.Exec(ctx)
	if err != nil {
		return fmt.Errorf("webhook: finishing outbox row %s: %w", row.ID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		d.log.Warn("webhook lease lost before finishing", zap.Stringer("event_id", row.ID))
	}
	return nil
}

// backoff is the wait before the next attempt: 30 seconds doubled for every earlier attempt, at most six hours.
func backoff(attempts int) time.Duration {
	return worker.Backoff(30*time.Second, maxBackoff, attempts)
}

// clip shortens an error message to what is worth keeping on the row.
func clip(msg string) string {
	if len(msg) > maxErrorLength {
		return msg[:maxErrorLength]
	}
	return msg
}
