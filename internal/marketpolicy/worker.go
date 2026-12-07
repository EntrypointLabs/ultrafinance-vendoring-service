// Consumes market_listed_event on every replica. A round claims due events under a lease with FOR UPDATE SKIP LOCKED,
// applies every candidate app's policy to each one, then sends the digests that are due. A failed event is offered
// again after a doubling wait and parked after MaxAttempts; on shutdown the event in hand finishes and claimed events
// not yet started are handed back. Health is degraded while an event has waited longer than StaleAfter.

package marketpolicy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/worker"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/application"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the defaults, longest waits and the shutdown grace of the worker.
const (
	defaultBatch    = 20
	defaultLease    = 2 * time.Minute
	maxEventBackoff = time.Hour
	maxErrorLength  = 500
	settleTimeout   = 5 * time.Second
)

// systemActor is who the trail names for every change the worker makes.
var systemActor = audit.Actor{Type: audit.ActorSystem, ID: "market-policy"}

// errLeaseLost reports that another replica took an event over.
var errLeaseLost = errors.New("marketpolicy: lease on listed event lost")

// Config holds the watch window, notice limits, retry limits, pass interval and when a waiting event makes health degraded.
type Config struct {
	WatchDays        int
	MaxNotifyPerHour int
	DigestTop        int
	MaxAttempts      int
	Interval         time.Duration
	StaleAfter       time.Duration
	Batch            int
	Lease            time.Duration
}

// withDefaults fills the claim size and lease when left at zero.
func (c Config) withDefaults() Config {
	if c.Batch <= 0 {
		c.Batch = defaultBatch
	}
	if c.Lease <= 0 {
		c.Lease = defaultLease
	}
	return c
}

// Worker applies app policies to new markets and sends the notices and digests they ask for.
type Worker struct {
	db      *bun.DB
	enabler application.MarketEnabler
	cfg     Config
	log     *zap.Logger
	now     func() time.Time
}

// New returns a worker over db.
func New(db *bun.DB, cfg Config, log *zap.Logger) *Worker {
	if log == nil {
		log = zap.NewNop()
	}
	return &Worker{db: db, enabler: application.NewMarketEnabler(db), cfg: cfg.withDefaults(), log: log.With(zap.String("worker", "market-policy")), now: time.Now}
}

// Run handles due events every Interval until ctx ends, letting a started event finish.
func (w *Worker) Run(ctx context.Context) {
	loop := worker.Loop{Name: "market-policy", Every: w.cfg.Interval, MaxBackoff: time.Minute, Grace: settleTimeout, Log: w.log}
	loop.Run(ctx, func(ctx context.Context) error {
		_, err := w.RunOnce(ctx)
		return err
	})
}

// RunOnce claims one batch of due events, handles each, sends the digests that are due and reports how many events it claimed.
func (w *Worker) RunOnce(ctx context.Context) (int, error) {
	now := w.now().UTC().Truncate(time.Microsecond)
	lease := now.Add(w.cfg.Lease)
	events, err := claimEvents(ctx, w.db, now, lease, w.cfg.Batch)
	if err != nil {
		return 0, err
	}
	var errs []error
	for i, e := range events {
		if ctx.Err() != nil {
			errs = append(errs, w.unclaim(ctx, events[i:], lease))
			break
		}
		held := lease
		err := w.handle(ctx, e, &held)
		if errors.Is(err, errLeaseLost) {
			w.log.Warn("listed event taken over by another replica", zap.Stringer("event_id", e.ID))
			continue
		}
		settled, cancel := settle(ctx)
		errs = append(errs, w.finish(settled, e, held, err))
		cancel()
	}
	if ctx.Err() == nil {
		errs = append(errs, w.flushDigests(ctx))
	}
	return len(events), errors.Join(errs...)
}

// settle returns a context that outlives shutdown for a few seconds, so a started event is still recorded.
func settle(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), settleTimeout)
}

// unclaim hands back events that were claimed but never started.
func (w *Worker) unclaim(ctx context.Context, events []model.MarketListedEvent, lease time.Time) error {
	ctx, cancel := settle(ctx)
	defer cancel()
	var errs []error
	for _, e := range events {
		errs = append(errs, unclaimEvent(ctx, w.db, e.ID, lease))
	}
	return errors.Join(errs...)
}

// handle applies every candidate app's policy to one event's market, renewing the lease before each app.
func (w *Worker) handle(ctx context.Context, e model.MarketListedEvent, lease *time.Time) error {
	if !isProduct(e.Product) {
		return fmt.Errorf("marketpolicy: listed event %s has unknown product %q", e.ID, e.Product)
	}
	m, err := market(ctx, w.db, e.MarketID)
	if err != nil {
		return err
	}
	apps, err := candidates(ctx, w.db, e.Product, 0)
	if err != nil {
		return err
	}
	var errs []error
	for _, c := range apps {
		if err := w.renew(ctx, e, lease); err != nil {
			return errors.Join(append(errs, err)...)
		}
		if err := w.act(ctx, c, m, ReasonListed, e.Bulk); err != nil {
			errs = append(errs, fmt.Errorf("app %d: %w", c.AppID, err))
		}
	}
	return errors.Join(errs...)
}

// renew pushes the event's lease forward while it is still ours and reports errLeaseLost otherwise.
func (w *Worker) renew(ctx context.Context, e model.MarketListedEvent, lease *time.Time) error {
	next := w.now().UTC().Truncate(time.Microsecond).Add(w.cfg.Lease)
	held, err := renewEvent(ctx, w.db, e.ID, *lease, next)
	if err != nil {
		return err
	}
	if !held {
		return errLeaseLost
	}
	*lease = next
	return nil
}

// finish marks a handled event done, or offers it again after a doubling wait, or parks it after the last attempt.
func (w *Worker) finish(ctx context.Context, e model.MarketListedEvent, lease time.Time, cause error) error {
	now := w.now().UTC()
	if cause == nil {
		return finishEvent(ctx, w.db, e.ID, lease, now)
	}
	msg := cause.Error()
	if len(msg) > maxErrorLength {
		msg = msg[:maxErrorLength]
	}
	if e.Attempts >= w.cfg.MaxAttempts {
		w.log.Error("listed event parked after its last attempt", zap.Stringer("event_id", e.ID), zap.String("symbol", e.Symbol), zap.Int("attempts", e.Attempts), zap.Error(cause))
		return parkEvent(ctx, w.db, e.ID, lease, now, msg)
	}
	w.log.Warn("listed event failed; it is tried again", zap.Stringer("event_id", e.ID), zap.Int("attempts", e.Attempts), zap.Error(cause))
	return retryEvent(ctx, w.db, e.ID, lease, now.Add(eventBackoff(w.cfg.Interval, e.Attempts)), msg)
}

// eventBackoff is the wait before an event's next try: the interval doubled per earlier attempt, at most an hour.
func eventBackoff(interval time.Duration, attempts int) time.Duration {
	return worker.Backoff(max(interval, time.Second), maxEventBackoff, attempts)
}

// Degraded reports whether an event has waited to be handled for longer than StaleAfter.
func (w *Worker) Degraded(ctx context.Context) bool {
	oldest, err := oldestPending(ctx, w.db)
	if err != nil {
		w.log.Warn("market policy health check failed", zap.Error(err))
		return false
	}
	return oldest != nil && oldest.Before(w.now().Add(-w.cfg.StaleAfter))
}

// isProduct reports whether the text names a product that has markets.
func isProduct(s string) bool {
	return slices.Contains(products, s)
}
