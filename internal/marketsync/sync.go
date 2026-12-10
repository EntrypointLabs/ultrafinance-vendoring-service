// Package marketsync keeps the market catalog in step with routing's market lists. Under an advisory lock, one replica
// fetches every venue at once, each under its own timeout, and applies each in its own transaction; a failing venue is
// rolled back, recorded and retried after a doubling wait while the others go on. First successes and large runs mark
// their listed events bulk, AfterSync work follows each run, and health turns degraded once a venue fails past StaleAfter.
package marketsync

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/lock"
	"github.com/EntrypointLabs/ultrafinance-kit/worker"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/predictions"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These name the lock, the longest backoff, the longest saved error, the audit target and the run outcomes.
const (
	lockName       = "vendoring:market-sync"
	maxBackoff     = 10 * time.Minute
	maxErrorLength = 500
	targetSync     = "market_sync"
	OutcomeSynced  = "synced"
	OutcomeFailed  = "failed"
	OutcomeNotDue  = "not_due"
)

// Config holds the venues to sync, the interval, fetch timeout, delisting rules, when a failing venue is stale and how many additions in one run make them bulk.
type Config struct {
	Venues        []string
	Interval      time.Duration
	Timeout       time.Duration
	DelistAfter   int
	MaxDelistPct  int
	StaleAfter    time.Duration
	BulkThreshold int
}

// RunOptions picks a run's venues, whether only due ones run, whether the delist guard is lifted and the audit actor.
type RunOptions struct {
	Venues  []string
	DueOnly bool
	Force   bool
	Actor   audit.Actor
}

// VenueResult is what one venue of a run came to.
type VenueResult struct {
	Venue    string `json:"venue"`
	Outcome  string `json:"outcome"`
	Error    string `json:"error,omitempty"`
	Added    int    `json:"added"`
	Updated  int    `json:"updated"`
	Delisted int    `json:"delisted"`
	Lowered  int    `json:"app_caps_lowered"`
}

// Syncer keeps the market catalog in step with routing's market lists.
type Syncer struct {
	db    *bun.DB
	fetch Fetcher
	cfg   Config
	log   *zap.Logger
	now   func() time.Time
	after func(context.Context) error
}

// New returns a syncer over db that reads routing through fetch; with a nil fetch the sync is off and only its state can be read.
func New(db *bun.DB, fetch Fetcher, cfg Config, log *zap.Logger) *Syncer {
	if log == nil {
		log = zap.NewNop()
	}
	return &Syncer{db: db, fetch: fetch, cfg: cfg, log: log.With(zap.String("worker", "market-sync")), now: store.Now}
}

// Enabled reports whether the syncer can reach routing.
func (s *Syncer) Enabled() bool {
	return s != nil && s.fetch != nil
}

// Venues returns the venues this syncer keeps in step.
func (s *Syncer) Venues() []string {
	return s.cfg.Venues
}

// Run syncs the venues that are due every Interval until ctx ends; it returns at once when the sync is off.
func (s *Syncer) Run(ctx context.Context) {
	if !s.Enabled() {
		s.log.Warn("ROUTING_URL not set: the market catalog sync is off; markets change only through the admin API")
		return
	}
	loop := worker.Loop{Name: "market-sync", Every: s.cfg.Interval, MaxBackoff: maxBackoff, Log: s.log}
	loop.Run(ctx, func(ctx context.Context) error {
		_, _, err := s.RunOnce(ctx, RunOptions{DueOnly: true, Actor: audit.Actor{Type: audit.ActorSystem}})
		return err
	})
}

// AfterSync sets the work run after every sync that saved at least one venue, such as checking new markets against app policies.
func (s *Syncer) AfterSync(fn func(context.Context) error) {
	s.after = fn
}

// RunOnce runs one sync if no other replica is running one, and reports whether it ran.
func (s *Syncer) RunOnce(ctx context.Context, opts RunOptions) ([]VenueResult, bool, error) {
	var results []VenueResult
	ran, err := lock.TryAdvisory(ctx, s.db, lockName, func(ctx context.Context) error {
		var err error
		results, err = s.syncVenues(ctx, opts)
		return err
	})
	if err == nil && s.after != nil && slices.ContainsFunc(results, func(r VenueResult) bool { return r.Outcome == OutcomeSynced }) {
		if afterErr := s.after(ctx); afterErr != nil && ctx.Err() == nil {
			s.log.Warn("work after the market sync failed; it runs again after the next sync", zap.Error(afterErr))
		}
	}
	return results, ran, err
}

// fetched is one venue's market list or the error fetching it.
type fetched struct {
	markets []RoutedMarket
	err     error
}

// syncVenues fetches the chosen venues at once, then applies each in turn, recording each venue's outcome.
func (s *Syncer) syncVenues(ctx context.Context, opts RunOptions) ([]VenueResult, error) {
	venues := opts.Venues
	if len(venues) == 0 {
		venues = s.cfg.Venues
	}
	states, err := venueStates(ctx, s.db, venues)
	if err != nil {
		return nil, err
	}
	start := s.now()
	due := make([]string, 0, len(venues))
	results := make([]VenueResult, 0, len(venues))
	for _, v := range venues {
		i := slices.IndexFunc(states, func(st model.MarketSyncState) bool { return st.Venue == v })
		if opts.DueOnly && i >= 0 && states[i].NextAttemptAt != nil && states[i].NextAttemptAt.After(start) {
			results = append(results, VenueResult{Venue: v, Outcome: OutcomeNotDue})
			continue
		}
		due = append(due, v)
	}
	lists := s.fetchAll(ctx, due)
	for _, v := range due {
		if ctx.Err() != nil {
			return results, ctx.Err()
		}
		res, err := s.syncVenue(ctx, v, lists[v], opts)
		if ctx.Err() != nil {
			return results, ctx.Err()
		}
		if err != nil {
			res = VenueResult{Venue: v, Outcome: OutcomeFailed, Error: err.Error()}
			if recordErr := s.recordFailure(ctx, v, err); recordErr != nil {
				return results, recordErr
			}
		}
		results = append(results, res)
	}
	return results, nil
}

// fetchAll asks routing for every venue's list at once, each under the fetch timeout.
func (s *Syncer) fetchAll(ctx context.Context, venues []string) map[string]fetched {
	out := make(map[string]fetched, len(venues))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, v := range venues {
		wg.Go(func() {
			fctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
			defer cancel()
			markets, err := s.fetch.Markets(fctx, v)
			mu.Lock()
			out[v] = fetched{markets: markets, err: err}
			mu.Unlock()
		})
	}
	wg.Wait()
	return out
}

// syncVenue checks one venue's list and applies it in one transaction with the venue's success record.
func (s *Syncer) syncVenue(ctx context.Context, venue string, f fetched, opts RunOptions) (VenueResult, error) {
	if f.err != nil {
		return VenueResult{}, f.err
	}
	now := s.now()
	list, warnings, err := check(venue, f.markets, now)
	if err != nil {
		return VenueResult{}, err
	}
	if len(warnings) > 0 {
		s.log.Warn("routing's market list has entries the sync read with care", zap.String("venue", venue), zap.Strings("warnings", first(warnings, 20)))
	}
	res := VenueResult{Venue: venue, Outcome: OutcomeSynced}
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		existing, err := venueMarkets(ctx, tx, venue)
		if err != nil {
			return err
		}
		before, err := venueState(ctx, tx, venue)
		if err != nil {
			return err
		}
		p, err := build(venue, list, existing, now, rules{DelistAfter: s.cfg.DelistAfter, MaxDelistPct: s.cfg.MaxDelistPct, Force: opts.Force, ComingSoon: predictions.IsComingSoon(venue)})
		if err != nil {
			return err
		}
		bulk := before.LastSuccessAt == nil || len(p.inserts) > s.cfg.BulkThreshold
		if res.Lowered, err = s.apply(ctx, tx, venue, p, bulk, now, opts); err != nil {
			return err
		}
		res.Added, res.Updated, res.Delisted = len(p.added), len(p.changed), len(p.delisted)
		state := model.MarketSyncState{Venue: venue, LastAttemptAt: &now, LastSuccessAt: &now, Added: res.Added, Updated: res.Updated, Delisted: res.Delisted, UpdatedAt: now}
		return saveState(ctx, tx, &state, "last_attempt_at", "last_success_at", "consecutive_failures", "failing_since", "next_attempt_at", "added", "updated", "delisted")
	})
	if err != nil {
		return VenueResult{}, err
	}
	if res.Added+res.Updated+res.Delisted+res.Lowered > 0 {
		s.log.Info("market catalog synced", zap.String("venue", venue), zap.Int("added", res.Added), zap.Int("updated", res.Updated), zap.Int("delisted", res.Delisted), zap.Int("app_caps_lowered", res.Lowered), zap.Bool("forced", opts.Force))
	}
	return res, nil
}

// syncSummary is the audit record of one venue's changes.
type syncSummary struct {
	Venue    string   `json:"venue"`
	Added    []string `json:"added,omitempty"`
	Updated  []string `json:"updated,omitempty"`
	Delisted []string `json:"delisted,omitempty"`
	Forced   bool     `json:"forced,omitempty"`
}

// capChange is the audit record of an app cap lowered to a market's new venue limit.
type capChange struct {
	MarketID    string `json:"market_id"`
	Symbol      string `json:"symbol"`
	MaxLeverage string `json:"max_leverage"`
}

// apply writes a plan with its listed events, marked bulk when asked, lowered app caps and audit events, and returns the caps it lowered.
func (s *Syncer) apply(ctx context.Context, tx bun.Tx, venue string, p plan, bulk bool, now time.Time, opts RunOptions) (int, error) {
	for i := range p.inserts {
		added, err := insertMarket(ctx, tx, &p.inserts[i])
		if err != nil {
			return 0, err
		}
		if added {
			if err := insertListed(ctx, tx, p.inserts[i], bulk); err != nil {
				return 0, err
			}
		}
	}
	if err := saveMarkets(ctx, tx, p.updates); err != nil {
		return 0, err
	}
	caps := 0
	for _, m := range p.lowered {
		apps, err := lowerAppCaps(ctx, tx, m.ID, *m.VenueMaxLeverage, now)
		if err != nil {
			return 0, err
		}
		for _, a := range apps {
			event := audit.App(a.AppID, opts.Actor, "app.market_leverage_lowered", "market", m.ID.String())
			before := capChange{MarketID: m.ID.String(), Symbol: m.Symbol, MaxLeverage: a.MaxLeverage.String()}
			after := capChange{MarketID: m.ID.String(), Symbol: m.Symbol, MaxLeverage: m.VenueMaxLeverage.String()}
			if err := audit.Record(ctx, tx, event.With(before, after).Because("venue leverage limit fell")); err != nil {
				return 0, err
			}
		}
		caps += len(apps)
	}
	if len(p.added)+len(p.changed)+len(p.delisted) == 0 {
		return caps, nil
	}
	summary := syncSummary{Venue: venue, Added: p.added, Updated: p.changed, Delisted: p.delisted, Forced: opts.Force}
	return caps, audit.Record(ctx, tx, audit.Platform(opts.Actor, "market.synced", targetSync, venue).With(nil, summary))
}

// recordFailure logs a venue's failure and saves it with the time of the next try, after a doubling wait.
func (s *Syncer) recordFailure(ctx context.Context, venue string, cause error) error {
	state, err := venueState(ctx, s.db, venue)
	if err != nil {
		return err
	}
	now := s.now()
	msg := cause.Error()
	if len(msg) > maxErrorLength {
		msg = msg[:maxErrorLength]
	}
	state.ConsecutiveFailures++
	if state.FailingSince == nil {
		state.FailingSince = &now
	}
	next := now.Add(backoff(s.cfg.Interval, state.ConsecutiveFailures))
	state.LastAttemptAt, state.LastErrorAt, state.LastError, state.NextAttemptAt, state.UpdatedAt = &now, &now, &msg, &next, now
	level := s.log.Warn
	if errors.Is(cause, errMassDelist) || errors.Is(cause, errEmptyList) {
		level = s.log.Error
	}
	level("market sync skipped a venue; its markets are untouched", zap.String("venue", venue), zap.Int("failures_in_a_row", state.ConsecutiveFailures), zap.Time("next_attempt_at", next), zap.Error(cause))
	return saveState(ctx, s.db, &state, "last_attempt_at", "last_error_at", "last_error", "consecutive_failures", "failing_since", "next_attempt_at")
}

// backoff is the wait before retrying a venue after failures in a row: the interval, doubled per further failure, at most maxBackoff.
func backoff(interval time.Duration, failures int) time.Duration {
	return worker.Backoff(interval, maxBackoff, failures)
}

// Degraded reports whether any synced venue has been failing for longer than StaleAfter.
func (s *Syncer) Degraded(ctx context.Context) bool {
	if !s.Enabled() {
		return false
	}
	n, err := staleVenues(ctx, s.db, s.cfg.Venues, s.now().Add(-s.cfg.StaleAfter))
	if err != nil {
		s.log.Warn("market sync health check failed", zap.Error(err))
		return false
	}
	return n > 0
}

// States returns the sync state of every configured venue, empty for a venue never synced.
func (s *Syncer) States(ctx context.Context) ([]model.MarketSyncState, error) {
	rows, err := venueStates(ctx, s.db, s.cfg.Venues)
	if err != nil {
		return nil, err
	}
	out := make([]model.MarketSyncState, 0, len(s.cfg.Venues))
	for _, v := range s.cfg.Venues {
		i := slices.IndexFunc(rows, func(st model.MarketSyncState) bool { return st.Venue == v })
		if i < 0 {
			out = append(out, model.MarketSyncState{Venue: v})
			continue
		}
		out = append(out, rows[i])
	}
	return out, nil
}

// Stale reports whether a venue state has been failing for longer than StaleAfter.
func (s *Syncer) Stale(st model.MarketSyncState) bool {
	return st.FailingSince != nil && st.FailingSince.Before(s.now().Add(-s.cfg.StaleAfter))
}

// first returns at most n items of list, joined into a note of how many were left out.
func first(list []string, n int) []string {
	if len(list) <= n {
		return list
	}
	return append(slices.Clone(list[:n]), fmt.Sprintf("and %d more", len(list)-n))
}
