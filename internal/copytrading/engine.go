// The copy engine. Each pass, for every app with copy trading on whose settings in force say how failed copies are
// handled, it takes the app's lease, reads the app's new fills from the wallet, records one order leg per live follow
// of the trader who filled (a unique key keeps each leg once), places the legs that are due through routing, charges
// and settles fees, and refreshes trader figures. Apps that have not chosen are left alone, so the engine starts off.

package copytrading

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/worker"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// These are the engine's defaults and the most work one pass does for one app.
const (
	defaultEngineEvery   = 5 * time.Second
	defaultEngineLease   = 2 * time.Minute
	defaultEngineOverlap = 2 * time.Minute
	defaultOutcomeWindow = time.Minute
	defaultStatsEvery    = 10 * time.Minute
	defaultFillPage      = 200
	maxFillPages         = 10
	maxDueOrders         = 100
	maxEngineBackoff     = time.Minute
	engineSettleTimeout  = 5 * time.Second
	failureSkip          = "skip"
	failureRetry         = "retry"
)

// engineActor is who the audit trail names for every change the engine makes.
var engineActor = audit.Actor{Type: audit.ActorSystem, ID: "copy-engine"}

// EngineConfig holds how often the engine runs, how long it holds an app, how far back it reads fills again and how often trader figures are refreshed.
type EngineConfig struct {
	Every         time.Duration
	Lease         time.Duration
	Overlap       time.Duration
	OutcomeWindow time.Duration
	StatsEvery    time.Duration
	FillPage      int
}

// withDefaults fills every value left at zero.
func (c EngineConfig) withDefaults() EngineConfig {
	if c.Every <= 0 {
		c.Every = defaultEngineEvery
	}
	if c.Lease <= 0 {
		c.Lease = defaultEngineLease
	}
	if c.Overlap <= 0 {
		c.Overlap = defaultEngineOverlap
	}
	if c.OutcomeWindow <= 0 {
		c.OutcomeWindow = defaultOutcomeWindow
	}
	if c.StatsEvery <= 0 {
		c.StatsEvery = defaultStatsEvery
	}
	if c.FillPage <= 0 {
		c.FillPage = defaultFillPage
	}
	return c
}

// Engine copies leader fills to their followers and charges the copy fees.
type Engine struct {
	db    *bun.DB
	c     clients
	cfg   EngineConfig
	log   *zap.Logger
	owner uuid.UUID
	now   func() time.Time
}

// NewEngine returns an engine over db that reads from the wallet, posts fees to the wallet ledger and places orders through routing.
func NewEngine(db *bun.DB, wallet, ledger, routing *upstream.Client, cfg EngineConfig, log *zap.Logger) *Engine {
	if log == nil {
		log = zap.NewNop()
	}
	return &Engine{
		db:    db,
		c:     clients{wallet: wallet, ledger: ledger, routing: routing},
		cfg:   cfg.withDefaults(),
		log:   log,
		owner: store.NewID(),
		now:   time.Now,
	}
}

// Run makes a pass every Every until ctx ends.
func (e *Engine) Run(ctx context.Context) {
	loop := worker.Loop{Name: "copy-engine", Every: e.cfg.Every, MaxBackoff: maxEngineBackoff, Grace: engineSettleTimeout, Log: e.log}
	loop.Run(ctx, e.RunOnce)
}

// RunOnce makes one pass over every app that has switched the engine on; without the wallet and routing it does nothing.
func (e *Engine) RunOnce(ctx context.Context) error {
	if !e.c.configured() {
		return nil
	}
	apps, err := copyTradingApps(ctx, e.db)
	if err != nil {
		return err
	}
	var errs []error
	for _, appID := range apps {
		if ctx.Err() != nil {
			break
		}
		if err := e.runApp(ctx, appID); err != nil {
			errs = append(errs, fmt.Errorf("app %d: %w", appID, err))
		}
	}
	return errors.Join(errs...)
}

// runApp makes one pass for one app while holding its lease, and gives up any call still waiting when the lease runs out.
func (e *Engine) runApp(ctx context.Context, appID int) error {
	settings, err := settingsInForce(ctx, e.db, appID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && settings.FailureHandling == nil) {
		return nil
	}
	if err != nil {
		return err
	}
	now := e.now().UTC().Truncate(time.Microsecond)
	cursor, held, err := claimCursor(ctx, e.db, appID, e.owner, now, now.Add(e.cfg.Lease))
	if err != nil || !held {
		return err
	}
	ctx, stop := context.WithDeadline(ctx, now.Add(e.cfg.Lease))
	defer stop()
	p := newPass(e, appID, settings, now)
	errs := []error{p.readFills(ctx, cursor)}
	errs = append(errs, p.placeDue(ctx), p.chargeFees(ctx), p.refreshTraders(ctx))
	settled, cancel := context.WithTimeout(context.WithoutCancel(ctx), engineSettleTimeout)
	defer cancel()
	errs = append(errs, releaseCursor(settled, e.db, appID, e.owner))
	return errors.Join(errs...)
}

// pass is one run of the engine for one app, with what it has read from the other services so far.
type pass struct {
	e         *Engine
	appID     int
	settings  model.CopySettings
	now       time.Time
	traders   map[uuid.UUID]*model.CopyTrader
	follows   map[uuid.UUID][]model.CopyFollow
	summaries map[uuid.UUID]tradingSummary
	accounts  map[uuid.UUID]string
	steps     map[string][2]decimal.Decimal
	terms     map[int]model.CopySettings
}

// newPass starts a pass with empty lookups.
func newPass(e *Engine, appID int, settings model.CopySettings, now time.Time) *pass {
	return &pass{
		e: e, appID: appID, settings: settings, now: now,
		traders:   map[uuid.UUID]*model.CopyTrader{},
		follows:   map[uuid.UUID][]model.CopyFollow{},
		summaries: map[uuid.UUID]tradingSummary{},
		accounts:  map[uuid.UUID]string{},
		steps:     map[string][2]decimal.Decimal{},
		terms:     map[int]model.CopySettings{},
	}
}

// readFills copies every fill recorded since the cursor, starting a little earlier to catch fills that committed late, and moves the cursor past the last fill it finished.
func (p *pass) readFills(ctx context.Context, cursor model.CopyEngineCursor) error {
	after, ref := cursor.AfterAt.Add(-p.e.cfg.Overlap), ""
	last := cursor
	for range maxFillPages {
		page, err := p.e.c.fills(ctx, p.appID, after, ref, p.e.cfg.FillPage)
		if err != nil {
			return errors.Join(err, p.advance(ctx, last))
		}
		for _, f := range page {
			if err := p.copyFill(ctx, f); err != nil {
				return errors.Join(err, p.advance(ctx, last))
			}
			after, ref = f.CreatedAt, f.ExternalRef
			if laterThan(f.CreatedAt, f.ExternalRef, last.AfterAt, last.AfterRef) {
				last.AfterAt, last.AfterRef = f.CreatedAt, f.ExternalRef
			}
		}
		if len(page) < p.e.cfg.FillPage {
			break
		}
	}
	return p.advance(ctx, last)
}

// laterThan reports whether a feed position comes after another one.
func laterThan(at time.Time, ref string, than time.Time, thanRef string) bool {
	return at.After(than) || (at.Equal(than) && ref > thanRef)
}

// advance saves the cursor in a context that outlives shutdown for a moment.
func (p *pass) advance(ctx context.Context, c model.CopyEngineCursor) error {
	settled, cancel := context.WithTimeout(context.WithoutCancel(ctx), engineSettleTimeout)
	defer cancel()
	return moveCursor(settled, p.e.db, p.appID, p.e.owner, c.AfterAt, c.AfterRef)
}

// copyFill records the copy legs of one fill for every live follow of the trader who made it, skipping follows that already have them.
func (p *pass) copyFill(ctx context.Context, f leaderFill) error {
	trader, err := p.traderOf(ctx, f.CustomerID)
	if err != nil || trader == nil || (trader.Status != traderListed && trader.Status != traderPaused) {
		return err
	}
	follows, err := p.followsOf(ctx, trader.ID)
	if err != nil || len(follows) == 0 {
		return err
	}
	done, err := copiedFollows(ctx, p.e.db, p.appID, f.ExternalRef)
	if err != nil {
		return err
	}
	for _, fl := range follows {
		if done[fl.ID] || fl.StartedAt.After(f.FilledAt) {
			continue
		}
		orders, err := p.plan(ctx, fl, *trader, f)
		if err != nil {
			return err
		}
		if err := recordOrders(ctx, p.e.db, orders); err != nil {
			return err
		}
	}
	return nil
}

// traderOf returns the app's trader for a customer, or nil when the customer is not one.
func (p *pass) traderOf(ctx context.Context, customerID uuid.UUID) (*model.CopyTrader, error) {
	if t, ok := p.traders[customerID]; ok {
		return t, nil
	}
	row, err := findTraderByCustomer(ctx, p.e.db, p.appID, customerID)
	if errors.Is(err, store.ErrNotFound) {
		p.traders[customerID] = nil
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p.traders[customerID] = &row
	return &row, nil
}

// followsOf returns the trader's follows that are not stopped.
func (p *pass) followsOf(ctx context.Context, traderID uuid.UUID) ([]model.CopyFollow, error) {
	if rows, ok := p.follows[traderID]; ok {
		return rows, nil
	}
	rows, err := liveFollowsOf(ctx, p.e.db, p.appID, traderID)
	if err != nil {
		return nil, err
	}
	p.follows[traderID] = rows
	return rows, nil
}

// summaryOf returns a customer's figures from the wallet, read once per pass.
func (p *pass) summaryOf(ctx context.Context, customerID uuid.UUID) (tradingSummary, error) {
	if s, ok := p.summaries[customerID]; ok {
		return s, nil
	}
	s, err := p.e.c.summary(ctx, p.appID, customerID)
	if err != nil {
		return s, err
	}
	p.summaries[customerID] = s
	return s, nil
}

// accountOf returns the address a customer trades with, read once per pass.
func (p *pass) accountOf(ctx context.Context, customerID uuid.UUID) (string, error) {
	if a, ok := p.accounts[customerID]; ok {
		return a, nil
	}
	a, err := p.e.c.account(ctx, p.appID, customerID)
	if err != nil {
		return "", err
	}
	p.accounts[customerID] = a
	return a, nil
}

// stepsOf returns a market's lot and tick, read once per pass.
func (p *pass) stepsOf(ctx context.Context, venue, symbol string) (decimal.Decimal, decimal.Decimal, error) {
	key := venue + "/" + symbol
	if s, ok := p.steps[key]; ok {
		return s[0], s[1], nil
	}
	lot, tick, err := p.e.c.steps(ctx, venue, symbol)
	if err != nil {
		return lot, tick, err
	}
	p.steps[key] = [2]decimal.Decimal{lot, tick}
	return lot, tick, nil
}

// termsOf returns the settings version a follow started under, whose fees it pays.
func (p *pass) termsOf(ctx context.Context, version int) (model.CopySettings, error) {
	if s, ok := p.terms[version]; ok {
		return s, nil
	}
	s, err := settingsVersion(ctx, p.e.db, p.appID, version)
	if err != nil {
		return s, err
	}
	p.terms[version] = s
	return s, nil
}

// retryWindow is how long a new leg may be tried again: the business's window when it retries, otherwise only long enough to learn the outcome of a request already sent.
func (p *pass) retryWindow() time.Duration {
	if *p.settings.FailureHandling == failureRetry && p.settings.RetryWindowSeconds != nil {
		return time.Duration(*p.settings.RetryWindowSeconds) * time.Second
	}
	return p.e.cfg.OutcomeWindow
}
