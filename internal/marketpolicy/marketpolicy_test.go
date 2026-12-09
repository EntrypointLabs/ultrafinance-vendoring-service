// Tests the new market policy on a real Postgres: each mode, thresholds never met by a missing figure, auto-enable
// through the app market rules, one decision under racing workers, trending acting once, bulk events and the hourly
// limit ending in one digest, skipped apps, a parked poison event, the policy routes with replay, the new markets
// ranking, health, shutdown and the estimated mark.

package marketpolicy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/config"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/testdb"
)

// fixture is a worker over a fresh database with one organization, and a clock the test can move.
type fixture struct {
	db  *postgres.DB
	ctx context.Context
	w   *Worker
	org model.Organization
}

// testConfig is the worker configuration every test starts from.
func testConfig() Config {
	return Config{WatchDays: 7, MaxNotifyPerHour: 50, DigestTop: 20, MaxAttempts: 3, Interval: time.Millisecond, StaleAfter: 15 * time.Minute}
}

// newFixture builds a worker on a fresh database.
func newFixture(t *testing.T, mutate ...func(*Config)) *fixture {
	t.Helper()
	db := testdb.New(t)
	cfg := testConfig()
	for _, m := range mutate {
		m(&cfg)
	}
	return &fixture{db: db, ctx: context.Background(), w: New(db.DB, cfg, zap.NewNop()), org: testdb.Organization(t, db)}
}

// dec reads an optional decimal, empty for "".
func dec(s string) *decimal.Decimal {
	if s == "" {
		return nil
	}
	d := decimal.RequireFromString(s)
	return &d
}

// figures are a market's venue figures and leverage limit, empty where the venue sent none.
type figures struct {
	volume, liquidity, openInterest, leverage string
}

// addMarket adds a sync owned market with its listed event and returns the market.
func (f *fixture) addMarket(t *testing.T, venue, product string, fig figures, bulk bool) model.Market {
	t.Helper()
	now := time.Now().UTC()
	m := model.Market{
		ID: store.NewID(), Venue: venue, Product: product, Symbol: "SYM-" + uuid.NewString()[:8], Status: model.MarketListed,
		StatusSource: model.MarketSourceSync, VenueMaxLeverage: dec(fig.leverage), Volume24hUSD: dec(fig.volume),
		LiquidityUSD: dec(fig.liquidity), OpenInterestUSD: dec(fig.openInterest), FirstSeenAt: &now, LastSeenAt: &now,
	}
	if product == "spot" && m.VenueMaxLeverage == nil {
		m.VenueMaxLeverage = dec("1")
	}
	_, err := f.db.NewInsert().Model(&m).Returning("*").Exec(f.ctx)
	require.NoError(t, err)
	e := model.MarketListedEvent{ID: store.NewID(), MarketID: m.ID, Venue: venue, Product: product, Symbol: m.Symbol, Status: m.Status, VenueMaxLeverage: m.VenueMaxLeverage, Bulk: bulk}
	_, err = f.db.NewInsert().Model(&e).Exec(f.ctx)
	require.NoError(t, err)
	return m
}

// addApp adds an app with the product set up, switched on or off, and its capability in the given status and ceiling.
func (f *fixture) addApp(t *testing.T, product, capability string, on bool, ceiling string) model.App {
	t.Helper()
	app := testdb.App(t, f.db, f.org)
	c := model.AppCapability{AppID: app.AppID, Capability: product, PlatformStatus: capability, MaxLeverageCeiling: dec(ceiling)}
	if capability != "pending" {
		staff := testdb.PlatformUser(t, f.db, authn.StaffRisk)
		now := time.Now()
		c.DecidedAt, c.DecidedBy = &now, &staff.ID
	}
	_, err := f.db.NewInsert().Model(&c).Exec(f.ctx)
	require.NoError(t, err)
	p := model.AppProduct{AppID: app.AppID, Product: product, Enabled: on}
	if on {
		now := time.Now()
		p.EnabledAt = &now
	}
	_, err = f.db.NewInsert().Model(&p).Exec(f.ctx)
	require.NoError(t, err)
	return app
}

// setPolicy saves a policy row straight in the database.
func (f *fixture) setPolicy(t *testing.T, p model.AppMarketPolicy) {
	t.Helper()
	if p.Venues == nil {
		p.Venues = []string{}
	}
	require.NoError(t, savePolicy(f.ctx, f.db, &p))
}

// drain runs the worker until a round claims nothing.
func (f *fixture) drain(t *testing.T) {
	t.Helper()
	for range 50 {
		n, err := f.w.RunOnce(f.ctx)
		require.NoError(t, err)
		if n == 0 {
			return
		}
	}
	t.Fatal("worker never drained")
}

// decision returns the app's decision on a market for a reason, failing when there is none.
func (f *fixture) decision(t *testing.T, appID int, marketID uuid.UUID, reason string) model.AppMarketDecision {
	t.Helper()
	rows, err := decisionsOf(f.ctx, f.db, appID, marketID)
	require.NoError(t, err)
	d, ok := rows[reason]
	require.True(t, ok, "no %s decision for app %d", reason, appID)
	return d
}

// countDecisions counts every decision of an app.
func (f *fixture) countDecisions(t *testing.T, appID int) int {
	t.Helper()
	n, err := f.db.NewSelect().Model((*model.AppMarketDecision)(nil)).Where("app_id = ?", appID).Count(f.ctx)
	require.NoError(t, err)
	return int(n)
}

// queued returns the outbox rows of one topic for an app.
func (f *fixture) queued(t *testing.T, appID int, topic string) []model.Outbox {
	t.Helper()
	var rows []model.Outbox
	require.NoError(t, f.db.NewSelect().Model(&rows).Where("app_id = ?", appID).Where("topic = ?", topic).Order("created_at").Scan(f.ctx))
	return rows
}

// appMarket returns the app's own row for a market, if any.
func (f *fixture) appMarket(t *testing.T, appID int, marketID uuid.UUID) (model.AppMarket, bool) {
	t.Helper()
	rows, err := appMarkets(f.ctx, f.db, appID, []uuid.UUID{marketID})
	require.NoError(t, err)
	row, ok := rows[marketID]
	return row, ok
}

// trailCount counts an action on an app's audit trail.
func (f *fixture) trailCount(t *testing.T, appID int, action string) int {
	t.Helper()
	n, err := f.db.NewSelect().Model((*model.AuditEvent)(nil)).Where("scope_type = 'app'").Where("scope_id = ?", appID).Where("action = ?", action).Count(f.ctx)
	require.NoError(t, err)
	return int(n)
}

// TestThresholdsNeverPassOnMissingFigures checks an empty threshold always passes and a figure the venue never sent never does, even against zero.
func TestThresholdsNeverPassOnMissingFigures(t *testing.T) {
	none := model.Market{}
	full := model.Market{Volume24hUSD: dec("100"), LiquidityUSD: dec("50"), OpenInterestUSD: dec("10")}
	require.True(t, thresholds{}.met(none))
	require.False(t, thresholds{Volume: dec("0")}.met(none), "a missing figure never meets even a zero threshold")
	require.False(t, thresholds{Liquidity: dec("0")}.met(none))
	require.False(t, thresholds{OpenInterest: dec("0")}.met(none))
	require.True(t, thresholds{Volume: dec("100"), Liquidity: dec("50"), OpenInterest: dec("10")}.met(full))
	require.False(t, thresholds{Volume: dec("100.01")}.met(full))

	on := candidate{ProductEnabled: true, CapabilityStatus: capabilityActive}
	p := model.AppMarketPolicy{Mode: ModeAutoThreshold, MinVolume24hUSD: dec("0"), NotifyMinLiquidityUSD: dec("0")}
	require.Equal(t, wish{skip: SkipBelowThreshold}, want(p, on, none))
	require.Equal(t, wish{enable: true, notify: true}, want(p, on, full))
}

// TestEachMode checks notify tells without listing, auto_all and auto_threshold list and tell, off does nothing, and the venue filter skips.
func TestEachMode(t *testing.T) {
	f := newFixture(t)
	apps := map[string]model.App{}
	for _, mode := range []string{ModeNotify, ModeAutoAll, ModeAutoThreshold, ModeOff, "venue"} {
		apps[mode] = f.addApp(t, "perps", "active", true, "")
	}
	f.setPolicy(t, model.AppMarketPolicy{AppID: apps[ModeAutoAll].AppID, Product: "perps", Mode: ModeAutoAll})
	f.setPolicy(t, model.AppMarketPolicy{AppID: apps[ModeAutoThreshold].AppID, Product: "perps", Mode: ModeAutoThreshold, MinVolume24hUSD: dec("1000"), MinOpenInterestUSD: dec("100")})
	f.setPolicy(t, model.AppMarketPolicy{AppID: apps[ModeOff].AppID, Product: "perps", Mode: ModeOff})
	f.setPolicy(t, model.AppMarketPolicy{AppID: apps["venue"].AppID, Product: "perps", Mode: ModeAutoAll, Venues: []string{"phoenix"}})
	big := f.addMarket(t, "hyperliquid", "perps", figures{volume: "5000", liquidity: "900", openInterest: "200", leverage: "40"}, false)
	small := f.addMarket(t, "hyperliquid", "perps", figures{volume: "10", leverage: "20"}, false)
	f.drain(t)

	d := f.decision(t, apps[ModeNotify].AppID, big.ID, ReasonListed)
	require.Equal(t, OutcomeNotified, d.Outcome)
	require.Equal(t, NoticeSent, d.Notice)
	_, set := f.appMarket(t, apps[ModeNotify].AppID, big.ID)
	require.False(t, set, "notify never lists")

	for _, m := range []model.Market{big, small} {
		require.Equal(t, OutcomeEnabled, f.decision(t, apps[ModeAutoAll].AppID, m.ID, ReasonListed).Outcome)
	}
	row, set := f.appMarket(t, apps[ModeAutoAll].AppID, big.ID)
	require.True(t, set)
	require.True(t, row.Enabled)
	require.Equal(t, "40", row.MaxLeverage.String(), "the cap is the venue limit")
	require.Equal(t, 2, f.trailCount(t, apps[ModeAutoAll].AppID, "app.market_updated"))

	require.Equal(t, OutcomeEnabled, f.decision(t, apps[ModeAutoThreshold].AppID, big.ID, ReasonListed).Outcome)
	d = f.decision(t, apps[ModeAutoThreshold].AppID, small.ID, ReasonListed)
	require.Equal(t, OutcomeNotified, d.Outcome, "below the thresholds it is only told about")
	_, set = f.appMarket(t, apps[ModeAutoThreshold].AppID, small.ID)
	require.False(t, set)

	d = f.decision(t, apps[ModeOff].AppID, big.ID, ReasonListed)
	require.Equal(t, OutcomeSkipped, d.Outcome)
	require.Equal(t, SkipPolicyOff, *d.Detail)
	require.Empty(t, f.queued(t, apps[ModeOff].AppID, credential.EventMarketListed))
	require.Equal(t, SkipVenue, *f.decision(t, apps["venue"].AppID, big.ID, ReasonListed).Detail)

	sent := f.queued(t, apps[ModeAutoAll].AppID, credential.EventMarketListed)
	require.Len(t, sent, 2)
	var payload ListedEvent
	require.NoError(t, json.Unmarshal(sent[0].Payload, &payload))
	require.True(t, payload.AutoEnabled)
	require.Equal(t, apps[ModeAutoAll].PublicID, payload.AppID)
	require.Equal(t, ReasonListed, payload.Reason)
	require.NotNil(t, payload.Market.Volume24hUSD)
}

// TestNotifyFilterWithMissingFigures checks a market without figures is skipped by a notify filter, even one of zero.
func TestNotifyFilterWithMissingFigures(t *testing.T) {
	f := newFixture(t)
	app := f.addApp(t, "spot", "active", true, "")
	f.setPolicy(t, model.AppMarketPolicy{AppID: app.AppID, Product: "spot", Mode: ModeNotify, NotifyMinVolume24hUSD: dec("0")})
	m := f.addMarket(t, "jupiter", "spot", figures{}, false)
	f.drain(t)
	d := f.decision(t, app.AppID, m.ID, ReasonListed)
	require.Equal(t, OutcomeSkipped, d.Outcome)
	require.Equal(t, SkipBelowThreshold, *d.Detail)
	require.Empty(t, f.queued(t, app.AppID, credential.EventMarketListed))
}

// TestAutoEnableUsesPutRules checks a market PUT would refuse is skipped with PUT's reason, the cap follows the approved ceiling, and an app's own setting is never overwritten.
func TestAutoEnableUsesPutRules(t *testing.T) {
	f := newFixture(t)
	capped := f.addApp(t, "perps", "active", true, "10")
	quiet := f.addApp(t, "perps", "active", true, "")
	own := f.addApp(t, "perps", "active", true, "")
	for _, a := range []model.App{capped, quiet, own} {
		f.setPolicy(t, model.AppMarketPolicy{AppID: a.AppID, Product: "perps", Mode: ModeAutoAll})
	}
	f.setPolicy(t, model.AppMarketPolicy{AppID: quiet.AppID, Product: "perps", Mode: ModeAutoAll, NotifyMinVolume24hUSD: dec("1000000")})
	gone := f.addMarket(t, "hyperliquid", "perps", figures{volume: "10", leverage: "40"}, false)
	_, err := f.db.NewUpdate().Model((*model.Market)(nil)).Set("status = ?", model.MarketDelisted).Where("id = ?", gone.ID).Exec(f.ctx)
	require.NoError(t, err)
	fine := f.addMarket(t, "hyperliquid", "perps", figures{volume: "10", leverage: "40"}, false)
	disabled := model.AppMarket{AppID: own.AppID, MarketID: fine.ID, Product: "perps", Enabled: false, MaxLeverage: dec("3")}
	_, err = f.db.NewInsert().Model(&disabled).Exec(f.ctx)
	require.NoError(t, err)
	f.drain(t)

	d := f.decision(t, capped.AppID, gone.ID, ReasonListed)
	require.Equal(t, OutcomeNotified, d.Outcome, "refused but still told")
	require.Contains(t, *d.Detail, "delisted")
	d = f.decision(t, quiet.AppID, gone.ID, ReasonListed)
	require.Equal(t, OutcomeSkipped, d.Outcome, "refused and filtered out of notices")
	require.Contains(t, *d.Detail, "delisted")
	_, set := f.appMarket(t, capped.AppID, gone.ID)
	require.False(t, set)

	row, set := f.appMarket(t, capped.AppID, fine.ID)
	require.True(t, set)
	require.Equal(t, "10", row.MaxLeverage.String(), "the venue limit is lowered to the approved ceiling")

	d = f.decision(t, own.AppID, fine.ID, ReasonListed)
	require.Equal(t, OutcomeNotified, d.Outcome)
	require.Equal(t, DetailAlreadySet, *d.Detail)
	row, _ = f.appMarket(t, own.AppID, fine.ID)
	require.False(t, row.Enabled, "the app's own setting stays")
	require.Equal(t, "3", row.MaxLeverage.String())
}

// TestProductOffAndCapabilitySkipped checks apps with the product off or the capability not active are skipped and apps without the product are not considered.
func TestProductOffAndCapabilitySkipped(t *testing.T) {
	f := newFixture(t)
	off := f.addApp(t, "perps", "active", false, "")
	restricted := f.addApp(t, "perps", "restricted", true, "")
	other := f.addApp(t, "spot", "active", true, "")
	for _, a := range []model.App{off, restricted} {
		f.setPolicy(t, model.AppMarketPolicy{AppID: a.AppID, Product: "perps", Mode: ModeAutoAll})
	}
	m := f.addMarket(t, "phoenix", "perps", figures{volume: "100", leverage: "20"}, false)
	f.drain(t)
	require.Equal(t, SkipProductOff, *f.decision(t, off.AppID, m.ID, ReasonListed).Detail)
	require.Equal(t, SkipCapability, *f.decision(t, restricted.AppID, m.ID, ReasonListed).Detail)
	require.Zero(t, f.countDecisions(t, other.AppID))
	for _, a := range []model.App{off, restricted} {
		_, set := f.appMarket(t, a.AppID, m.ID)
		require.False(t, set)
		require.Empty(t, f.queued(t, a.AppID, credential.EventMarketListed))
	}
}

// TestRacingWorkersAndRetriesActOnce checks two workers on many events, then a full replay, leave one decision, one listing and one webhook each.
func TestRacingWorkersAndRetriesActOnce(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Batch = 3 })
	apps := []model.App{f.addApp(t, "perps", "active", true, ""), f.addApp(t, "perps", "active", true, "")}
	for _, a := range apps {
		f.setPolicy(t, model.AppMarketPolicy{AppID: a.AppID, Product: "perps", Mode: ModeAutoAll})
	}
	for range 12 {
		f.addMarket(t, "hyperliquid", "perps", figures{volume: "10", leverage: "20"}, false)
	}
	other := New(f.db.DB, f.w.cfg, zap.NewNop())
	var wg sync.WaitGroup
	for _, w := range []*Worker{f.w, other} {
		wg.Go(func() {
			for range 20 {
				_, err := w.RunOnce(f.ctx)
				require.NoError(t, err)
			}
		})
	}
	wg.Wait()
	check := func() {
		for _, a := range apps {
			require.Equal(t, 12, f.countDecisions(t, a.AppID))
			require.Len(t, f.queued(t, a.AppID, credential.EventMarketListed), 12)
			require.Equal(t, 12, f.trailCount(t, a.AppID, "app.market_updated"))
		}
	}
	check()
	_, err := f.db.NewUpdate().Model((*model.MarketListedEvent)(nil)).Set("done_at = null").Set("attempts = 0").Where("true").Exec(f.ctx)
	require.NoError(t, err)
	f.drain(t)
	check()
}

// TestTrendingFiresOnce checks a market that later meets the auto threshold is listed once, and one that later meets the notify filter is announced once.
func TestTrendingFiresOnce(t *testing.T) {
	f := newFixture(t)
	auto := f.addApp(t, "perps", "active", true, "")
	told := f.addApp(t, "perps", "active", true, "")
	f.setPolicy(t, model.AppMarketPolicy{AppID: auto.AppID, Product: "perps", Mode: ModeAutoThreshold, MinVolume24hUSD: dec("1000")})
	f.setPolicy(t, model.AppMarketPolicy{AppID: told.AppID, Product: "perps", Mode: ModeNotify, NotifyMinLiquidityUSD: dec("500")})
	m := f.addMarket(t, "hyperliquid", "perps", figures{leverage: "20"}, false)
	f.drain(t)
	require.Equal(t, OutcomeNotified, f.decision(t, auto.AppID, m.ID, ReasonListed).Outcome)
	require.Equal(t, OutcomeSkipped, f.decision(t, told.AppID, m.ID, ReasonListed).Outcome)
	require.NoError(t, f.w.Reevaluate(f.ctx))
	require.Equal(t, 1, f.countDecisions(t, auto.AppID), "nothing changed, nothing happens")

	_, err := f.db.NewUpdate().Model((*model.Market)(nil)).Set("volume_24h_usd = 5000").Set("liquidity_usd = 800").Where("id = ?", m.ID).Exec(f.ctx)
	require.NoError(t, err)
	for range 3 {
		require.NoError(t, f.w.Reevaluate(f.ctx))
	}
	d := f.decision(t, auto.AppID, m.ID, ReasonTrending)
	require.Equal(t, OutcomeEnabled, d.Outcome)
	row, set := f.appMarket(t, auto.AppID, m.ID)
	require.True(t, set)
	require.True(t, row.Enabled)
	require.Len(t, f.queued(t, auto.AppID, credential.EventMarketTrending), 1)
	require.Equal(t, OutcomeNotified, f.decision(t, told.AppID, m.ID, ReasonTrending).Outcome)
	trending := f.queued(t, told.AppID, credential.EventMarketTrending)
	require.Len(t, trending, 1)
	var payload ListedEvent
	require.NoError(t, json.Unmarshal(trending[0].Payload, &payload))
	require.Equal(t, ReasonTrending, payload.Reason)
	require.False(t, payload.AutoEnabled)
	require.Equal(t, 2, f.countDecisions(t, told.AppID))
}

// TestBulkBecomesOneDigest checks a bulk listing sends no single webhooks and one digest with the top markets by volume, then liquidity.
func TestBulkBecomesOneDigest(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Batch = 7 })
	notify := f.addApp(t, "spot", "active", true, "")
	auto := f.addApp(t, "spot", "active", true, "")
	f.setPolicy(t, model.AppMarketPolicy{AppID: auto.AppID, Product: "spot", Mode: ModeAutoAll})
	var top model.Market
	for i := range 30 {
		fig := figures{volume: decimal.NewFromInt(int64(i * 10)).String(), liquidity: "5"}
		if i == 29 {
			fig.liquidity = "1"
		}
		m := f.addMarket(t, "jupiter", "spot", fig, true)
		if i == 29 {
			top = m
		}
	}
	tie := f.addMarket(t, "jupiter", "spot", figures{volume: "290", liquidity: "9"}, true)
	f.drain(t)
	for _, a := range []model.App{notify, auto} {
		require.Empty(t, f.queued(t, a.AppID, credential.EventMarketListed))
		digests := f.queued(t, a.AppID, credential.EventMarketListedDigest)
		require.Len(t, digests, 1)
		var event DigestEvent
		require.NoError(t, json.Unmarshal(digests[0].Payload, &event))
		require.Equal(t, 31, event.Total)
		require.Len(t, event.Markets, 20)
		require.Equal(t, tie.ID, event.Markets[0].Market.ID, "same volume ranks by liquidity")
		require.Equal(t, top.ID, event.Markets[1].Market.ID)
		require.Equal(t, a.AppID == auto.AppID, event.Markets[0].AutoEnabled)
	}
	row, set := f.appMarket(t, auto.AppID, top.ID)
	require.True(t, set, "bulk still lists silently")
	require.True(t, row.Enabled)
	require.Equal(t, NoticeDigested, f.decision(t, notify.AppID, top.ID, ReasonListed).Notice)
	f.drain(t)
	require.Len(t, f.queued(t, notify.AppID, credential.EventMarketListedDigest), 1, "a digest goes once")
}

// TestHourlyCapRollsIntoDigest checks webhooks past the hourly limit wait and go out in the next digest once the hour has passed.
func TestHourlyCapRollsIntoDigest(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.MaxNotifyPerHour = 2 })
	app := f.addApp(t, "perps", "active", true, "")
	for range 4 {
		f.addMarket(t, "phoenix", "perps", figures{volume: "10", leverage: "20"}, false)
	}
	f.drain(t)
	require.Len(t, f.queued(t, app.AppID, credential.EventMarketListed), 2)
	require.Empty(t, f.queued(t, app.AppID, credential.EventMarketListedDigest), "the digest waits while the app is at its limit")
	f.w.now = func() time.Time { return time.Now().Add(61 * time.Minute) }
	_, err := f.w.RunOnce(f.ctx)
	require.NoError(t, err)
	digests := f.queued(t, app.AppID, credential.EventMarketListedDigest)
	require.Len(t, digests, 1)
	var event DigestEvent
	require.NoError(t, json.Unmarshal(digests[0].Payload, &event))
	require.Equal(t, 2, event.Total)
}

// TestPoisonEventParked checks an event that keeps failing backs off from the interval (at least a second) doubling to an hour, is parked after MaxAttempts with its error, and is never claimed again.
func TestPoisonEventParked(t *testing.T) {
	require.Equal(t, time.Second, eventBackoff(time.Millisecond, 1))
	require.Equal(t, 4*time.Minute, eventBackoff(time.Minute, 3))
	require.Equal(t, maxEventBackoff, eventBackoff(time.Minute, 30))

	f := newFixture(t)
	f.addApp(t, "perps", "active", true, "")
	m := f.addMarket(t, "phoenix", "perps", figures{leverage: "20"}, false)
	_, err := f.db.NewUpdate().Model((*model.MarketListedEvent)(nil)).Set("product = 'bogus'").Where("market_id = ?", m.ID).Exec(f.ctx)
	require.NoError(t, err)
	clock := time.Now()
	f.w.now = func() time.Time { return clock }
	for i := range 3 {
		n, err := f.w.RunOnce(f.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, n, "attempt %d", i+1)
		n, err = f.w.RunOnce(f.ctx)
		require.NoError(t, err)
		require.Zero(t, n, "a failed event waits for its backoff")
		clock = clock.Add(2 * time.Hour)
	}
	n, err := f.w.RunOnce(f.ctx)
	require.NoError(t, err)
	require.Zero(t, n, "a parked event is never claimed again")
	views, err := f.w.events(f.ctx, eventFailed, 10)
	require.NoError(t, err)
	require.Len(t, views, 1)
	require.Equal(t, 3, views[0].Attempts)
	require.NotNil(t, views[0].FailedAt)
	require.Contains(t, *views[0].LastError, "unknown product")
	require.False(t, f.w.Degraded(f.ctx), "a parked event does not hold health down")
}

// TestHealthDegradedWhenEventsWait checks health turns degraded once an event has waited past StaleAfter and recovers once it is handled.
func TestHealthDegradedWhenEventsWait(t *testing.T) {
	f := newFixture(t)
	f.addMarket(t, "phoenix", "perps", figures{leverage: "20"}, false)
	require.False(t, f.w.Degraded(f.ctx))
	f.w.now = func() time.Time { return time.Now().Add(16 * time.Minute) }
	require.True(t, f.w.Degraded(f.ctx))
	f.drain(t)
	require.False(t, f.w.Degraded(f.ctx))
}

// TestShutdownHandsBackAndStops checks a stopped worker hands back claimed events untouched and Run returns.
func TestShutdownHandsBackAndStops(t *testing.T) {
	f := newFixture(t)
	f.addMarket(t, "phoenix", "perps", figures{leverage: "20"}, false)
	now := time.Now().UTC().Truncate(time.Microsecond)
	lease := now.Add(time.Minute)
	events, err := claimEvents(f.ctx, f.db.DB, now, lease, 10)
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.NoError(t, f.w.unclaim(f.ctx, events, lease))
	views, err := f.w.events(f.ctx, eventPending, 10)
	require.NoError(t, err)
	require.Len(t, views, 1)
	require.Zero(t, views[0].Attempts)
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	done := make(chan struct{})
	go func() {
		f.w.Run(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after shutdown")
	}
}

// server is the real router with the policy routes, real console and staff sign-in checks.
type server struct {
	*fixture
	engine *gin.Engine
	signer *auth.Signer
	app    model.App
	path   string
}

// newServer builds the router in front of the fixture's worker, with one app.
func newServer(t *testing.T, f *fixture) server {
	t.Helper()
	gin.SetMode(gin.TestMode)
	seed := make([]byte, ed25519.SeedSize)
	_, err := rand.Read(seed)
	require.NoError(t, err)
	signer, err := auth.NewSigner("staff-idp", base64.StdEncoding.EncodeToString(seed), "k1", auth.WithUserTokens("staff-idp", time.Hour, "vendoring-test"))
	require.NoError(t, err)
	keys := httptest.NewServer(signer.JWKSHandler())
	t.Cleanup(keys.Close)
	fetcher, err := auth.NewJWKSFetcher(auth.Issuer{Name: "staff-idp", JWKSURL: keys.URL + auth.JWKSPath, Kind: auth.User})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, fetcher.Close()) })
	require.NoError(t, fetcher.FetchOnStartup(f.ctx))
	guards := authn.NewGuards(f.db.DB, auth.NewVerifier(fetcher), authn.Config{
		Audience: "vendoring-test", StaffIssuer: "staff-idp", MFAWindow: time.Minute, RateLimitRPS: 10000, RateLimitBurst: 10000,
		IdempotencyTTL: time.Hour, KeyStore: middleware.NewMemoryIdempotencyStore(100),
	})
	cfg := config.Config{Server: config.Server{RequestTimeout: 30 * time.Second, MaxBodyBytes: 1 << 20}}
	deps := httpapi.Deps{DB: f.db, Log: zap.NewNop(), Cfg: cfg, Errors: httpapi.NewErrorMapper(), Degraded: []func(context.Context) bool{f.w.Degraded}}
	engine := gin.New()
	httpapi.Register(engine, deps, guards, "{}", Register(f.w))
	app := f.addApp(t, "perps", "active", true, "")
	path := "/console/v1/organizations/" + f.org.PublicID.String() + "/apps/" + app.PublicID.String()
	return server{fixture: f, engine: engine, signer: signer, app: app, path: path}
}

// session gives a new member of the organization the role and returns their session token, second factor checked.
func (s server) session(t *testing.T, role string) string {
	t.Helper()
	user := testdb.ConsoleUser(t, s.db)
	testdb.Member(t, s.db, s.org, user, role)
	token := authn.SessionTokenPrefix + secret.Token(32)
	now := time.Now()
	row := model.ConsoleSession{ID: store.NewID(), ConsoleUserID: user.ID, TokenHash: secret.Hash(token), ExpiresAt: now.Add(time.Hour), MFASatisfiedAt: &now}
	_, err := s.db.NewInsert().Model(&row).Exec(s.ctx)
	require.NoError(t, err)
	return token
}

// staff returns a token for a new staff member.
func (s server) staff(t *testing.T) string {
	t.Helper()
	user := testdb.PlatformUser(t, s.db, authn.StaffSupport)
	token, err := s.signer.UserToken(user.ID.String(), nil)
	require.NoError(t, err)
	return token
}

// call sends one request and returns the status and body.
func (s server) call(t *testing.T, token, method, path, body, key string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if key != "" {
		req.Header.Set(middleware.IdempotencyKeyHeader, key)
	}
	rec := httptest.NewRecorder()
	s.engine.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// TestPolicyRoutes checks the defaults, the role, retry key and input rules, that a replay neither saves nor audits again, and that the same policy changes nothing.
func TestPolicyRoutes(t *testing.T) {
	s := newServer(t, newFixture(t))
	admin, viewer := s.session(t, authn.RoleAdmin), s.session(t, authn.RoleViewer)
	url := s.path + "/market-policy"

	status, body := s.call(t, viewer, http.MethodGet, url, "", "")
	require.Equal(t, http.StatusOK, status, string(body))
	var list httpapi.List[PolicyView]
	require.NoError(t, json.Unmarshal(body, &list))
	require.Len(t, list.Items, 3)
	require.Equal(t, ModeNotify, list.Items[0].Mode)
	require.False(t, list.Items[0].Saved)

	good := `{"product":"perps","mode":"auto_threshold","venues":["phoenix","hyperliquid","phoenix"],"min_volume_24h_usd":"100000","min_open_interest_usd":"5000","notify":{"min_liquidity_usd":"1000"}}`
	status, _ = s.call(t, viewer, http.MethodPut, url, good, uuid.NewString())
	require.Equal(t, http.StatusForbidden, status)
	status, _ = s.call(t, admin, http.MethodPut, url, good, "")
	require.Equal(t, http.StatusBadRequest, status, "a retry key is required")
	for _, bad := range []string{
		`{"product":"copy_trading","mode":"notify"}`,
		`{"product":"perps","mode":"sometimes"}`,
		`{"product":"perps","mode":"auto_threshold"}`,
		`{"product":"perps","mode":"notify","min_volume_24h_usd":"5"}`,
		`{"product":"spot","mode":"notify","notify":{"min_open_interest_usd":"5"}}`,
		`{"product":"perps","mode":"notify","notify":{"min_volume_24h_usd":"-1"}}`,
		`{"product":"perps","mode":"notify","venues":["Not A Venue"]}`,
	} {
		status, body = s.call(t, admin, http.MethodPut, url, bad, uuid.NewString())
		require.Equal(t, http.StatusUnprocessableEntity, status, bad+": "+string(body))
	}

	key := uuid.NewString()
	status, first := s.call(t, admin, http.MethodPut, url, good, key)
	require.Equal(t, http.StatusOK, status, string(first))
	var saved PolicyView
	require.NoError(t, json.Unmarshal(first, &saved))
	require.Equal(t, []string{"hyperliquid", "phoenix"}, saved.Venues)
	require.Equal(t, "1000", saved.Notify.MinLiquidityUSD.String())
	require.True(t, saved.Saved)
	status, again := s.call(t, admin, http.MethodPut, url, good, key)
	require.Equal(t, http.StatusOK, status)
	require.JSONEq(t, string(first), string(again))
	require.Equal(t, 1, s.trailCount(t, s.app.AppID, actionPolicySaved))
	status, _ = s.call(t, admin, http.MethodPut, url, good, uuid.NewString())
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, 1, s.trailCount(t, s.app.AppID, actionPolicySaved), "the same policy again changes nothing")
	status, _ = s.call(t, admin, http.MethodPut, url, `{"product":"perps","mode":"off"}`, uuid.NewString())
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, 2, s.trailCount(t, s.app.AppID, actionPolicySaved))

	p, err := policyOf(s.ctx, s.db, s.app.AppID, "perps")
	require.NoError(t, err)
	require.Equal(t, ModeOff, p.Mode)
	require.Empty(t, p.Venues)
}

// TestNewMarketsRanking checks the list ranks by volume, then liquidity, then recency, filters, shows decisions, offers PUT until the market is listed and counts every match past the limit.
func TestNewMarketsRanking(t *testing.T) {
	s := newServer(t, newFixture(t))
	viewer := s.session(t, authn.RoleViewer)
	none := s.addMarket(t, "hyperliquid", "perps", figures{leverage: "40"}, false)
	low := s.addMarket(t, "hyperliquid", "perps", figures{volume: "100", leverage: "40"}, false)
	thin := s.addMarket(t, "phoenix", "perps", figures{volume: "500", liquidity: "10", leverage: "40"}, false)
	deep := s.addMarket(t, "hyperliquid", "perps", figures{volume: "500", liquidity: "20", leverage: "40"}, false)
	spot := s.addMarket(t, "jupiter", "spot", figures{volume: "50"}, false)
	_, err := s.db.NewUpdate().Model((*model.MarketListedEvent)(nil)).Set("created_at = now() - interval '10 days'").Where("market_id = ?", spot.ID).Exec(s.ctx)
	require.NoError(t, err)
	s.drain(t)

	list := func(query string) []NewMarketView {
		status, body := s.call(t, viewer, http.MethodGet, s.path+"/markets/new"+query, "", "")
		require.Equal(t, http.StatusOK, status, string(body))
		var out httpapi.List[NewMarketView]
		require.NoError(t, json.Unmarshal(body, &out))
		return out.Items
	}
	ids := func(items []NewMarketView) []uuid.UUID {
		out := make([]uuid.UUID, 0, len(items))
		for _, it := range items {
			out = append(out, it.Market.ID)
		}
		return out
	}
	items := list("")
	require.Equal(t, []uuid.UUID{deep.ID, thin.ID, low.ID, none.ID}, ids(items))
	require.Len(t, items[0].Decisions, 1)
	require.Equal(t, OutcomeNotified, items[0].Decisions[0].Outcome)
	require.Nil(t, items[0].AppMarket)
	require.NotNil(t, items[0].Enable)
	require.Equal(t, http.MethodPut, items[0].Enable.Method)
	require.Equal(t, s.path+"/markets/"+deep.ID.String(), items[0].Enable.Path)
	require.Equal(t, "40", items[0].Enable.Body.MaxLeverage.String())

	require.Equal(t, []uuid.UUID{deep.ID, thin.ID}, ids(list("?min_volume_24h_usd=200")))

	counts := func(query string) NewMarketList {
		status, body := s.call(t, viewer, http.MethodGet, s.path+"/markets/new"+query, "", "")
		require.Equal(t, http.StatusOK, status, string(body))
		var out NewMarketList
		require.NoError(t, json.Unmarshal(body, &out))
		return out
	}
	capped := counts("?limit=2")
	require.Len(t, capped.Items, 2, "the limit cuts the items")
	require.Equal(t, 4, capped.Total, "the total counts every match, not only the items returned")
	require.Equal(t, 4, capped.Listed7d)
	require.Equal(t, 4, capped.Listed24h)
	wide := counts("?days=30&limit=1")
	require.Equal(t, 5, wide.Total, "thirty days back reaches the older listing")
	require.Equal(t, 4, wide.Listed7d, "the week count leaves out a listing ten days old")
	require.Equal(t, 1, counts("?venue=phoenix").Total, "the counts follow the filters")
	require.Equal(t, []uuid.UUID{thin.ID}, ids(list("?venue=phoenix")))
	require.Equal(t, []uuid.UUID{spot.ID}, ids(list("?product=spot&days=30")))
	require.Len(t, list("?limit=2"), 2)
	status, _ := s.call(t, viewer, http.MethodGet, s.path+"/markets/new?days=0", "", "")
	require.Equal(t, http.StatusBadRequest, status)

	_, err = s.db.NewInsert().Model(&model.AppMarket{AppID: s.app.AppID, MarketID: deep.ID, Product: "perps", Enabled: true}).Exec(s.ctx)
	require.NoError(t, err)
	items = list("")
	require.True(t, items[0].AppMarket.Enabled)
	require.Nil(t, items[0].Enable, "a listed market offers no enable")
}

// TestAdminListedEventsAndHealth checks staff read failed events by state and /healthz turns degraded while an event waits too long.
func TestAdminListedEventsAndHealth(t *testing.T) {
	s := newServer(t, newFixture(t))
	m := s.addMarket(t, "phoenix", "perps", figures{leverage: "20"}, false)
	_, err := s.db.NewUpdate().Model((*model.MarketListedEvent)(nil)).Set("failed_at = now()").Set("last_error = 'boom'").Set("attempts = 3").Where("market_id = ?", m.ID).Exec(s.ctx)
	require.NoError(t, err)
	s.addMarket(t, "phoenix", "perps", figures{leverage: "20"}, false)
	token := s.staff(t)
	status, body := s.call(t, token, http.MethodGet, "/admin/v1/markets/listed-events?status=failed", "", "")
	require.Equal(t, http.StatusOK, status, string(body))
	var list httpapi.List[EventView]
	require.NoError(t, json.Unmarshal(body, &list))
	require.Len(t, list.Items, 1)
	require.Equal(t, "boom", *list.Items[0].LastError)
	status, _ = s.call(t, token, http.MethodGet, "/admin/v1/markets/listed-events?status=odd", "", "")
	require.Equal(t, http.StatusBadRequest, status)
	status, _ = s.call(t, "", http.MethodGet, "/admin/v1/markets/listed-events", "", "")
	require.Equal(t, http.StatusUnauthorized, status)

	health := func() string {
		status, body := s.call(t, "", http.MethodGet, httpapi.HealthPath, "", "")
		require.Equal(t, http.StatusOK, status)
		var out map[string]string
		require.NoError(t, json.Unmarshal(body, &out))
		return out["status"]
	}
	require.Equal(t, "ok", health())
	s.w.now = func() time.Time { return time.Now().Add(20 * time.Minute) }
	require.Equal(t, "degraded", health())
}

// TestViewsCarryEstimatedMark checks /markets/new, the market.listed webhook and the digest all show metrics_estimated.
func TestViewsCarryEstimatedMark(t *testing.T) {
	s := newServer(t, newFixture(t))
	viewer := s.session(t, authn.RoleViewer)
	estimated := s.addMarket(t, "phoenix", "perps", figures{volume: "900", leverage: "20"}, false)
	plain := s.addMarket(t, "phoenix", "perps", figures{volume: "100", leverage: "20"}, false)
	bulk := s.addMarket(t, "phoenix", "perps", figures{volume: "50", leverage: "20"}, true)
	_, err := s.db.NewUpdate().Model((*model.Market)(nil)).Set("metrics_estimated = true").Where("id in (?, ?)", estimated.ID, bulk.ID).Exec(s.ctx)
	require.NoError(t, err)
	s.drain(t)

	marks := func(raw []map[string]any) map[string]any {
		out := map[string]any{}
		for _, m := range raw {
			out[m["id"].(string)] = m["metrics_estimated"]
		}
		return out
	}
	status, body := s.call(t, viewer, http.MethodGet, s.path+"/markets/new", "", "")
	require.Equal(t, http.StatusOK, status, string(body))
	var list struct {
		Items []struct {
			Market map[string]any `json:"market"`
		} `json:"items"`
	}
	require.NoError(t, json.Unmarshal(body, &list))
	listed := make([]map[string]any, 0, len(list.Items))
	for _, it := range list.Items {
		listed = append(listed, it.Market)
	}
	require.Equal(t, map[string]any{estimated.ID.String(): true, plain.ID.String(): false, bulk.ID.String(): true}, marks(listed))

	var sent []map[string]any
	for _, row := range s.queued(t, s.app.AppID, credential.EventMarketListed) {
		var event struct {
			Market map[string]any `json:"market"`
		}
		require.NoError(t, json.Unmarshal(row.Payload, &event))
		sent = append(sent, event.Market)
	}
	require.Equal(t, map[string]any{estimated.ID.String(): true, plain.ID.String(): false}, marks(sent))

	digests := s.queued(t, s.app.AppID, credential.EventMarketListedDigest)
	require.Len(t, digests, 1)
	var digest struct {
		Markets []struct {
			Market map[string]any `json:"market"`
		} `json:"markets"`
	}
	require.NoError(t, json.Unmarshal(digests[0].Payload, &digest))
	require.Len(t, digest.Markets, 1)
	require.Equal(t, true, digest.Markets[0].Market["metrics_estimated"])
}
