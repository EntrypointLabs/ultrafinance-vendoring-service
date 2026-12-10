// Tests the market sync on a real Postgres against a fake routing server: one add per market and idle reruns, one run
// across replicas, bad venues left untouched, delisting after N misses, the mass delist guard and force, every prediction
// venue, World resolution, staff rows left alone, app caps lowered with a fallen limit, backoff and recovery, no partial
// venue on a stop, the admin routes, health, bulk marks, the estimated mark, the venue check and the World purge.

package marketsync

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/lock"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	"github.com/caarlos0/env/v11"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/config"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/predictions"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/testdb"
)

// allVenues are the venues every test syncs.
var allVenues = []string{"jupiter", "phoenix", "world", "hyperliquid", "jupiter_pm"}

// routing is a fake routing service: each venue answers a list, a status with a raw body, or waits.
type routing struct {
	mu      sync.Mutex
	lists   map[string][]map[string]any
	status  map[string]int
	raw     map[string]string
	hits    map[string]int
	block   map[string]chan struct{}
	started chan string
}

// newRouting starts a fake routing service and returns it with its address.
func newRouting(t *testing.T) (*routing, string) {
	t.Helper()
	r := &routing{lists: map[string][]map[string]any{}, status: map[string]int{}, raw: map[string]string{}, hits: map[string]int{}, block: map[string]chan struct{}{}, started: make(chan string, 16)}
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return r, srv.URL
}

// ServeHTTP answers GET /v1/{venue}/markets with what the test set for the venue.
func (r *routing) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	venue := strings.Split(req.URL.Path, "/")[2]
	r.mu.Lock()
	r.hits[venue]++
	block, status, raw, list := r.block[venue], r.status[venue], r.raw[venue], r.lists[venue]
	r.mu.Unlock()
	if block != nil {
		r.started <- venue
		select {
		case <-block:
		case <-req.Context().Done():
			return
		}
	}
	if status != 0 {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(raw))
		return
	}
	if list == nil {
		list = []map[string]any{}
	}
	_ = json.NewEncoder(w).Encode(list)
}

// set replaces a venue's list and clears any error it was set to answer.
func (r *routing) set(venue string, list ...map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lists[venue], r.status[venue], r.raw[venue] = list, 0, ""
}

// fail makes a venue answer the given status and body.
func (r *routing) fail(venue string, status int, body string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status[venue], r.raw[venue] = status, body
}

// hitCount returns how often a venue was asked.
func (r *routing) hitCount(venue string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hits[venue]
}

// market returns one routing market entry with the given fields added.
func market(venue, kind, symbol string, extra ...any) map[string]any {
	m := map[string]any{"venue": venue, "kind": kind, "symbol": symbol, "status": "active"}
	for i := 0; i+1 < len(extra); i += 2 {
		m[extra[i].(string)] = extra[i+1]
	}
	return m
}

// perps returns n Phoenix or Hyperliquid perps named prefix0..n-1 with the given leverage.
func perps(venue, prefix string, n int, lev string) []map[string]any {
	out := make([]map[string]any, n)
	for i := range out {
		out[i] = market(venue, "perp", fmt.Sprintf("%s%d", prefix, i), "maxLeverage", lev)
	}
	return out
}

// outcomes returns the YES and NO markets of one prediction market on a venue with the given status and fields.
func outcomes(venue, key, status string, extra ...any) []map[string]any {
	yes := market(venue, "prediction", key+":YES", append([]any{"status", status}, extra...)...)
	no := market(venue, "prediction", key+":NO", append([]any{"status", status}, extra...)...)
	return []map[string]any{yes, no}
}

// fixture is a syncer on a fresh database in front of a fake routing service, with a clock the test moves.
type fixture struct {
	db      *postgres.DB
	ctx     context.Context
	routing *routing
	url     string
	syncer  *Syncer
	clock   time.Time
}

// openComingSoon treats every coming soon venue as open until the test ends, so the sync rules run on World too.
func openComingSoon(t *testing.T) {
	t.Helper()
	saved := predictions.ComingSoon
	predictions.ComingSoon = nil
	t.Cleanup(func() { predictions.ComingSoon = saved })
}

// newFixture builds a syncer over a fresh database without the seeded Jupiter markets, with coming soon venues open.
func newFixture(t *testing.T, mutate ...func(*Config)) *fixture {
	t.Helper()
	openComingSoon(t)
	db := testdb.New(t)
	r, url := newRouting(t)
	cfg := Config{Venues: allVenues, Interval: time.Minute, Timeout: 2 * time.Second, DelistAfter: 3, MaxDelistPct: 20, StaleAfter: 15 * time.Minute}
	for _, m := range mutate {
		m(&cfg)
	}
	f := &fixture{db: db, ctx: context.Background(), routing: r, url: url, clock: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}
	f.syncer = New(db.DB, NewClient(url, &http.Client{}), cfg, zap.NewNop())
	f.syncer.now = func() time.Time { return f.clock }
	_, err := db.NewDelete().Model((*model.Market)(nil)).Where("venue = 'jupiter'").Exec(f.ctx)
	require.NoError(t, err)
	return f
}

// run runs one sync of every venue and returns each venue's result by name.
func (f *fixture) run(t *testing.T, opts RunOptions) map[string]VenueResult {
	t.Helper()
	opts.Actor = audit.Actor{Type: audit.ActorSystem}
	results, ran, err := f.syncer.RunOnce(f.ctx, opts)
	require.NoError(t, err)
	require.True(t, ran)
	out := map[string]VenueResult{}
	for _, r := range results {
		out[r.Venue] = r
	}
	return out
}

// markets returns every catalog row of a venue by symbol.
func (f *fixture) markets(t *testing.T, venue string) map[string]model.Market {
	t.Helper()
	rows, err := venueMarkets(f.ctx, f.db, venue)
	require.NoError(t, err)
	out := map[string]model.Market{}
	for _, r := range rows {
		out[r.Symbol] = r
	}
	return out
}

// state returns a venue's sync state.
func (f *fixture) state(t *testing.T, venue string) model.MarketSyncState {
	t.Helper()
	st, err := venueState(f.ctx, f.db, venue)
	require.NoError(t, err)
	return st
}

// count returns how many rows a table has.
func (f *fixture) count(t *testing.T, model any) int {
	t.Helper()
	n, err := f.db.NewSelect().Model(model).Count(f.ctx)
	require.NoError(t, err)
	return int(n)
}

// exec runs one statement straight on the database.
func (f *fixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	_, err := f.db.ExecContext(f.ctx, query, args...)
	require.NoError(t, err)
}

// standard sets one small, healthy list on every venue.
func (f *fixture) standard() {
	f.routing.set("jupiter",
		market("jupiter", "spot", "SOL/USDC", "volume24hUsd", "1250000.5", "liquidityUsd", 900000, "listedAt", "2026-01-02T03:04:05Z"),
		market("jupiter", "spot", "NVDAx/USDC", "volume24hUsd", "garbage", "listedAt", 1767323045000))
	f.routing.set("phoenix", market("phoenix", "perp", "SOL", "maxLeverage", "20", "openInterestUsd", "5000"))
	f.routing.set("world", outcomes("world", "mkt-1", "active")...)
	f.routing.set("hyperliquid", market("hyperliquid", "perp", "BTC", "maxLeverage", "40"), market("hyperliquid", "spot", "PURR/USDC"))
	f.routing.set("jupiter_pm", outcomes("jupiter_pm", "POLY-1", "active")...)
}

// decimalOf reads a decimal for comparisons.
func decimalOf(s string) decimal.Decimal {
	return decimal.RequireFromString(s)
}

// TestSeedRowsBelongToSync checks the migration hands the seeded Jupiter markets staff never changed to the sync.
func TestSeedRowsBelongToSync(t *testing.T) {
	db := testdb.New(t)
	n, err := db.NewSelect().Model((*model.Market)(nil)).Where("venue = 'jupiter'").Where("status_source = 'sync'").Count(context.Background())
	require.NoError(t, err)
	require.EqualValues(t, 32, n)
}

// TestNewMarketsAddedOnce checks a first run adds every market once with its figures and a rerun writes nothing new.
func TestNewMarketsAddedOnce(t *testing.T) {
	f := newFixture(t)
	f.standard()
	res := f.run(t, RunOptions{})
	for _, v := range allVenues {
		require.Equal(t, OutcomeSynced, res[v].Outcome, v)
	}
	require.Equal(t, 2, res["hyperliquid"].Added)

	jup := f.markets(t, "jupiter")
	sol := jup["SOL/USDC"]
	require.Equal(t, model.MarketSourceSync, sol.StatusSource)
	require.Equal(t, model.MarketListed, sol.Status)
	require.True(t, decimalOf("1").Equal(*sol.VenueMaxLeverage))
	require.True(t, decimalOf("1250000.5").Equal(*sol.Volume24hUSD))
	require.True(t, decimalOf("900000").Equal(*sol.LiquidityUSD))
	require.Nil(t, sol.OpenInterestUSD)
	require.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), sol.ProviderListedAt.UTC())
	require.Equal(t, f.clock, sol.FirstSeenAt.UTC())
	require.Nil(t, jup["NVDAx/USDC"].Volume24hUSD, "a figure that cannot be read stays empty")
	require.Equal(t, time.UnixMilli(1767323045000).UTC(), jup["NVDAx/USDC"].ProviderListedAt.UTC())
	require.True(t, decimalOf("20").Equal(*f.markets(t, "phoenix")["SOL"].VenueMaxLeverage))
	require.True(t, decimalOf("5000").Equal(*f.markets(t, "phoenix")["SOL"].OpenInterestUSD))
	require.Nil(t, f.markets(t, "world")["mkt-1:YES"].VenueMaxLeverage)
	hl := f.markets(t, "hyperliquid")
	require.Equal(t, "perps", hl["BTC"].Product)
	require.Equal(t, "spot", hl["PURR/USDC"].Product)

	before := map[string]model.Market{}
	for _, v := range allVenues {
		for s, m := range f.markets(t, v) {
			before[v+"|"+s] = m
		}
	}
	events := f.count(t, (*model.MarketListedEvent)(nil))
	require.Equal(t, 9, events)
	audits := f.count(t, (*model.AuditEvent)(nil))

	f.clock = f.clock.Add(time.Minute)
	res = f.run(t, RunOptions{})
	for _, v := range allVenues {
		require.Equal(t, VenueResult{Venue: v, Outcome: OutcomeSynced}, res[v])
	}
	require.Equal(t, events, f.count(t, (*model.MarketListedEvent)(nil)))
	require.Equal(t, audits, f.count(t, (*model.AuditEvent)(nil)))
	for _, v := range allVenues {
		for s, m := range f.markets(t, v) {
			old := before[v+"|"+s]
			require.Equal(t, old.Status, m.Status)
			require.Equal(t, old.UpdatedAt, m.UpdatedAt)
			require.Equal(t, old.FirstSeenAt, m.FirstSeenAt, "first seen is set once")
			require.Equal(t, f.clock, m.LastSeenAt.UTC())
		}
	}
}

// TestReplicasRaceGivesOneRun checks a second replica does not sync while the first holds the lock.
func TestReplicasRaceGivesOneRun(t *testing.T) {
	f := newFixture(t)
	f.standard()
	release := make(chan struct{})
	f.routing.block["phoenix"] = release
	done := make(chan bool)
	go func() {
		_, ran, err := f.syncer.RunOnce(f.ctx, RunOptions{Actor: audit.Actor{Type: audit.ActorSystem}})
		require.NoError(t, err)
		done <- ran
	}()
	<-f.routing.started
	_, ran, err := f.syncer.RunOnce(f.ctx, RunOptions{Actor: audit.Actor{Type: audit.ActorSystem}})
	require.NoError(t, err)
	require.False(t, ran)
	close(release)
	require.True(t, <-done)
	require.Equal(t, 1, f.routing.hitCount("jupiter"))
	require.Len(t, f.markets(t, "jupiter"), 2)
}

// TestFailingVenueDoesNotBlockOthers checks a venue that errors or times out is recorded and left untouched while the others sync.
func TestFailingVenueDoesNotBlockOthers(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Timeout = 300 * time.Millisecond })
	f.standard()
	f.run(t, RunOptions{})
	phoenix, world := f.markets(t, "phoenix"), f.markets(t, "world")

	f.routing.fail("phoenix", http.StatusBadGateway, `{"error":"upstream"}`)
	f.routing.block["world"] = make(chan struct{})
	f.routing.set("jupiter", market("jupiter", "spot", "SOL/USDC"), market("jupiter", "spot", "NVDAx/USDC"), market("jupiter", "spot", "JUP/USDC"))
	f.clock = f.clock.Add(time.Minute)
	res := f.run(t, RunOptions{})
	require.Equal(t, OutcomeFailed, res["phoenix"].Outcome)
	require.Contains(t, res["phoenix"].Error, "502")
	require.Equal(t, OutcomeFailed, res["world"].Outcome)
	require.Contains(t, res["world"].Error, "deadline")
	require.Equal(t, OutcomeSynced, res["jupiter"].Outcome)
	require.Equal(t, 1, res["jupiter"].Added)
	require.Equal(t, phoenix, f.markets(t, "phoenix"))
	require.Equal(t, world, f.markets(t, "world"))
	st := f.state(t, "phoenix")
	require.Equal(t, 1, st.ConsecutiveFailures)
	require.Contains(t, *st.LastError, "502")
	require.Equal(t, f.clock, st.FailingSince.UTC())
	require.Equal(t, 0, f.state(t, "jupiter").ConsecutiveFailures)
}

// TestEmptyOrMalformedChangesNothing checks an empty, unreadable or senseless list leaves the venue untouched.
func TestEmptyOrMalformedChangesNothing(t *testing.T) {
	f := newFixture(t)
	f.standard()
	f.run(t, RunOptions{})
	before := f.markets(t, "hyperliquid")
	for name, set := range map[string]func(){
		"empty":          func() { f.routing.set("hyperliquid") },
		"not json":       func() { f.routing.fail("hyperliquid", http.StatusOK, `{"markets":`) },
		"object":         func() { f.routing.fail("hyperliquid", http.StatusOK, `{"markets":[]}`) },
		"wrong venue":    func() { f.routing.set("hyperliquid", market("phoenix", "perp", "BTC", "maxLeverage", "40")) },
		"wrong kind":     func() { f.routing.set("hyperliquid", market("hyperliquid", "prediction", "BTC")) },
		"no symbol":      func() { f.routing.set("hyperliquid", market("hyperliquid", "perp", "")) },
		"bad leverage":   func() { f.routing.set("hyperliquid", market("hyperliquid", "perp", "BTC", "maxLeverage", "lots")) },
		"leverage range": func() { f.routing.set("hyperliquid", market("hyperliquid", "perp", "BTC", "maxLeverage", "0")) },
	} {
		set()
		f.clock = f.clock.Add(time.Minute)
		res := f.run(t, RunOptions{Venues: []string{"hyperliquid"}})
		require.Equal(t, OutcomeFailed, res["hyperliquid"].Outcome, name)
		require.Equal(t, before, f.markets(t, "hyperliquid"), name)
	}
	require.Equal(t, 8, f.state(t, "hyperliquid").ConsecutiveFailures)

	f.routing.set("hyperliquid", market("hyperliquid", "perp", "BTC", "maxLeverage", "40"), market("hyperliquid", "perp", "BTC", "maxLeverage", "3"), market("hyperliquid", "spot", "PURR/USDC"))
	res := f.run(t, RunOptions{Venues: []string{"hyperliquid"}})
	require.Equal(t, OutcomeSynced, res["hyperliquid"].Outcome, "a repeated symbol keeps its first entry")
	require.True(t, decimalOf("40").Equal(*f.markets(t, "hyperliquid")["BTC"].VenueMaxLeverage))
}

// TestDelistOnlyAfterConsecutiveMisses checks a missing market is delisted only after three successful misses in a row.
func TestDelistOnlyAfterConsecutiveMisses(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Venues = []string{"hyperliquid"} })
	all := perps("hyperliquid", "P", 10, "10")
	f.routing.set("hyperliquid", all...)
	f.run(t, RunOptions{})
	f.routing.set("hyperliquid", all[1:]...)
	for miss := 1; miss <= 2; miss++ {
		f.run(t, RunOptions{})
		m := f.markets(t, "hyperliquid")["P0"]
		require.Equal(t, miss, m.MissingCount)
		require.Equal(t, model.MarketListed, m.Status)
	}
	f.routing.fail("hyperliquid", http.StatusInternalServerError, "")
	f.run(t, RunOptions{})
	require.Equal(t, 2, f.markets(t, "hyperliquid")["P0"].MissingCount, "a failed run is not a miss")
	f.routing.set("hyperliquid", all...)
	f.run(t, RunOptions{})
	require.Equal(t, 0, f.markets(t, "hyperliquid")["P0"].MissingCount, "seen again resets the count")

	f.routing.set("hyperliquid", all[1:]...)
	f.run(t, RunOptions{})
	f.run(t, RunOptions{})
	res := f.run(t, RunOptions{})
	require.Equal(t, 1, res["hyperliquid"].Delisted)
	require.Equal(t, model.MarketDelisted, f.markets(t, "hyperliquid")["P0"].Status)
	res = f.run(t, RunOptions{})
	require.Equal(t, VenueResult{Venue: "hyperliquid", Outcome: OutcomeSynced}, res["hyperliquid"], "a delisted market is not delisted twice")
}

// TestMassDelistGuardAndForce checks a mass delisting is refused untouched and a forced run of that venue goes through.
func TestMassDelistGuardAndForce(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Venues, c.DelistAfter = []string{"phoenix"}, 1 })
	all := perps("phoenix", "M", 10, "20")
	f.routing.set("phoenix", all...)
	f.run(t, RunOptions{})
	before := f.markets(t, "phoenix")

	f.routing.set("phoenix", all[3:]...)
	res := f.run(t, RunOptions{})
	require.Equal(t, OutcomeFailed, res["phoenix"].Outcome)
	require.Contains(t, res["phoenix"].Error, "3 of 10 open sync markets, the limit is 2")
	require.Equal(t, before, f.markets(t, "phoenix"))

	res = f.run(t, RunOptions{Venues: []string{"phoenix"}, Force: true})
	require.Equal(t, 3, res["phoenix"].Delisted)
	require.Equal(t, model.MarketDelisted, f.markets(t, "phoenix")["M0"].Status)
	require.Equal(t, model.MarketListed, f.markets(t, "phoenix")["M3"].Status)

	f.routing.set("phoenix", all[3:9]...)
	res = f.run(t, RunOptions{})
	require.Equal(t, 1, res["phoenix"].Delisted, "one delisting is always allowed")
}

// TestMassDelistGuardSkipsClosedPredictions checks prediction markets already reduce_only can all drop off at once while open ones stay guarded.
func TestMassDelistGuardSkipsClosedPredictions(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Venues, c.DelistAfter = []string{"jupiter_pm"}, 1 })
	var open, closed []map[string]any
	for i := range 6 {
		open = append(open, outcomes("jupiter_pm", fmt.Sprintf("open-%d", i), "active")...)
	}
	for i := range 4 {
		closed = append(closed, outcomes("jupiter_pm", fmt.Sprintf("closed-%d", i), "paused")...)
	}
	f.routing.set("jupiter_pm", append(append([]map[string]any{}, open...), closed...)...)
	f.run(t, RunOptions{})
	require.Equal(t, model.MarketReduceOnly, f.markets(t, "jupiter_pm")["closed-0:YES"].Status)

	f.routing.set("jupiter_pm", open...)
	res := f.run(t, RunOptions{})
	require.Equal(t, OutcomeSynced, res["jupiter_pm"].Outcome, "a whole event closing is not a mass delisting")
	require.Equal(t, 8, res["jupiter_pm"].Delisted)
	require.Equal(t, model.MarketDelisted, f.markets(t, "jupiter_pm")["closed-3:NO"].Status)

	f.routing.set("jupiter_pm", open[6:]...)
	res = f.run(t, RunOptions{})
	require.Equal(t, OutcomeFailed, res["jupiter_pm"].Outcome)
	require.Contains(t, res["jupiter_pm"].Error, "6 of 12 open sync markets, the limit is 2")
	require.Equal(t, model.MarketListed, f.markets(t, "jupiter_pm")["open-0:YES"].Status)
}

// TestWorldResolution checks World outcomes become delisted when resolved or closed and reduce_only when paused or late.
func TestWorldResolution(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Venues = []string{"world"} })
	past := f.clock.Add(-time.Hour).Format(time.RFC3339)
	var list []map[string]any
	for i := range 6 {
		list = append(list, outcomes("world", fmt.Sprintf("open-%d", i), "active")...)
	}
	list = append(list, outcomes("world", "done", "resolved")...)
	list = append(list, outcomes("world", "late", "active", "closesAt", past)...)
	list = append(list, outcomes("world", "halt", "paused")...)
	list = append(list, outcomes("world", "odd", "something_new")...)
	f.routing.set("world", list...)
	f.run(t, RunOptions{})
	w := f.markets(t, "world")
	require.NotContains(t, w, "done:YES")
	require.Equal(t, model.MarketListed, w["open-0:YES"].Status)
	require.Equal(t, model.MarketListed, w["open-0:NO"].Status)
	require.Equal(t, model.MarketReduceOnly, w["late:YES"].Status)
	require.Equal(t, model.MarketReduceOnly, w["halt:NO"].Status)
	require.Equal(t, model.MarketReduceOnly, w["odd:NO"].Status, "an unknown status opens nothing")

	list[0]["status"], list[1]["status"] = "resolved", "resolved"
	list[2]["status"], list[3]["status"] = "reduce_only", "reduce_only"
	f.routing.set("world", list...)
	res := f.run(t, RunOptions{})
	require.Equal(t, 2, res["world"].Delisted)
	w = f.markets(t, "world")
	require.Equal(t, model.MarketDelisted, w["open-0:YES"].Status)
	require.Equal(t, model.MarketDelisted, w["open-0:NO"].Status)
	require.Equal(t, model.MarketReduceOnly, w["open-1:YES"].Status)

	list[4]["status"] = "closed"
	f.routing.set("world", list...)
	f.run(t, RunOptions{})
	require.Equal(t, model.MarketDelisted, f.markets(t, "world")["open-2:YES"].Status)
	require.Equal(t, model.MarketListed, f.markets(t, "world")["open-2:NO"].Status)
}

// TestComingSoonVenueListsNothingLive checks a coming soon venue adds no market and no listed event, turns its listed markets reduce_only so they only close, still follows routing to delisted, and leaves staff rows alone.
func TestComingSoonVenueListsNothingLive(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Venues = []string{"world"} })
	f.routing.set("world", append(outcomes("world", "open", "active"), outcomes("world", "staff", "active")...)...)
	f.run(t, RunOptions{})
	f.exec(t, "UPDATE market SET status_source = 'staff' WHERE venue = 'world' AND symbol LIKE 'staff:%'")
	events := f.count(t, (*model.MarketListedEvent)(nil))
	predictions.ComingSoon = []string{"world"}

	list := append(outcomes("world", "open", "active"), outcomes("world", "staff", "active")...)
	list = append(list, outcomes("world", "new", "active")...)
	f.routing.set("world", list...)
	f.clock = f.clock.Add(time.Minute)
	res := f.run(t, RunOptions{})
	require.Equal(t, OutcomeSynced, res["world"].Outcome)
	require.Zero(t, res["world"].Added)
	w := f.markets(t, "world")
	require.NotContains(t, w, "new:YES")
	require.Equal(t, model.MarketReduceOnly, w["open:YES"].Status)
	require.Equal(t, model.MarketReduceOnly, w["open:NO"].Status)
	require.Equal(t, model.MarketListed, w["staff:YES"].Status, "staff owned rows are left to staff")
	require.Equal(t, events, f.count(t, (*model.MarketListedEvent)(nil)))

	list[0]["status"] = "resolved"
	f.routing.set("world", list...)
	f.clock = f.clock.Add(time.Minute)
	res = f.run(t, RunOptions{})
	require.Equal(t, 1, res["world"].Delisted)
	require.Equal(t, model.MarketDelisted, f.markets(t, "world")["open:YES"].Status)
}

// TestPredictionVenuesSynced checks every prediction venue the console offers syncs its markets once as predictions and refuses other kinds.
func TestPredictionVenuesSynced(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Venues = predictions.Venues })
	for _, v := range predictions.Venues {
		f.routing.set(v, outcomes(v, "evt-1", "active", "volume24hUsd", "1500")...)
	}
	res := f.run(t, RunOptions{})
	for _, v := range predictions.Venues {
		require.Equal(t, VenueResult{Venue: v, Outcome: OutcomeSynced, Added: 2}, res[v], v)
		yes := f.markets(t, v)["evt-1:YES"]
		require.Equal(t, "predictions", yes.Product, v)
		require.Equal(t, model.MarketListed, yes.Status, v)
		require.Nil(t, yes.VenueMaxLeverage, v)
		require.True(t, decimalOf("1500").Equal(*yes.Volume24hUSD), v)
	}
	events := f.count(t, (*model.MarketListedEvent)(nil))
	require.Equal(t, 2*len(predictions.Venues), events)

	f.clock = f.clock.Add(time.Minute)
	res = f.run(t, RunOptions{})
	for _, v := range predictions.Venues {
		require.Equal(t, VenueResult{Venue: v, Outcome: OutcomeSynced}, res[v], "a rerun adds nothing on %s", v)
	}
	require.Equal(t, events, f.count(t, (*model.MarketListedEvent)(nil)))

	before := f.markets(t, "jupiter_pm")
	f.routing.set("jupiter_pm", market("jupiter_pm", "perp", "SOL", "maxLeverage", "10"))
	res = f.run(t, RunOptions{Venues: []string{"jupiter_pm"}})
	require.Equal(t, OutcomeFailed, res["jupiter_pm"].Outcome)
	require.Equal(t, before, f.markets(t, "jupiter_pm"))
}

// TestCheckVenues checks the default sync venues and every prediction venue pass and an unknown venue is refused by name.
func TestCheckVenues(t *testing.T) {
	var m config.MarketSync
	require.NoError(t, env.Parse(&m))
	require.Subset(t, m.Venues, predictions.Venues)
	require.NoError(t, CheckVenues(m.Venues))
	require.NoError(t, CheckVenues(predictions.Venues))
	err := CheckVenues([]string{"jupiter", "dydx"})
	require.ErrorContains(t, err, "MARKET_SYNC_VENUES")
	require.ErrorContains(t, err, "dydx")
	require.NotContains(t, err.Error(), `"jupiter"`)
}

// TestStaffLockRespected checks the sync never changes or relists a staff owned market and only marks it seen.
func TestStaffLockRespected(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Venues, c.DelistAfter = []string{"phoenix"}, 1 })
	f.routing.set("phoenix", market("phoenix", "perp", "SOL", "maxLeverage", "20"), market("phoenix", "perp", "ETH", "maxLeverage", "20"), market("phoenix", "perp", "BTC", "maxLeverage", "20"))
	f.run(t, RunOptions{})
	f.exec(t, "update market set status_source = 'staff', status = 'reduce_only', venue_max_leverage = 5 where venue = 'phoenix' and symbol = 'SOL'")
	f.exec(t, "update market set status_source = 'staff', status = 'delisted' where venue = 'phoenix' and symbol = 'ETH'")
	f.exec(t, "update market set status_source = 'staff' where venue = 'phoenix' and symbol = 'BTC'")
	before := f.markets(t, "phoenix")

	f.routing.set("phoenix", market("phoenix", "perp", "SOL", "maxLeverage", "50"), market("phoenix", "perp", "ETH", "maxLeverage", "50"))
	f.clock = f.clock.Add(time.Minute)
	res := f.run(t, RunOptions{})
	require.Equal(t, VenueResult{Venue: "phoenix", Outcome: OutcomeSynced}, res["phoenix"])
	after := f.markets(t, "phoenix")
	for _, s := range []string{"SOL", "ETH", "BTC"} {
		require.Equal(t, before[s].Status, after[s].Status, s)
		require.Equal(t, before[s].VenueMaxLeverage.String(), after[s].VenueMaxLeverage.String(), s)
		require.Equal(t, before[s].UpdatedAt, after[s].UpdatedAt, s)
		require.Equal(t, 0, after[s].MissingCount, s)
	}
	require.Equal(t, f.clock, after["SOL"].LastSeenAt.UTC())
	require.Equal(t, before["BTC"].LastSeenAt, after["BTC"].LastSeenAt)
}

// TestLeverageDropLowersAppCaps checks a fallen venue limit lowers only the app caps above it, with an app audit event.
func TestLeverageDropLowersAppCaps(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Venues = []string{"phoenix"} })
	f.routing.set("phoenix", market("phoenix", "perp", "SOL", "maxLeverage", "20"))
	f.run(t, RunOptions{})
	sol := f.markets(t, "phoenix")["SOL"]
	org := testdb.Organization(t, f.db)
	high, low := testdb.App(t, f.db, org), testdb.App(t, f.db, org)
	decider := testdb.PlatformUser(t, f.db, authn.StaffRisk)
	for app, limit := range map[int]string{high.AppID: "15", low.AppID: "5"} {
		capRow := decimalOf(limit)
		_, err := f.db.NewInsert().Model(&model.AppCapability{AppID: app, Capability: "perps", PlatformStatus: "active", DecidedAt: &f.clock, DecidedBy: &decider.ID}).Exec(f.ctx)
		require.NoError(t, err)
		_, err = f.db.NewInsert().Model(&model.AppProduct{AppID: app, Product: "perps"}).Exec(f.ctx)
		require.NoError(t, err)
		_, err = f.db.NewInsert().Model(&model.AppMarket{AppID: app, MarketID: sol.ID, Product: "perps", Enabled: true, MaxLeverage: &capRow}).Exec(f.ctx)
		require.NoError(t, err)
	}

	f.routing.set("phoenix", market("phoenix", "perp", "SOL", "maxLeverage", "10"))
	res := f.run(t, RunOptions{})
	require.Equal(t, 1, res["phoenix"].Updated)
	require.Equal(t, 1, res["phoenix"].Lowered)
	require.True(t, decimalOf("10").Equal(*f.markets(t, "phoenix")["SOL"].VenueMaxLeverage))
	caps := func(app int) string {
		var row model.AppMarket
		require.NoError(t, f.db.NewSelect().Model(&row).Where("app_id = ?", app).Where("market_id = ?", sol.ID).Scan(f.ctx))
		return row.MaxLeverage.String()
	}
	require.Equal(t, "10", caps(high.AppID))
	require.Equal(t, "5", caps(low.AppID))
	actions := func(app int) []string {
		var out []string
		require.NoError(t, f.db.NewSelect().Model((*model.AuditEvent)(nil)).Column("action").Where("scope_type = 'app'").Where("scope_id = ?", app).Scan(f.ctx, &out))
		return out
	}
	require.Equal(t, []string{"app.market_leverage_lowered"}, actions(high.AppID))
	require.Empty(t, actions(low.AppID))

	f.routing.set("phoenix", market("phoenix", "perp", "SOL", "maxLeverage", "25"))
	res = f.run(t, RunOptions{})
	require.Equal(t, 0, res["phoenix"].Lowered)
	require.Equal(t, "10", caps(high.AppID))
}

// TestBackoffAndRecovery checks a failing venue backs off up to ten minutes, is skipped until due and recovers.
func TestBackoffAndRecovery(t *testing.T) {
	require.Equal(t, time.Minute, backoff(time.Minute, 1))
	require.Equal(t, 4*time.Minute, backoff(time.Minute, 3))
	require.Equal(t, maxBackoff, backoff(time.Minute, 30))

	f := newFixture(t, func(c *Config) { c.Venues = []string{"phoenix", "jupiter"} })
	f.standard()
	f.routing.fail("phoenix", http.StatusServiceUnavailable, "")
	start := f.clock
	f.run(t, RunOptions{DueOnly: true})
	require.Equal(t, start.Add(time.Minute), f.state(t, "phoenix").NextAttemptAt.UTC())

	f.clock = start.Add(30 * time.Second)
	res := f.run(t, RunOptions{DueOnly: true})
	require.Equal(t, OutcomeNotDue, res["phoenix"].Outcome)
	require.Equal(t, OutcomeSynced, res["jupiter"].Outcome)
	require.Equal(t, 1, f.routing.hitCount("phoenix"))

	f.clock = start.Add(time.Minute)
	f.run(t, RunOptions{DueOnly: true})
	st := f.state(t, "phoenix")
	require.Equal(t, 2, st.ConsecutiveFailures)
	require.Equal(t, f.clock.Add(2*time.Minute), st.NextAttemptAt.UTC())
	require.Equal(t, start, st.FailingSince.UTC())

	f.routing.set("phoenix", market("phoenix", "perp", "SOL", "maxLeverage", "20"))
	f.clock = f.clock.Add(2 * time.Minute)
	res = f.run(t, RunOptions{DueOnly: true})
	require.Equal(t, OutcomeSynced, res["phoenix"].Outcome)
	st = f.state(t, "phoenix")
	require.Equal(t, 0, st.ConsecutiveFailures)
	require.Nil(t, st.FailingSince)
	require.Nil(t, st.NextAttemptAt)
	require.NotNil(t, st.LastError, "the last error is kept for staff to read")
	require.Equal(t, f.clock, st.LastSuccessAt.UTC())
}

// cancelAfter is a query hook that cancels a run once it has inserted the given number of markets.
type cancelAfter struct {
	mu     sync.Mutex
	left   int
	cancel context.CancelFunc
}

// BeforeQuery does nothing.
func (h *cancelAfter) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context { return ctx }

// AfterQuery counts market inserts and cancels the run when the count runs out.
func (h *cancelAfter) AfterQuery(_ context.Context, e *bun.QueryEvent) {
	if !strings.HasPrefix(e.Query, `INSERT INTO "market" `) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.left--; h.left == 0 {
		h.cancel()
	}
}

// TestCancelLeavesNoPartialVenue checks a run stopped mid-venue rolls that venue back and records no failure.
func TestCancelLeavesNoPartialVenue(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Venues = []string{"hyperliquid"} })
	f.routing.set("hyperliquid", perps("hyperliquid", "C", 20, "10")...)
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	f.db.AddQueryHook(&cancelAfter{left: 5, cancel: cancel})
	_, ran, err := f.syncer.RunOnce(ctx, RunOptions{Actor: audit.Actor{Type: audit.ActorSystem}})
	require.True(t, ran)
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, f.markets(t, "hyperliquid"))
	require.Zero(t, f.count(t, (*model.MarketListedEvent)(nil)))
	require.Zero(t, f.state(t, "hyperliquid").ConsecutiveFailures)
}

// TestClientSendsServiceToken checks the routing client carries this service's token and reads figures tolerantly.
func TestClientSendsServiceToken(t *testing.T) {
	signer, err := auth.NewSigner("ultrafinance-vendoring-service", seed(t), "k1")
	require.NoError(t, err)
	var header string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header = r.Header.Get("Authorization")
		require.Equal(t, "/v1/jupiter/markets", r.URL.Path)
		_, _ = w.Write([]byte(`[{"venue":"jupiter","symbol":"SOL/USDC","kind":"spot","volume24hUsd":12.5,"liquidityUsd":"-3","listedAt":"soon"}]`))
	}))
	defer srv.Close()
	c := NewClient(srv.URL+"/", &http.Client{Transport: auth.Transport(signer, "ultrafinance-routing-service", nil)})
	list, err := c.Markets(context.Background(), "jupiter")
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(header, "Bearer "))
	require.True(t, decimalOf("12.5").Equal(*list[0].Volume24hUSD.Value))
	require.Nil(t, list[0].LiquidityUSD.Value)
	require.Nil(t, list[0].ListedAt.Value)

	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("null")) })
	_, err = c.Markets(context.Background(), "jupiter")
	require.ErrorIs(t, err, errMalformed)
}

// seed returns a fresh signing key seed.
func seed(t *testing.T) string {
	t.Helper()
	b := make([]byte, ed25519.SeedSize)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(b)
}

// admin is the real router with the sync routes, real staff sign-in checks and a test staff identity provider.
type admin struct {
	*fixture
	engine *gin.Engine
	signer *auth.Signer
}

// newAdmin builds the router in front of the fixture's syncer.
func newAdmin(t *testing.T, f *fixture) admin {
	t.Helper()
	gin.SetMode(gin.TestMode)
	signer, err := auth.NewSigner("staff-idp", seed(t), "k1", auth.WithUserTokens("staff-idp", time.Hour, "vendoring-test"))
	require.NoError(t, err)
	keys := httptest.NewServer(signer.JWKSHandler())
	t.Cleanup(keys.Close)
	fetcher, err := auth.NewJWKSFetcher(auth.Issuer{Name: "staff-idp", JWKSURL: keys.URL + auth.JWKSPath, Kind: auth.User})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, fetcher.Close()) })
	require.NoError(t, fetcher.FetchOnStartup(f.ctx))
	guards := authn.NewGuards(f.db.DB, auth.NewVerifier(fetcher), authn.Config{Audience: "vendoring-test", StaffIssuer: "staff-idp", RateLimitRPS: 10000, RateLimitBurst: 10000, IdempotencyTTL: time.Hour, KeyStore: middleware.NewMemoryIdempotencyStore(100)})
	cfg := config.Config{Server: config.Server{RequestTimeout: 30 * time.Second, MaxBodyBytes: 1 << 20}}
	deps := httpapi.Deps{DB: f.db, Log: zap.NewNop(), Cfg: cfg, Errors: httpapi.NewErrorMapper(), Degraded: []func(context.Context) bool{f.syncer.Degraded}}
	engine := gin.New()
	httpapi.Register(engine, deps, guards, "{}", Register(f.syncer))
	return admin{fixture: f, engine: engine, signer: signer}
}

// token returns a staff token for a new staff member with the given role.
func (a admin) token(t *testing.T, role string) string {
	t.Helper()
	user := testdb.PlatformUser(t, a.db, role)
	token, err := a.signer.UserToken(user.ID.String(), nil)
	require.NoError(t, err)
	return token
}

// call sends one request and returns the status and body.
func (a admin) call(t *testing.T, token, method, path, body, key string) (int, []byte) {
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
	a.engine.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// TestAdminRoutes checks the state read, the role and body rules, and that a replayed run neither syncs nor audits again.
func TestAdminRoutes(t *testing.T) {
	a := newAdmin(t, newFixture(t))
	a.standard()
	engineer, support := a.token(t, authn.StaffEngineer), a.token(t, authn.StaffSupport)

	status, body := a.call(t, support, http.MethodGet, "/admin/v1/markets/sync", "", "")
	require.Equal(t, http.StatusOK, status, string(body))
	var view StatusView
	require.NoError(t, json.Unmarshal(body, &view))
	require.True(t, view.Enabled)
	require.Len(t, view.Venues, len(allVenues))
	require.Nil(t, view.Venues[0].LastAttemptAt)

	status, _ = a.call(t, support, http.MethodPost, "/admin/v1/markets/sync", "{}", uuid.NewString())
	require.Equal(t, http.StatusForbidden, status)
	status, _ = a.call(t, engineer, http.MethodPost, "/admin/v1/markets/sync", "{}", "")
	require.Equal(t, http.StatusBadRequest, status, "a retry key is required")
	status, _ = a.call(t, engineer, http.MethodPost, "/admin/v1/markets/sync", `{"force":true}`, uuid.NewString())
	require.Equal(t, http.StatusUnprocessableEntity, status)
	status, _ = a.call(t, engineer, http.MethodPost, "/admin/v1/markets/sync", `{"venue":"dydx"}`, uuid.NewString())
	require.Equal(t, http.StatusUnprocessableEntity, status)

	key := uuid.NewString()
	status, first := a.call(t, engineer, http.MethodPost, "/admin/v1/markets/sync", "{}", key)
	require.Equal(t, http.StatusOK, status, string(first))
	var run RunView
	require.NoError(t, json.Unmarshal(first, &run))
	require.Len(t, run.Results, len(allVenues))
	require.NotNil(t, run.Venues[0].LastSuccessAt)
	status, again := a.call(t, engineer, http.MethodPost, "/admin/v1/markets/sync", "{}", key)
	require.Equal(t, http.StatusOK, status)
	require.JSONEq(t, string(first), string(again))
	require.Equal(t, 1, a.routing.hitCount("jupiter"), "a replay does not sync again")
	var actions []string
	require.NoError(t, a.db.NewSelect().Model((*model.AuditEvent)(nil)).Column("action").Where("action = 'market_sync.triggered'").Scan(a.ctx, &actions))
	require.Len(t, actions, 1)

	a.routing.set("phoenix")
	status, body = a.call(t, engineer, http.MethodPost, "/admin/v1/markets/sync", `{"venue":"phoenix","force":true}`, uuid.NewString())
	require.Equal(t, http.StatusOK, status, string(body))
	require.NoError(t, json.Unmarshal(body, &run))
	require.Len(t, run.Results, 1)
	require.Equal(t, OutcomeFailed, run.Results[0].Outcome, "force never lets an empty list through")
	require.Equal(t, 1, a.routing.hitCount("jupiter"), "a run of one venue asks only for it")
	require.Equal(t, 2, a.routing.hitCount("phoenix"))
}

// TestAdminRunWhileBusy checks a manual run answers 503 while another replica holds the lock, and the same key works after.
func TestAdminRunWhileBusy(t *testing.T) {
	a := newAdmin(t, newFixture(t))
	a.standard()
	engineer := a.token(t, authn.StaffEngineer)
	release := make(chan struct{})
	a.routing.block["phoenix"] = release
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, err := a.syncer.RunOnce(a.ctx, RunOptions{Actor: audit.Actor{Type: audit.ActorSystem}})
		require.NoError(t, err)
	}()
	<-a.routing.started
	key := uuid.NewString()
	status, body := a.call(t, engineer, http.MethodPost, "/admin/v1/markets/sync", "{}", key)
	require.Equal(t, http.StatusServiceUnavailable, status, string(body))
	close(release)
	<-done
	delete(a.routing.block, "phoenix")
	status, body = a.call(t, engineer, http.MethodPost, "/admin/v1/markets/sync", "{}", key)
	require.Equal(t, http.StatusOK, status, string(body))
}

// TestHealthDegradedWhenStale checks health turns degraded once a venue fails past StaleAfter and ok after it recovers.
func TestHealthDegradedWhenStale(t *testing.T) {
	a := newAdmin(t, newFixture(t))
	a.standard()
	health := func() string {
		status, body := a.call(t, "", http.MethodGet, httpapi.HealthPath, "", "")
		require.Equal(t, http.StatusOK, status)
		var out map[string]string
		require.NoError(t, json.Unmarshal(body, &out))
		return out["status"]
	}
	a.routing.fail("world", http.StatusInternalServerError, "")
	a.run(t, RunOptions{})
	require.Equal(t, "ok", health())
	a.clock = a.clock.Add(16 * time.Minute)
	require.Equal(t, "degraded", health())
	a.routing.set("world", outcomes("world", "mkt-1", "active")...)
	a.run(t, RunOptions{})
	require.Equal(t, "ok", health())
}

// TestDisabledSync checks a syncer without routing does not run, shows itself off and refuses a manual run.
func TestDisabledSync(t *testing.T) {
	f := newFixture(t)
	f.syncer = New(f.db.DB, nil, f.syncer.cfg, nil)
	require.False(t, f.syncer.Degraded(f.ctx))
	f.syncer.Run(f.ctx)
	a := newAdmin(t, f)
	status, body := a.call(t, a.token(t, authn.StaffEngineer), http.MethodPost, "/admin/v1/markets/sync", "{}", uuid.NewString())
	require.Equal(t, http.StatusServiceUnavailable, status, string(body))
}

// TestBulkListingsAndAfterSync checks a venue's first sync and a run adding more than BulkThreshold markets mark their listed events bulk, a small later run does not, and AfterSync work follows each run.
func TestBulkListingsAndAfterSync(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Venues, c.BulkThreshold = []string{"phoenix"}, 2 })
	after := 0
	f.syncer.AfterSync(func(context.Context) error { after++; return nil })
	bulk := func(symbol string) bool {
		var e model.MarketListedEvent
		require.NoError(t, f.db.NewSelect().Model(&e).Where("market_id = ?", f.markets(t, "phoenix")[symbol].ID).Scan(f.ctx))
		return e.Bulk
	}
	list := []map[string]any{market("phoenix", "perp", "SOL", "maxLeverage", "20")}
	f.routing.set("phoenix", list...)
	f.run(t, RunOptions{})
	require.True(t, bulk("SOL"), "a venue's first sync is bulk")
	list = append(list, market("phoenix", "perp", "ETH", "maxLeverage", "20"))
	f.routing.set("phoenix", list...)
	f.run(t, RunOptions{})
	require.False(t, bulk("ETH"))
	list = append(list, perps("phoenix", "NEW", 3, "10")...)
	f.routing.set("phoenix", list...)
	f.run(t, RunOptions{})
	require.True(t, bulk("NEW0"), "more than BulkThreshold additions at once are bulk")
	require.Equal(t, 3, after)
	f.routing.fail("phoenix", http.StatusInternalServerError, "")
	f.clock = f.clock.Add(time.Hour)
	f.run(t, RunOptions{})
	require.Equal(t, 3, after, "a run that saved nothing does no after work")
}

// TestMetricsEstimatedFollowsRouting checks the sync stores extra.usdEstimated, sent as "true" or true, and resets it on every refresh.
func TestMetricsEstimatedFollowsRouting(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Venues = []string{"world"} })
	list := outcomes("world", "text", "active", "volume24hUsd", "612000", "extra", map[string]any{"usdEstimated": "true", "venueStatus": "open"})
	list = append(list, outcomes("world", "flag", "active", "extra", map[string]any{"usdEstimated": true})...)
	list = append(list, outcomes("world", "plain", "active", "volume24hUsd", "1000")...)
	list = append(list, outcomes("world", "other", "active", "extra", map[string]any{"usdEstimated": "false"})...)
	list = append(list, outcomes("world", "odd", "active", "extra", "not an object")...)
	f.routing.set("world", list...)
	res := f.run(t, RunOptions{})
	require.Equal(t, OutcomeSynced, res["world"].Outcome)
	w := f.markets(t, "world")
	require.True(t, w["text:YES"].MetricsEstimated, `"true" marks the figures as estimates`)
	require.True(t, w["flag:NO"].MetricsEstimated, "true marks the figures as estimates")
	require.False(t, w["plain:YES"].MetricsEstimated, "no extra means venue figures")
	require.False(t, w["other:YES"].MetricsEstimated)
	require.False(t, w["odd:YES"].MetricsEstimated, "an extra that is not an object marks nothing")

	list[0]["extra"] = map[string]any{}
	list[4]["extra"] = map[string]any{"usdEstimated": "true"}
	f.routing.set("world", list...)
	f.clock = f.clock.Add(time.Minute)
	f.run(t, RunOptions{})
	w = f.markets(t, "world")
	require.False(t, w["text:YES"].MetricsEstimated, "a refresh without the mark clears it")
	require.True(t, w["text:NO"].MetricsEstimated)
	require.True(t, w["plain:YES"].MetricsEstimated, "a refresh with the mark sets it")
}

// TestAssetClassFollowsRouting checks the sync stores extra.assetClass in lowercase and keeps the stored class when a later list names none.
func TestAssetClassFollowsRouting(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Venues = []string{"phoenix"} })
	stock := market("phoenix", "perp", "AAPL", "maxLeverage", "10", "extra", map[string]any{"assetClass": "Equities"})
	coin := market("phoenix", "perp", "SOL", "maxLeverage", "20", "extra", map[string]any{"assetClass": "crypto"})
	pair := market("phoenix", "perp", "EURUSD", "maxLeverage", "20")
	long := market("phoenix", "perp", "ODD", "maxLeverage", "20", "extra", map[string]any{"assetClass": strings.Repeat("x", 40)})
	f.routing.set("phoenix", stock, coin, pair, long)
	res := f.run(t, RunOptions{})
	require.Equal(t, OutcomeSynced, res["phoenix"].Outcome)
	p := f.markets(t, "phoenix")
	require.Equal(t, "equities", *p["AAPL"].AssetClass)
	require.Equal(t, "crypto", *p["SOL"].AssetClass)
	require.Nil(t, p["EURUSD"].AssetClass, "no class named means none stored")
	require.Nil(t, p["ODD"].AssetClass, "a class too long to be a name is dropped")

	delete(stock, "extra")
	f.routing.set("phoenix", stock, coin, pair, long)
	f.clock = f.clock.Add(time.Minute)
	f.run(t, RunOptions{})
	require.Equal(t, "equities", *f.markets(t, "phoenix")["AAPL"].AssetClass, "a list that names no class keeps the stored one")
}

// TestEndedWorldMarketsPurged checks World markets the sync delisted go a week later with their app rows, while open, staff and other venues' rows stay, a rerun deletes nothing and a running sync blocks the purge.
func TestEndedWorldMarketsPurged(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Venues = []string{"world", "phoenix"} })
	list := append(outcomes("world", "hourly", "active"), outcomes("world", "daily", "active")...)
	f.routing.set("world", list...)
	f.routing.set("phoenix", market("phoenix", "perp", "SOL", "maxLeverage", "20"))
	f.run(t, RunOptions{})
	hourly := f.markets(t, "world")["hourly:YES"]
	org := testdb.Organization(t, f.db)
	app := testdb.App(t, f.db, org)
	decider := testdb.PlatformUser(t, f.db, authn.StaffRisk)
	_, err := f.db.NewInsert().Model(&model.AppCapability{AppID: app.AppID, Capability: productPredictions, PlatformStatus: "active", DecidedAt: &f.clock, DecidedBy: &decider.ID}).Exec(f.ctx)
	require.NoError(t, err)
	_, err = f.db.NewInsert().Model(&model.AppProduct{AppID: app.AppID, Product: productPredictions}).Exec(f.ctx)
	require.NoError(t, err)
	_, err = f.db.NewInsert().Model(&model.AppMarket{AppID: app.AppID, MarketID: hourly.ID, Product: productPredictions, Enabled: true}).Exec(f.ctx)
	require.NoError(t, err)
	_, err = f.db.NewInsert().Model(&model.AppMarketDecision{AppID: app.AppID, MarketID: hourly.ID, Reason: "listed", Outcome: "enabled", Notice: "none"}).Exec(f.ctx)
	require.NoError(t, err)

	list[0]["status"], list[1]["status"] = "resolved", "resolved"
	f.routing.set("world", list...)
	f.run(t, RunOptions{Force: true})
	require.Equal(t, model.MarketDelisted, f.markets(t, "world")["hourly:NO"].Status)
	f.exec(t, "UPDATE market SET status = 'delisted', status_source = 'staff' WHERE symbol = 'daily:NO'")
	f.exec(t, "UPDATE market SET status = 'delisted' WHERE venue = 'phoenix'")
	f.exec(t, "UPDATE market SET updated_at = ? WHERE symbol IN ('daily:NO', 'SOL')", f.clock.Add(-30*24*time.Hour))

	f.clock = f.clock.Add(6 * 24 * time.Hour)
	purged, ran, err := f.syncer.PurgeOnce(f.ctx)
	require.NoError(t, err)
	require.True(t, ran)
	require.Zero(t, purged, "a market delisted less than a week ago stays")

	f.clock = f.clock.Add(2 * 24 * time.Hour)
	held, err := lock.TryAdvisory(f.ctx, f.db.DB, lockName, func(ctx context.Context) error {
		purged, ran, err := f.syncer.PurgeOnce(ctx)
		require.NoError(t, err)
		require.False(t, ran)
		require.Zero(t, purged)
		return nil
	})
	require.NoError(t, err)
	require.True(t, held)

	purged, ran, err = f.syncer.PurgeOnce(f.ctx)
	require.NoError(t, err)
	require.True(t, ran)
	require.Equal(t, 2, purged)
	w := f.markets(t, "world")
	require.NotContains(t, w, "hourly:YES")
	require.NotContains(t, w, "hourly:NO")
	require.Contains(t, w, "daily:YES")
	require.Contains(t, w, "daily:NO", "a staff decision is kept")
	require.Contains(t, f.markets(t, "phoenix"), "SOL", "only World markets are purged")
	require.Zero(t, f.count(t, (*model.AppMarket)(nil)))
	require.Zero(t, f.count(t, (*model.AppMarketDecision)(nil)))
	n, err := f.db.NewSelect().Model((*model.MarketListedEvent)(nil)).Where("market_id = ?", hourly.ID).Count(f.ctx)
	require.NoError(t, err)
	require.Zero(t, n)

	purged, ran, err = f.syncer.PurgeOnce(f.ctx)
	require.NoError(t, err)
	require.True(t, ran)
	require.Zero(t, purged, "a rerun finds nothing left to delete")
}
