// Applies one app's policy to one market, once per reason, inside a transaction holding the app's advisory lock: it
// lists the market through the same code as PUT on an app market, records the decision, and either queues a webhook
// or, for bulk events and apps past their hourly limit, leaves the notice for the app's next digest. A digest goes out
// once no listed event is waiting (or its oldest notice is an hour old) and the app is under its hourly limit.

package marketpolicy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/lock"
	"github.com/EntrypointLabs/ultrafinance-kit/outbox"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// digestWait is how long a waiting notice may be held back by unfinished listed events before its digest goes anyway.
const digestWait = time.Hour

// MarketView is a market as webhooks and the console show it, with the venue's latest figures and whether they are estimates.
type MarketView struct {
	ID               uuid.UUID        `json:"id"`
	Venue            string           `json:"venue"`
	Product          string           `json:"product"`
	Symbol           string           `json:"symbol"`
	Status           string           `json:"status"`
	VenueMaxLeverage *decimal.Decimal `json:"venue_max_leverage" swaggertype:"string"`
	Volume24hUSD     *decimal.Decimal `json:"volume_24h_usd" swaggertype:"string"`
	LiquidityUSD     *decimal.Decimal `json:"liquidity_usd" swaggertype:"string"`
	OpenInterestUSD  *decimal.Decimal `json:"open_interest_usd" swaggertype:"string"`
	ProviderListedAt *time.Time       `json:"provider_listed_at"`
	FirstSeenAt      *time.Time       `json:"first_seen_at"`
	MetricsUpdatedAt *time.Time       `json:"metrics_updated_at"`
	MetricsEstimated bool             `json:"metrics_estimated"`
}

// newMarketView turns a catalog row into its webhook and console shape.
func newMarketView(m model.Market) MarketView {
	return MarketView{
		ID: m.ID, Venue: m.Venue, Product: m.Product, Symbol: m.Symbol, Status: m.Status, VenueMaxLeverage: m.VenueMaxLeverage,
		Volume24hUSD: m.Volume24hUSD, LiquidityUSD: m.LiquidityUSD, OpenInterestUSD: m.OpenInterestUSD,
		ProviderListedAt: m.ProviderListedAt, FirstSeenAt: m.FirstSeenAt, MetricsUpdatedAt: m.MetricsUpdatedAt,
		MetricsEstimated: m.MetricsEstimated,
	}
}

// ListedEvent is the data of the market.listed and market.trending webhooks.
type ListedEvent struct {
	AppID       uuid.UUID        `json:"app_id"`
	Reason      string           `json:"reason"`
	Market      MarketView       `json:"market"`
	AutoEnabled bool             `json:"auto_enabled"`
	MaxLeverage *decimal.Decimal `json:"max_leverage,omitempty" swaggertype:"string"`
	Detail      *string          `json:"detail,omitempty"`
}

// DigestItem is one market of a digest.
type DigestItem struct {
	Reason      string     `json:"reason"`
	AutoEnabled bool       `json:"auto_enabled"`
	Market      MarketView `json:"market"`
}

// DigestEvent is the data of the market.listed_digest webhook: the top markets of every notice held back, and how many there were.
type DigestEvent struct {
	AppID   uuid.UUID    `json:"app_id"`
	Total   int          `json:"total"`
	Markets []DigestItem `json:"markets"`
}

// SampleEvents returns a realistic payload for each market webhook, built the way the real ones are, for console test sends.
func SampleEvents(appID uuid.UUID) map[string]any {
	now := time.Now().UTC()
	leverage, volume, liquidity := decimal.NewFromInt(20), decimal.NewFromInt(18_500_000), decimal.NewFromInt(2_400_000)
	market := newMarketView(model.Market{
		ID: uuid.New(), Venue: "hyperliquid", Product: "perps", Symbol: "HYPE-USD", Status: "listed", VenueMaxLeverage: &leverage,
		Volume24hUSD: &volume, LiquidityUSD: &liquidity, FirstSeenAt: &now, ProviderListedAt: &now, MetricsUpdatedAt: &now,
	})
	return map[string]any{
		credential.EventMarketListed:       ListedEvent{AppID: appID, Reason: ReasonListed, Market: market},
		credential.EventMarketTrending:     ListedEvent{AppID: appID, Reason: ReasonTrending, Market: market},
		credential.EventMarketListedDigest: DigestEvent{AppID: appID, Total: 1, Markets: []DigestItem{{Reason: ReasonListed, Market: market}}},
	}
}

// lockApp takes, until tx ends, the advisory lock that makes one app's policy work run one at a time across replicas.
func lockApp(ctx context.Context, tx bun.IDB, appID int) error {
	return lock.AdvisoryXact(ctx, tx, "vendoring:market-policy:app:"+strconv.Itoa(appID))
}

// act applies the app's policy to the market for one reason, once: a decision already recorded for that reason ends it.
func (w *Worker) act(ctx context.Context, c candidate, m model.Market, reason string, bulk bool) error {
	return store.InTx(ctx, w.db, func(ctx context.Context, tx bun.Tx) error {
		if err := lockApp(ctx, tx, c.AppID); err != nil {
			return err
		}
		done, err := decisionsOf(ctx, tx, c.AppID, m.ID)
		if err != nil {
			return err
		}
		if _, ok := done[reason]; ok {
			return nil
		}
		policy, err := policyOf(ctx, tx, c.AppID, m.Product)
		if err != nil {
			return err
		}
		wished := want(policy, c, m)
		if reason == ReasonTrending {
			listed, ok := done[ReasonListed]
			if !ok {
				return nil
			}
			if wished = newly(wished, &listed); wished.none() {
				return nil
			}
		}
		row := model.AppMarketDecision{AppID: c.AppID, MarketID: m.ID, Reason: reason, Outcome: OutcomeSkipped, Notice: NoticeNone, CreatedAt: w.now().UTC()}
		if wished.skip != "" {
			row.Detail = &wished.skip
			return insertDecision(ctx, tx, &row)
		}
		var maxLeverage *decimal.Decimal
		if wished.enable {
			maxLeverage, row.Detail, err = w.enable(ctx, tx, c, m)
			if err != nil {
				return err
			}
			if row.Detail != nil {
				wished = wish{notify: notifyOf(policy).met(m) && (reason == ReasonListed || done[ReasonListed].Notice == NoticeNone)}
			}
		}
		switch {
		case wished.enable:
			row.Outcome = OutcomeEnabled
		case wished.notify:
			row.Outcome = OutcomeNotified
		}
		if row.Outcome != OutcomeSkipped {
			event := ListedEvent{AppID: c.PublicID, Reason: reason, Market: newMarketView(m), AutoEnabled: wished.enable, Detail: row.Detail}
			if wished.enable {
				event.MaxLeverage = maxLeverage
			}
			if row.Notice, err = w.notify(ctx, tx, c.AppID, event, bulk); err != nil {
				return err
			}
		}
		return insertDecision(ctx, tx, &row)
	})
}

// enable lists the market for the app through the rules of PUT on an app market; a refusal or the app's own earlier setting comes back as the reason it was not listed.
func (w *Worker) enable(ctx context.Context, tx bun.IDB, c candidate, m model.Market) (*decimal.Decimal, *string, error) {
	set, err := appMarketSet(ctx, tx, c.AppID, m.ID)
	if err != nil {
		return nil, nil, err
	}
	if set {
		detail := DetailAlreadySet
		return nil, &detail, nil
	}
	maxLeverage := defaultCap(c, m)
	_, err = w.enabler.EnableTx(ctx, tx, c.app(), systemActor, m.ID, maxLeverage)
	var refused *httperror.Error
	if errors.As(err, &refused) {
		detail := refused.Message
		return nil, &detail, nil
	}
	return maxLeverage, nil, err
}

// notify queues the webhook for one decision, or leaves it for the digest when the event came in bulk or the app reached its hourly limit.
func (w *Worker) notify(ctx context.Context, tx bun.IDB, appID int, event ListedEvent, bulk bool) (string, error) {
	if bulk {
		return NoticeDigest, nil
	}
	sent, err := noticesSince(ctx, tx, appID, w.now().Add(-time.Hour))
	if err != nil {
		return "", err
	}
	if sent >= w.cfg.MaxNotifyPerHour {
		return NoticeDigest, nil
	}
	topic := credential.EventMarketListed
	if event.Reason == ReasonTrending {
		topic = credential.EventMarketTrending
	}
	return NoticeSent, outbox.Enqueue(ctx, tx, appID, topic, event.Market.ID.String()+":"+event.Reason, event)
}

// flushDigests sends one digest to every app whose held back notices are due.
func (w *Worker) flushDigests(ctx context.Context) error {
	apps, err := digestApps(ctx, w.db)
	if err != nil || len(apps) == 0 {
		return err
	}
	waiting, err := unfinishedEvents(ctx, w.db)
	if err != nil {
		return err
	}
	var errs []error
	for _, appID := range apps {
		errs = append(errs, store.InTx(ctx, w.db, func(ctx context.Context, tx bun.Tx) error {
			return w.flushDigest(ctx, tx, appID, waiting > 0)
		}))
	}
	return errors.Join(errs...)
}

// flushDigest sends one app's digest when its notices are due and it is under its hourly limit, and marks them sent.
func (w *Worker) flushDigest(ctx context.Context, tx bun.Tx, appID int, eventsWaiting bool) error {
	if err := lockApp(ctx, tx, appID); err != nil {
		return err
	}
	rows, err := waitingDigest(ctx, tx, appID)
	if err != nil || len(rows) == 0 {
		return err
	}
	now := w.now()
	if eventsWaiting && rows[0].CreatedAt.After(now.Add(-digestWait)) {
		return nil
	}
	sent, err := noticesSince(ctx, tx, appID, now.Add(-time.Hour))
	if err != nil || sent >= w.cfg.MaxNotifyPerHour {
		return err
	}
	event, key, err := w.digest(ctx, tx, appID, rows)
	if err != nil {
		return err
	}
	if err := outbox.Enqueue(ctx, tx, appID, credential.EventMarketListedDigest, key, event); err != nil {
		return err
	}
	return markDigested(ctx, tx, appID, rows, now.UTC())
}

// digest builds an app's digest from its waiting decisions, with the top DigestTop markets, and its dedupe key.
func (w *Worker) digest(ctx context.Context, tx bun.IDB, appID int, rows []model.AppMarketDecision) (DigestEvent, string, error) {
	publicID, err := appPublicID(ctx, tx, appID)
	if err != nil {
		return DigestEvent{}, "", err
	}
	ids := make([]uuid.UUID, 0, len(rows))
	keys := make([]string, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.MarketID)
		keys = append(keys, r.MarketID.String()+":"+r.Reason)
	}
	markets, err := marketsByID(ctx, tx, ids)
	if err != nil {
		return DigestEvent{}, "", err
	}
	items := make([]ranked, 0, len(rows))
	byMarket := make(map[uuid.UUID]model.AppMarketDecision, len(rows))
	for _, r := range rows {
		byMarket[r.MarketID] = r
		items = append(items, ranked{market: markets[r.MarketID], firstSeen: r.CreatedAt})
	}
	rank(items)
	event := DigestEvent{AppID: publicID, Total: len(rows), Markets: make([]DigestItem, 0, min(len(items), w.cfg.DigestTop))}
	for _, it := range items[:min(len(items), w.cfg.DigestTop)] {
		d := byMarket[it.market.ID]
		event.Markets = append(event.Markets, DigestItem{Reason: d.Reason, AutoEnabled: d.Outcome == OutcomeEnabled, Market: newMarketView(it.market)})
	}
	slices.Sort(keys)
	sum := sha256.New()
	for _, k := range keys {
		sum.Write([]byte(k + "\n"))
	}
	return event, "digest:" + hex.EncodeToString(sum.Sum(nil)), nil
}

// Reevaluate checks the markets the sync listed in the last WatchDays against every app's policy again, acting once for each app a market newly suits.
func (w *Worker) Reevaluate(ctx context.Context) error {
	watched, err := newMarkets(ctx, w.db, newFilter{Since: w.now().AddDate(0, 0, -w.cfg.WatchDays), Handled: true})
	if err != nil || len(watched) == 0 {
		return err
	}
	ids := make([]uuid.UUID, 0, len(watched))
	for _, m := range watched {
		ids = append(ids, m.ID)
	}
	rows, err := marketDecisions(ctx, w.db, ids, 0)
	if err != nil {
		return err
	}
	decided := map[uuid.UUID]map[int][]model.AppMarketDecision{}
	for _, r := range rows {
		if decided[r.MarketID] == nil {
			decided[r.MarketID] = map[int][]model.AppMarketDecision{}
		}
		decided[r.MarketID][r.AppID] = append(decided[r.MarketID][r.AppID], r)
	}
	var errs []error
	for _, product := range products {
		errs = append(errs, w.reevaluate(ctx, product, watched, decided))
	}
	return errors.Join(errs...)
}

// reevaluate acts on every market of one product that now suits an app it did not suit when it was listed.
func (w *Worker) reevaluate(ctx context.Context, product string, watched []newMarket, decided map[uuid.UUID]map[int][]model.AppMarketDecision) error {
	apps, err := candidates(ctx, w.db, product, 0)
	if err != nil || len(apps) == 0 {
		return err
	}
	saved, err := policies(ctx, w.db, product)
	if err != nil {
		return err
	}
	var errs []error
	for _, m := range watched {
		if m.Product != product {
			continue
		}
		for _, c := range apps {
			done := byReason(decided[m.ID][c.AppID])
			if _, ok := done[ReasonTrending]; ok {
				continue
			}
			listed, ok := done[ReasonListed]
			if !ok {
				continue
			}
			p, ok := saved[c.AppID]
			if !ok {
				p = defaultPolicy(c.AppID, product)
			}
			if newly(want(p, c, m.Market), &listed).none() {
				continue
			}
			errs = append(errs, w.act(ctx, c, m.Market, ReasonTrending, false))
		}
	}
	return errors.Join(errs...)
}
