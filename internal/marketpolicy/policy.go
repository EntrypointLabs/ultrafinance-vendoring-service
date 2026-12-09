// Works out, in Go and without touching the database, what an app's policy asks for one market: skip it with a
// reason, list it, tell the app, or both. A threshold left empty always passes and a figure the venue never sent
// never does. Also picks the leverage cap an automatically listed market gets and ranks markets for digests and the
// console: highest 24h volume first, then liquidity, then the most recently seen.

package marketpolicy

import (
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/shopspring/decimal"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the policy modes an app can choose.
const (
	ModeNotify        = "notify"
	ModeAutoAll       = "auto_all"
	ModeAutoThreshold = "auto_threshold"
	ModeOff           = "off"
)

// These are why a decision was made, what it did, and how the app was told.
const (
	ReasonListed    = "listed"
	ReasonTrending  = "trending"
	OutcomeEnabled  = "enabled"
	OutcomeNotified = "notified"
	OutcomeSkipped  = "skipped"
	NoticeNone      = "none"
	NoticeSent      = "sent"
	NoticeDigest    = "digest"
	NoticeDigested  = "digested"
)

// These say why an app was skipped or a market not listed for it.
const (
	SkipProductOff     = "product_off"
	SkipCapability     = "capability_not_active"
	SkipPolicyOff      = "policy_off"
	SkipVenue          = "venue_not_selected"
	SkipBelowThreshold = "below_threshold"
	DetailAlreadySet   = "already_set_by_app"
)

// These are the products that have markets and the capability status that allows a product.
const (
	productPerps     = "perps"
	capabilityActive = "active"
)

// products are the products a policy can be kept for.
var products = []string{"perps", "spot", "predictions"}

// candidate is one app that has set a market's product up, with what it may do.
type candidate struct {
	AppID            int              `bun:"app_id"`
	PublicID         uuid.UUID        `bun:"public_id"`
	Status           string           `bun:"status"`
	ProductEnabled   bool             `bun:"product_enabled"`
	CapabilityStatus string           `bun:"capability_status"`
	Ceiling          *decimal.Decimal `bun:"ceiling"`
}

// app returns the app fields the market rules read.
func (c candidate) app() model.App {
	return model.App{AppID: c.AppID, PublicID: c.PublicID, Status: c.Status}
}

// thresholds are the smallest figures a market must reach; an empty one always passes.
type thresholds struct {
	Volume       *decimal.Decimal
	Liquidity    *decimal.Decimal
	OpenInterest *decimal.Decimal
}

// met reports whether the market reaches every set threshold; a figure the venue did not send never does.
func (t thresholds) met(m model.Market) bool {
	return atLeast(m.Volume24hUSD, t.Volume) && atLeast(m.LiquidityUSD, t.Liquidity) && atLeast(m.OpenInterestUSD, t.OpenInterest)
}

// empty reports whether no threshold is set.
func (t thresholds) empty() bool {
	return t.Volume == nil && t.Liquidity == nil && t.OpenInterest == nil
}

// atLeast reports whether a figure reaches a threshold, with no threshold always passing and no figure never passing.
func atLeast(v, threshold *decimal.Decimal) bool {
	if threshold == nil {
		return true
	}
	return v != nil && v.GreaterThanOrEqual(*threshold)
}

// autoOf returns a policy's auto-enable thresholds.
func autoOf(p model.AppMarketPolicy) thresholds {
	return thresholds{Volume: p.MinVolume24hUSD, Liquidity: p.MinLiquidityUSD, OpenInterest: p.MinOpenInterestUSD}
}

// notifyOf returns a policy's notify filter.
func notifyOf(p model.AppMarketPolicy) thresholds {
	return thresholds{Volume: p.NotifyMinVolume24hUSD, Liquidity: p.NotifyMinLiquidityUSD, OpenInterest: p.NotifyMinOpenInterestUSD}
}

// defaultPolicy is the policy of an app that never saved one: notify about every market of every venue.
func defaultPolicy(appID int, product string) model.AppMarketPolicy {
	return model.AppMarketPolicy{AppID: appID, Product: product, Mode: ModeNotify, Venues: []string{}}
}

// wish is what a policy asks for one market: list it, tell the app, or skip it with a reason.
type wish struct {
	enable bool
	notify bool
	skip   string
}

// none reports whether the wish asks for nothing.
func (w wish) none() bool {
	return !w.enable && !w.notify
}

// want works out what the app's policy asks for the market, given whether the app may offer its product at all.
func want(p model.AppMarketPolicy, c candidate, m model.Market) wish {
	switch {
	case !c.ProductEnabled:
		return wish{skip: SkipProductOff}
	case c.CapabilityStatus != capabilityActive:
		return wish{skip: SkipCapability}
	case p.Mode == ModeOff:
		return wish{skip: SkipPolicyOff}
	case len(p.Venues) > 0 && !slices.Contains(p.Venues, m.Venue):
		return wish{skip: SkipVenue}
	}
	enable := p.Mode == ModeAutoAll || (p.Mode == ModeAutoThreshold && autoOf(p).met(m))
	w := wish{enable: enable, notify: enable || notifyOf(p).met(m)}
	if w.none() {
		w.skip = SkipBelowThreshold
	}
	return w
}

// newly narrows a wish to what is new since the listed decision, which only passed the market over for its figures:
// skipped as below the thresholds, or told about but not listed. Any other listed decision, or none, adds nothing.
func newly(w wish, listed *model.AppMarketDecision) wish {
	if listed == nil || w.skip != "" {
		return wish{}
	}
	belowThreshold := listed.Outcome == OutcomeSkipped && listed.Detail != nil && *listed.Detail == SkipBelowThreshold
	toldOnly := listed.Outcome == OutcomeNotified && listed.Detail == nil
	switch {
	case belowThreshold:
		return w
	case toldOnly && w.enable:
		return wish{enable: true, notify: true}
	}
	return wish{}
}

// defaultCap is the leverage cap of an automatically listed market: the venue's limit, lowered to the ceiling staff set for the app.
func defaultCap(c candidate, m model.Market) *decimal.Decimal {
	if m.VenueMaxLeverage == nil {
		return nil
	}
	v := *m.VenueMaxLeverage
	if c.Ceiling != nil && c.Ceiling.LessThan(v) {
		v = *c.Ceiling
	}
	return &v
}

// ranked is a market with the time it was first seen, for ranking.
type ranked struct {
	market    model.Market
	firstSeen time.Time
}

// rank orders markets by 24h volume, then liquidity, highest first with missing figures last, then most recently seen.
func rank(items []ranked) {
	slices.SortStableFunc(items, func(a, b ranked) int {
		if c := compareDesc(a.market.Volume24hUSD, b.market.Volume24hUSD); c != 0 {
			return c
		}
		if c := compareDesc(a.market.LiquidityUSD, b.market.LiquidityUSD); c != 0 {
			return c
		}
		return b.firstSeen.Compare(a.firstSeen)
	})
}

// compareDesc orders two figures highest first, with a missing figure after any present one.
func compareDesc(a, b *decimal.Decimal) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return 1
	case b == nil:
		return -1
	}
	return b.Cmp(*a)
}
