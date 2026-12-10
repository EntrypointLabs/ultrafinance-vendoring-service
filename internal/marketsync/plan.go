// Works out, in Go and without touching the database, what one venue's successful fetch changes in the catalog. It
// checks the list (every market on this venue, of a kind the venue trades, with a symbol and a readable leverage),
// maps routing's status to the catalog's, reads whether the dollar figures are estimates, adds new markets, refreshes seen ones, counts misses, delists after
// DelistAfter misses in a row and refuses a run that would delist more than MaxDelistPct of the venue's markets, not
// counting prediction markets that were already reduce_only, since those close in whole events as a matter of course.

package marketsync

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/shopspring/decimal"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/predictions"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the catalog products, the longest symbol the catalog takes and the largest leverage its column holds.
const (
	productPerps       = "perps"
	productSpot        = "spot"
	productPredictions = "predictions"
	maxSymbolLen       = 128
)

// maxLeverage is the largest venue leverage limit numeric(5,1) can hold.
var maxLeverage = decimal.RequireFromString("9999.9")

// spotLeverage is the venue leverage limit of every spot market, since spot trades never borrow.
var spotLeverage = decimal.NewFromInt(1)

// venueProducts maps each venue to the catalog product of every market kind routing lists for it; every venue in predictions.Venues lists prediction markets.
var venueProducts = func() map[string]map[string]string {
	out := map[string]map[string]string{
		"jupiter":     {"spot": productSpot},
		"phoenix":     {"perp": productPerps},
		"hyperliquid": {"perp": productPerps, "spot": productSpot},
	}
	for _, v := range predictions.Venues {
		out[v] = map[string]string{"prediction": productPredictions}
	}
	return out
}()

// These are routing statuses, lower case with separators removed, grouped by the catalog status they become.
var (
	listedStatuses     = []string{"active", "open", "trading", "listed", "initialized"}
	reduceOnlyStatuses = []string{"reduceonly", "closeonly", "postonly", "paused", "halted", "inactive", "suspended"}
	delistedStatuses   = []string{"closed", "resolved", "determined", "finalized", "settled", "expired", "delisted", "tombstoned"}
)

var (
	errEmptyList  = errors.New("marketsync: routing listed no markets for a venue that has some")
	errMassDelist = errors.New("marketsync: run would delist too many markets")
)

// wanted is one market of a fetched list, checked and turned into catalog terms.
type wanted struct {
	Product         string
	Symbol          string
	Status          string
	Leverage        *decimal.Decimal
	Volume24hUSD    *decimal.Decimal
	LiquidityUSD    *decimal.Decimal
	OpenInterestUSD *decimal.Decimal
	ListedAt        *time.Time
	Estimated       bool
	AssetClass      *string
}

// rules are the delisting limits one run works under, and whether the venue is coming soon, which adds no market and lists none as live.
type rules struct {
	DelistAfter  int
	MaxDelistPct int
	Force        bool
	ComingSoon   bool
}

// plan is what one venue's fetch changes: rows to add, rows to save, markets whose leverage limit fell, and the counts.
type plan struct {
	inserts  []model.Market
	updates  []model.Market
	lowered  []model.Market
	added    []string
	changed  []string
	delisted []string
}

// Venues lists every venue routing serves that the catalog knows, in name order.
func Venues() []string {
	return slices.Sorted(maps.Keys(venueProducts))
}

// CheckVenues refuses any venue in MARKET_SYNC_VENUES the sync does not know how to read.
func CheckVenues(venues []string) error {
	known := Venues()
	var errs []error
	for _, v := range venues {
		if !slices.Contains(known, v) {
			errs = append(errs, fmt.Errorf("MARKET_SYNC_VENUES: %q must be one of %s", v, strings.Join(known, ", ")))
		}
	}
	return errors.Join(errs...)
}

// catalogStatus maps a routing status to the catalog's; unknown ones and predictions past closing are reduce_only.
func catalogStatus(m RoutedMarket, now time.Time) (string, bool) {
	s := strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.ToLower(m.Status))
	switch {
	case slices.Contains(delistedStatuses, s):
		return model.MarketDelisted, true
	case slices.Contains(reduceOnlyStatuses, s):
		return model.MarketReduceOnly, true
	case slices.Contains(listedStatuses, s):
		if m.ClosesAt.Value != nil && !m.ClosesAt.Value.After(now) {
			return model.MarketReduceOnly, true
		}
		return model.MarketListed, true
	}
	return model.MarketReduceOnly, false
}

// leverageOf returns a market's venue leverage limit: 1 for spot, none for predictions, routing's figure for perps.
func leverageOf(product string, raw []byte) (*decimal.Decimal, error) {
	switch product {
	case productSpot:
		one := spotLeverage
		return &one, nil
	case productPredictions:
		return nil, nil
	}
	if len(raw) == 0 || string(raw) == "null" || string(raw) == `""` {
		return nil, nil
	}
	d, ok := parseNumber(raw)
	if !ok {
		return nil, fmt.Errorf("maxLeverage %s is not a number", raw)
	}
	d = d.Round(1)
	if !d.IsPositive() || d.GreaterThan(maxLeverage) {
		return nil, fmt.Errorf("maxLeverage %s is out of range", raw)
	}
	return &d, nil
}

// check turns a fetched list into catalog terms, refusing the whole list when any entry makes no sense.
func check(venue string, fetched []RoutedMarket, now time.Time) ([]wanted, []string, error) {
	products, ok := venueProducts[venue]
	if !ok {
		return nil, nil, fmt.Errorf("%w: unknown venue %q", errMalformed, venue)
	}
	out := make([]wanted, 0, len(fetched))
	seen := make(map[string]bool, len(fetched))
	var warnings []string
	for _, m := range fetched {
		product, ok := products[m.Kind]
		switch {
		case m.Venue != venue:
			return nil, nil, fmt.Errorf("%w: %s listed a market of venue %q", errMalformed, venue, m.Venue)
		case !ok:
			return nil, nil, fmt.Errorf("%w: %s listed %q of kind %q", errMalformed, venue, m.Symbol, m.Kind)
		case strings.TrimSpace(m.Symbol) != m.Symbol || m.Symbol == "" || len(m.Symbol) > maxSymbolLen:
			return nil, nil, fmt.Errorf("%w: %s listed a market with symbol %q", errMalformed, venue, m.Symbol)
		}
		if seen[product+"|"+m.Symbol] {
			warnings = append(warnings, m.Symbol+" listed twice, first kept")
			continue
		}
		seen[product+"|"+m.Symbol] = true
		lev, err := leverageOf(product, m.MaxLeverage)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %s %s: %v", errMalformed, venue, m.Symbol, err)
		}
		status, known := catalogStatus(m, now)
		if !known {
			warnings = append(warnings, m.Symbol+" has unknown status "+strconv.Quote(m.Status)+", kept reduce_only")
		}
		openInterest := m.OpenInterestUSD.Value
		if product != productPerps {
			openInterest = nil
		}
		out = append(out, wanted{
			Product: product, Symbol: m.Symbol, Status: status, Leverage: lev,
			Volume24hUSD: m.Volume24hUSD.Value, LiquidityUSD: m.LiquidityUSD.Value, OpenInterestUSD: openInterest, ListedAt: m.ListedAt.Value,
			Estimated: usdEstimated(m.Extra), AssetClass: assetClass(m.Extra),
		})
	}
	return out, warnings, nil
}

// build works out what a checked list changes in the venue's rows, refusing empty lists and mass delistings of markets still guarded; a coming soon venue gains no rows and its listed ones turn reduce_only.
func build(venue string, list []wanted, existing []model.Market, now time.Time, r rules) (plan, error) {
	var p plan
	open, risky := 0, 0
	for _, row := range existing {
		if row.StatusSource == model.MarketSourceSync && row.Status != model.MarketDelisted {
			open++
		}
	}
	if len(list) == 0 {
		for _, row := range existing {
			if row.Status != model.MarketDelisted {
				return plan{}, errEmptyList
			}
		}
		return plan{}, nil
	}
	byKey := make(map[string]model.Market, len(existing))
	for _, row := range existing {
		byKey[row.Product+"|"+row.Symbol] = row
	}
	seen := make(map[string]bool, len(list))
	for _, w := range list {
		key := w.Product + "|" + w.Symbol
		seen[key] = true
		if r.ComingSoon && w.Status == model.MarketListed {
			w.Status = model.MarketReduceOnly
		}
		row, ok := byKey[key]
		if !ok {
			if w.Status == model.MarketDelisted || r.ComingSoon {
				continue
			}
			row = model.Market{ID: store.NewID(), Venue: venue, Product: w.Product, Symbol: w.Symbol, Status: w.Status, VenueMaxLeverage: w.Leverage, StatusSource: model.MarketSourceSync, CreatedAt: now, UpdatedAt: now}
			refresh(&row, w, now)
			p.inserts = append(p.inserts, row)
			p.added = append(p.added, w.Symbol)
			continue
		}
		before := row
		refresh(&row, w, now)
		if row.StatusSource == model.MarketSourceSync {
			follow(&row, w)
		}
		if row.Status != before.Status || !store.SameDecimal(row.VenueMaxLeverage, before.VenueMaxLeverage) {
			row.UpdatedAt = now
			if row.Status == model.MarketDelisted {
				p.delisted = append(p.delisted, row.Symbol)
				if guarded(before) {
					risky++
				}
			} else {
				p.changed = append(p.changed, row.Symbol)
			}
			if lowered(before.VenueMaxLeverage, row.VenueMaxLeverage) {
				p.lowered = append(p.lowered, row)
			}
		}
		p.updates = append(p.updates, row)
	}
	for _, row := range existing {
		if seen[row.Product+"|"+row.Symbol] || row.StatusSource != model.MarketSourceSync || row.Status == model.MarketDelisted {
			continue
		}
		row.MissingCount++
		if row.MissingCount >= r.DelistAfter {
			if guarded(row) {
				risky++
			}
			row.Status, row.UpdatedAt = model.MarketDelisted, now
			p.delisted = append(p.delisted, row.Symbol)
		}
		p.updates = append(p.updates, row)
	}
	if limit := delistLimit(open, r.MaxDelistPct); risky > limit && !r.Force {
		return plan{}, fmt.Errorf("%w: %d of %d open sync markets, the limit is %d; staff can force one run", errMassDelist, risky, open, limit)
	}
	return p, nil
}

// guarded reports whether delisting a row counts toward the mass delist limit: every row but a prediction market already reduce_only.
func guarded(row model.Market) bool {
	return row.Product != productPredictions || row.Status != model.MarketReduceOnly
}

// refresh marks a row seen now and copies routing's latest figures and their estimated mark onto it, empty where routing sent none, and its asset class when routing named one.
func refresh(row *model.Market, w wanted, now time.Time) {
	seenAt := now
	row.LastSeenAt, row.MissingCount = &seenAt, 0
	if row.FirstSeenAt == nil {
		first := now
		row.FirstSeenAt = &first
	}
	row.Volume24hUSD, row.LiquidityUSD, row.OpenInterestUSD, row.ProviderListedAt = w.Volume24hUSD, w.LiquidityUSD, w.OpenInterestUSD, w.ListedAt
	metricsAt := now
	row.MetricsUpdatedAt, row.MetricsEstimated = &metricsAt, w.Estimated
	if w.AssetClass != nil {
		row.AssetClass = w.AssetClass
	}
}

// follow sets a sync owned row's status and leverage to routing's, keeping the old perps limit when routing sent none.
func follow(row *model.Market, w wanted) {
	row.Status = w.Status
	if w.Leverage != nil || row.Product != productPerps {
		row.VenueMaxLeverage = w.Leverage
	}
}

// lowered reports whether a venue leverage limit fell from one number to a smaller one.
func lowered(before, after *decimal.Decimal) bool {
	return before != nil && after != nil && after.LessThan(*before)
}

// delistLimit is the most markets one run may delist: MaxDelistPct of the open ones, and always at least one.
func delistLimit(open, pct int) int {
	return max(1, open*pct/100)
}
