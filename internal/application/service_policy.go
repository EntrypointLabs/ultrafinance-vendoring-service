// Holds the rules for an app's trading policy: leverage caps for every market and per asset class, blocked countries
// and the venue each product is pinned to. Each save adds a numbered version under a lock on the app; saving the
// terms already in place adds nothing and audits nothing.

package application

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the scopes a blocked region can have, the products a venue can be pinned for and the limits on a policy.
const (
	scopeAll            = "all"
	scopePerps          = "perps"
	productSpot         = "spot"
	maxBlockedCountries = 250
	maxPolicyLeverage   = 100
)

// countryPattern is the shape of an ISO 3166-1 alpha-2 country code, the same as the database rule.
var countryPattern = regexp.MustCompile(`^[A-Z]{2}$`)

// currentTradingPolicy returns the app's newest trading policy, or an empty one at version zero when none was saved.
func (s *service) currentTradingPolicy(ctx context.Context, appID int) (model.AppTradingPolicy, error) {
	row, err := s.repo.latestTradingPolicy(ctx, s.db, appID)
	if errors.Is(err, store.ErrNotFound) {
		return model.AppTradingPolicy{AppID: appID}, nil
	}
	return row, err
}

// saveTradingPolicy saves the whole policy as a new version, or returns the newest version unchanged when its terms are the same.
func (s *service) saveTradingPolicy(ctx context.Context, app model.App, by caller, req tradingPolicyRequest) (model.AppTradingPolicy, error) {
	if err := httpapi.RequireOpen(app); err != nil {
		return model.AppTradingPolicy{}, err
	}
	row, err := newTradingPolicy(app.AppID, by, req)
	if err != nil {
		return model.AppTradingPolicy{}, err
	}
	var saved model.AppTradingPolicy
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		cur, err := s.repo.lockApp(ctx, tx, app.OrganizationID, app.AppID)
		if err != nil {
			return err
		}
		if err := httpapi.RequireOpen(cur); err != nil {
			return err
		}
		if err := s.pinsHaveMarkets(ctx, tx, row); err != nil {
			return err
		}
		latest, err := s.repo.latestTradingPolicy(ctx, tx, app.AppID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if latest.Version > 0 && samePolicy(latest, row) {
			saved = latest
			return nil
		}
		row.Version = latest.Version + 1
		if err := s.repo.insertTradingPolicy(ctx, tx, &row); err != nil {
			return err
		}
		saved = row
		var before any
		if latest.Version > 0 {
			before = newTradingPolicyResponse(latest)
		}
		event := audit.App(app.AppID, by.actor, actionTradingPolicyUpdated, targetTradingPolicy, strconv.Itoa(row.Version)).
			With(before, newTradingPolicyResponse(row))
		return audit.Record(ctx, tx, event)
	})
	return saved, err
}

// newTradingPolicy checks a policy request and turns it into the row to save.
func newTradingPolicy(appID int, by caller, req tradingPolicyRequest) (model.AppTradingPolicy, error) {
	top := decimal.NewFromInt(maxPolicyLeverage)
	leverage := func(name string, v *decimal.Decimal) httpapi.DecimalRule {
		return httpapi.DecimalRule{Name: name, Value: v, Min: decimal.NewFromInt(1), Max: top, Places: 1}
	}
	err := httpapi.CheckDecimals(
		leverage("max_leverage", req.MaxLeverage),
		leverage("leverage_caps.crypto", req.LeverageCaps.Crypto),
		leverage("leverage_caps.stocks", req.LeverageCaps.Stocks),
		leverage("leverage_caps.commodities", req.LeverageCaps.Commodities),
		leverage("leverage_caps.forex", req.LeverageCaps.Forex),
	)
	if err != nil {
		return model.AppTradingPolicy{}, err
	}
	all, perps, err := splitRegions(req.BlockedRegions)
	if err != nil {
		return model.AppTradingPolicy{}, err
	}
	for name, venue := range map[string]*string{"venue_pins.perps": req.VenuePins.Perps, "venue_pins.spot": req.VenuePins.Spot} {
		if venue != nil && !venuePattern.MatchString(*venue) {
			return model.AppTradingPolicy{}, httperror.Unprocessable(name + " must be a venue name such as hyperliquid")
		}
	}
	actor := ""
	if text := by.actorText(); text != nil {
		actor = *text
	}
	return model.AppTradingPolicy{
		AppID:                  appID,
		MaxLeverage:            req.MaxLeverage,
		MaxLeverageCrypto:      req.LeverageCaps.Crypto,
		MaxLeverageStocks:      req.LeverageCaps.Stocks,
		MaxLeverageCommodities: req.LeverageCaps.Commodities,
		MaxLeverageForex:       req.LeverageCaps.Forex,
		BlockedCountries:       all,
		BlockedPerpsCountries:  perps,
		PinnedPerpsVenue:       req.VenuePins.Perps,
		PinnedSpotVenue:        req.VenuePins.Spot,
		ChangedBy:              by.userID,
		ChangedByActor:         actor,
		CreatedAt:              store.Now(),
	}, nil
}

// splitRegions checks the blocked regions and returns the countries blocked from everything and those blocked from perps only, each sorted.
func splitRegions(regions []blockedRegion) ([]string, []string, error) {
	all, perps := []string{}, []string{}
	seen := map[string]bool{}
	for _, r := range regions {
		if !countryPattern.MatchString(r.Country) {
			return nil, nil, httperror.Unprocessable("blocked_regions country " + strconv.Quote(r.Country) + " must be a two-letter upper case country code such as US")
		}
		if seen[r.Country] {
			return nil, nil, httperror.Unprocessable("blocked_regions names " + r.Country + " more than once")
		}
		seen[r.Country] = true
		switch r.Scope {
		case scopeAll:
			all = append(all, r.Country)
		case scopePerps:
			perps = append(perps, r.Country)
		default:
			return nil, nil, httperror.Unprocessable("blocked_regions scope must be all or perps")
		}
	}
	if len(all) > maxBlockedCountries || len(perps) > maxBlockedCountries {
		return nil, nil, httperror.Unprocessable("blocked_regions allows at most " + strconv.Itoa(maxBlockedCountries) + " countries per scope")
	}
	slices.Sort(all)
	slices.Sort(perps)
	return all, perps, nil
}

// pinsHaveMarkets refuses a pin to a venue the catalog lists no market of that product for.
func (s *service) pinsHaveMarkets(ctx context.Context, db bun.IDB, row model.AppTradingPolicy) error {
	pins := []struct {
		product string
		venue   *string
	}{{capabilityPerps, row.PinnedPerpsVenue}, {productSpot, row.PinnedSpotVenue}}
	for _, pin := range pins {
		if pin.venue == nil {
			continue
		}
		listed, err := s.repo.venueHasMarket(ctx, db, *pin.venue, pin.product)
		if err != nil {
			return err
		}
		if !listed {
			return httperror.Unprocessable("venue_pins." + pin.product + ": " + *pin.venue + " lists no " + pin.product + " market")
		}
	}
	return nil
}

// samePolicy reports whether two policy versions hold the same terms, whoever saved them.
func samePolicy(a, b model.AppTradingPolicy) bool {
	amounts := [][2]*decimal.Decimal{
		{a.MaxLeverage, b.MaxLeverage},
		{a.MaxLeverageCrypto, b.MaxLeverageCrypto},
		{a.MaxLeverageStocks, b.MaxLeverageStocks},
		{a.MaxLeverageCommodities, b.MaxLeverageCommodities},
		{a.MaxLeverageForex, b.MaxLeverageForex},
	}
	for _, pair := range amounts {
		if !credential.SameAmount(pair[0], pair[1]) {
			return false
		}
	}
	sameLists := slices.Equal(a.BlockedCountries, b.BlockedCountries) && slices.Equal(a.BlockedPerpsCountries, b.BlockedPerpsCountries)
	samePins := credential.SameText(a.PinnedPerpsVenue, b.PinnedPerpsVenue) && credential.SameText(a.PinnedSpotVenue, b.PinnedSpotVenue)
	return sameLists && samePins
}
