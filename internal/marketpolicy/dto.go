// Request and reply shapes of the market policy routes, and the checks a policy must pass before it is saved: a
// known product and mode, venue names of the catalog's shape, thresholds that are not negative, open interest only on
// perps, auto-enable thresholds only with auto_threshold, which needs at least one.

package marketpolicy

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the states a listed event can be listed in, the action written when a policy changes, and list limits.
const (
	eventPending       = "pending"
	eventFailed        = "failed"
	eventDone          = "done"
	actionPolicySaved  = "app.market_policy_updated"
	targetPolicy       = "app_market_policy"
	maxNewMarkets      = 1000
	maxVenues          = 10
	maxDays            = 30
	defaultListLimit   = 50
	maxListLimit       = 200
	marketPathTemplate = "/console/v1/organizations/%s/apps/%s/markets/%s"
)

// maxThreshold is the largest threshold a policy accepts, in US dollars.
var maxThreshold = decimal.New(1, 15)

// venuePattern is the shape a venue name must have, the same as the database rule.
var venuePattern = regexp.MustCompile(`^[a-z0-9_]{2,32}$`)

// Filter is a set of smallest figures in US dollars; a figure left out always passes and a figure the venue never sent never does.
type Filter struct {
	MinVolume24hUSD    *decimal.Decimal `json:"min_volume_24h_usd" swaggertype:"string"`
	MinLiquidityUSD    *decimal.Decimal `json:"min_liquidity_usd" swaggertype:"string"`
	MinOpenInterestUSD *decimal.Decimal `json:"min_open_interest_usd" swaggertype:"string"`
}

// PolicyRequest is the body for saving an app's new market policy for one product.
type PolicyRequest struct {
	Product            string           `json:"product" binding:"required"`
	Mode               string           `json:"mode" binding:"required"`
	Venues             []string         `json:"venues"`
	MinVolume24hUSD    *decimal.Decimal `json:"min_volume_24h_usd" swaggertype:"string"`
	MinLiquidityUSD    *decimal.Decimal `json:"min_liquidity_usd" swaggertype:"string"`
	MinOpenInterestUSD *decimal.Decimal `json:"min_open_interest_usd" swaggertype:"string"`
	Notify             Filter           `json:"notify"`
}

// PolicyView is an app's new market policy for one product; saved is false for the default of an app that never saved one.
type PolicyView struct {
	Product            string           `json:"product"`
	Mode               string           `json:"mode"`
	Venues             []string         `json:"venues"`
	MinVolume24hUSD    *decimal.Decimal `json:"min_volume_24h_usd" swaggertype:"string"`
	MinLiquidityUSD    *decimal.Decimal `json:"min_liquidity_usd" swaggertype:"string"`
	MinOpenInterestUSD *decimal.Decimal `json:"min_open_interest_usd" swaggertype:"string"`
	Notify             Filter           `json:"notify"`
	Saved              bool             `json:"saved"`
	UpdatedAt          *time.Time       `json:"updated_at,omitempty"`
}

// newPolicyView turns a policy row into its reply shape.
func newPolicyView(p model.AppMarketPolicy, saved bool) PolicyView {
	v := PolicyView{
		Product: p.Product, Mode: p.Mode, Venues: p.Venues, MinVolume24hUSD: p.MinVolume24hUSD, MinLiquidityUSD: p.MinLiquidityUSD,
		MinOpenInterestUSD: p.MinOpenInterestUSD, Saved: saved,
		Notify: Filter{MinVolume24hUSD: p.NotifyMinVolume24hUSD, MinLiquidityUSD: p.NotifyMinLiquidityUSD, MinOpenInterestUSD: p.NotifyMinOpenInterestUSD},
	}
	if v.Venues == nil {
		v.Venues = []string{}
	}
	if saved {
		v.UpdatedAt = &p.UpdatedAt
	}
	return v
}

// samePolicy reports whether two policies ask for the same thing.
func samePolicy(a, b model.AppMarketPolicy) bool {
	return a.Mode == b.Mode && slices.Equal(a.Venues, b.Venues) &&
		store.SameDecimal(a.MinVolume24hUSD, b.MinVolume24hUSD) && store.SameDecimal(a.MinLiquidityUSD, b.MinLiquidityUSD) &&
		store.SameDecimal(a.MinOpenInterestUSD, b.MinOpenInterestUSD) && store.SameDecimal(a.NotifyMinVolume24hUSD, b.NotifyMinVolume24hUSD) &&
		store.SameDecimal(a.NotifyMinLiquidityUSD, b.NotifyMinLiquidityUSD) && store.SameDecimal(a.NotifyMinOpenInterestUSD, b.NotifyMinOpenInterestUSD)
}

// checkPolicy checks a policy request and turns it into the row it saves for the app.
func checkPolicy(appID int, req PolicyRequest) (model.AppMarketPolicy, error) {
	if !isProduct(req.Product) {
		return model.AppMarketPolicy{}, httperror.Unprocessable("product must be perps, spot or predictions")
	}
	if !slices.Contains([]string{ModeNotify, ModeAutoAll, ModeAutoThreshold, ModeOff}, req.Mode) {
		return model.AppMarketPolicy{}, httperror.Unprocessable("mode must be notify, auto_all, auto_threshold or off")
	}
	venues, err := checkVenues(req.Venues)
	if err != nil {
		return model.AppMarketPolicy{}, err
	}
	row := model.AppMarketPolicy{
		AppID: appID, Product: req.Product, Mode: req.Mode, Venues: venues,
		MinVolume24hUSD: req.MinVolume24hUSD, MinLiquidityUSD: req.MinLiquidityUSD, MinOpenInterestUSD: req.MinOpenInterestUSD,
		NotifyMinVolume24hUSD: req.Notify.MinVolume24hUSD, NotifyMinLiquidityUSD: req.Notify.MinLiquidityUSD, NotifyMinOpenInterestUSD: req.Notify.MinOpenInterestUSD,
	}
	for _, v := range []*decimal.Decimal{row.MinVolume24hUSD, row.MinLiquidityUSD, row.MinOpenInterestUSD, row.NotifyMinVolume24hUSD, row.NotifyMinLiquidityUSD, row.NotifyMinOpenInterestUSD} {
		if v != nil && (v.IsNegative() || v.GreaterThan(maxThreshold)) {
			return model.AppMarketPolicy{}, httperror.Unprocessable("thresholds must be between 0 and " + maxThreshold.String() + " US dollars")
		}
	}
	if row.Product != productPerps && (row.MinOpenInterestUSD != nil || row.NotifyMinOpenInterestUSD != nil) {
		return model.AppMarketPolicy{}, httperror.Unprocessable("min_open_interest_usd applies to perps only")
	}
	auto := autoOf(row)
	if row.Mode != ModeAutoThreshold && !auto.empty() {
		return model.AppMarketPolicy{}, httperror.Unprocessable("min_volume_24h_usd, min_liquidity_usd and min_open_interest_usd apply only to mode auto_threshold; use notify for a notify filter")
	}
	if row.Mode == ModeAutoThreshold && auto.empty() {
		return model.AppMarketPolicy{}, httperror.Unprocessable("auto_threshold needs at least one of min_volume_24h_usd, min_liquidity_usd or min_open_interest_usd")
	}
	return row, nil
}

// checkVenues trims, checks, sorts and removes repeats from a venue list; an empty list means every venue.
func checkVenues(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if !venuePattern.MatchString(v) {
			return nil, httperror.Unprocessable("venues must be venue names such as jupiter or hyperliquid")
		}
		out = append(out, v)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > maxVenues {
		return nil, httperror.Unprocessable("venues may name at most 10 venues")
	}
	return out, nil
}

// DecisionView is what the policy did for the app on one market, for one reason.
type DecisionView struct {
	Reason    string    `json:"reason"`
	Outcome   string    `json:"outcome"`
	Detail    *string   `json:"detail,omitempty"`
	Notice    string    `json:"notice"`
	CreatedAt time.Time `json:"created_at"`
}

// newDecisionView turns a decision row into its reply shape.
func newDecisionView(d model.AppMarketDecision) DecisionView {
	return DecisionView{Reason: d.Reason, Outcome: d.Outcome, Detail: d.Detail, Notice: d.Notice, CreatedAt: d.CreatedAt}
}

// AppMarketView is the app's own setting for a market.
type AppMarketView struct {
	Enabled     bool             `json:"enabled"`
	MaxLeverage *decimal.Decimal `json:"max_leverage" swaggertype:"string"`
}

// EnableBody is the body to send to PUT on the app market to list it.
type EnableBody struct {
	Enabled     bool             `json:"enabled"`
	MaxLeverage *decimal.Decimal `json:"max_leverage,omitempty" swaggertype:"string"`
}

// EnableAction is the existing request that lists the market for the app, ready to send.
type EnableAction struct {
	Method string     `json:"method"`
	Path   string     `json:"path"`
	Body   EnableBody `json:"body"`
}

// NewMarketView is one market the sync listed recently, with what the app's policy did and how to list it.
type NewMarketView struct {
	Market    MarketView     `json:"market"`
	ListedAt  time.Time      `json:"listed_at"`
	Decisions []DecisionView `json:"decisions"`
	AppMarket *AppMarketView `json:"app_market"`
	Enable    *EnableAction  `json:"enable,omitempty"`
}

// NewMarketList is the new markets reply: the top ranked markets, and how many match the filters in all, in the last seven days and in the last day, however few are listed.
type NewMarketList struct {
	Items     []NewMarketView `json:"items"`
	Total     int             `json:"total"`
	Listed7d  int             `json:"listed_7d"`
	Listed24h int             `json:"listed_24h"`
}

// EventView is one market_listed_event row as staff see it.
type EventView struct {
	ID          uuid.UUID  `json:"id"`
	MarketID    uuid.UUID  `json:"market_id"`
	Venue       string     `json:"venue"`
	Product     string     `json:"product"`
	Symbol      string     `json:"symbol"`
	Bulk        bool       `json:"bulk"`
	Attempts    int        `json:"attempts"`
	LastError   *string    `json:"last_error,omitempty"`
	AvailableAt time.Time  `json:"available_at"`
	DoneAt      *time.Time `json:"done_at,omitempty"`
	FailedAt    *time.Time `json:"failed_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// newEventView turns a listed event row into its reply shape.
func newEventView(e model.MarketListedEvent) EventView {
	return EventView{
		ID: e.ID, MarketID: e.MarketID, Venue: e.Venue, Product: e.Product, Symbol: e.Symbol, Bulk: e.Bulk, Attempts: e.Attempts,
		LastError: e.LastError, AvailableAt: e.AvailableAt, DoneAt: e.DoneAt, FailedAt: e.FailedAt, CreatedAt: e.CreatedAt,
	}
}
