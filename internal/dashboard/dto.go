// The ranges the trading analytics route accepts and the reply shapes of the Overview and trading Analytics routes.
// Trading figures keep the wallet's shapes: counts, and amounts as strings of USDC base units.

package dashboard

import (
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/apilog"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/walletapi"
)

// These are the range query parameter, its default and the days of the overview's chart.
const (
	rangeQuery   = "range"
	defaultRange = "30d"
	overviewDays = 30
)

// ranges maps each accepted trading analytics range to its number of days.
var ranges = map[string]int{"7d": 7, "30d": 30, "90d": 90, "365d": 365}

// cohortPeriods maps each range to the period its signup cohorts are grouped by.
var cohortPeriods = map[string]string{"7d": "week", "30d": "week", "90d": "week", "365d": "month"}

// WindowView is the app's settled trades in one window: distinct traders and the figures per product that traded.
type WindowView struct {
	From     string                      `json:"from"`
	To       string                      `json:"to"`
	Traders  int                         `json:"traders"`
	Products []walletapi.ProductActivity `json:"products"`
}

// HealthView is the app's API traffic and failed webhook delivery attempts over the last 24 hours.
type HealthView struct {
	API            apilog.Totals `json:"api"`
	FailedWebhooks int64         `json:"failed_webhooks"`
}

// OverviewView is the Overview page: trades in the last 24 hours and the 24 before, every UTC day of the last 30 days oldest first, the venues of those 30 days, the treasury now and API health.
type OverviewView struct {
	Last24h     WindowView                `json:"last_24h"`
	Previous24h WindowView                `json:"previous_24h"`
	Days        []walletapi.ActivityDay   `json:"days"`
	Venues      []walletapi.VenueActivity `json:"venues"`
	Treasury    walletapi.TreasuryView    `json:"treasury"`
	Health      HealthView                `json:"health"`
}

// TradingAnalyticsView is the trading Analytics page: the range asked for and the same length just before it, the venues of the range, and every UTC day of it oldest first.
type TradingAnalyticsView struct {
	Range    string                    `json:"range"`
	Current  WindowView                `json:"current"`
	Previous WindowView                `json:"previous"`
	Venues   []walletapi.VenueActivity `json:"venues"`
	Days     []walletapi.ActivityDay   `json:"days"`
}

// windowOf keeps the totals of an activity reply.
func windowOf(a walletapi.ActivityView) WindowView {
	return WindowView{From: a.From, To: a.To, Traders: a.Traders, Products: a.Products}
}

// OpenInterestDay is one UTC day of the range: the customers' open positions as last read that day, read false when the wallet did not read them that day.
type OpenInterestDay struct {
	Read bool `json:"read"`
	walletapi.InterestDay
}

// OpenInterestView is the Analytics page's open interest: the customers' open perp positions as last read (as_of, now, per venue and the biggest markets) and every UTC day of the range, oldest first.
type OpenInterestView struct {
	Range   string                     `json:"range"`
	AsOf    *string                    `json:"as_of" extensions:"x-nullable"`
	Now     walletapi.InterestFigures  `json:"now"`
	Venues  []walletapi.InterestVenue  `json:"venues"`
	Markets []walletapi.InterestMarket `json:"markets"`
	Days    []OpenInterestDay          `json:"days"`
}

// LiquidationsView is the Analytics page's liquidations over the range: totals, per venue, the biggest markets, every UTC day oldest first and the latest twenty.
type LiquidationsView struct {
	Range   string                        `json:"range"`
	Total   walletapi.LiquidationFigures  `json:"total"`
	Venues  []walletapi.LiquidationVenue  `json:"venues"`
	Markets []walletapi.LiquidationMarket `json:"markets"`
	Days    []walletapi.LiquidationDay    `json:"days"`
	Recent  []walletapi.Liquidation       `json:"recent"`
}

// CohortsView is the Analytics page's signup cohorts: weekly for the 7, 30 and 90 day ranges and monthly for a year, oldest first.
type CohortsView struct {
	Range   string             `json:"range"`
	Period  string             `json:"period"`
	Cohorts []walletapi.Cohort `json:"cohorts"`
}
