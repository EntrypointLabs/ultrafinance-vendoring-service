// The venue list, the request and reply shapes of the venue switches, and the routing market and ticker
// shapes the pass-through documents. The pass-through itself sends routing's JSON unchanged.

package predictions

import (
	"net/http"
	"slices"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// Venues are the prediction venues the console offers, in the order the console lists them.
var Venues = []string{"world", "jupiter_pm"}

// ComingSoon are the venues of Venues shown as coming soon: always off, never switched on, no new markets synced and none listed as live; take a venue out of it to open the venue again.
var ComingSoon = []string{"world"}

// errComingSoon answers a request that would switch on or read a coming soon venue.
var errComingSoon = httperror.New(http.StatusUnprocessableEntity, CodeVenueComingSoon, "this prediction venue is coming soon")

// CodeVenueComingSoon is the error code of a request for a coming soon venue.
const CodeVenueComingSoon = "venue_coming_soon"

// IsComingSoon reports whether the text names a venue that is coming soon.
func IsComingSoon(s string) bool {
	return slices.Contains(ComingSoon, s)
}

// These name the venue switch audit events and their target.
const (
	actionVenueEnabled  = "app.prediction_venue_enabled"
	actionVenueDisabled = "app.prediction_venue_disabled"
	targetVenue         = "prediction_venue"
)

// tradingVenues are the perps and spot venues whose tickers the console may also read.
var tradingVenues = []string{"hyperliquid", "phoenix", "jupiter"}

// isTickerVenue reports whether the text names a venue the console may read a ticker from.
func isTickerVenue(s string) bool {
	return isVenue(s) || slices.Contains(tradingVenues, s)
}

// isVenue reports whether the text names a prediction venue the console offers.
func isVenue(s string) bool {
	return slices.Contains(Venues, s)
}

// venueRequest switches one venue on or off.
type venueRequest struct {
	Enabled *bool `json:"enabled" binding:"required"`
}

// VenueView is whether one prediction venue is switched on for the app; updated_at is null for a venue never set, and a coming soon venue is always off.
type VenueView struct {
	Venue      string     `json:"venue"`
	Enabled    bool       `json:"enabled"`
	ComingSoon bool       `json:"coming_soon"`
	UpdatedAt  *time.Time `json:"updated_at"`
}

// VenueState is whether one prediction venue is switched on for the app, as other services read it.
type VenueState struct {
	Venue   string `json:"venue"`
	Enabled bool   `json:"enabled"`
}

// newVenueView builds the reply for a saved venue row, keeping a coming soon venue off.
func newVenueView(row model.AppPredictionVenue) VenueView {
	at := row.UpdatedAt
	soon := IsComingSoon(row.Venue)
	return VenueView{Venue: row.Venue, Enabled: row.Enabled && !soon, ComingSoon: soon, UpdatedAt: &at}
}

// RoutingMarket documents one market as routing's GET /v1/{venue}/markets sends it; the reply is passed on unchanged.
type RoutingMarket struct {
	Venue                 string            `json:"venue"`
	Symbol                string            `json:"symbol"`
	Base                  string            `json:"base"`
	Quote                 string            `json:"quote"`
	Kind                  string            `json:"kind"`
	Status                string            `json:"status" enums:"active,reduce_only,closed,resolved"`
	Title                 string            `json:"title,omitempty"`
	ClosesAt              string            `json:"closesAt,omitempty"`
	TickSize              string            `json:"tickSize,omitempty"`
	LotSize               string            `json:"lotSize,omitempty"`
	MaxLeverage           string            `json:"maxLeverage,omitempty"`
	Volume24hUSD          *string           `json:"volume24hUsd" extensions:"x-nullable"`
	LiquidityUSD          *string           `json:"liquidityUsd" extensions:"x-nullable"`
	OpenInterestUSD       *string           `json:"openInterestUsd" extensions:"x-nullable"`
	Volume24hContracts    *string           `json:"volume24hContracts" extensions:"x-nullable"`
	OpenInterestContracts *string           `json:"openInterestContracts" extensions:"x-nullable"`
	ListedAt              *string           `json:"listedAt" extensions:"x-nullable"`
	Extra                 map[string]string `json:"extra,omitempty"`
}

// RoutingTicker documents one ticker as routing's GET /v1/{venue}/markets/{symbol}/ticker sends it; the reply is passed on unchanged.
type RoutingTicker struct {
	Venue        string `json:"venue"`
	Symbol       string `json:"symbol"`
	BestBid      string `json:"bestBid,omitempty"`
	BestAsk      string `json:"bestAsk,omitempty"`
	Mark         string `json:"mark,omitempty"`
	Last         string `json:"last,omitempty"`
	Index        string `json:"index,omitempty"`
	FundingRate  string `json:"fundingRate,omitempty"`
	OpenInterest string `json:"openInterest,omitempty"`
	Volume24h    string `json:"volume24h,omitempty"`
	Time         string `json:"time"`
}
