// The engine's calls to the wallet and routing services: the business's fill feed, a customer's trading summary,
// copy fee postings, a market's lot and tick, and order placement. Amounts from the wallet are whole USDC base units
// and are turned into USD here; placement keeps routing's exact status and code so the engine can decide what to do.

package copytrading

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/walletapi"
)

// usdcDecimals is how many decimals a USDC base unit has.
const usdcDecimals = 6

// venueHyperliquid is the venue whose fills say the position before them, so it is the venue the engine copies.
const venueHyperliquid = "hyperliquid"

// These are routing's order fields the engine always sends: a limit order that fills at once or not at all.
const (
	orderTypeLimit = "limit"
	tifIOC         = "ioc"
	statusFilled   = "filled"
)

// leaderFill is one fill from the wallet's fill feed.
type leaderFill struct {
	ExternalRef   string    `json:"external_ref"`
	CustomerID    uuid.UUID `json:"customer_id"`
	Venue         string    `json:"venue"`
	Symbol        string    `json:"symbol"`
	Side          *string   `json:"side"`
	Size          string    `json:"size"`
	Price         string    `json:"price"`
	StartPosition *string   `json:"start_position"`
	FilledAt      time.Time `json:"filled_at"`
	CreatedAt     time.Time `json:"created_at"`
}

// tradingSummary is a customer's figures from the wallet, in USDC base units.
type tradingSummary struct {
	Equity         decimal.Decimal `json:"equity"`
	RealisedPnl    decimal.Decimal `json:"realised_pnl"`
	RealisedPnl30d decimal.Decimal `json:"realised_pnl_30d"`
	Volume30d      decimal.Decimal `json:"volume_30d"`
	Products30d    []string        `json:"products_30d"`
	CopyFeesEarned decimal.Decimal `json:"copy_fees_earned"`
}

// marketSteps is the lot and tick of one market from routing.
type marketSteps struct {
	TickSize string `json:"tickSize"`
	LotSize  string `json:"lotSize"`
}

// placeRequest is the order the engine asks routing to place.
type placeRequest struct {
	Account    string `json:"account"`
	Symbol     string `json:"symbol"`
	Side       string `json:"side"`
	Type       string `json:"type"`
	Size       string `json:"size"`
	Price      string `json:"price"`
	ReduceOnly bool   `json:"reduceOnly,omitempty"`
	TIF        string `json:"tif"`
	ClientID   string `json:"clientId"`
}

// placeResult is routing's answer to a placed order.
type placeResult struct {
	OrderID   string `json:"orderId"`
	Status    string `json:"status"`
	Filled    string `json:"filled"`
	FilledAvg string `json:"filledAvg"`
}

// accrualRequest asks the wallet to take one copy fee from a copier's balance.
type accrualRequest struct {
	Ref        string    `json:"ref"`
	CustomerID uuid.UUID `json:"customer_id"`
	Amount     string    `json:"amount"`
}

// settlementRequest asks the wallet to pay accrued copy fees to the trader and the business.
type settlementRequest struct {
	Ref              string    `json:"ref"`
	TraderCustomerID uuid.UUID `json:"trader_customer_id"`
	TraderAmount     string    `json:"trader_amount"`
	BusinessAmount   string    `json:"business_amount"`
}

// clients holds the wallet read and write clients and the routing client the engine places orders with.
type clients struct {
	wallet  *upstream.Client
	ledger  *upstream.Client
	routing *upstream.Client
}

// configured reports whether every service the engine needs has an address.
func (c clients) configured() bool {
	return c.wallet.Configured() && c.ledger.Configured() && c.routing.Configured()
}

// walletPath is the wallet's internal path for one app's resource.
func walletPath(appID int, rest string) string {
	return "/internal/v1/apps/" + strconv.Itoa(appID) + rest
}

// fills reads one page of the app's fills recorded after the given position.
func (c clients) fills(ctx context.Context, appID int, after time.Time, afterRef string, limit int) ([]leaderFill, error) {
	query := url.Values{"after": {after.UTC().Format(time.RFC3339Nano)}, "after_ref": {afterRef}, "limit": {strconv.Itoa(limit)}}
	var out httpapi.List[leaderFill]
	err := c.wallet.JSON(ctx, upstream.Request{Method: http.MethodGet, Path: walletPath(appID, "/fills"), Query: query}, &out)
	return out.Items, err
}

// summary reads a customer's figures from the wallet and turns them into USD.
func (c clients) summary(ctx context.Context, appID int, customerID uuid.UUID) (tradingSummary, error) {
	var out tradingSummary
	err := c.wallet.JSON(ctx, upstream.Request{Method: http.MethodGet, Path: walletPath(appID, "/customers/"+customerID.String()+"/trading-summary")}, &out)
	out.Equity, out.RealisedPnl, out.RealisedPnl30d = toUSD(out.Equity), toUSD(out.RealisedPnl), toUSD(out.RealisedPnl30d)
	out.Volume30d, out.CopyFeesEarned = toUSD(out.Volume30d), toUSD(out.CopyFeesEarned)
	return out, err
}

// account returns the address the customer trades on Hyperliquid with, or an empty one when they have none.
func (c clients) account(ctx context.Context, appID int, customerID uuid.UUID) (string, error) {
	wallets, err := walletapi.CustomerWallets(ctx, c.wallet, appID, []uuid.UUID{customerID})
	for _, w := range wallets {
		if w.ChainFamily == "evm" {
			return w.Address, err
		}
	}
	return "", err
}

// steps reads a market's lot and tick from routing.
func (c clients) steps(ctx context.Context, venue, symbol string) (decimal.Decimal, decimal.Decimal, error) {
	var out marketSteps
	err := c.routing.JSON(ctx, upstream.Request{Method: http.MethodGet, Path: "/v1/" + url.PathEscape(venue) + "/markets/" + url.PathEscape(symbol)}, &out)
	if err != nil {
		return decimal.Zero, decimal.Zero, err
	}
	lot, _ := decimal.NewFromString(out.LotSize)
	tick, _ := decimal.NewFromString(out.TickSize)
	return lot, tick, nil
}

// place sends one order to routing under the given key and returns routing's status with its answer.
func (c clients) place(ctx context.Context, venue, key string, req placeRequest) (int, placeResult, error) {
	reply, err := c.routing.Do(ctx, upstream.Request{Method: http.MethodPost, Path: "/v1/" + url.PathEscape(venue) + "/orders", Body: req, IdempotencyKey: key})
	if err != nil {
		var he *httperror.Error
		if errors.As(err, &he) {
			return he.Status, placeResult{}, err
		}
		return http.StatusBadGateway, placeResult{}, err
	}
	var out placeResult
	if reply.Status == http.StatusAccepted {
		return reply.Status, out, nil
	}
	if err := json.Unmarshal(reply.Body, &out); err != nil {
		return http.StatusBadGateway, out, err
	}
	return reply.Status, out, nil
}

// accrue posts one copy fee to the wallet ledger under the fee's own key.
func (c clients) accrue(ctx context.Context, appID int, req accrualRequest) error {
	return c.ledger.JSON(ctx, upstream.Request{Method: http.MethodPost, Path: walletPath(appID, "/copy-fees/accruals"), Body: req, IdempotencyKey: "copy-fee:" + req.Ref}, &struct{}{})
}

// settle posts one payout of accrued copy fees to the wallet ledger under the settlement's own key.
func (c clients) settle(ctx context.Context, appID int, req settlementRequest) error {
	return c.ledger.JSON(ctx, upstream.Request{Method: http.MethodPost, Path: walletPath(appID, "/copy-fees/settlements"), Body: req, IdempotencyKey: "copy-settle:" + req.Ref}, &struct{}{})
}

// toUSD turns USDC base units into dollars.
func toUSD(units decimal.Decimal) decimal.Decimal {
	return units.Shift(-usdcDecimals)
}

// toUnits turns dollars into whole USDC base units, rounding down.
func toUnits(usd decimal.Decimal) string {
	return usd.Shift(usdcDecimals).Floor().String()
}
