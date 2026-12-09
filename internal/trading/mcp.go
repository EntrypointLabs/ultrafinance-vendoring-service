// The trading and market data tools the MCP server offers. Each calls routing's /v1 REST API with the caller's own
// Authorization header, website, mobile app and address, so routing checks the key's scopes, test-key limits and
// account ownership itself, plus this service's own token in X-UF-Channel-Token so routing knows the call came through MCP.
// Writes need an idempotency_key, sent as Idempotency-Key. Replies are routing's own JSON.

package trading

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/marketsync"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/mcp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// These are the argument names the tools read, the longest idempotency key routing takes and the default page of markets.
const (
	argVenue          = "venue"
	argSymbol         = "symbol"
	argAccount        = "account"
	argIdempotencyKey = "idempotency_key"
	argOrderID        = "order_id"
	argClientID       = "client_id"
	argReduceOnly     = "reduce_only"
	argInstrument     = "instrument"
	argAccounts       = "accounts"
	argTriggerPrice   = "trigger_price"
	maxIdempotencyKey = 255
	defaultMarkets    = "100"
)

// orderFields maps each order argument to the field name routing's order body uses.
var orderFields = []struct{ arg, field string }{
	{argAccount, "account"},
	{argSymbol, "symbol"},
	{"side", "side"},
	{"type", "type"},
	{"size", "size"},
	{"price", "price"},
	{argTriggerPrice, "triggerPrice"},
	{"tif", "tif"},
	{"leverage", "leverage"},
	{"slippage", "slippage"},
	{"take_profit", "takeProfit"},
	{"stop_loss", "stopLoss"},
	{argClientID, "clientId"},
}

// ChannelHeader carries this service's own token on every routing call a tool makes, so routing can tell an MCP call from a direct one.
const ChannelHeader = "X-UF-Channel-Token"

// caller calls routing for one tool call with the caller's own credentials and, when channel is set, the token it returns as proof the call came through MCP.
type caller struct {
	routing *upstream.Client
	channel func() (string, error)
}

// Tools returns the module source that hands the MCP server the trading tools, calling routing through the given forwarding client and marking each call with the token channel returns; a nil channel sends no mark.
func Tools(routing *upstream.Client, channel func() (string, error)) func(httpapi.Deps) []mcp.Tool {
	return func(httpapi.Deps) []mcp.Tool {
		return tools(caller{routing: routing, channel: channel})
	}
}

// tools lists every trading tool with its arguments, the scope it needs and what it calls on routing.
func tools(c caller) []mcp.Tool {
	venue := mcp.Param{Name: argVenue, Required: true, Enum: marketsync.Venues(), Description: "Trading venue, as list_venues names it"}
	symbol := mcp.Param{Name: argSymbol, Required: true, Description: "Market symbol exactly as list_markets returns it, for example BTC or xyz:TSLA"}
	account := mcp.Param{Name: argAccount, Required: true, Description: "Wallet address of one of your business's customers on this venue's chain; any other address is refused with 403"}
	key := mcp.Param{Name: argIdempotencyKey, Required: true, Description: "A new unique value (for example a UUID) for each distinct action, at most 255 bytes. Retrying with the same key returns the first result instead of acting twice; after a timeout, retry with the same key"}
	market := []mcp.Param{venue, symbol}
	routed := []mcp.Param{
		{Name: argInstrument, Required: true, Description: "Instrument id from list_route_instruments, for example BTC-PERP or SOL/USDC"},
		{Name: argAccounts, Required: true, Description: "The customer's wallet addresses, comma separated, one per chain, for example \"0xabc...,7xKX...\"; a venue is only considered when one of them is on its chain"},
		{Name: "side", Required: true, Enum: []string{"buy", "sell"}, Description: "buy or sell; routed spot orders are buys"},
		{Name: "size", Required: true, Description: "Base units for a perp, such as \"0.01\" BTC, or USDC to spend for a spot buy, as a positive decimal string"},
		{Name: "slippage", Description: "Largest accepted price move as a fraction, such as \"0.01\" for 1%"},
	}
	order := []mcp.Param{
		venue, account, symbol,
		{Name: "side", Required: true, Enum: []string{"buy", "sell"}, Description: "buy or sell"},
		{Name: "type", Required: true, Enum: []string{"limit", "market", "stop"}, Description: "limit rests at price; market fills now within slippage; stop waits for trigger_price. list_venues names the types each venue takes"},
		{Name: "size", Required: true, Description: "Order size in the market's base units, as a positive decimal string such as \"0.01\""},
		{Name: "price", Description: "Limit price as a positive decimal string; required for limit orders; on a stop, the limit once triggered (leave out for a stop market)"},
		{Name: argTriggerPrice, Description: "Price that sets off a stop order, as a positive decimal string; required for stop orders and refused on others"},
		{Name: argReduceOnly, Type: "boolean", Description: "true to only shrink an existing position"},
		{Name: "tif", Enum: []string{"gtc", "ioc", "alo"}, Description: "Time in force for limit orders: gtc (good till cancelled), ioc (immediate or cancel) or alo (add liquidity only)"},
		{Name: "leverage", Description: "Leverage for perpetual markets as a positive decimal string, such as \"5\"; on Hyperliquid a whole number, set on the account's position in that market before the order, keeping cross or isolated margin"},
		{Name: "slippage", Description: "Largest accepted price move for market orders as a fraction, such as \"0.01\" for 1%"},
		{Name: "take_profit", Description: "Take-profit trigger price as a positive decimal string"},
		{Name: "stop_loss", Description: "Stop-loss trigger price as a positive decimal string"},
	}
	return []mcp.Tool{
		{
			Name:        "list_venues",
			Description: "Lists the trading venues and, under capabilities, what each supports: order types, time in force, leverage, take profit and stop loss, modify, cancel, cancel all, open orders, history, fills, collateral and claim. Offer only those. Needs the markets:read scope.",
			Scope:       apikey.ScopeMarketsRead,
			Call: func(ctx context.Context, _ model.App, _ mcp.Args) (any, error) {
				return c.get(ctx, "/v1/venues", nil)
			},
		},
		{
			Name:        "list_markets",
			Description: "Lists one venue's markets sorted by symbol, with status and volume, liquidity and open interest figures. Returns {\"markets\": [...], \"next_cursor\": \"...\"}; pass next_cursor as cursor for the next page, it is empty on the last page. Needs the markets:read scope.",
			Params: []mcp.Param{
				venue,
				{Name: "limit", Type: "integer", Description: "Markets per page, at least 1 (default 100)"},
				{Name: "cursor", Description: "next_cursor from the previous page; leave out for the first page"},
			},
			Scope: apikey.ScopeMarketsRead,
			Call: func(ctx context.Context, _ model.App, args mcp.Args) (any, error) {
				return c.markets(ctx, args)
			},
		},
		{
			Name:        "get_market",
			Description: "Returns one market's details and trading rules, such as size and price steps. Needs the markets:read scope.",
			Params:      market,
			Scope:       apikey.ScopeMarketsRead,
			Call: func(ctx context.Context, _ model.App, args mcp.Args) (any, error) {
				return c.market(ctx, args, "", nil)
			},
		},
		{
			Name:        "get_ticker",
			Description: "Returns a market's latest price summary. Needs the markets:read scope.",
			Params:      market,
			Scope:       apikey.ScopeMarketsRead,
			Call: func(ctx context.Context, _ model.App, args mcp.Args) (any, error) {
				return c.market(ctx, args, "/ticker", nil)
			},
		},
		{
			Name:        "get_orderbook",
			Description: "Returns a market's current bids and asks. Needs the markets:read scope.",
			Params:      append(slices.Clone(market), mcp.Param{Name: "depth", Type: "integer", Description: "Price levels per side, at least 1 (default 20)"}),
			Scope:       apikey.ScopeMarketsRead,
			Call: func(ctx context.Context, _ model.App, args mcp.Args) (any, error) {
				return c.market(ctx, args, "/orderbook", []string{"depth"})
			},
		},
		{
			Name:        "get_trades",
			Description: "Returns a market's most recent public trades. Needs the markets:read scope.",
			Params:      append(slices.Clone(market), mcp.Param{Name: "limit", Type: "integer", Description: "Number of trades, at least 1 (default 100)"}),
			Scope:       apikey.ScopeMarketsRead,
			Call: func(ctx context.Context, _ model.App, args mcp.Args) (any, error) {
				return c.market(ctx, args, "/trades", []string{"limit"})
			},
		},
		{
			Name:        "get_candles",
			Description: "Returns a market's price history bars over a time window. Needs the markets:read scope.",
			Params: append(slices.Clone(market),
				mcp.Param{Name: "interval", Required: true, Description: "Bar length in the venue's own format, for example 1m, 15m, 1h or 1d"},
				mcp.Param{Name: "from", Description: "Window start as unix seconds or RFC3339; defaults to 24 hours before to"},
				mcp.Param{Name: "to", Description: "Window end as unix seconds or RFC3339; defaults to now"},
			),
			Scope: apikey.ScopeMarketsRead,
			Call: func(ctx context.Context, _ model.App, args mcp.Args) (any, error) {
				if args.Query("interval") == "" {
					return nil, httperror.BadRequest("interval is required")
				}
				return c.market(ctx, args, "/candles", []string{"interval", "from", "to"})
			},
		},
		{
			Name:        "get_quote",
			Description: "Prices an order without placing it: estimated fill price, cost and platform fee. Changes nothing. Needs the trading:read scope.",
			Params:      order,
			Scope:       apikey.ScopeTradingRead,
			Call: func(ctx context.Context, _ model.App, args mcp.Args) (any, error) {
				return c.send(ctx, args, http.MethodPost, "/quote", order, "")
			},
		},
		{
			Name:        "list_route_instruments",
			Description: "Lists the instruments routed orders can trade: one product two or more venues trade as the same thing, with each venue's own symbol. Needs the markets:read scope.",
			Scope:       apikey.ScopeMarketsRead,
			Call: func(ctx context.Context, _ model.App, _ mcp.Args) (any, error) {
				return c.get(ctx, "/v1/route/instruments", nil)
			},
		},
		{
			Name:        "get_route_quote",
			Description: "Prices one order on every venue that trades the instrument, fees included, and names the venue with the best all-in price. Returns each venue's option, or the code saying why it was left out. Changes nothing. Needs the trading:read scope.",
			Params:      routed,
			Scope:       apikey.ScopeTradingRead,
			Call: func(ctx context.Context, _ model.App, args mcp.Args) (any, error) {
				return c.route(ctx, args, "/v1/route/quote", "")
			},
		},
		{
			Name:        "place_routed_order",
			Description: "Places a market order on the venue get_route_quote would pick and returns the route and the venue's answer. One venue takes the whole order. Real money on mainnet: check the route with get_route_quote first. Needs a secret or agent key with the trading:write scope; test keys are refused with test_key_read_only.",
			Params:      append(slices.Clone(routed), mcp.Param{Name: argClientID, Description: "Your own id for the order, usable later with cancel_order; derived from idempotency_key when left out"}, key),
			Scope:       apikey.ScopeTradingWrite,
			Secret:      true,
			Write:       true,
			Call: func(ctx context.Context, _ model.App, args mcp.Args) (any, error) {
				return c.route(ctx, args, "/v1/route/orders", argIdempotencyKey)
			},
		},
		{
			Name:        "get_account",
			Description: "Returns a customer account's balances and open positions on a venue. Needs the trading:read scope.",
			Params:      []mcp.Param{venue, account},
			Scope:       apikey.ScopeTradingRead,
			Call: func(ctx context.Context, _ model.App, args mcp.Args) (any, error) {
				return c.account(ctx, args, "", nil)
			},
		},
		{
			Name:        "list_open_orders",
			Description: "Lists a customer account's orders on a venue that are still waiting to fill. Needs the trading:read scope.",
			Params:      []mcp.Param{venue, account},
			Scope:       apikey.ScopeTradingRead,
			Call: func(ctx context.Context, _ model.App, args mcp.Args) (any, error) {
				return c.account(ctx, args, "/orders", nil)
			},
		},
		{
			Name:        "list_fills",
			Description: "Lists a customer account's completed trades on a venue, newest first. On jupiter, world and jupiter_pm these are the trades UltraFinance recorded when they settled. Needs the trading:read scope.",
			Params:      []mcp.Param{venue, account, {Name: "limit", Type: "integer", Description: "Number of fills, at least 1 (default 100)"}},
			Scope:       apikey.ScopeTradingRead,
			Call: func(ctx context.Context, _ model.App, args mcp.Args) (any, error) {
				return c.account(ctx, args, "/fills", []string{"limit"})
			},
		},
		{
			Name:        "place_order",
			Description: "Places an order for a customer account and returns its id and status. Real money on mainnet: check the market with get_market and the price with get_quote first. Needs a secret or agent key with the trading:write scope; test keys are refused with test_key_read_only.",
			Params:      append(slices.Clone(order), mcp.Param{Name: argClientID, Description: "Your own id for the order, usable later with cancel_order; derived from idempotency_key when left out"}, key),
			Scope:       apikey.ScopeTradingWrite,
			Secret:      true,
			Write:       true,
			Call: func(ctx context.Context, _ model.App, args mcp.Args) (any, error) {
				return c.send(ctx, args, http.MethodPost, "/orders", order, argIdempotencyKey)
			},
		},
		{
			Name:        "cancel_order",
			Description: "Cancels one open order of a customer account, named by order_id or client_id. Needs a secret or agent key with the trading:write scope; test keys are refused with test_key_read_only.",
			Params: []mcp.Param{
				venue, account, symbol,
				{Name: argOrderID, Description: "The venue's order id, from place_order or list_open_orders; give this or client_id"},
				{Name: argClientID, Description: "The client id the order was placed with; give this or order_id"},
				key,
			},
			Scope:  apikey.ScopeTradingWrite,
			Secret: true,
			Write:  true,
			Call: func(ctx context.Context, _ model.App, args mcp.Args) (any, error) {
				if args.Query(argOrderID) == "" && args.Query(argClientID) == "" {
					return nil, httperror.BadRequest("order_id or client_id is required")
				}
				fields := []mcp.Param{account, symbol, {Name: argOrderID}, {Name: argClientID}}
				return c.send(ctx, args, http.MethodDelete, "/orders", fields, argIdempotencyKey)
			},
		},
		{
			Name:        "modify_order",
			Description: "Changes an open order's price, size or trigger price in place, named by order_id or client_id; values left out stay as they are. Only hyperliquid supports it (see list_venues); elsewhere cancel and place again. With a builder fee the new size may not be larger. Needs a secret or agent key with the trading:write scope; test keys are refused with test_key_read_only.",
			Params: []mcp.Param{
				venue, account, symbol,
				{Name: argOrderID, Description: "The venue's order id, from place_order or list_open_orders; give this or client_id"},
				{Name: argClientID, Description: "The client id the order was placed with; give this or order_id"},
				{Name: "price", Description: "New limit price as a positive decimal string"},
				{Name: "size", Description: "New size as a positive decimal string"},
				{Name: argTriggerPrice, Description: "New trigger price for a stop, take profit or stop loss order"},
				key,
			},
			Scope:  apikey.ScopeTradingWrite,
			Secret: true,
			Write:  true,
			Call: func(ctx context.Context, _ model.App, args mcp.Args) (any, error) {
				if args.Query(argOrderID) == "" && args.Query(argClientID) == "" {
					return nil, httperror.BadRequest("order_id or client_id is required")
				}
				if args.Query("price") == "" && args.Query("size") == "" && args.Query(argTriggerPrice) == "" {
					return nil, httperror.BadRequest("price, size or trigger_price is required")
				}
				fields := []mcp.Param{account, symbol}
				return c.send(ctx, args, http.MethodPatch, "/orders", fields, argIdempotencyKey)
			},
		},
		{
			Name:        "claim_payout",
			Description: "Pays out a customer's winning prediction position once its market has resolved, 1 USDC per contract. Only jupiter_pm supports it; World pays winners itself. A position not ready or already claimed is refused with 422. Needs a secret or agent key with the trading:write scope; test keys are refused with test_key_read_only.",
			Params: []mcp.Param{
				venue, account,
				{Name: argSymbol, Required: true, Description: "The outcome held, as get_account lists it, for example POLY-559661:YES"},
				key,
			},
			Scope:  apikey.ScopeTradingWrite,
			Secret: true,
			Write:  true,
			Call: func(ctx context.Context, _ model.App, args mcp.Args) (any, error) {
				venue, err := venueOf(args)
				if err != nil {
					return nil, err
				}
				account, err := segment(args, argAccount)
				if err != nil {
					return nil, err
				}
				if args.Query(argSymbol) == "" {
					return nil, httperror.BadRequest(argSymbol + " is required")
				}
				return c.write(ctx, args, http.MethodPost, "/v1/"+venue+"/accounts/"+account+"/claim", map[string]any{"symbol": args.Query(argSymbol)})
			},
		},
	}
}

// markets reads one page of a venue's markets and adds the cursor of the next page.
func (c caller) markets(ctx context.Context, args mcp.Args) (any, error) {
	venue, err := venueOf(args)
	if err != nil {
		return nil, err
	}
	query := queryOf(args, "limit", "cursor")
	if query.Get("limit") == "" {
		query.Set("limit", defaultMarkets)
	}
	reply, err := c.do(ctx, upstream.Request{Method: http.MethodGet, Path: "/v1/" + venue + "/markets", Query: query})
	if err != nil {
		return nil, err
	}
	return struct {
		Markets    json.RawMessage `json:"markets"`
		NextCursor string          `json:"next_cursor"`
	}{json.RawMessage(reply.Body), reply.Header.Get("X-Next-Cursor")}, nil
}

// market reads one market, or the part of it under suffix, passing the named query arguments on.
func (c caller) market(ctx context.Context, args mcp.Args, suffix string, query []string) (any, error) {
	venue, err := venueOf(args)
	if err != nil {
		return nil, err
	}
	symbol, err := segment(args, argSymbol)
	if err != nil {
		return nil, err
	}
	return c.get(ctx, "/v1/"+venue+"/markets/"+symbol+suffix, queryOf(args, query...))
}

// account reads one customer account, or the part of it under suffix, passing the named query arguments on.
func (c caller) account(ctx context.Context, args mcp.Args, suffix string, query []string) (any, error) {
	venue, err := venueOf(args)
	if err != nil {
		return nil, err
	}
	account, err := segment(args, argAccount)
	if err != nil {
		return nil, err
	}
	return c.get(ctx, "/v1/"+venue+"/accounts/"+account+suffix, queryOf(args, query...))
}

// send posts an order body built from the given arguments to the venue path, through write with the idempotency key when keyArg names one.
func (c caller) send(ctx context.Context, args mcp.Args, method, path string, params []mcp.Param, keyArg string) (any, error) {
	venue, err := venueOf(args)
	if err != nil {
		return nil, err
	}
	if err := requireAll(args, params); err != nil {
		return nil, err
	}
	body, err := orderBody(args)
	if err != nil {
		return nil, err
	}
	if keyArg == "" {
		reply, err := c.do(ctx, upstream.Request{Method: method, Path: "/v1/" + venue + path, Body: body})
		if err != nil {
			return nil, err
		}
		return json.RawMessage(reply.Body), nil
	}
	return c.write(ctx, args, method, "/v1/"+venue+path, body)
}

// write sends a body to a routing path with the call's idempotency key and returns routing's JSON as it is.
func (c caller) write(ctx context.Context, args mcp.Args, method, path string, body map[string]any) (any, error) {
	key, err := idempotencyKey(args)
	if err != nil {
		return nil, err
	}
	reply, err := c.do(ctx, upstream.Request{Method: method, Path: path, Body: body, IdempotencyKey: key})
	if err != nil {
		return nil, err
	}
	return json.RawMessage(reply.Body), nil
}

// route posts a routed order body built from the arguments to path, with the idempotency key read from keyArg when one is named.
func (c caller) route(ctx context.Context, args mcp.Args, path, keyArg string) (any, error) {
	body := map[string]any{}
	for _, name := range []string{argInstrument, argAccounts, "side", "size"} {
		if args.Query(name) == "" {
			return nil, httperror.BadRequest(name + " is required")
		}
	}
	accounts := []string{}
	for _, a := range strings.Split(args.Query(argAccounts), ",") {
		if a = strings.TrimSpace(a); a != "" {
			accounts = append(accounts, a)
		}
	}
	body["instrument"], body["accounts"], body["side"], body["size"] = args.Query(argInstrument), accounts, args.Query("side"), args.Query("size")
	for arg, field := range map[string]string{"slippage": "slippage", argClientID: "clientId"} {
		if v := args.Query(arg); v != "" {
			body[field] = v
		}
	}
	req := upstream.Request{Method: http.MethodPost, Path: path, Body: body}
	if keyArg != "" {
		key, err := idempotencyKey(args)
		if err != nil {
			return nil, err
		}
		req.IdempotencyKey = key
	}
	reply, err := c.do(ctx, req)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(reply.Body), nil
}

// get reads a routing path and returns its JSON as it is.
func (c caller) get(ctx context.Context, path string, query url.Values) (any, error) {
	reply, err := c.do(ctx, upstream.Request{Method: http.MethodGet, Path: path, Query: query})
	if err != nil {
		return nil, err
	}
	return json.RawMessage(reply.Body), nil
}

// do sends one request to routing with the caller's credentials and the channel token; without credentials the call is refused.
func (c caller) do(ctx context.Context, req upstream.Request) (upstream.Reply, error) {
	creds, ok := mcp.CredentialsFrom(ctx)
	if !ok || creds.Authorization == "" {
		return upstream.Reply{}, httperror.Unauthorized("unauthorized")
	}
	req.Header = http.Header{"Authorization": {creds.Authorization}}
	if creds.Origin != "" {
		req.Header.Set("Origin", creds.Origin)
	}
	if creds.BundleID != "" {
		req.Header.Set(apikey.BundleIDHeader, creds.BundleID)
	}
	if creds.IP != "" {
		req.Header.Set("X-Forwarded-For", creds.IP)
	}
	if c.channel != nil {
		token, err := c.channel()
		if err != nil {
			return upstream.Reply{}, fmt.Errorf("trading: signing the channel token: %w", err)
		}
		req.Header.Set(ChannelHeader, token)
	}
	reply, err := c.routing.Do(ctx, req)
	if he, ok := errors.AsType[*httperror.Error](err); ok && he.Code == middleware.CodeOutcomeUnknown {
		return reply, outcomeUnknown(he.Message)
	}
	if err != nil {
		return reply, err
	}
	if reply.Status == http.StatusAccepted {
		var parsed httperror.Response
		_ = json.Unmarshal(reply.Body, &parsed)
		return reply, outcomeUnknown(parsed.Error.Message)
	}
	return reply, nil
}

// outcomeUnknown is the error an agent gets when the venue may have received a write but routing could not confirm what happened.
func outcomeUnknown(msg string) error {
	if msg == "" {
		msg = "the venue received the request but the result is unclear"
	}
	return httperror.New(http.StatusAccepted, middleware.CodeOutcomeUnknown, msg+"; check open orders, fills or the account first, then retry with a new idempotency_key only if the order is not there")
}

// venueOf reads the venue argument and refuses one routing does not serve.
func venueOf(args mcp.Args) (string, error) {
	venue := args.Query(argVenue)
	if !slices.Contains(marketsync.Venues(), venue) {
		return "", httperror.BadRequest("venue must be one of " + strings.Join(marketsync.Venues(), ", "))
	}
	return venue, nil
}

// segment reads a required argument that goes into the URL path and escapes it, refusing values that would change the path.
func segment(args mcp.Args, name string) (string, error) {
	value := args.Query(name)
	if value == "" || value == "." || value == ".." {
		return "", httperror.BadRequest(name + " is required")
	}
	return strings.ReplaceAll(url.PathEscape(value), ":", "%3A"), nil
}

// queryOf copies the named arguments that were sent into a query string.
func queryOf(args mcp.Args, names ...string) url.Values {
	query := url.Values{}
	for _, name := range names {
		if v := args.Query(name); v != "" {
			query.Set(name, v)
		}
	}
	return query
}

// requireAll refuses a call that leaves out any required argument.
func requireAll(args mcp.Args, params []mcp.Param) error {
	for _, p := range params {
		if p.Required && args.Query(p.Name) == "" {
			return httperror.BadRequest(p.Name + " is required")
		}
	}
	return nil
}

// orderBody builds routing's order body from the order arguments that were sent.
func orderBody(args mcp.Args) (map[string]any, error) {
	body := map[string]any{}
	for _, f := range orderFields {
		if v := args.Query(f.arg); v != "" {
			body[f.field] = v
		}
	}
	if raw := args.Query(argReduceOnly); raw != "" {
		reduceOnly, err := strconv.ParseBool(raw)
		if err != nil {
			return nil, httperror.BadRequest(argReduceOnly + " must be true or false")
		}
		body["reduceOnly"] = reduceOnly
	}
	if v := args.Query(argOrderID); v != "" {
		body["orderId"] = v
	}
	return body, nil
}

// idempotencyKey reads the required idempotency key of a write.
func idempotencyKey(args mcp.Args) (string, error) {
	key := args.Query(argIdempotencyKey)
	if key == "" || len(key) > maxIdempotencyKey {
		return "", httperror.BadRequest(argIdempotencyKey + " is required and must be at most 255 bytes")
	}
	return key, nil
}
