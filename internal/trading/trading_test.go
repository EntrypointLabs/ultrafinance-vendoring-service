// Tests the trading tools against a fake routing service: every contract tool is offered with the right scope and
// schema, reads and writes reach the right routing path with the caller's own credentials, writes carry their
// idempotency key, bad arguments are refused before routing is called, and routing's refusals reach the agent.

package trading

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/stretchr/testify/require"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/mcp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// seen is one request the fake routing service received.
type seen struct {
	method, path, query string
	header              http.Header
	body                map[string]any
}

// fakeRouting is a routing stand-in that records each request and answers with a set status, body and headers.
type fakeRouting struct {
	mu     sync.Mutex
	calls  []seen
	status int
	reply  string
	header http.Header
}

// ServeHTTP records the request and writes the set answer.
func (f *fakeRouting) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	f.mu.Lock()
	f.calls = append(f.calls, seen{method: r.Method, path: r.URL.EscapedPath(), query: r.URL.RawQuery, header: r.Header.Clone(), body: body})
	status, reply, header := f.status, f.reply, f.header
	f.mu.Unlock()
	for k, v := range header {
		w.Header()[k] = v
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(reply))
}

// last returns the most recent request the fake received.
func (f *fakeRouting) last(t *testing.T) seen {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	require.NotEmpty(t, f.calls, "routing was not called")
	return f.calls[len(f.calls)-1]
}

// count returns how many requests the fake received.
func (f *fakeRouting) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// creds are the caller credentials every test call carries.
var creds = mcp.Credentials{Authorization: "Bearer uf_sk_live_abc.secret", Origin: "https://app.example", BundleID: "com.example.app", IP: "203.0.113.7"}

// channelToken stands in for this service's signer and returns the token every tool call carries to routing.
func channelToken() (string, error) {
	return "channel-token", nil
}

// newTools starts a fake routing that answers 200 with reply and returns it with the tools calling it.
func newTools(t *testing.T, reply string) (*fakeRouting, map[string]mcp.Tool) {
	t.Helper()
	fake := &fakeRouting{status: http.StatusOK, reply: reply}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	byName := map[string]mcp.Tool{}
	for _, tool := range Tools(upstream.Forwarding("routing", srv.URL, srv.Client()), channelToken)(httpapi.Deps{}) {
		byName[tool.Name] = tool
	}
	return fake, byName
}

// run calls a tool with the test credentials and returns its result as JSON text.
func run(t *testing.T, tool mcp.Tool, args mcp.Args) (string, error) {
	t.Helper()
	out, err := tool.Call(mcp.WithCredentials(context.Background(), creds), model.App{}, args)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(out)
	require.NoError(t, err)
	return string(raw), nil
}

// statusOf returns the HTTP status and code a tool call failed with.
func statusOf(t *testing.T, err error) (int, string) {
	t.Helper()
	var he *httperror.Error
	require.True(t, errors.As(err, &he), "error %v is not an HTTP error", err)
	return he.Status, he.Code
}

// TestToolsOffered checks every contract tool is offered with its scope, writes need a secret key and an idempotency key, and the venue lists its values.
func TestToolsOffered(t *testing.T) {
	_, tools := newTools(t, "{}")
	want := map[string]string{
		"list_venues": apikey.ScopeMarketsRead, "list_markets": apikey.ScopeMarketsRead, "get_market": apikey.ScopeMarketsRead,
		"get_ticker": apikey.ScopeMarketsRead, "get_orderbook": apikey.ScopeMarketsRead, "get_trades": apikey.ScopeMarketsRead,
		"get_candles": apikey.ScopeMarketsRead, "get_quote": apikey.ScopeTradingRead, "get_account": apikey.ScopeTradingRead,
		"list_open_orders": apikey.ScopeTradingRead, "list_fills": apikey.ScopeTradingRead,
		"place_order": apikey.ScopeTradingWrite, "cancel_order": apikey.ScopeTradingWrite,
		"list_route_instruments": apikey.ScopeMarketsRead, "get_route_quote": apikey.ScopeTradingRead, "place_routed_order": apikey.ScopeTradingWrite,
		"modify_order": apikey.ScopeTradingWrite, "claim_payout": apikey.ScopeTradingWrite,
	}
	require.Len(t, tools, len(want))
	for name, scope := range want {
		tool, ok := tools[name]
		require.True(t, ok, name)
		require.Equal(t, scope, tool.Scope, name)
		require.NotEmpty(t, tool.Description, name)
		write := scope == apikey.ScopeTradingWrite
		require.Equal(t, write, tool.Write, name)
		require.Equal(t, write, tool.Secret, name)
		hasKey := slices.ContainsFunc(tool.Params, func(p mcp.Param) bool { return p.Name == argIdempotencyKey && p.Required })
		require.Equal(t, write, hasKey, name)
		for _, p := range tool.Params {
			require.NotEmpty(t, p.Description, name+"."+p.Name)
			if p.Name == argVenue {
				require.Contains(t, p.Enum, "hyperliquid")
			}
		}
	}
}

// TestReadsForwardTheCaller checks reads reach the right routing path and query with the caller's own credentials and return routing's JSON.
func TestReadsForwardTheCaller(t *testing.T) {
	fake, tools := newTools(t, `{"last":"1.5"}`)
	out, err := run(t, tools["get_ticker"], mcp.Args{"venue": "hyperliquid", "symbol": "xyz:TSLA"})
	require.NoError(t, err)
	require.JSONEq(t, `{"last":"1.5"}`, out)
	got := fake.last(t)
	require.Equal(t, http.MethodGet, got.method)
	require.Equal(t, "/v1/hyperliquid/markets/xyz%3ATSLA/ticker", got.path)
	require.Equal(t, creds.Authorization, got.header.Get("Authorization"))
	require.Equal(t, creds.Origin, got.header.Get("Origin"))
	require.Equal(t, creds.BundleID, got.header.Get(apikey.BundleIDHeader))
	require.Equal(t, creds.IP, got.header.Get("X-Forwarded-For"))
	require.Equal(t, "channel-token", got.header.Get(ChannelHeader))

	_, err = run(t, tools["get_candles"], mcp.Args{"venue": "jupiter", "symbol": "SOL", "interval": "1m", "from": "1700000000", "ignored": "x"})
	require.NoError(t, err)
	require.Equal(t, "/v1/jupiter/markets/SOL/candles", fake.last(t).path)
	require.Equal(t, "from=1700000000&interval=1m", fake.last(t).query)

	_, err = run(t, tools["list_fills"], mcp.Args{"venue": "hyperliquid", "account": "0xAbC", "limit": "5"})
	require.NoError(t, err)
	require.Equal(t, "/v1/hyperliquid/accounts/0xAbC/fills", fake.last(t).path)
	require.Equal(t, "limit=5", fake.last(t).query)

	_, err = run(t, tools["list_venues"], mcp.Args{})
	require.NoError(t, err)
	require.Equal(t, "/v1/venues", fake.last(t).path)
}

// TestChannelToken checks a write carries the channel token, that no signer sends no header, and that a signer that fails stops the call before routing.
func TestChannelToken(t *testing.T) {
	fake, tools := newTools(t, `{"orderId":"9"}`)
	args := mcp.Args{"venue": "hyperliquid", "account": "0xabc", "symbol": "BTC", "side": "buy", "type": "market", "size": "1", "idempotency_key": "k1"}
	_, err := run(t, tools["place_order"], args)
	require.NoError(t, err)
	require.Equal(t, "channel-token", fake.last(t).header.Get(ChannelHeader))

	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	client := upstream.Forwarding("routing", srv.URL, srv.Client())
	ctx := mcp.WithCredentials(context.Background(), creds)
	_, err = caller{routing: client}.do(ctx, upstream.Request{Method: http.MethodGet, Path: "/v1/venues"})
	require.NoError(t, err)
	require.NotContains(t, fake.last(t).header, ChannelHeader)
	before := fake.count()
	broken := func() (string, error) { return "", errors.New("no key") }
	_, err = caller{routing: client, channel: broken}.do(ctx, upstream.Request{Method: http.MethodGet, Path: "/v1/venues"})
	require.Error(t, err)
	require.Equal(t, before, fake.count())
}

// TestListMarketsPages checks list_markets asks for 100 markets by default and hands back routing's next cursor.
func TestListMarketsPages(t *testing.T) {
	fake, tools := newTools(t, `[{"symbol":"BTC"}]`)
	fake.header = http.Header{"X-Next-Cursor": {"BTC"}}
	out, err := run(t, tools["list_markets"], mcp.Args{"venue": "hyperliquid"})
	require.NoError(t, err)
	require.JSONEq(t, `{"markets":[{"symbol":"BTC"}],"next_cursor":"BTC"}`, out)
	require.Equal(t, "limit=100", fake.last(t).query)
	_, err = run(t, tools["list_markets"], mcp.Args{"venue": "hyperliquid", "limit": "10", "cursor": "BTC"})
	require.NoError(t, err)
	require.Equal(t, "cursor=BTC&limit=10", fake.last(t).query)
}

// TestWritesCarryTheirKey checks place_order, cancel_order, modify_order and claim_payout send routing's body and the idempotency key, and get_quote sends no key.
func TestWritesCarryTheirKey(t *testing.T) {
	fake, tools := newTools(t, `{"orderId":"9","status":"open"}`)
	order := mcp.Args{"venue": "hyperliquid", "account": "0xabc", "symbol": "BTC", "side": "buy", "type": "limit", "size": "0.01", "price": "50000", "reduce_only": "true", "tif": "gtc", "take_profit": "60000", "idempotency_key": "k-1"}
	out, err := run(t, tools["place_order"], order)
	require.NoError(t, err)
	require.JSONEq(t, `{"orderId":"9","status":"open"}`, out)
	got := fake.last(t)
	require.Equal(t, http.MethodPost, got.method)
	require.Equal(t, "/v1/hyperliquid/orders", got.path)
	require.Equal(t, "k-1", got.header.Get(middleware.IdempotencyKeyHeader))
	require.Equal(t, map[string]any{"account": "0xabc", "symbol": "BTC", "side": "buy", "type": "limit", "size": "0.01", "price": "50000", "reduceOnly": true, "tif": "gtc", "takeProfit": "60000"}, got.body)

	_, err = run(t, tools["get_quote"], order)
	require.NoError(t, err)
	require.Equal(t, "/v1/hyperliquid/quote", fake.last(t).path)
	require.Empty(t, fake.last(t).header.Get(middleware.IdempotencyKeyHeader))

	_, err = run(t, tools["cancel_order"], mcp.Args{"venue": "hyperliquid", "account": "0xabc", "symbol": "BTC", "order_id": "9", "idempotency_key": "k-2"})
	require.NoError(t, err)
	got = fake.last(t)
	require.Equal(t, http.MethodDelete, got.method)
	require.Equal(t, "/v1/hyperliquid/orders", got.path)
	require.Equal(t, "k-2", got.header.Get(middleware.IdempotencyKeyHeader))
	require.Equal(t, map[string]any{"account": "0xabc", "symbol": "BTC", "orderId": "9"}, got.body)

	_, err = run(t, tools["modify_order"], mcp.Args{"venue": "hyperliquid", "account": "0xabc", "symbol": "BTC", "order_id": "9", "trigger_price": "49000", "idempotency_key": "k-3"})
	require.NoError(t, err)
	got = fake.last(t)
	require.Equal(t, http.MethodPatch, got.method)
	require.Equal(t, "/v1/hyperliquid/orders", got.path)
	require.Equal(t, "k-3", got.header.Get(middleware.IdempotencyKeyHeader))
	require.Equal(t, map[string]any{"account": "0xabc", "symbol": "BTC", "orderId": "9", "triggerPrice": "49000"}, got.body)

	_, err = run(t, tools["claim_payout"], mcp.Args{"venue": "jupiter_pm", "account": "7xKX", "symbol": "POLY-1:YES", "idempotency_key": "k-4"})
	require.NoError(t, err)
	got = fake.last(t)
	require.Equal(t, http.MethodPost, got.method)
	require.Equal(t, "/v1/jupiter_pm/accounts/7xKX/claim", got.path)
	require.Equal(t, "k-4", got.header.Get(middleware.IdempotencyKeyHeader))
	require.Equal(t, map[string]any{"symbol": "POLY-1:YES"}, got.body)
}

// TestRoutedTools checks the routed tools reach routing's route paths with the accounts as a list, and only the order carries the key.
func TestRoutedTools(t *testing.T) {
	fake, tools := newTools(t, `{"venue":"phoenix"}`)
	_, err := run(t, tools["list_route_instruments"], mcp.Args{})
	require.NoError(t, err)
	require.Equal(t, "/v1/route/instruments", fake.last(t).path)

	quote := mcp.Args{"instrument": "BTC-PERP", "accounts": "0xabc, SoLaccount", "side": "buy", "size": "0.01", "slippage": "0.01"}
	out, err := run(t, tools["get_route_quote"], quote)
	require.NoError(t, err)
	require.JSONEq(t, `{"venue":"phoenix"}`, out)
	got := fake.last(t)
	require.Equal(t, http.MethodPost, got.method)
	require.Equal(t, "/v1/route/quote", got.path)
	require.Empty(t, got.header.Get(middleware.IdempotencyKeyHeader))
	require.Equal(t, map[string]any{"instrument": "BTC-PERP", "accounts": []any{"0xabc", "SoLaccount"}, "side": "buy", "size": "0.01", "slippage": "0.01"}, got.body)

	order := mcp.Args{"instrument": "BTC-PERP", "accounts": "0xabc", "side": "sell", "size": "0.01", "client_id": "c-1", "idempotency_key": "k-9"}
	_, err = run(t, tools["place_routed_order"], order)
	require.NoError(t, err)
	got = fake.last(t)
	require.Equal(t, "/v1/route/orders", got.path)
	require.Equal(t, "k-9", got.header.Get(middleware.IdempotencyKeyHeader))
	require.Equal(t, map[string]any{"instrument": "BTC-PERP", "accounts": []any{"0xabc"}, "side": "sell", "size": "0.01", "clientId": "c-1"}, got.body)

	calls := fake.count()
	for name, args := range map[string]mcp.Args{
		"no instrument": {"accounts": "0xabc", "side": "buy", "size": "1", "idempotency_key": "k"},
		"no accounts":   {"instrument": "BTC-PERP", "side": "buy", "size": "1", "idempotency_key": "k"},
		"no key":        {"instrument": "BTC-PERP", "accounts": "0xabc", "side": "buy", "size": "1"},
	} {
		_, err := run(t, tools["place_routed_order"], args)
		status, _ := statusOf(t, err)
		require.Equal(t, http.StatusBadRequest, status, name)
	}
	require.Equal(t, calls, fake.count())
}

// TestBadArgumentsNeverReachRouting checks missing or bad arguments are refused with 400 before routing is called.
func TestBadArgumentsNeverReachRouting(t *testing.T) {
	fake, tools := newTools(t, "{}")
	order := mcp.Args{"venue": "hyperliquid", "account": "0xabc", "symbol": "BTC", "side": "buy", "type": "market", "size": "1", "idempotency_key": "k"}
	with := func(name, value string) mcp.Args {
		args := maps.Clone(order)
		args[name] = value
		if value == "" {
			delete(args, name)
		}
		return args
	}
	cases := map[string]struct {
		tool string
		args mcp.Args
	}{
		"unknown venue":           {"get_ticker", mcp.Args{"venue": "nowhere", "symbol": "BTC"}},
		"no symbol":               {"get_market", mcp.Args{"venue": "hyperliquid"}},
		"symbol leaves the path":  {"get_market", mcp.Args{"venue": "hyperliquid", "symbol": ".."}},
		"no account":              {"get_account", mcp.Args{"venue": "hyperliquid"}},
		"no interval":             {"get_candles", mcp.Args{"venue": "hyperliquid", "symbol": "BTC"}},
		"no idempotency key":      {"place_order", with(argIdempotencyKey, "")},
		"idempotency key long":    {"place_order", with(argIdempotencyKey, strings.Repeat("k", maxIdempotencyKey+1))},
		"no side":                 {"place_order", with("side", "")},
		"bad reduce_only":         {"place_order", with(argReduceOnly, "maybe")},
		"cancel without an id":    {"cancel_order", mcp.Args{"venue": "hyperliquid", "account": "0xabc", "symbol": "BTC", "idempotency_key": "k"}},
		"modify without a change": {"modify_order", mcp.Args{"venue": "hyperliquid", "account": "0xabc", "symbol": "BTC", "order_id": "9", "idempotency_key": "k"}},
		"claim without a symbol":  {"claim_payout", mcp.Args{"venue": "jupiter_pm", "account": "7xKX", "idempotency_key": "k"}},
		"claim without a key":     {"claim_payout", mcp.Args{"venue": "jupiter_pm", "account": "7xKX", "symbol": "POLY-1:YES"}},
	}
	for name, tc := range cases {
		_, err := run(t, tools[tc.tool], tc.args)
		require.Error(t, err, name)
		status, _ := statusOf(t, err)
		require.Equal(t, http.StatusBadRequest, status, name)
	}
	require.Zero(t, fake.count())

	_, err := tools["list_venues"].Call(context.Background(), model.App{}, mcp.Args{})
	status, _ := statusOf(t, err)
	require.Equal(t, http.StatusUnauthorized, status, "a call without caller credentials is refused")
	require.Zero(t, fake.count())
}

// TestRoutingRefusalsReachTheAgent checks routing's refusals and failures keep their status and code, and an unconfirmed write is an error, not a success.
func TestRoutingRefusalsReachTheAgent(t *testing.T) {
	fake, tools := newTools(t, `{"error":{"code":"test_key_read_only","message":"test keys cannot trade"}}`)
	order := mcp.Args{"venue": "hyperliquid", "account": "0xabc", "symbol": "BTC", "side": "buy", "type": "market", "size": "1", "idempotency_key": "k"}
	for _, in := range []int{http.StatusForbidden, http.StatusUnauthorized, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusGatewayTimeout} {
		fake.mu.Lock()
		fake.status = in
		fake.mu.Unlock()
		_, err := run(t, tools["place_order"], order)
		status, code := statusOf(t, err)
		require.Equal(t, in, status, "routing %d", in)
		require.Equal(t, "test_key_read_only", code, "routing %d", in)
	}

	fake.mu.Lock()
	fake.status = http.StatusAccepted
	fake.reply = `{"error":{"code":"outcome_unknown","message":"order submitted but not confirmed"}}`
	fake.mu.Unlock()
	for _, name := range []string{"place_order", "cancel_order"} {
		args := maps.Clone(order)
		args["order_id"] = "9"
		_, err := run(t, tools[name], args)
		status, code := statusOf(t, err)
		require.Equal(t, http.StatusAccepted, status, name)
		require.Equal(t, middleware.CodeOutcomeUnknown, code, name)
		require.ErrorContains(t, err, "order submitted but not confirmed", name)
		require.ErrorContains(t, err, "then retry with a new idempotency_key", name)
	}

	fake.mu.Lock()
	fake.status = http.StatusInternalServerError
	fake.reply = `{"error":{"code":"outcome_unknown","message":"an earlier attempt crashed after it started"}}`
	fake.mu.Unlock()
	_, err := run(t, tools["place_order"], order)
	status, code := statusOf(t, err)
	require.Equal(t, http.StatusAccepted, status, "a crashed write is shown to the agent, not hidden as a 500")
	require.Equal(t, middleware.CodeOutcomeUnknown, code)
	require.ErrorContains(t, err, "crashed after it started")
}
