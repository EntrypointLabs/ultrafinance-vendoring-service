// Reads one venue's market list from routing's GET /v1/{venue}/markets with a short-lived service token signed by this
// service. A non-200 reply, one over maxReplyBytes or one that is not a JSON list fails the venue. Figures and the
// listing time are read tolerantly, so an odd value becomes empty instead of failing the venue, extra.usdEstimated
// counts only when it is true or "true", and extra.assetClass is kept as the market's asset class.

package marketsync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/shopspring/decimal"
)

// maxReplyBytes is the largest market list routing may send for one venue.
const maxReplyBytes = 32 << 20

// errMalformed marks a market list that could not be read or does not make sense.
var errMalformed = errors.New("marketsync: malformed market list")

// Fetcher returns the markets routing lists for one venue.
type Fetcher interface {
	Markets(ctx context.Context, venue string) ([]RoutedMarket, error)
}

// RoutedMarket is one market as routing lists it, with only the fields the catalog keeps.
type RoutedMarket struct {
	Venue           string          `json:"venue"`
	Symbol          string          `json:"symbol"`
	Kind            string          `json:"kind"`
	MaxLeverage     json.RawMessage `json:"maxLeverage"`
	Status          string          `json:"status"`
	ClosesAt        looseTime       `json:"closesAt"`
	Volume24hUSD    looseNumber     `json:"volume24hUsd"`
	LiquidityUSD    looseNumber     `json:"liquidityUsd"`
	OpenInterestUSD looseNumber     `json:"openInterestUsd"`
	ListedAt        looseTime       `json:"listedAt"`
	Extra           json.RawMessage `json:"extra"`
}

// looseNumber is a figure sent as a JSON number or string; anything else, or a negative value, reads as empty.
type looseNumber struct {
	Value *decimal.Decimal
}

// UnmarshalJSON keeps the number when it reads as a non-negative decimal and leaves it empty otherwise.
func (n *looseNumber) UnmarshalJSON(raw []byte) error {
	n.Value = nil
	d, ok := parseNumber(raw)
	if ok && !d.IsNegative() {
		n.Value = &d
	}
	return nil
}

// looseTime is a time sent as RFC 3339 text or as Unix seconds or milliseconds; anything else reads as empty.
type looseTime struct {
	Value *time.Time
}

// UnmarshalJSON keeps the time when it can be read and leaves it empty otherwise.
func (t *looseTime) UnmarshalJSON(raw []byte) error {
	t.Value = nil
	var text string
	if json.Unmarshal(raw, &text) == nil {
		if at, err := time.Parse(time.RFC3339Nano, text); err == nil {
			at = at.UTC()
			t.Value = &at
		}
		return nil
	}
	n, err := strconv.ParseInt(string(bytes.TrimSpace(raw)), 10, 64)
	if err != nil || n <= 0 {
		return nil
	}
	at := time.Unix(n, 0).UTC()
	if n > 1e12 {
		at = time.UnixMilli(n).UTC()
	}
	t.Value = &at
	return nil
}

// usdEstimated reports whether routing marked a market's dollar figures as estimates, with extra.usdEstimated true or "true".
func usdEstimated(extra json.RawMessage) bool {
	var fields struct {
		USDEstimated json.RawMessage `json:"usdEstimated"`
	}
	if json.Unmarshal(extra, &fields) != nil {
		return false
	}
	flag := string(bytes.TrimSpace(fields.USDEstimated))
	return flag == "true" || flag == `"true"`
}

// maxAssetClassLen is the longest asset class name the catalog keeps.
const maxAssetClassLen = 32

// assetClass returns the lowercase asset class routing named in extra.assetClass, such as equities, or nil when there is none or it is too long.
func assetClass(extra json.RawMessage) *string {
	var fields struct {
		AssetClass string `json:"assetClass"`
	}
	if json.Unmarshal(extra, &fields) != nil {
		return nil
	}
	class := strings.ToLower(strings.TrimSpace(fields.AssetClass))
	if class == "" || len(class) > maxAssetClassLen {
		return nil
	}
	return &class
}

// parseNumber reads a decimal written as a JSON number or a JSON string.
func parseNumber(raw []byte) (decimal.Decimal, bool) {
	text := string(bytes.TrimSpace(raw))
	var quoted string
	if json.Unmarshal(raw, &quoted) == nil {
		text = strings.TrimSpace(quoted)
	}
	if text == "" || text == "null" {
		return decimal.Decimal{}, false
	}
	d, err := decimal.NewFromString(text)
	return d, err == nil
}

// Client calls the routing service for market lists.
type Client struct {
	base string
	http *http.Client
}

// NewClient returns a client for the routing service at baseURL that sends requests through h, whose transport adds the service token.
func NewClient(baseURL string, h *http.Client) *Client {
	return &Client{base: strings.TrimRight(baseURL, "/"), http: h}
}

// Markets fetches every market routing lists for venue and refuses a reply that is not a 200 JSON list.
func (c *Client) Markets(ctx context.Context, venue string) ([]RoutedMarket, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/v1/"+url.PathEscape(venue)+"/markets", nil)
	if err != nil {
		return nil, fmt.Errorf("marketsync: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("marketsync: routing %s markets: %w", venue, err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxReplyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("marketsync: read routing %s markets: %w", venue, err)
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("marketsync: routing %s markets answered %d", venue, res.StatusCode)
	}
	if len(body) > maxReplyBytes {
		return nil, fmt.Errorf("%w: routing %s markets is over %d bytes", errMalformed, venue, maxReplyBytes)
	}
	var out []RoutedMarket
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("%w: routing %s markets: %v", errMalformed, venue, err)
	}
	if out == nil {
		return nil, fmt.Errorf("%w: routing %s markets is not a list", errMalformed, venue)
	}
	return out, nil
}
