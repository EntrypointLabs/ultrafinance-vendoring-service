// The console handlers of the Overview and trading Analytics pages, the Analytics page's open interest, liquidations
// and cohorts included. They work out the app from what the sign-in checks saved, check the range and reply with JSON.

package dashboard

import (
	"context"
	"net/http"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// handler serves the Overview and trading Analytics routes.
type handler struct {
	d   httpapi.Deps
	svc *service
}

// overview replies with the app's Overview page.
// @Summary Get the overview
// @Description The Overview page in one read. last_24h and previous_24h are the app's settled trades in the last 24 hours and the 24 before: distinct traders, and per product (perps, spot, predictions, other) trades, traders, volume, the business's fees and the venues' fees. days is every UTC day of the last 30, oldest first, empty days included; venues are those 30 days per venue. Trades are Hyperliquid and Phoenix fills as the ledger recorded them and Solana swaps; volume is the USDC notional traded, recorded per fill, and is null only when none of the group's trades recorded it, such as fills settled before fill notionals were recorded. Amounts are strings of USDC base units. treasury is the app's balances per unit now. health is the last 24 hours of API requests sent with the app's keys (count, server errors, server error rate and median time taken) and webhook delivery attempts that got no 2xx response. Any member may read. Answers 503 wallet_not_configured when this service has no WALLET_URL, and 502 upstream_error when the wallet fails.
// @Tags dashboard
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} dashboard.OverviewView
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/overview [get]
func (h *handler) overview(c *gin.Context) {
	app, ok := authn.App(c)
	if !ok {
		h.d.Fail(c, httperror.NotFound("app not found"))
		return
	}
	out, err := h.svc.overview(c.Request.Context(), app.AppID, store.Now())
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// tradingAnalytics replies with the app's trading analytics for the asked range.
// @Summary Get trading analytics
// @Description The trading Analytics page for the last 7, 30, 90 or 365 UTC days ending today. current is the range and previous the same number of days just before it, each with distinct traders and, per product (perps, spot, predictions, other), trades, traders, volume, the business's fees and the venues' fees. venues are the range per venue, and days every UTC day of the range, oldest first, empty days included. Trades are Hyperliquid and Phoenix fills as the ledger recorded them and Solana swaps; volume is the USDC notional traded, recorded per fill, and is null only when none of the group's trades recorded it, such as fills settled before fill notionals were recorded. Amounts are strings of USDC base units. Any member may read. Answers 503 wallet_not_configured when this service has no WALLET_URL, and 502 upstream_error when the wallet fails.
// @Tags dashboard
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param range query string false "7d, 30d, 90d or 365d (default 30d)"
// @Success 200 {object} dashboard.TradingAnalyticsView
// @Failure 400 {object} httperror.Response "Unknown range"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/trading-analytics [get]
func (h *handler) tradingAnalytics(c *gin.Context) {
	ranged(h, c, h.svc.tradingAnalytics)
}

// openInterest replies with the app's customers' open perp positions and every day of the asked range.
// @Summary Get open interest
// @Description The open interest card of the Analytics page: the notional of your customers' open Hyperliquid and Phoenix perp positions, long and short, read from the venues every 15 minutes or so. as_of is when the latest reading was taken (null before the first), now the latest reading of each venue added up, venues the latest reading per venue with its time, and markets the ten biggest markets of those readings. days is every UTC day of the last 7, 30, 90 or 365 ending today, oldest first, with the day's last reading in total and per venue; read is false for a day with no reading, whose figures are zero. Amounts are strings of USDC base units. Any member may read. Answers 503 wallet_not_configured when this service has no WALLET_URL, and 502 upstream_error when the wallet fails.
// @Tags dashboard
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param range query string false "7d, 30d, 90d or 365d (default 30d)"
// @Success 200 {object} dashboard.OpenInterestView
// @Failure 400 {object} httperror.Response "Unknown range"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/trading-analytics/open-interest [get]
func (h *handler) openInterest(c *gin.Context) {
	ranged(h, c, h.svc.openInterest)
}

// liquidations replies with the app's customers' liquidations over the asked range.
// @Summary Get liquidations
// @Description The liquidations card of the Analytics page: your customers' Hyperliquid and Phoenix positions the venue closed by force in the last 7, 30, 90 or 365 UTC days ending today, as settlement recorded them from the liquidated fills. The fills a venue made at one moment for one account and market count as one liquidation. total, venues and markets (the ten biggest) give the count and the notional of long and short positions closed; days is every UTC day of the range, oldest first, empty days included; recent is the latest twenty with the customer, venue, market, side, size in the coin, average price, notional and time. Amounts are strings of USDC base units. Any member may read. Answers 503 wallet_not_configured when this service has no WALLET_URL, and 502 upstream_error when the wallet fails.
// @Tags dashboard
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param range query string false "7d, 30d, 90d or 365d (default 30d)"
// @Success 200 {object} dashboard.LiquidationsView
// @Failure 400 {object} httperror.Response "Unknown range"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/trading-analytics/liquidations [get]
func (h *handler) liquidations(c *gin.Context) {
	ranged(h, c, h.svc.liquidations)
}

// cohorts replies with the app's customers grouped by signup week or month over the asked range.
// @Summary Get signup cohorts
// @Description The cohorts card of the Analytics page: your customers grouped by the UTC week (from Monday) they signed up for the 7, 30 and 90 day ranges, or the month for 365d, from the period holding the range's first day up to today, oldest first, every period present. Each cohort gives how many signed up, how many traded since, the USDC they traded, and in active how many of them traded in each period from their signup period (index 0) on. Trades are the fills and Solana swaps settlement recorded. Amounts are strings of USDC base units. Any member may read. Answers 503 wallet_not_configured when this service has no WALLET_URL, and 502 upstream_error when the wallet fails.
// @Tags dashboard
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param range query string false "7d, 30d, 90d or 365d (default 30d)"
// @Success 200 {object} dashboard.CohortsView
// @Failure 400 {object} httperror.Response "Unknown range"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/trading-analytics/cohorts [get]
func (h *handler) cohorts(c *gin.Context) {
	ranged(h, c, h.svc.cohorts)
}

// ranged works out the app and checks the range, then replies with what build makes of them.
func ranged[T any](h *handler, c *gin.Context, build func(context.Context, int, string, time.Time) (T, error)) {
	app, ok := authn.App(c)
	if !ok {
		h.d.Fail(c, httperror.NotFound("app not found"))
		return
	}
	name := c.DefaultQuery(rangeQuery, defaultRange)
	if _, ok := ranges[name]; !ok {
		h.d.Fail(c, httperror.BadRequest("range must be 7d, 30d, 90d or 365d"))
		return
	}
	out, err := build(c.Request.Context(), app.AppID, name, store.Now())
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}
