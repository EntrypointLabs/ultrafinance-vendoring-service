// The copy engine's read routes: the legs it copied or skipped, for the console and, one follow at a time, for the
// business's servers, and the app's copy totals and each trader's copy figures for both.

package copytrading

import (
	"context"
	"net/http"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the query names of the copy order list and how far back the totals look.
const (
	followQuery = "follow_id"
	statsWindow = 30 * 24 * time.Hour
)

// orders returns one page of the app's copy order legs.
func (s *service) orders(ctx context.Context, appID int, f orderFilter, page store.Page) ([]model.CopyOrder, error) {
	return listOrders(ctx, s.db, appID, f, page)
}

// stats returns the app's copy totals and whether its settings in force switch the engine on.
func (s *service) stats(ctx context.Context, appID int) (statsResponse, error) {
	out, err := copyTotals(ctx, s.db, appID, store.Now().Add(-statsWindow))
	if err != nil {
		return out, err
	}
	settings, err := settingsInForce(ctx, s.db, appID)
	out.EngineOn = err == nil && settings.FailureHandling != nil
	return out, nil
}

// traderStats returns one page of the app's traders with what the engine copied from each in the last 30 days.
func (s *service) traderStats(ctx context.Context, appID int, f traderFilter, page store.Page) ([]traderStatsResponse, error) {
	traders, err := listTraders(ctx, s.db, appID, f, page)
	if err != nil {
		return nil, err
	}
	ids := make([]uuid.UUID, 0, len(traders))
	for _, t := range traders {
		ids = append(ids, t.ID)
	}
	follows, err := traderFollowTotals(ctx, s.db, appID, ids)
	if err != nil {
		return nil, err
	}
	orders, err := traderOrderTotals(ctx, s.db, appID, ids, store.Now().Add(-statsWindow))
	if err != nil {
		return nil, err
	}
	followsOf := make(map[uuid.UUID]traderFollowTotal, len(follows))
	for _, f := range follows {
		followsOf[f.TraderID] = f
	}
	ordersOf := make(map[uuid.UUID]traderOrderTotal, len(orders))
	for _, o := range orders {
		ordersOf[o.TraderID] = o
	}
	out := make([]traderStatsResponse, 0, len(traders))
	for _, t := range traders {
		out = append(out, toTraderStatsResponse(t, followsOf[t.ID], ordersOf[t.ID]))
	}
	return out, nil
}

// listOrders replies with one page of the app's copy order legs; the follow filter can be made compulsory.
func (h *handler) listOrders(c *gin.Context, needFollow bool) {
	who, err := h.who(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	filter, err := orderFilterOf(c, needFollow)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.orders(c.Request.Context(), who.appID, filter, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, func(o model.CopyOrder) uuid.UUID { return o.ID }, toOrderResponse))
}

// orderFilterOf reads the follow and status filters of a copy order list.
func orderFilterOf(c *gin.Context, needFollow bool) (orderFilter, error) {
	var filter orderFilter
	var err error
	if filter.FollowID, err = httpapi.QueryID(c, followQuery); err != nil {
		return filter, err
	}
	if needFollow && filter.FollowID == uuid.Nil {
		return filter, httperror.BadRequest(followQuery + " is required")
	}
	filter.Status = c.Query(statusQuery)
	switch filter.Status {
	case "", orderPending, orderFilled, orderSkipped, orderUnknown:
		return filter, nil
	}
	return filter, httperror.BadRequest("status must be one of pending, filled, skipped, unknown")
}

// consoleListOrders replies with one page of the app's copy order legs for the console.
// @Summary List copied orders
// @Description Lists the legs the copy engine decided on, newest first, optionally narrowed by follow and status. A skipped leg carries its reason; a leg routing refused carries routing's code. unknown means routing could not say whether the order was placed.
// @Tags copy trading
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param follow_id query string false "Only legs of this follow"
// @Param status query string false "Only legs in this state" Enums(pending, filled, skipped, unknown)
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[copytrading.orderResponse]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/copy/orders [get]
func (h *handler) consoleListOrders(c *gin.Context) {
	h.listOrders(c, false)
}

// apiListOrders replies with one page of one follow's copy order legs.
// @Summary List a follow's copied orders
// @Description Lists the legs the copy engine decided on for one follow, newest first, optionally narrowed by status. Needs a secret key with the copy:read scope.
// @Tags copy trading
// @Produce json
// @Security APIKeyAuth
// @Param follow_id query string true "The follow whose legs to list"
// @Param status query string false "Only legs in this state" Enums(pending, filled, skipped, unknown)
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[copytrading.orderResponse]
// @Failure 400 {object} httperror.Response "Missing follow_id, invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the copy:read scope"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/orders [get]
func (h *handler) apiListOrders(c *gin.Context) {
	h.listOrders(c, true)
}

// showStats replies with the app's copy totals.
func (h *handler) showStats(c *gin.Context) {
	who, err := h.who(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.stats(c.Request.Context(), who.appID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// listTraderStats replies with one page of the app's traders and their copy figures, optionally in one status.
func (h *handler) listTraderStats(c *gin.Context) {
	who, err := h.who(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	status, err := traderStatusOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.traderStats(c.Request.Context(), who.appID, traderFilter{Status: status}, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, func(t traderStatsResponse) uuid.UUID { return t.TraderID }, func(t traderStatsResponse) traderStatsResponse { return t }))
}

// consoleStats replies with the app's copy totals.
// @Summary Copy trading totals
// @Description Returns the volume, fills, skipped and unknown legs the copy engine copied in the last 30 days, the copy fees accrued, settled and unfunded so far, and whether the settings in force switch the engine on.
// @Tags copy trading
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} statsResponse
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/copy/stats [get]
func (h *handler) consoleStats(c *gin.Context) {
	h.showStats(c)
}

// consoleTraderStats replies with one page of the app's traders and their copy figures for the console.
// @Summary Copy trading figures per trader
// @Description Lists the app's traders, newest first, each with its live copiers, the dollar amount they copy with (fixed and proportional follows; ratio follows have no amount), what the copy engine copied from the trader in the last 30 days, and the trader's own 30-day return, drawdown and fees earned. Optionally narrowed by status.
// @Tags copy trading
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param status query string false "Only traders in this state" Enums(in_review, listed, paused, delisted)
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[copytrading.traderStatsResponse]
// @Failure 400 {object} httperror.Response "Invalid status or page"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/copy/stats/traders [get]
func (h *handler) consoleTraderStats(c *gin.Context) {
	h.listTraderStats(c)
}

// keyStats answers GET /v1/copy/stats for an API key with the same figures as the console route.
// @Summary Copy trading totals
// @Description Returns the volume, fills, skipped and unknown legs the copy engine copied in the last 30 days, the copy fees accrued, settled and unfunded so far, and whether the settings in force switch the engine on. These are the totals the console shows. Needs a secret key with the copy:read scope.
// @Tags copy trading
// @Produce json
// @Security APIKeyAuth
// @Success 200 {object} statsResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the copy:read scope"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/stats [get]
func (h *handler) keyStats(c *gin.Context) {
	h.showStats(c)
}

// keyTraderStats answers GET /v1/copy/stats/traders for an API key with the same figures as the console route.
// @Summary Copy trading figures per trader
// @Description Lists the app's traders, newest first, each with its live copiers, the dollar amount they copy with (fixed and proportional follows; ratio follows have no amount), what the copy engine copied from the trader in the last 30 days, and the trader's own 30-day return, drawdown and fees earned. Optionally narrowed by status. Needs a secret key with the copy:read scope.
// @Tags copy trading
// @Produce json
// @Security APIKeyAuth
// @Param status query string false "Only traders in this state" Enums(in_review, listed, paused, delisted)
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[copytrading.traderStatsResponse]
// @Failure 400 {object} httperror.Response "Invalid status or page"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the copy:read scope"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/stats/traders [get]
func (h *handler) keyTraderStats(c *gin.Context) {
	h.listTraderStats(c)
}
