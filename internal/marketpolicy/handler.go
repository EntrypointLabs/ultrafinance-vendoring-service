// Routes for the new market policy. Members read an app's policies and its recently listed markets; saving a policy
// needs the admin role, like the app's market settings, and an Idempotency-Key, and is audited. Staff read listed
// events by state. App settings have no API key routes today, so the policy has none either.

package marketpolicy

import (
	"net/http"
	"slices"
	"strconv"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/shopspring/decimal"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// Register returns the module that adds the market policy routes served by w.
func Register(w *Worker) httpapi.Module {
	return func(d httpapi.Deps, r httpapi.Routes) {
		h := handler{d: d, w: w}
		g := r.Guards
		r.OrgApp.GET("/market-policy", h.getPolicies)
		r.OrgApp.PUT("/market-policy", g.Role(authn.RoleAdmin), g.Idempotency(), h.putPolicy)
		r.OrgApp.GET("/markets/new", h.listNew)
		r.Admin.GET("/markets/listed-events", h.listEvents)
	}
}

// handler turns requests into worker calls.
type handler struct {
	d httpapi.Deps
	w *Worker
}

// getPolicies shows the app's new market policy for every product.
// @Summary Show the new market policy
// @Description Lists the app's policy for perps, spot and predictions; saved is false for the default (notify about every new market of every venue). Any member may read.
// @Tags markets
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} httpapi.List[marketpolicy.PolicyView]
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/market-policy [get]
func (h handler) getPolicies(c *gin.Context) {
	app, ok := authn.App(c)
	if !ok {
		h.d.Fail(c, httperror.NotFound("app not found"))
		return
	}
	items, err := h.w.policiesOf(c.Request.Context(), app.AppID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.List[PolicyView]{Items: items})
}

// putPolicy saves the app's new market policy for one product.
// @Summary Save the new market policy for one product
// @Description Sets what happens when the catalog lists a new market of the product. mode notify (the default) tells the app by webhook; auto_all lists every new market for the app; auto_threshold lists it when it meets every min_* threshold given (at least one is needed); off does nothing. venues limits the policy to those venues (empty means all). notify holds the same thresholds as a filter on which markets the app is told about. A figure the venue did not send never meets a threshold. min_open_interest_usd is for perps only. A market is listed through the same rules as PUT on an app market, with the venue's leverage limit, lowered to the app's approved ceiling, as its cap. Needs the admin role and an Idempotency-Key; a replay answers the first reply, and saving the same policy again changes nothing. Audited as app.market_policy_updated.
// @Tags markets
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param Idempotency-Key header string true "Unique key that makes the request safe to retry"
// @Param request body PolicyRequest true "Policy for one product"
// @Success 200 {object} PolicyView
// @Failure 400 {object} httperror.Response "Invalid body or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 422 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/market-policy [put]
func (h handler) putPolicy(c *gin.Context) {
	app, ok := authn.App(c)
	user, signedIn := authn.Console(c)
	if !ok || !signedIn {
		h.d.Fail(c, httperror.NotFound("app not found"))
		return
	}
	var req PolicyRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	view, err := h.w.savePolicy(c.Request.Context(), app, authn.Actor(c), user.User.ID, req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

// listNew lists the markets the sync listed recently with what the app's policy did.
// @Summary List new markets
// @Description Markets the catalog sync listed in the last days (default MARKET_POLICY_WATCH_DAYS, at most 30), highest 24h volume first, then liquidity, then newest; a missing figure ranks last. Each shows the venue's figures, every decision the app's policy made (reason listed or trending; outcome enabled, notified or skipped with detail; notice none, sent, digest or digested), the app's own setting, and enable: the existing PUT on the app market, ready to send, while the market is not listed for the app. Any member may read.
// @Tags markets
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param days query int false "Days back, 1 to 30"
// @Param venue query string false "Only this venue"
// @Param product query string false "Only this product" Enums(perps, spot, predictions)
// @Param min_volume_24h_usd query string false "Only markets with at least this 24h volume in US dollars"
// @Param limit query int false "How many, 1 to 200 (default 50)"
// @Success 200 {object} httpapi.List[marketpolicy.NewMarketView]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/markets/new [get]
func (h handler) listNew(c *gin.Context) {
	app, ok := authn.App(c)
	if !ok {
		h.d.Fail(c, httperror.NotFound("app not found"))
		return
	}
	q, err := h.newQuery(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	items, err := h.w.listNew(c.Request.Context(), app, q)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.List[NewMarketView]{Items: items})
}

// newQuery checks the new markets list's query string.
func (h handler) newQuery(c *gin.Context) (newList, error) {
	days, err := intParam(c, "days", h.w.cfg.WatchDays, maxDays)
	if err != nil {
		return newList{}, err
	}
	limit, err := intParam(c, "limit", defaultListLimit, maxListLimit)
	if err != nil {
		return newList{}, err
	}
	q := newList{Limit: limit, Org: c.Param(authn.OrgParam), App: c.Param(authn.AppParam)}
	q.Filter = newFilter{Since: h.w.since(days), Venue: c.Query("venue"), Product: c.Query("product")}
	if q.Filter.Venue != "" && !venuePattern.MatchString(q.Filter.Venue) {
		return newList{}, httperror.BadRequest("venue is not a valid venue name")
	}
	if q.Filter.Product != "" && !isProduct(q.Filter.Product) {
		return newList{}, httperror.BadRequest("product must be perps, spot or predictions")
	}
	if raw := c.Query("min_volume_24h_usd"); raw != "" {
		v, err := decimal.NewFromString(raw)
		if err != nil || v.IsNegative() {
			return newList{}, httperror.BadRequest("min_volume_24h_usd must be a number of US dollars, not negative")
		}
		text := v.String()
		q.Filter.MinVolume = &text
	}
	return q, nil
}

// intParam reads a whole number query parameter between 1 and most, or def when it is absent.
func intParam(c *gin.Context, name string, def, most int) (int, error) {
	raw := c.Query(name)
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > most {
		return 0, httperror.BadRequest(name + " must be between 1 and " + strconv.Itoa(most))
	}
	return n, nil
}

// listEvents lists listed events in one state for staff.
// @Summary List market listed events
// @Description Any staff member. Lists market_listed_event rows newest first: pending (waiting or retrying, with last_error), failed (parked after MARKET_POLICY_MAX_ATTEMPTS, with last_error) or done.
// @Tags admin-markets
// @Produce json
// @Security StaffAuth
// @Param status query string false "Which events" Enums(pending, failed, done)
// @Param limit query int false "How many, 1 to 200 (default 50)"
// @Success 200 {object} httpapi.List[marketpolicy.EventView]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Router /admin/v1/markets/listed-events [get]
func (h handler) listEvents(c *gin.Context) {
	status := c.DefaultQuery("status", eventPending)
	if !slices.Contains([]string{eventPending, eventFailed, eventDone}, status) {
		h.d.Fail(c, httperror.BadRequest("status must be pending, failed or done"))
		return
	}
	limit, err := intParam(c, "limit", defaultListLimit, maxListLimit)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	items, err := h.w.events(c.Request.Context(), status, limit)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.List[EventView]{Items: items})
}
