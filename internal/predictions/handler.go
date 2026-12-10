// Handlers for the venue switches and the routing pass-through. The app and caller come from what the sign-in
// checks saved on the request. The pass-through refuses venues the console does not offer or shows as coming soon, and replies with
// routing's JSON as it came, after checking it is a list (markets) or an object (ticker).

package predictions

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// nextCursorHeader is the header routing names the next page of markets in.
const nextCursorHeader = "X-Next-Cursor"

// jsonContentType is the content type of every passed-on reply.
const jsonContentType = "application/json; charset=utf-8"

// handler turns requests into service calls and writes the replies.
type handler struct {
	d   httpapi.Deps
	svc *service
}

// listVenues lists the app's prediction venue switches.
// @Summary List prediction venue switches
// @Description Lists every prediction venue the console offers (world, jupiter_pm) and whether the app has it switched on. A venue never set is off with updated_at null. World is coming soon: it is listed with coming_soon true and is always off. Any member may read.
// @Tags predictions
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} httpapi.List[predictions.VenueView]
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/prediction-venues [get]
func (h *handler) listVenues(c *gin.Context) {
	app, ok := authn.App(c)
	if !ok {
		h.d.Fail(c, httperror.NotFound("app not found"))
		return
	}
	items, err := h.svc.listVenues(c.Request.Context(), app.AppID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.List[VenueView]{Items: items})
}

// internalVenues lists the app's prediction venue switches for another backend service.
// @Summary List prediction venue switches (internal)
// @Description Lists every prediction venue the console offers (world, jupiter_pm) and whether the app has it switched on; a venue never set is off, and a coming soon venue (World today) is always off. The wallet service reads it before signing a prediction order and refuses a venue that is off. The app is named by its number or its public id. Needs a service token with the vendoring:read scope.
// @Tags internal predictions
// @Produce json
// @Security ServiceAuth
// @Param app_id path string true "App number or public id"
// @Success 200 {object} httpapi.List[predictions.VenueState]
// @Failure 401 {object} httperror.Response "Missing or invalid credentials"
// @Failure 403 {object} httperror.Response "Caller may not do this"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /internal/v1/apps/{app_id}/prediction-venues [get]
func (h *handler) internalVenues(c *gin.Context) {
	app, ok := authn.App(c)
	if !ok {
		h.d.Fail(c, httperror.NotFound("app not found"))
		return
	}
	views, err := h.svc.listVenues(c.Request.Context(), app.AppID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	items := make([]VenueState, 0, len(views))
	for _, v := range views {
		items = append(items, VenueState{Venue: v.Venue, Enabled: v.Enabled})
	}
	c.JSON(http.StatusOK, httpapi.List[VenueState]{Items: items})
}

// setVenue switches one prediction venue on or off for the app.
// @Summary Switch a prediction venue on or off
// @Description Switches one prediction venue on or off for the app. Sending the value the venue already has changes nothing. Turning a venue off keeps the app's own market picks. A coming soon venue (World today) cannot be switched on: that answers 422 venue_coming_soon. Needs the admin role, a recent second factor and an Idempotency-Key; a replay returns the first response. Audited as app.prediction_venue_enabled or app.prediction_venue_disabled.
// @Tags predictions
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param venue path string true "Prediction venue" Enums(world, jupiter_pm)
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body venueRequest true "Whether the venue is on"
// @Success 200 {object} VenueView
// @Failure 400 {object} httperror.Response "Invalid body or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an admin, or a recent second factor check is required"
// @Failure 404 {object} httperror.Response "Unknown app or venue"
// @Failure 409 {object} httperror.Response "The app is closed, or the Idempotency-Key is still running"
// @Failure 422 {object} httperror.Response "The venue is coming soon"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/prediction-venues/{venue} [put]
func (h *handler) setVenue(c *gin.Context) {
	app, ok := authn.App(c)
	if !ok {
		h.d.Fail(c, httperror.NotFound("app not found"))
		return
	}
	venue := c.Param(venueParam)
	if !isVenue(venue) {
		h.d.Fail(c, httperror.NotFound("unknown prediction venue"))
		return
	}
	var req venueRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.setVenue(c.Request.Context(), app, authn.Actor(c), authn.ConsoleUserID(c), venue, *req.Enabled)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// markets passes on routing's market list for one prediction venue.
// @Summary List a prediction venue's markets
// @Description Passes on routing's GET /v1/{venue}/markets unchanged: every market (each outcome of a prediction is its own market, symbol <market>:YES or <market>:NO) with its title, status, closesAt and figures (volume24hUsd, openInterestUsd, volume24hContracts, openInterestContracts, liquidityUsd, listedAt; null when the venue gives none). Prices come from the ticker route. Without limit the whole list is returned; with limit, X-Next-Cursor names the next page. Any signed-in console user may read. A coming soon venue (World today) answers 422 venue_coming_soon. Answers 503 routing_not_configured when this service has no ROUTING_URL, and 502 upstream_error when routing fails.
// @Tags predictions
// @Produce json
// @Security SessionAuth
// @Param venue path string true "Prediction venue" Enums(world, jupiter_pm)
// @Param limit query int false "Markets per page; omit for the whole list"
// @Param cursor query string false "X-Next-Cursor of the previous page"
// @Success 200 {array} predictions.RoutingMarket
// @Header 200 {string} X-Next-Cursor "Cursor of the next page; absent on the last page"
// @Failure 400 {object} httperror.Response "Invalid limit or cursor"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown venue"
// @Failure 422 {object} httperror.Response "The venue is coming soon"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 501 {object} httperror.Response "Routing does not support this on the venue"
// @Failure 502 {object} httperror.Response "Routing failed"
// @Failure 503 {object} httperror.Response "Routing or the venue is not configured"
// @Router /console/v1/routing/v1/{venue}/markets [get]
func (h *handler) markets(c *gin.Context) {
	venue, ok := h.venue(c)
	if !ok {
		return
	}
	query := url.Values{}
	if raw := c.Query("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err != nil || n < 1 {
			h.d.Fail(c, httperror.BadRequest("limit must be a positive whole number"))
			return
		}
		query.Set("limit", raw)
	}
	if cursor := c.Query("cursor"); cursor != "" {
		query.Set("cursor", cursor)
	}
	reply, err := h.svc.markets(c.Request.Context(), venue, query)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	if next := reply.Header.Get(nextCursorHeader); next != "" {
		c.Header(nextCursorHeader, next)
	}
	h.pass(c, reply, '[')
}

// ticker passes on routing's ticker for one market of a prediction, perps or spot venue.
// @Summary Get a market's ticker
// @Description Passes on routing's GET /v1/{venue}/markets/{symbol}/ticker unchanged: best bid and ask, mark and last price of one market, on a prediction venue (one outcome market) or a perps or spot venue. URL-encode a symbol holding a colon. Any signed-in console user may read. A coming soon venue (World today) answers 422 venue_coming_soon. Answers 503 routing_not_configured when this service has no ROUTING_URL, and 502 upstream_error when routing fails.
// @Tags predictions
// @Produce json
// @Security SessionAuth
// @Param venue path string true "Venue" Enums(world, jupiter_pm, hyperliquid, phoenix, jupiter)
// @Param symbol path string true "Market symbol, for example 0xabc:YES or BTC"
// @Success 200 {object} predictions.RoutingTicker
// @Failure 400 {object} httperror.Response "Invalid symbol"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown venue or market"
// @Failure 422 {object} httperror.Response "The venue is coming soon"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 501 {object} httperror.Response "Routing does not support this on the venue"
// @Failure 502 {object} httperror.Response "Routing failed"
// @Failure 503 {object} httperror.Response "Routing or the venue is not configured"
// @Router /console/v1/routing/v1/{venue}/markets/{symbol}/ticker [get]
func (h *handler) ticker(c *gin.Context) {
	venue := c.Param(venueParam)
	if !isTickerVenue(venue) {
		h.d.Fail(c, httperror.NotFound("unknown venue"))
		return
	}
	if IsComingSoon(venue) {
		h.d.Fail(c, errComingSoon)
		return
	}
	symbol := c.Param(symbolParam)
	if symbol == "" {
		h.d.Fail(c, httperror.BadRequest("symbol is required"))
		return
	}
	reply, err := h.svc.ticker(c.Request.Context(), venue, symbol)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	h.pass(c, reply, '{')
}

// venue reads the venue from the URL and answers 404 when the console does not offer it and 422 when it is coming soon.
func (h *handler) venue(c *gin.Context) (string, bool) {
	venue := c.Param(venueParam)
	if !isVenue(venue) {
		h.d.Fail(c, httperror.NotFound("unknown prediction venue"))
		return "", false
	}
	if IsComingSoon(venue) {
		h.d.Fail(c, errComingSoon)
		return "", false
	}
	return venue, true
}

// pass sends routing's reply on unchanged once it is valid JSON starting with the expected bracket.
func (h *handler) pass(c *gin.Context, reply upstream.Reply, first byte) {
	body := bytes.TrimSpace(reply.Body)
	if len(body) == 0 || body[0] != first || !json.Valid(body) {
		h.d.Fail(c, httperror.New(http.StatusBadGateway, upstream.CodeUpstreamError, "routing service: unexpected reply"))
		return
	}
	c.Data(http.StatusOK, jsonContentType, body)
}

// keyListVenues answers GET /v1/prediction-venues for an API key with the same rules as the console route.
// @Summary List prediction venue switches
// @Description Lists every prediction venue the console offers (world, jupiter_pm) and whether the app has it switched on. A venue never set is off with updated_at null. World is coming soon: it is listed with coming_soon true and is always off. With an API key it needs a secret key with the markets:read scope.
// @Tags predictions
// @Produce json
// @Security APIKeyAuth
// @Success 200 {object} httpapi.List[predictions.VenueView]
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the markets:read scope"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/prediction-venues [get]
func (h *handler) keyListVenues(c *gin.Context) {
	h.listVenues(c)
}

// keySetVenue answers PUT /v1/prediction-venues/{venue} for an API key with the same rules as the console route.
// @Summary Switch a prediction venue on or off
// @Description Switches one prediction venue on or off for the app. Sending the value the venue already has changes nothing. Turning a venue off keeps the app's own market picks. A coming soon venue (World today) cannot be switched on: that answers 422 venue_coming_soon. Audited as app.prediction_venue_enabled or app.prediction_venue_disabled. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the markets:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags predictions
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param venue path string true "Prediction venue" Enums(world, jupiter_pm)
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body venueRequest true "Whether the venue is on"
// @Success 200 {object} VenueView
// @Failure 400 {object} httperror.Response "Invalid body or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the markets:write scope"
// @Failure 404 {object} httperror.Response "Unknown app or venue"
// @Failure 409 {object} httperror.Response "The app is closed, or the Idempotency-Key is still running"
// @Failure 422 {object} httperror.Response "The venue is coming soon"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/prediction-venues/{venue} [put]
func (h *handler) keySetVenue(c *gin.Context) {
	h.setVenue(c)
}
