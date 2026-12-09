// Serves the routes for an app's capabilities, products and markets, and for the global market catalog.
// Names in the URL and filters in the query are checked against fixed lists before the service is called.
// unpaged builds the reply for the short lists that are always returned whole.

package application

import (
	"net/http"
	"regexp"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// venuePattern is the shape a venue name must have, the same as the database rule.
var venuePattern = regexp.MustCompile(`^[a-z0-9_]{2,32}$`)

// isProduct reports whether the text names a product an app can switch on.
func isProduct(s string) bool {
	switch s {
	case "perps", "spot", "predictions", "copy_trading":
		return true
	}
	return false
}

// isMarketProduct reports whether the text names a product that has markets.
func isMarketProduct(s string) bool {
	return isProduct(s) && s != "copy_trading"
}

// isMarketStatus reports whether the text names a market status.
func isMarketStatus(s string) bool {
	switch s {
	case "listed", "reduce_only", marketDelisted:
		return true
	}
	return false
}

// marketID names a catalog row for paging.
func marketID(m model.Market) uuid.UUID {
	return m.ID
}

// appMarketID names an app's market row for paging.
func appMarketID(m model.AppMarket) uuid.UUID {
	return m.MarketID
}

// listCapabilities lists what the app has asked to offer and what was decided.
// @Summary List capabilities
// @Description Lists every capability the app has requested with the platform's decision, leverage ceiling and jurisdictions. Any member may read.
// @Tags app offering
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} httpapi.List[application.capabilityResponse]
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/capabilities [get]
func (h *handler) listCapabilities(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.listCapabilities(c.Request.Context(), app)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, unpaged(rows, newCapabilityResponse))
}

// requestCapability asks platform staff to approve a capability for the app.
// @Summary Request a capability
// @Description Requests a capability (perps, spot, predictions or copy_trading); it stays pending until platform staff decide. Needs the admin role. If the capability was already requested it is returned unchanged, except that a rejected capability is put back to pending. The body is optional.
// @Tags app offering
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param capability path string true "Capability name"
// @Param request body capabilityRequest false "Optional reference to supporting evidence"
// @Success 200 {object} capabilityResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response "The app is closed"
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/capabilities/{capability} [put]
func (h *handler) requestCapability(c *gin.Context) {
	app, by, err := appAndCaller(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	name := c.Param("capability")
	if !isProduct(name) {
		h.d.Fail(c, httperror.NotFound("unknown capability"))
		return
	}
	var req capabilityRequest
	if c.Request.ContentLength != 0 {
		if err := httpapi.Bind(c, &req); err != nil {
			h.d.Fail(c, err)
			return
		}
	}
	row, err := h.svc.requestCapability(c.Request.Context(), app, by, name, req.EvidenceRef)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newCapabilityResponse(row))
}

// listProducts lists the products the app has set up and whether each is on.
// @Summary List products
// @Description Lists the app's products and whether each is switched on. Any member may read.
// @Tags app offering
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} httpapi.List[application.productResponse]
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/products [get]
func (h *handler) listProducts(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.listProducts(c.Request.Context(), app)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, unpaged(rows, newProductResponse))
}

// setProduct switches one product on or off for the app.
// @Summary Switch a product on or off
// @Description Switches a product (perps, spot, predictions or copy_trading) on or off. Needs the admin role. The capability for the product must have been requested, and must be active to switch the product on, otherwise 422. Sending the same value again changes nothing.
// @Tags app offering
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param product path string true "Product name"
// @Param request body productRequest true "Whether the product is on"
// @Success 200 {object} productResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 422 {object} httperror.Response
// @Failure 409 {object} httperror.Response "The app is closed"
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/products/{product} [put]
func (h *handler) setProduct(c *gin.Context) {
	app, by, err := appAndCaller(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	name := c.Param("product")
	if !isProduct(name) {
		h.d.Fail(c, httperror.NotFound("unknown product"))
		return
	}
	var req productRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	row, err := h.svc.setProduct(c.Request.Context(), app, by, name, *req.Enabled)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newProductResponse(row))
}

// listCatalog lists the global market catalog.
// @Summary List the market catalog
// @Description Lists every market UltraFinance supports across venues, newest first, each with the 24h volume in US dollars the catalog sync last read from its venue (null until the venue reports one). Any signed-in console user may read.
// @Tags markets
// @Produce json
// @Param venue query string false "Only this venue"
// @Param product query string false "Only this product" Enums(perps, spot, predictions)
// @Param status query string false "Only this status" Enums(listed, reduce_only, delisted)
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next by the previous page"
// @Success 200 {object} httpapi.List[application.marketResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/markets [get]
func (h *handler) listCatalog(c *gin.Context) {
	f := marketFilter{Venue: c.Query("venue"), Product: c.Query("product"), Status: c.Query("status")}
	if f.Venue != "" && !venuePattern.MatchString(f.Venue) {
		h.d.Fail(c, httperror.BadRequest("venue is not a valid venue name"))
		return
	}
	if f.Product != "" && !isMarketProduct(f.Product) {
		h.d.Fail(c, httperror.BadRequest("product must be perps, spot or predictions"))
		return
	}
	if f.Status != "" && !isMarketStatus(f.Status) {
		h.d.Fail(c, httperror.BadRequest("status must be listed, reduce_only or delisted"))
		return
	}
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.listCatalog(c.Request.Context(), f, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, marketID, newMarketResponse))
}

// listMarkets lists the markets the app has chosen.
// @Summary List an app's markets
// @Description Lists the markets the app lists with their catalog details and the app's own leverage cap. Any member may read.
// @Tags markets
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next by the previous page"
// @Success 200 {object} httpapi.List[application.appMarketResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/markets [get]
func (h *handler) listMarkets(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, catalog, err := h.svc.listMarkets(c.Request.Context(), app, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, appMarketID, func(row model.AppMarket) appMarketResponse {
		return newAppMarketResponse(row, catalog[row.MarketID])
	}))
}

// setMarket lists or unlists one market for the app.
// @Summary List or unlist a market
// @Description Sets whether the app lists a market and the app's own leverage cap for it; leaving max_leverage out removes the cap. Needs the admin role. The market must exist and not be delisted to be enabled, the app must have the market's product set up, and max_leverage may not be above the venue's maximum or the ceiling approved for the app. Sending the same values again changes nothing.
// @Tags markets
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param market_id path string true "Market id"
// @Param request body marketRequest true "Listing and leverage cap"
// @Success 200 {object} appMarketResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 422 {object} httperror.Response
// @Failure 409 {object} httperror.Response "The app is closed"
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/markets/{market_id} [put]
func (h *handler) setMarket(c *gin.Context) {
	app, by, err := appAndCaller(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	id, err := httpapi.ParamID(c, "market_id")
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req marketRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	row, market, err := h.svc.setMarket(c.Request.Context(), app, by, id, req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newAppMarketResponse(row, market))
}

// unpaged builds a list reply for a short list that is always returned whole.
func unpaged[R, T any](rows []R, convert func(R) T) httpapi.List[T] {
	items := make([]T, 0, len(rows))
	for _, row := range rows {
		items = append(items, convert(row))
	}
	return httpapi.List[T]{Items: items}
}

// keyListCapabilities answers GET /v1/capabilities for an API key with the same rules as the console route.
// @Summary List capabilities
// @Description Lists every capability the app has requested with the platform's decision, leverage ceiling and jurisdictions. With an API key it needs a secret key with the apps:read scope.
// @Tags app offering
// @Produce json
// @Success 200 {object} httpapi.List[application.capabilityResponse]
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the apps:read scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/capabilities [get]
func (h *handler) keyListCapabilities(c *gin.Context) {
	h.listCapabilities(c)
}

// keyRequestCapability answers PUT /v1/capabilities/{capability} for an API key with the same rules as the console route.
// @Summary Request a capability
// @Description Requests a capability (perps, spot, predictions or copy_trading); it stays pending until platform staff decide. If the capability was already requested it is returned unchanged, except that a rejected capability is put back to pending. The body is optional. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the apps:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags app offering
// @Accept json
// @Produce json
// @Param capability path string true "Capability name"
// @Param request body capabilityRequest false "Optional reference to supporting evidence"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} capabilityResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the apps:write scope"
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response "The app is closed"
// @Security APIKeyAuth
// @Router /v1/capabilities/{capability} [put]
func (h *handler) keyRequestCapability(c *gin.Context) {
	h.requestCapability(c)
}

// keyListProducts answers GET /v1/products for an API key with the same rules as the console route.
// @Summary List products
// @Description Lists the app's products and whether each is switched on. With an API key it needs a secret key with the apps:read scope.
// @Tags app offering
// @Produce json
// @Success 200 {object} httpapi.List[application.productResponse]
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the apps:read scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/products [get]
func (h *handler) keyListProducts(c *gin.Context) {
	h.listProducts(c)
}

// keySetProduct answers PUT /v1/products/{product} for an API key with the same rules as the console route.
// @Summary Switch a product on or off
// @Description Switches a product (perps, spot, predictions or copy_trading) on or off. The capability for the product must have been requested, and must be active to switch the product on, otherwise 422. Sending the same value again changes nothing. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the apps:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags app offering
// @Accept json
// @Produce json
// @Param product path string true "Product name"
// @Param request body productRequest true "Whether the product is on"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} productResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the apps:write scope"
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response "The app is closed"
// @Failure 422 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/products/{product} [put]
func (h *handler) keySetProduct(c *gin.Context) {
	h.setProduct(c)
}

// keyListCatalog answers GET /v1/markets/catalog for an API key with the same rules as the console route.
// @Summary List the market catalog
// @Description Lists every market UltraFinance supports across venues, newest first, each with the 24h volume in US dollars the catalog sync last read from its venue (null until the venue reports one). With an API key it needs a secret key with the markets:read scope.
// @Tags markets
// @Produce json
// @Param venue query string false "Only this venue"
// @Param product query string false "Only this product" Enums(perps, spot, predictions)
// @Param status query string false "Only this status" Enums(listed, reduce_only, delisted)
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next by the previous page"
// @Success 200 {object} httpapi.List[application.marketResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the markets:read scope"
// @Security APIKeyAuth
// @Router /v1/markets/catalog [get]
func (h *handler) keyListCatalog(c *gin.Context) {
	h.listCatalog(c)
}

// keyListMarkets answers GET /v1/markets for an API key with the same rules as the console route.
// @Summary List an app's markets
// @Description Lists the markets the app lists with their catalog details and the app's own leverage cap. With an API key it needs a secret key with the markets:read scope.
// @Tags markets
// @Produce json
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next by the previous page"
// @Success 200 {object} httpapi.List[application.appMarketResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the markets:read scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/markets [get]
func (h *handler) keyListMarkets(c *gin.Context) {
	h.listMarkets(c)
}

// keySetMarket answers PUT /v1/markets/{market_id} for an API key with the same rules as the console route.
// @Summary List or unlist a market
// @Description Sets whether the app lists a market and the app's own leverage cap for it; leaving max_leverage out removes the cap. The market must exist and not be delisted to be enabled, the app must have the market's product set up, and max_leverage may not be above the venue's maximum or the ceiling approved for the app. Sending the same values again changes nothing. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the markets:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags markets
// @Accept json
// @Produce json
// @Param market_id path string true "Market id"
// @Param request body marketRequest true "Listing and leverage cap"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} appMarketResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the markets:write scope"
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response "The app is closed"
// @Failure 422 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/markets/{market_id} [put]
func (h *handler) keySetMarket(c *gin.Context) {
	h.setMarket(c)
}
