// Serves the trading policy routes: reading the policy in force and saving the whole policy as a new version.
// Reading always answers, with version 0 and nothing set when no policy was ever saved.

package application

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// getTradingPolicy shows the app's trading policy in force.
// @Summary Get the trading policy
// @Description Returns the app's trading policy: the leverage cap for every market and per asset class (crypto, stocks, commodities, forex), blocked countries (scope all: the customer cannot be created or open any order; scope perps: no perps orders) and the venue each product is pinned to. Null means no limit or no pin. Always answers 200: an app that never saved one gets version 0 with nothing set. Any member may read.
// @Tags trading policy
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} tradingPolicyResponse
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/trading-policy [get]
func (h *handler) getTradingPolicy(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	row, err := h.svc.currentTradingPolicy(c.Request.Context(), app.AppID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newTradingPolicyResponse(row))
}

// saveTradingPolicy saves the app's whole trading policy.
// @Summary Save the trading policy
// @Description Saves the whole trading policy as a new immutable version that applies at once; anything left out or null is not limited. Leverage caps are 1 to 100 with at most one decimal. Each blocked country is a two-letter upper case code named once, with scope all or perps. A pinned venue must list at least one market of that product. Saving the terms already in place returns that version and adds nothing. Audited as trading_policy.updated with before and after. Needs the admin role, a recent second factor check and an Idempotency-Key.
// @Tags trading policy
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body tradingPolicyRequest true "The whole policy"
// @Success 200 {object} tradingPolicyResponse "The policy in force after the save"
// @Failure 400 {object} httperror.Response "Invalid body or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an admin or owner, or a recent second factor check is required"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 409 {object} httperror.Response "The app is closed, or the Idempotency-Key is still running"
// @Failure 422 {object} httperror.Response "A cap, country, scope or pinned venue is not allowed"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/trading-policy [put]
func (h *handler) saveTradingPolicy(c *gin.Context) {
	app, by, err := appAndCaller(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req tradingPolicyRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	row, err := h.svc.saveTradingPolicy(c.Request.Context(), app, by, req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newTradingPolicyResponse(row))
}

// keyGetTradingPolicy answers GET /v1/trading-policy for an API key with the same rules as the console route.
// @Summary Get the trading policy
// @Description Returns the app's trading policy: leverage caps, blocked countries and pinned venues. Always answers 200: an app that never saved one gets version 0 with nothing set. With an API key it needs a secret key with the apps:read scope.
// @Tags trading policy
// @Produce json
// @Security APIKeyAuth
// @Success 200 {object} tradingPolicyResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the apps:read scope"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/trading-policy [get]
func (h *handler) keyGetTradingPolicy(c *gin.Context) {
	h.getTradingPolicy(c)
}

// keySaveTradingPolicy answers PUT /v1/trading-policy for an API key with the same rules as the console route.
// @Summary Save the trading policy
// @Description Saves the whole trading policy as a new immutable version that applies at once; anything left out or null is not limited. Saving the terms already in place returns that version and adds nothing. Audited as trading_policy.updated. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the apps:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags trading policy
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body tradingPolicyRequest true "The whole policy"
// @Success 200 {object} tradingPolicyResponse "The policy in force after the save"
// @Failure 400 {object} httperror.Response "Invalid body or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the apps:write scope"
// @Failure 409 {object} httperror.Response "The app is closed, or the Idempotency-Key is still running"
// @Failure 422 {object} httperror.Response "A cap, country, scope or pinned venue is not allowed"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/trading-policy [put]
func (h *handler) keySaveTradingPolicy(c *gin.Context) {
	h.saveTradingPolicy(c)
}
