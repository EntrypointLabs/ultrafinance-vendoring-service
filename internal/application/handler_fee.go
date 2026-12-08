// Serves the routes for an app's trading fee: the version in force and every saved version for any member, saving a
// new version for admins and owners with a recent second factor and an Idempotency-Key, and the version in force for
// the business's servers with an API key that holds the referral read scope.

package application

import (
	"net/http"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// getTradingFee replies with the app's trading fee in force for the console.
// @Summary Get the trading fee in force
// @Description Returns the saved trading fee version with the highest number that has already taken effect. Fees are Hyperliquid builder fees in tenths of a basis point: 10 is 0.01%. Any member may read.
// @Tags trading fee
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} tradingFeeResponse
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app, or no fee saved yet"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/trading-fee [get]
func (h *handler) getTradingFee(c *gin.Context) {
	h.showTradingFee(c)
}

// apiGetTradingFee replies with the app's trading fee in force for the business's servers.
// @Summary Get the trading fee in force
// @Description Returns the trading fee customers of the app pay on each trade now, in tenths of a basis point (10 is 0.01%). A referred customer may pay less while the referral settings give them a discount. Needs a secret key with the apps:read scope.
// @Tags trading fee
// @Produce json
// @Security APIKeyAuth
// @Success 200 {object} tradingFeeResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the apps:read scope"
// @Failure 404 {object} httperror.Response "No fee saved yet"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/trading-fee [get]
func (h *handler) apiGetTradingFee(c *gin.Context) {
	h.showTradingFee(c)
}

// showTradingFee replies with the trading fee in force for the app the sign-in checks found.
func (h *handler) showTradingFee(c *gin.Context) {
	app, ok := authn.App(c)
	if !ok {
		h.d.Fail(c, httperror.NotFound("app not found"))
		return
	}
	row, err := h.svc.currentTradingFee(c.Request.Context(), app.AppID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newTradingFeeResponse(row))
}

// listTradingFeeVersions replies with one page of the app's saved trading fee versions, newest first.
// @Summary List trading fee versions
// @Description Returns every saved trading fee version from the highest down, including versions that have not taken effect yet. Pass the returned next value as before_version to read the following page. Any member may read.
// @Tags trading fee
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param before_version query int false "Only versions below this one"
// @Success 200 {object} httpapi.List[application.tradingFeeResponse]
// @Failure 400 {object} httperror.Response "Invalid limit or before_version"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/trading-fee/versions [get]
func (h *handler) listTradingFeeVersions(c *gin.Context) {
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
	before, err := httpapi.BeforeVersion(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.tradingFeeVersions(c.Request.Context(), app.AppID, before, page.Limit)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewVersionList(rows, page.Limit, func(f model.AppTradingFee) int { return f.Version }, newTradingFeeResponse))
}

// saveTradingFee saves a new version of the app's trading fee.
// @Summary Save the trading fee
// @Description Saves the fee customers pay on each trade as a new immutable version. Fees are Hyperliquid builder fees in tenths of a basis point: perps 0 to 100 (at most 0.1%), spot 0 to 1000 (at most 1%). Leave effective_at out to apply the fee now. The change is audited, sends the app.trading_fee_changed webhook and emails every owner. Saving the fee already in place returns that version with 200 and adds nothing. Needs the admin role (owners included), a recent second factor check and an Idempotency-Key.
// @Tags trading fee
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body tradingFeeRequest true "The new fee"
// @Success 201 {object} tradingFeeResponse "New version saved"
// @Success 200 {object} tradingFeeResponse "Nothing changed; the latest version is returned"
// @Failure 400 {object} httperror.Response "Invalid input, or a fee outside its range"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an admin or owner, or a recent second factor check is required"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 409 {object} httperror.Response "The app is closed, or the Idempotency-Key is still running"
// @Failure 422 {object} httperror.Response "effective_at is in the past"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/trading-fee [post]
func (h *handler) saveTradingFee(c *gin.Context) {
	app, by, err := appAndCaller(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req tradingFeeRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	row, created, err := h.svc.saveTradingFee(c.Request.Context(), app, by, req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(httpapi.CreatedStatus(created), newTradingFeeResponse(row))
}

// keyListTradingFeeVersions answers GET /v1/trading-fee/versions for an API key with the same rules as the console route.
// @Summary List trading fee versions
// @Description Returns every saved trading fee version from the highest down, including versions that have not taken effect yet. Pass the returned next value as before_version to read the following page. With an API key it needs a secret key with the apps:read scope.
// @Tags trading fee
// @Produce json
// @Security APIKeyAuth
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param before_version query int false "Only versions below this one"
// @Success 200 {object} httpapi.List[application.tradingFeeResponse]
// @Failure 400 {object} httperror.Response "Invalid limit or before_version"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the apps:read scope"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/trading-fee/versions [get]
func (h *handler) keyListTradingFeeVersions(c *gin.Context) {
	h.listTradingFeeVersions(c)
}

// keySaveTradingFee answers POST /v1/trading-fee for an API key with the same rules as the console route.
// @Summary Save the trading fee
// @Description Saves the fee customers pay on each trade as a new immutable version. Fees are Hyperliquid builder fees in tenths of a basis point: perps 0 to 100 (at most 0.1%), spot 0 to 1000 (at most 1%). Leave effective_at out to apply the fee now. The change is audited, sends the app. Saving the fee already in place returns that version with 200 and adds nothing. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the apps:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags trading fee
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body tradingFeeRequest true "The new fee"
// @Success 201 {object} tradingFeeResponse "New version saved"
// @Success 200 {object} tradingFeeResponse "Nothing changed; the latest version is returned"
// @Failure 400 {object} httperror.Response "Invalid input, or a fee outside its range"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the apps:write scope"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 409 {object} httperror.Response "The app is closed, or the Idempotency-Key is still running"
// @Failure 422 {object} httperror.Response "effective_at is in the past"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/trading-fee [post]
func (h *handler) keySaveTradingFee(c *gin.Context) {
	h.saveTradingFee(c)
}
