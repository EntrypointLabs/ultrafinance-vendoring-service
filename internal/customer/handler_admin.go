// Declares the customer routes for platform staff. Each function carries the API reference notes for its
// route and calls the shared handler; the access grant and staff role were already checked by the router.

package customer

import (
	_ "github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"

	_ "github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// adminList lists an app's customers for platform staff holding a live access grant.
// @Summary List customers
// @Description Pages through the app's customers, newest first, for platform staff holding a live access grant.
// @Tags admin customers
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Param status query string false "Only customers in this status" Enums(active, frozen, closed)
// @Param risk_state query string false "Only customers in this risk state" Enums(clear, review, blocked)
// @Param limit query int false "Page size, 1 to 200, default 50"
// @Param after query string false "Cursor: the next value of the previous page"
// @Success 200 {object} httpapi.List[customer.CustomerView]
// @Failure 400 {object} httperror.Response "Invalid filter or paging value"
// @Failure 401 {object} httperror.Response "Missing or invalid credentials"
// @Failure 403 {object} httperror.Response "Caller may not do this"
// @Failure 404 {object} httperror.Response "Not found, or it belongs to another app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /admin/v1/apps/{app_id}/data/customers [get]
func (h handler) adminList(c *gin.Context) {
	h.list(c, false, false)
}

// adminGet returns one customer for platform staff holding a live access grant.
// @Summary Get a customer
// @Description Returns one customer of the app for platform staff holding a live access grant.
// @Tags admin customers
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Param customer_id path string true "Customer id"
// @Success 200 {object} CustomerView
// @Failure 401 {object} httperror.Response "Missing or invalid credentials"
// @Failure 403 {object} httperror.Response "Caller may not do this"
// @Failure 404 {object} httperror.Response "Not found, or it belongs to another app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /admin/v1/apps/{app_id}/data/customers/{customer_id} [get]
func (h handler) adminGet(c *gin.Context) {
	h.get(c, false)
}

// adminFreeze freezes a customer on behalf of platform staff holding a live access grant.
// @Summary Freeze a customer
// @Description Freezes an active customer. Freezing a frozen customer changes nothing; a closed customer answers 409. Needs a live write grant on the app and the risk or compliance staff role.
// @Tags admin customers
// @Accept json
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Param customer_id path string true "Customer id"
// @Param request body FreezeRequest true "Why the customer is frozen"
// @Success 200 {object} CustomerView
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid credentials"
// @Failure 403 {object} httperror.Response "Caller may not do this"
// @Failure 404 {object} httperror.Response "Not found, or it belongs to another app"
// @Failure 409 {object} httperror.Response "Clashes with the current state"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /admin/v1/apps/{app_id}/data/customers/{customer_id}/freeze [post]
func (h handler) adminFreeze(c *gin.Context) {
	h.freeze(c)
}

// adminUnfreeze makes a frozen customer active again on behalf of platform staff holding a live access grant.
// @Summary Unfreeze a customer
// @Description Makes a frozen customer active again. Unfreezing an active customer changes nothing; a closed customer answers 409. Needs a live write grant on the app and the risk or compliance staff role.
// @Tags admin customers
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Param customer_id path string true "Customer id"
// @Success 200 {object} CustomerView
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid credentials"
// @Failure 403 {object} httperror.Response "Caller may not do this"
// @Failure 404 {object} httperror.Response "Not found, or it belongs to another app"
// @Failure 409 {object} httperror.Response "Clashes with the current state"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /admin/v1/apps/{app_id}/data/customers/{customer_id}/unfreeze [post]
func (h handler) adminUnfreeze(c *gin.Context) {
	h.change(c, h.svc.Unfreeze)
}

// adminRiskState sets a customer's risk state on behalf of platform staff holding a live access grant.
// @Summary Set a customer's risk state
// @Description Sets risk_state to clear, review or blocked and records the reason. Setting the current state changes nothing; a closed customer answers 409. Needs a live write grant on the app and the risk or compliance staff role.
// @Tags admin customers
// @Accept json
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Param customer_id path string true "Customer id"
// @Param request body RiskStateRequest true "New risk state and the reason"
// @Success 200 {object} CustomerView
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid credentials"
// @Failure 403 {object} httperror.Response "Caller may not do this"
// @Failure 404 {object} httperror.Response "Not found, or it belongs to another app"
// @Failure 409 {object} httperror.Response "Clashes with the current state"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /admin/v1/apps/{app_id}/data/customers/{customer_id}/risk-state [put]
func (h handler) adminRiskState(c *gin.Context) {
	h.riskState(c)
}
