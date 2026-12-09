// Declares the customer routes for console users. Each function carries the API reference notes for its
// route and calls the shared handler; membership, the app and the role were already checked by the router.

package customer

import (
	_ "github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"

	_ "github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// consoleList lists an app's customers for console users.
// @Summary List customers
// @Description Pages through the app's customers, newest first, for console users. Each carries figures from the wallet service: what the business allocated, what sits in their venue accounts and their 30-day volume, in USDC base units; figures is left out when the wallet cannot answer.
// @Tags console customers
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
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
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/customers [get]
func (h handler) consoleList(c *gin.Context) {
	h.list(c, false, h.addFigures)
}

// consoleGet returns one customer for console users.
// @Summary Get a customer
// @Description Returns one customer of the app for console users, with figures from the wallet service as in the list.
// @Tags console customers
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param customer_id path string true "Customer id"
// @Success 200 {object} CustomerView
// @Failure 401 {object} httperror.Response "Missing or invalid credentials"
// @Failure 403 {object} httperror.Response "Caller may not do this"
// @Failure 404 {object} httperror.Response "Not found, or it belongs to another app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/customers/{customer_id} [get]
func (h handler) consoleGet(c *gin.Context) {
	h.get(c, h.addFigures)
}

// consoleFreeze freezes a customer on behalf of console users.
// @Summary Freeze a customer
// @Description Freezes an active customer. Freezing a frozen customer changes nothing; a closed customer answers 409. Needs the operator role or higher.
// @Tags console customers
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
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
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/customers/{customer_id}/freeze [post]
func (h handler) consoleFreeze(c *gin.Context) {
	h.freeze(c)
}

// consoleUnfreeze makes a frozen customer active again on behalf of console users.
// @Summary Unfreeze a customer
// @Description Makes a frozen customer active again. Unfreezing an active customer changes nothing; a closed customer answers 409. Needs the operator role or higher.
// @Tags console customers
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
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
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/customers/{customer_id}/unfreeze [post]
func (h handler) consoleUnfreeze(c *gin.Context) {
	h.change(c, h.svc.Unfreeze)
}

// consoleUpdate changes a customer's tier, country or both on behalf of console users.
// @Summary Change a customer's tier or country
// @Description Changes the customer's KYC tier (0 to 9), country or both (send at least one) and records the reason in the audit trail as customer.updated, and sends the customer.updated webhook. The new tier applies from the customer's next order: the wallet service reads it each time it checks the tier's limits. country is a two-letter ISO code (stored in upper case) and null clears it; a country the app's trading policy blocks from everything answers 403 region_blocked. Sending the current values changes nothing; a closed customer answers 409. Needs the admin role or higher, a recent second factor check and an Idempotency-Key; a retry with the same key replays the first answer, and the key with a different body answers 422.
// @Tags console customers
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param customer_id path string true "Customer id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body UpdateRequest true "New tier, country or both and the reason, which is required here"
// @Success 200 {object} CustomerView
// @Failure 400 {object} httperror.Response "Invalid input, no reason or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid credentials"
// @Failure 403 {object} httperror.Response "Admin role or second factor needed, or the country is blocked (region_blocked)"
// @Failure 404 {object} httperror.Response "Not found, or it belongs to another app"
// @Failure 409 {object} httperror.Response "The customer is closed, or the Idempotency-Key is still running"
// @Failure 422 {object} httperror.Response "The Idempotency-Key was used with a different body"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/customers/{customer_id} [patch]
func (h handler) consoleUpdate(c *gin.Context) {
	h.update(c, true)
}

// consoleRiskState sets a customer's risk state on behalf of console users.
// @Summary Set a customer's risk state
// @Description Sets risk_state to clear, review or blocked and records the reason. Setting the current state changes nothing; a closed customer answers 409. Needs the operator role or higher.
// @Tags console customers
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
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
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/customers/{customer_id}/risk-state [put]
func (h handler) consoleRiskState(c *gin.Context) {
	h.riskState(c)
}

// keyRiskState answers PUT /v1/customers/{customer_id}/risk-state for an API key with the same rules as the console route.
// @Summary Set a customer's risk state
// @Description Sets risk_state to clear, review or blocked and records the reason. Setting the current state changes nothing; a closed customer answers 409. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the customers:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags console customers
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param customer_id path string true "Customer id"
// @Param request body RiskStateRequest true "New risk state and the reason"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} CustomerView
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the customers:write scope"
// @Failure 404 {object} httperror.Response "Not found, or it belongs to another app"
// @Failure 409 {object} httperror.Response "Clashes with the current state"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/customers/{customer_id}/risk-state [put]
func (h handler) keyRiskState(c *gin.Context) {
	h.consoleRiskState(c)
}

// consoleCountry sets or clears a customer's country on behalf of console users.
// @Summary Set a customer's country
// @Description Sets the country the customer is in as a two-letter ISO code (stored in upper case), or clears it with null. A country the app's trading policy blocks from everything answers 403 region_blocked. Setting the current country changes nothing; a closed customer answers 409. Audited as customer.updated. Needs the operator role or higher, a recent second factor check and an Idempotency-Key.
// @Tags console customers
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param customer_id path string true "Customer id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body CountryRequest true "The country, or null to clear it"
// @Success 200 {object} CustomerView
// @Failure 400 {object} httperror.Response "Invalid input or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid credentials"
// @Failure 403 {object} httperror.Response "Caller may not do this, a recent second factor check is required, or the country is blocked (region_blocked)"
// @Failure 404 {object} httperror.Response "Not found, or it belongs to another app"
// @Failure 409 {object} httperror.Response "Clashes with the current state, or the Idempotency-Key is still running"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/customers/{customer_id}/country [put]
func (h handler) consoleCountry(c *gin.Context) {
	h.country(c)
}

// keyCountry answers PUT /v1/customers/{customer_id}/country for an API key with the same rules as the console route.
// @Summary Set a customer's country
// @Description Sets the country the customer is in as a two-letter ISO code (stored in upper case), or clears it with null. A country the app's trading policy blocks from everything answers 403 region_blocked. Setting the current country changes nothing; a closed customer answers 409. Audited as customer.updated. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the customers:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags console customers
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param customer_id path string true "Customer id"
// @Param request body CountryRequest true "The country, or null to clear it"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} CustomerView
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, the key lacks the customers:write scope, or the country is blocked (region_blocked)"
// @Failure 404 {object} httperror.Response "Not found, or it belongs to another app"
// @Failure 409 {object} httperror.Response "Clashes with the current state"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/customers/{customer_id}/country [put]
func (h handler) keyCountry(c *gin.Context) {
	h.consoleCountry(c)
}
