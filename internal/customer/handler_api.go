// Declares the customer routes a business calls with an API key. Each function carries the API reference
// notes for its route and calls the shared handler; the key, its scope and the retry key were already
// checked by the router.

package customer

import (
	_ "github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"

	_ "github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// apiCreate registers a customer for the calling app, or returns the open customer that already has the reference.
// @Summary Create a customer
// @Description Registers one of the business's customers under its own reference. Only a keyed fingerprint of ref is stored and ref is never returned. If an open customer with this ref exists it is returned unchanged with 200 instead of creating a second one. country is an optional two-letter ISO code (stored in upper case); a country the app's trading policy blocks from everything answers 403 region_blocked. Needs a secret key with the customers:write scope.
// @Tags customers
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param Idempotency-Key header string true "Retry key; a replay returns the stored answer with Idempotent-Replayed: true"
// @Param request body CreateRequest true "Customer to create"
// @Success 200 {object} CustomerView "An open customer with this ref already existed"
// @Success 201 {object} CustomerView "Created"
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid credentials"
// @Failure 403 {object} httperror.Response "Caller may not do this, the key is a test key (test_key_read_only), or the country is blocked (region_blocked)"
// @Failure 404 {object} httperror.Response "Not found, or it belongs to another app"
// @Failure 409 {object} httperror.Response "Clashes with the current state"
// @Failure 422 {object} httperror.Response "Idempotency-Key reused with a different request"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/customers [post]
func (h handler) apiCreate(c *gin.Context) {
	h.create(c)
}

// apiList lists the calling app's customers, or looks one up by the business's reference.
// @Summary List customers
// @Description Pages through the app's customers, newest first. With ref it returns only the customers registered under that exact reference. Each customer lists its active wallets, one per chain family (evm, solana); send a wallet's address to trading as account. A customer with no wallet yet lists an empty wallets array; a wallet is created on the first allocation. Needs a secret or agent key with the customers:read scope; publishable keys are refused.
// @Tags customers
// @Produce json
// @Security APIKeyAuth
// @Param ref query string false "Exact reference the customer was created with"
// @Param status query string false "Only customers in this status" Enums(active, frozen, closed)
// @Param risk_state query string false "Only customers in this risk state" Enums(clear, review, blocked)
// @Param limit query int false "Page size, 1 to 200, default 50"
// @Param after query string false "Cursor: the next value of the previous page"
// @Success 200 {object} httpapi.List[customer.CustomerView]
// @Failure 400 {object} httperror.Response "Invalid filter or paging value"
// @Failure 401 {object} httperror.Response "Missing or invalid credentials"
// @Failure 403 {object} httperror.Response "Caller may not do this, the key lacks customers:read or is publishable"
// @Failure 404 {object} httperror.Response "Not found, or it belongs to another app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Failure 502 {object} httperror.Response "The wallet service failed (upstream_error)"
// @Router /v1/customers [get]
func (h handler) apiList(c *gin.Context) {
	h.list(c, true, h.addWallets)
}

// apiGet returns one of the calling app's customers.
// @Summary Get a customer
// @Description Returns one customer of the app with its active wallets, one per chain family (evm, solana); send a wallet's address to trading as account. A customer with no wallet yet lists an empty wallets array; a wallet is created on the first allocation. Needs a secret or agent key with the customers:read scope; publishable keys are refused.
// @Tags customers
// @Produce json
// @Security APIKeyAuth
// @Param customer_id path string true "Customer id"
// @Success 200 {object} CustomerView
// @Failure 401 {object} httperror.Response "Missing or invalid credentials"
// @Failure 403 {object} httperror.Response "Caller may not do this, the key lacks customers:read or is publishable"
// @Failure 404 {object} httperror.Response "Not found, or it belongs to another app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Failure 502 {object} httperror.Response "The wallet service failed (upstream_error)"
// @Router /v1/customers/{customer_id} [get]
func (h handler) apiGet(c *gin.Context) {
	h.get(c, h.addWallets)
}

// apiUpdate changes the tier, the country or both of one of the calling app's customers.
// @Summary Update a customer
// @Description Changes the tier, the country or both; send at least one. An optional reason is kept in the audit trail. country is a two-letter ISO code (stored in upper case) and null clears it; a country the app's trading policy blocks from everything answers 403 region_blocked. A real change sends the customer.updated webhook; sending the current values changes nothing. A closed customer cannot be changed. Needs a secret key with the customers:write scope.
// @Tags customers
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param customer_id path string true "Customer id"
// @Param Idempotency-Key header string true "Retry key; a replay returns the stored answer with Idempotent-Replayed: true"
// @Param request body UpdateRequest true "Values to change"
// @Success 200 {object} CustomerView
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid credentials"
// @Failure 403 {object} httperror.Response "Caller may not do this, the key is a test key (test_key_read_only), or the country is blocked (region_blocked)"
// @Failure 404 {object} httperror.Response "Not found, or it belongs to another app"
// @Failure 409 {object} httperror.Response "Clashes with the current state"
// @Failure 422 {object} httperror.Response "Idempotency-Key reused with a different request"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/customers/{customer_id} [patch]
func (h handler) apiUpdate(c *gin.Context) {
	h.update(c, false)
}

// apiFreeze freezes one of the calling app's customers.
// @Summary Freeze a customer
// @Description Freezes an active customer. Freezing a frozen customer changes nothing; a closed customer answers 409. Needs a secret key with the customers:write scope.
// @Tags customers
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param customer_id path string true "Customer id"
// @Param Idempotency-Key header string true "Retry key; a replay returns the stored answer with Idempotent-Replayed: true"
// @Param request body FreezeRequest true "Why the customer is frozen"
// @Success 200 {object} CustomerView
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid credentials"
// @Failure 403 {object} httperror.Response "Caller may not do this, or the key is a test key (test_key_read_only)"
// @Failure 404 {object} httperror.Response "Not found, or it belongs to another app"
// @Failure 409 {object} httperror.Response "Clashes with the current state"
// @Failure 422 {object} httperror.Response "Idempotency-Key reused with a different request"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/customers/{customer_id}/freeze [post]
func (h handler) apiFreeze(c *gin.Context) {
	h.freeze(c)
}

// apiUnfreeze makes one of the calling app's frozen customers active again.
// @Summary Unfreeze a customer
// @Description Makes a frozen customer active again. Unfreezing an active customer changes nothing; a closed customer answers 409. Needs a secret key with the customers:write scope.
// @Tags customers
// @Produce json
// @Security APIKeyAuth
// @Param customer_id path string true "Customer id"
// @Param Idempotency-Key header string true "Retry key; a replay returns the stored answer with Idempotent-Replayed: true"
// @Success 200 {object} CustomerView
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid credentials"
// @Failure 403 {object} httperror.Response "Caller may not do this, or the key is a test key (test_key_read_only)"
// @Failure 404 {object} httperror.Response "Not found, or it belongs to another app"
// @Failure 409 {object} httperror.Response "Clashes with the current state"
// @Failure 422 {object} httperror.Response "Idempotency-Key reused with a different request"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/customers/{customer_id}/unfreeze [post]
func (h handler) apiUnfreeze(c *gin.Context) {
	h.change(c, h.svc.Unfreeze)
}

// apiClose closes one of the calling app's customers for good.
// @Summary Close a customer
// @Description Closes a customer. Closed is final; closing again changes nothing. The same ref can be registered again afterwards as a new customer. Needs a secret key with the customers:write scope.
// @Tags customers
// @Produce json
// @Security APIKeyAuth
// @Param customer_id path string true "Customer id"
// @Param Idempotency-Key header string true "Retry key; a replay returns the stored answer with Idempotent-Replayed: true"
// @Success 200 {object} CustomerView
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid credentials"
// @Failure 403 {object} httperror.Response "Caller may not do this, or the key is a test key (test_key_read_only)"
// @Failure 404 {object} httperror.Response "Not found, or it belongs to another app"
// @Failure 409 {object} httperror.Response "Clashes with the current state"
// @Failure 422 {object} httperror.Response "Idempotency-Key reused with a different request"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/customers/{customer_id}/close [post]
func (h handler) apiClose(c *gin.Context) {
	h.change(c, h.svc.Close)
}

// apiErase forgets who one of the calling app's customers is.
// @Summary Erase a customer's personal data
// @Description Right to erasure: drops the stored fingerprint of the business's reference, stamps erased_at and clears the public name the customer chose as a copy trader. Erasing again changes nothing. Needs a secret key with the customers:write scope.
// @Tags customers
// @Produce json
// @Security APIKeyAuth
// @Param customer_id path string true "Customer id"
// @Param Idempotency-Key header string true "Retry key; a replay returns the stored answer with Idempotent-Replayed: true"
// @Success 200 {object} CustomerView
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid credentials"
// @Failure 403 {object} httperror.Response "Caller may not do this, or the key is a test key (test_key_read_only)"
// @Failure 404 {object} httperror.Response "Not found, or it belongs to another app"
// @Failure 409 {object} httperror.Response "Clashes with the current state"
// @Failure 422 {object} httperror.Response "Idempotency-Key reused with a different request"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/customers/{customer_id}/erase [post]
func (h handler) apiErase(c *gin.Context) {
	h.change(c, h.svc.Erase)
}
