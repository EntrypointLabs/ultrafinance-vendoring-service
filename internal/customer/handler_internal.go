// Serves the route other backend services call to read a customer of an app they name by its public id.

package customer

import (
	_ "github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
)

// internalGet returns one customer to a backend service.
// @Summary Get a customer (internal)
// @Description Returns one customer of the app named by its public id. Needs a service token with the vendoring:read scope.
// @Tags internal customers
// @Produce json
// @Security ServiceAuth
// @Param app_id path string true "App id"
// @Param customer_id path string true "Customer id"
// @Success 200 {object} CustomerView
// @Failure 401 {object} httperror.Response "Missing or invalid credentials"
// @Failure 403 {object} httperror.Response "Caller may not do this"
// @Failure 404 {object} httperror.Response "App or customer not found"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /internal/v1/apps/{app_id}/customers/{customer_id} [get]
func (h handler) internalGet(c *gin.Context) {
	h.get(c, false)
}
