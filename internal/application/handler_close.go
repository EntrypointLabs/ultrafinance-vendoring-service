// Serves the route that deletes an app from the console, which closes it for good. It needs the wallet client to check
// that no funds are left, so it is added by its own module.

package application

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// closeHandler serves the delete route with the wallet client it checks funds through.
type closeHandler struct {
	*handler
	wallet *upstream.Client
}

// RegisterClose returns the module that adds the route deleting an app, checking its funds through wallet.
func RegisterClose(wallet *upstream.Client) httpapi.Module {
	return func(d httpapi.Deps, r httpapi.Routes) {
		h := closeHandler{handler: &handler{d: d, svc: &service{db: d.DB.DB}}, wallet: wallet}
		g := r.Guards
		r.OrgApp.POST("/close", g.Role(authn.RoleOwner), g.MFA(), g.Idempotency(), h.closeApp)
	}
}

// closeApp deletes the app by closing it for good.
// @Summary Delete an app
// @Description Closes the app for good: its API keys stop working, it cannot be changed again and it cannot be reopened. Send the app's name in confirm. Refused with 409 while the wallet holds any treasury, fee revenue or payout on hold for the app, and with 503 when the wallet cannot be asked. Needs the owner role, a recent second factor check and an Idempotency-Key header. Closing an app that is already closed returns it unchanged.
// @Tags apps
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param Idempotency-Key header string true "Unique key that makes the request safe to retry"
// @Param request body closeRequest true "The app's name, to confirm"
// @Success 200 {object} appResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response "Owner role or second factor needed"
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response "Funds are left in the app"
// @Failure 422 {object} httperror.Response "confirm is not the app's name"
// @Failure 503 {object} httperror.Response "The wallet service cannot be reached"
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/close [post]
func (h closeHandler) closeApp(c *gin.Context) {
	app, by, err := appAndCaller(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req closeRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.closeApp(c.Request.Context(), h.wallet, app, by, req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newAppResponse(out))
}
