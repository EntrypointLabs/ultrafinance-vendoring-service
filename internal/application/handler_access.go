// Console handlers for where an app's API keys may be used from: the trusted networks every secret and agent key
// must call from, and the websites every publishable key may be used on. Reading needs membership; changing needs
// the admin role (owners included) and a recent second factor check.

package application

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// getAccess returns an app's trusted networks and websites.
// @Summary Get an app's trusted networks and websites
// @Description Returns the networks every secret and agent key of the app must call from, and the websites every publishable key may be used on. An empty list means no limit. Console sign-ins are never limited by these lists.
// @Tags apps
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} accessResponse
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/access [get]
func (h *handler) getAccess(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newAccessResponse(app))
}

// setAccess replaces an app's trusted networks and websites.
// @Summary Set an app's trusted networks and websites
// @Description Replaces both lists. Every secret and agent key must then call from one of the networks, and every publishable key used in a browser must come from one of the websites; a key's own list can only narrow these, never widen them. An empty list means no limit. Networks are CIDR, no wider than /8 (IPv4) or /32 (IPv6); websites are exact https origins, plus http://localhost, which only test keys can use. The change applies at once, is audited, sends the app.access_changed webhook and emails every owner. Needs the admin role and a recent second factor check. Sending the same lists again changes nothing.
// @Tags apps
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param request body accessRequest true "Trusted networks and websites"
// @Success 200 {object} accessResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response "Not an admin or owner, or no recent second factor check"
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response "The app is closed"
// @Failure 422 {object} httperror.Response "A network or website is not allowed"
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/access [put]
func (h *handler) setAccess(c *gin.Context) {
	app, by, err := appAndCaller(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req accessRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.setAccess(c.Request.Context(), app, by, req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newAccessResponse(out))
}
