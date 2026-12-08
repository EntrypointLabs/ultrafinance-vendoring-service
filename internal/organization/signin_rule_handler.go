// Serves the routes that read and save how an organization's members may sign in. Any member may read the rules;
// only owners may change them, after a recent second factor check.

package organization

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// getSignInRules returns how the organization's members may sign in.
// @Summary Get the sign-in rules
// @Description Returns which ways of signing in (emailed code, Google, passkey) may open a session that uses the organization, and whether every session must have passed a second factor check. saved is false while the defaults apply: every way allowed and no second factor required for reads. Single sign-on sessions follow the single sign-on settings instead. Any member may call it.
// @Tags organizations
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Success 200 {object} SignInRulesResponse
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/signin-rules [get]
func (h *handler) getSignInRules(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rule, err := h.svc.GetSignInRules(c.Request.Context(), caller.Organization.ID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newSignInRulesResponse(rule))
}

// saveSignInRules stores how the organization's members may sign in.
// @Summary Save the sign-in rules
// @Description Sets which ways of signing in may open a session that uses the organization, and whether every session must have passed a second factor check. They apply to every request from then on: a member whose session was opened another way is refused with 403 signin_method_not_allowed and must sign in again an allowed way, and with require_mfa a session that never passed a second factor check is refused with 403 mfa_required. Owners may always use the organization whichever way they signed in, so they cannot lock themselves out. At least one of the three ways must stay allowed (422). Needs the owner role and a recent second factor check. Sending the same rules again changes nothing.
// @Tags organizations
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param body body SignInRulesRequest true "The rules to apply"
// @Success 200 {object} SignInRulesResponse
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Owner role or second factor needed"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 422 {object} httperror.Response "No way of signing in left allowed"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/signin-rules [put]
func (h *handler) saveSignInRules(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req SignInRulesRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	rule, err := h.svc.SaveSignInRules(c.Request.Context(), caller, req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newSignInRulesResponse(rule))
}
