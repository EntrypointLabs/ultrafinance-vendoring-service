// Serves the routes that read and save how long a console session may use an organization. Any member may read the
// limits; only owners may change them, after a recent second factor check and with an Idempotency-Key.

package organization

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// getSessionLimits returns how long a session may use the organization.
// @Summary Get the session limits
// @Description Returns how many minutes a console session may sit unused (idle_minutes, 0 for no idle limit) and how many hours it may live (max_hours) before it can no longer use the organization. saved is false while the defaults apply: no idle limit and the platform's own session lifetime. Any member may call it.
// @Tags organizations
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Success 200 {object} SessionLimitsResponse
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/session-limits [get]
func (h *handler) getSessionLimits(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	limit, err := h.svc.GetSessionLimits(c.Request.Context(), caller.Organization.ID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newSessionLimitsResponse(limit))
}

// saveSessionLimits stores how long a session may use the organization.
// @Summary Save the session limits
// @Description Sets how many minutes a console session may sit unused (idle_minutes: 0 for no idle limit, otherwise 5 to 1440) and how many hours it may live (max_hours: 1 to 168). The maximum is checked on every request to the organization, and the idle limit on every console request the person makes, against the shortest idle limit among their organizations. A session that passed either limit is ended for good, the request answers 401 session_expired and the person signs in again; the ending is written to the trail as console_session.ended. A shorter limit applies at once, also to owners. A longer maximum applies to sessions started after it was saved, since a session's own lifetime is fixed when it starts: the longest maximum among the person's organizations. Needs the owner role, a recent second factor check and an Idempotency-Key; a retry with the same key replays the first answer, and the key with a different body answers 422. Sending the same limits again changes nothing.
// @Tags organizations
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param Idempotency-Key header string true "Unique key that makes the request safe to retry"
// @Param body body SessionLimitsRequest true "The limits to apply"
// @Success 200 {object} SessionLimitsResponse
// @Failure 400 {object} httperror.Response "Invalid body or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Owner role or second factor needed"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 409 {object} httperror.Response "The same Idempotency-Key is still running"
// @Failure 422 {object} httperror.Response "A limit is out of range, or the Idempotency-Key was used with a different body"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/session-limits [put]
func (h *handler) saveSessionLimits(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req SessionLimitsRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	limit, err := h.svc.SaveSessionLimits(c.Request.Context(), caller, req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newSessionLimitsResponse(limit))
}
