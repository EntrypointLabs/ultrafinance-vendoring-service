// Serves the member routes: list the live seats, change another member's role, remove another member, and
// leave. Each handler reads the caller and the seat id from the URL and passes them to the service.

package organization

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// memberParam is the URL parameter naming a seat.
const memberParam = "member_id"

// listMembers lists the live seats of the organization named in the URL.
// @Summary List members
// @Description Returns the organization's live seats, newest first, each with the email and name of its holder, whether they have a second factor (two_factor: a live passkey or a confirmed authenticator app) and when they last used the console (last_active_at, null when never). Any member may call it.
// @Tags members
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next by the previous page"
// @Success 200 {object} httpapi.List[organization.MemberResponse]
// @Failure 400 {object} httperror.Response "Invalid paging parameters"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/members [get]
func (h *handler) listMembers(c *gin.Context) {
	listOf(h, c, h.svc.ListMembers, func(m Member) uuid.UUID { return m.Seat.ID }, newMemberResponse)
}

// changeMemberRole gives another member a different role.
// @Summary Change a member's role
// @Description Needs the admin role and a recent second factor check. Only an owner may grant or take away the owner and admin roles, nobody may change their own role, and the organization always keeps at least one owner. Sending the role the member already has changes nothing.
// @Tags members
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param member_id path string true "Member id"
// @Param body body ChangeRoleRequest true "New role"
// @Success 200 {object} MemberResponse
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Role too low, second factor needed, own seat, or owner-only change"
// @Failure 404 {object} httperror.Response "Unknown organization or member"
// @Failure 409 {object} httperror.Response "Would leave the organization without an owner"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/members/{member_id} [patch]
func (h *handler) changeMemberRole(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	memberID, err := httpapi.ParamID(c, memberParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req ChangeRoleRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	member, err := h.svc.ChangeMemberRole(c.Request.Context(), caller, memberID, req.Role)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newMemberResponse(member))
}

// removeMember takes another member's seat away.
// @Summary Remove a member
// @Description Marks the seat as removed and ends that user's sessions tied to this organization. Needs the admin role and a recent second factor check. Only an owner may remove an owner or admin, nobody may remove themselves here, and the organization always keeps at least one owner. Removing a member twice changes nothing.
// @Tags members
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param member_id path string true "Member id"
// @Success 200 {object} MemberResponse
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Role too low, second factor needed, own seat, or owner-only change"
// @Failure 404 {object} httperror.Response "Unknown organization or member"
// @Failure 409 {object} httperror.Response "Would leave the organization without an owner"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/members/{member_id}/remove [post]
func (h *handler) removeMember(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	memberID, err := httpapi.ParamID(c, memberParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	member, err := h.svc.RemoveMember(c.Request.Context(), caller, memberID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newMemberResponse(member))
}

// leave gives up the caller's own seat in the organization named in the URL.
// @Summary Leave an organization
// @Description Marks the caller's own seat as removed and ends their sessions tied to this organization. The last owner cannot leave. Once the caller has left, the organization answers 404 to them.
// @Tags members
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Success 204 "Left the organization"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 409 {object} httperror.Response "The last owner cannot leave"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/members/leave [post]
func (h *handler) leave(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	if err := h.svc.Leave(c.Request.Context(), caller); err != nil {
		h.d.Fail(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
