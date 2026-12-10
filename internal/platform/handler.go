// Shared pieces of the staff HTTP handlers and the handlers for staff members and organizations. The helpers
// read the signed-in staff member and the app the sign-in checks saved, and refuse query filters that are not
// on the allowed list. The handlers list, add and change staff, list and show organizations, and set an
// organization's status and business check result by calling the service.

package platform

import (
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the values the list filters accept.
var (
	staffRoles      = []string{authn.StaffSupport, authn.StaffRisk, authn.StaffCompliance, authn.StaffEngineer, authn.StaffAdmin}
	staffStatuses   = []string{statusActive, statusDisabled}
	orgStatuses     = []string{statusPending, statusActive, statusSuspended, statusClosed}
	kybStatuses     = []string{"not_started", "in_review", kybApproved, "rejected"}
	appStatuses     = []string{statusDraft, statusLive, statusSuspended, statusClosed}
	decisionStates  = []string{statusActive, capabilityRestricted}
	marketProducts  = []string{"perps", "spot", "predictions"}
	marketStatuses  = []string{"listed", "reduce_only", "delisted"}
	auditScopeTypes = []string{audit.ScopePlatform, audit.ScopeOrg, audit.ScopeApp}
)

// handler turns staff HTTP requests into service calls and writes the replies.
type handler struct {
	d   httpapi.Deps
	svc *service
}

// caller returns the staff member behind the request, or answers unauthorized when there is none.
func (h handler) caller(c *gin.Context) (caller, bool) {
	user, ok := authn.Staff(c)
	if !ok {
		h.d.Fail(c, httperror.Unauthorized("unauthorized"))
		return caller{}, false
	}
	return caller{User: user, Actor: authn.Actor(c)}, true
}

// app returns the app the URL names, or answers not found when the guard did not load one.
func (h handler) app(c *gin.Context) (model.App, bool) {
	app, ok := authn.App(c)
	if !ok {
		h.d.Fail(c, httperror.NotFound("app not found"))
	}
	return app, ok
}

// reply writes the result as JSON with the given status, or the error when there is one.
func (h handler) reply(c *gin.Context, status int, v any, err error) {
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(status, v)
}

// queryChoice reads an optional filter from the URL and refuses a value that is not on the list.
func queryChoice(c *gin.Context, name string, allowed []string) (string, error) {
	v := c.Query(name)
	if v != "" && !slices.Contains(allowed, v) {
		return "", httperror.BadRequest(name + " must be one of " + strings.Join(allowed, ", "))
	}
	return v, nil
}

// queryID reads an optional id filter from the URL and refuses a value that is not an id.
func queryID(c *gin.Context, name string) (uuid.UUID, error) {
	v := c.Query(name)
	if v == "" {
		return uuid.Nil, nil
	}
	id, err := uuid.Parse(v)
	if err != nil {
		return uuid.Nil, httperror.BadRequest(name + " must be an id")
	}
	return id, nil
}

// querySeq reads an optional positive sequence number from the URL, using the fallback when it is absent.
func querySeq(c *gin.Context, name string, fallback int64) (int64, error) {
	v := c.Query(name)
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 1 {
		return 0, httperror.BadRequest(name + " must be a positive whole number")
	}
	return n, nil
}

// me returns the staff member who sent the request.
// @Summary Show the signed-in staff member
// @Description Returns the platform staff row whose subject is the staff token's sub (the Stytch member id in production). Authority always comes from this row's role, never from the token.
// @Tags admin-staff
// @Produce json
// @Security StaffAuth
// @Success 200 {object} StaffView
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Valid token, but not an active staff member"
// @Router /admin/v1/me [get]
func (h handler) me(c *gin.Context) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, staffView(by.User))
}

// listStaff returns one page of platform staff.
// @Summary List platform staff
// @Description Lists platform staff newest first. Any staff member may read.
// @Tags admin-staff
// @Produce json
// @Security StaffAuth
// @Param role query string false "Only this role" Enums(support, risk, compliance, engineer, admin)
// @Param status query string false "Only this status" Enums(active, disabled)
// @Param limit query int false "Page size, 1 to 200"
// @Param after query string false "Cursor returned as next"
// @Success 200 {object} httpapi.List[platform.StaffView]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Router /admin/v1/platform-users [get]
func (h handler) listStaff(c *gin.Context) {
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var f staffFilter
	if f.Role, err = queryChoice(c, "role", staffRoles); err != nil {
		h.d.Fail(c, err)
		return
	}
	if f.Status, err = queryChoice(c, "status", staffStatuses); err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.listStaff(c.Request.Context(), f, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, func(u model.PlatformUser) uuid.UUID { return u.ID }, staffView))
}

// createStaff adds a platform staff member.
// @Summary Add a platform staff member
// @Description Admin only. The id is this service's id for the staff member; subject is their id at the staff sign-in provider (the Stytch member id, the sub of their session JWT) and defaults to id, which is what the local dev issuer signs. Staff are found by subject, never by email, and their role always comes from this row. Safe to retry: an identical repeat returns the existing row with 200, a clash on id, subject or email answers 409.
// @Tags admin-staff
// @Accept json
// @Produce json
// @Security StaffAuth
// @Param Idempotency-Key header string true "Unique key for this write"
// @Param body body CreateStaffRequest true "Staff member"
// @Success 201 {object} StaffView
// @Success 200 {object} StaffView "The same staff member already existed"
// @Failure 400 {object} httperror.Response "Invalid body or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller is not an admin"
// @Failure 409 {object} httperror.Response "Id, subject or email already used by a different staff member"
// @Router /admin/v1/platform-users [post]
func (h handler) createStaff(c *gin.Context) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	var req CreateStaffRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	row, created, err := h.svc.createStaff(c.Request.Context(), by, req)
	h.reply(c, httpapi.CreatedStatus(created), staffView(row), err)
}

// updateStaff changes a staff member's name, role or status.
// @Summary Change a platform staff member
// @Description Admin only. You cannot change your own role or disable yourself, and the last active admin cannot be demoted or disabled. Sending the same values again changes nothing.
// @Tags admin-staff
// @Accept json
// @Produce json
// @Security StaffAuth
// @Param user_id path string true "Staff member id"
// @Param body body UpdateStaffRequest true "Fields to change"
// @Success 200 {object} StaffView
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller is not an admin"
// @Failure 404 {object} httperror.Response "Staff member not found"
// @Failure 409 {object} httperror.Response "Would leave no active admin"
// @Failure 422 {object} httperror.Response "Changing your own role or disabling yourself"
// @Router /admin/v1/platform-users/{user_id} [patch]
func (h handler) updateStaff(c *gin.Context) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	id, err := httpapi.ParamID(c, "user_id")
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req UpdateStaffRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	row, err := h.svc.updateStaff(c.Request.Context(), by, id, req)
	h.reply(c, http.StatusOK, staffView(row), err)
}

// listOrgs returns one page of organizations.
// @Summary List organizations
// @Description Lists organizations newest first. Any staff member may read.
// @Tags admin-organizations
// @Produce json
// @Security StaffAuth
// @Param status query string false "Only this status" Enums(pending, active, suspended, closed)
// @Param kyb_status query string false "Only this business check status" Enums(not_started, in_review, approved, rejected)
// @Param limit query int false "Page size, 1 to 200"
// @Param after query string false "Cursor returned as next"
// @Success 200 {object} httpapi.List[platform.OrgView]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Router /admin/v1/organizations [get]
func (h handler) listOrgs(c *gin.Context) {
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var f orgFilter
	if f.Status, err = queryChoice(c, "status", orgStatuses); err != nil {
		h.d.Fail(c, err)
		return
	}
	if f.KYBStatus, err = queryChoice(c, "kyb_status", kybStatuses); err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.listOrgs(c.Request.Context(), f, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, func(o model.Organization) uuid.UUID { return o.PublicID }, orgView))
}

// showOrg returns one organization with its member count and apps.
// @Summary Show an organization
// @Description Returns one organization with its live member count and its apps. Any staff member may read.
// @Tags admin-organizations
// @Produce json
// @Security StaffAuth
// @Param org_id path string true "Organization id"
// @Success 200 {object} OrgDetailView
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 404 {object} httperror.Response "Organization not found"
// @Router /admin/v1/organizations/{org_id} [get]
func (h handler) showOrg(c *gin.Context) {
	id, err := httpapi.ParamID(c, authn.OrgParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	view, err := h.svc.orgDetail(c.Request.Context(), id)
	h.reply(c, http.StatusOK, view, err)
}

// setOrgStatus moves an organization to a new status.
// @Summary Change an organization's status
// @Description Compliance or admin. Allowed moves: pending to active (only with an approved business check), active to suspended, suspended to active, and any status to closed, which is final. Repeating the current status changes nothing.
// @Tags admin-organizations
// @Accept json
// @Produce json
// @Security StaffAuth
// @Param org_id path string true "Organization id"
// @Param body body OrgStatusRequest true "New status and why"
// @Success 200 {object} OrgView
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller lacks the compliance role"
// @Failure 404 {object} httperror.Response "Organization not found"
// @Failure 409 {object} httperror.Response "Move not allowed from the current status"
// @Router /admin/v1/organizations/{org_id}/status [post]
func (h handler) setOrgStatus(c *gin.Context) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	id, err := httpapi.ParamID(c, authn.OrgParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req OrgStatusRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	row, err := h.svc.setOrgStatus(c.Request.Context(), by, id, req)
	h.reply(c, http.StatusOK, orgView(row), err)
}

// setOrgKYB records the outcome of an organization's business check.
// @Summary Record an organization's business check
// @Description Compliance or admin. Sets the business check status and, when given, the case reference staff keep for the review. A rejection needs a reason. A change of status sends the organization.business_check_changed webhook to each of the organization's open apps, and a new approval or rejection is emailed to the organization's owners, the rejection with its reason. Repeating the same values changes nothing.
// @Tags admin-organizations
// @Accept json
// @Produce json
// @Security StaffAuth
// @Param org_id path string true "Organization id"
// @Param body body OrgKYBRequest true "Business check outcome"
// @Success 200 {object} OrgView
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller lacks the compliance role"
// @Failure 404 {object} httperror.Response "Organization not found"
// @Failure 422 {object} httperror.Response "Rejected without a reason"
// @Router /admin/v1/organizations/{org_id}/kyb [post]
func (h handler) setOrgKYB(c *gin.Context) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	id, err := httpapi.ParamID(c, authn.OrgParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req OrgKYBRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	row, err := h.svc.setOrgKYB(c.Request.Context(), by, id, req)
	h.reply(c, http.StatusOK, orgView(row), err)
}
