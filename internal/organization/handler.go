// Serves the organization, legal acceptance and audit trail routes. Each handler takes the caller that the
// sign-in checks saved on the request, reads the body or the paging parameters, calls the service and writes
// JSON. listOf is the shared code for paged lists; audit trails are paged by sequence number, newest first.

package organization

import (
	"context"
	"net/http"
	"strconv"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the query parameter names of the audit trail routes.
const (
	beforeParam     = "before"
	actionParam     = "action"
	targetTypeParam = "target_type"
	targetIDParam   = "target_id"
)

// handler serves this package's routes on top of the service.
type handler struct {
	d   httpapi.Deps
	svc *Service
}

var errNotSignedIn = httperror.Unauthorized("unauthorized")

// callerOf returns the signed-in member acting on the organization named in the URL.
func callerOf(c *gin.Context) (Caller, error) {
	console, signedIn := authn.Console(c)
	org, member := authn.Org(c)
	if !signedIn || !member {
		return Caller{}, errNotSignedIn
	}
	return Caller{User: console.User, Organization: org.Organization, Seat: org.Member, Actor: authn.Actor(c)}, nil
}

// listOf replies with one page of an organization's rows, fetched by fetch and shaped by convert.
func listOf[R, T any](h *handler, c *gin.Context, fetch func(context.Context, int, store.Page) ([]R, error), id func(R) uuid.UUID, convert func(R) T) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := fetch(c.Request.Context(), caller.Organization.ID, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, id, convert))
}

// createOrganization creates an organization owned by the signed-in user.
// @Summary Create an organization
// @Description Creates an organization in status pending with KYB not_started and gives the caller its first owner seat, in one transaction. Requires an Idempotency-Key header; a retry with the same key replays the first answer.
// @Tags organizations
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param Idempotency-Key header string true "Unique key that makes the request safe to retry"
// @Param body body CreateOrganizationRequest true "Organization to create"
// @Success 201 {object} OrganizationResponse
// @Failure 400 {object} httperror.Response "Invalid body or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 409 {object} httperror.Response "Slug already taken"
// @Failure 422 {object} httperror.Response "A field breaks a rule"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations [post]
func (h *handler) createOrganization(c *gin.Context) {
	console, ok := authn.Console(c)
	if !ok {
		h.d.Fail(c, errNotSignedIn)
		return
	}
	var req CreateOrganizationRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	created, err := h.svc.CreateOrganization(c.Request.Context(), console.User, authn.Actor(c), req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusCreated, newMembershipResponse(created))
}

// listOrganizations lists the organizations the signed-in user belongs to.
// @Summary List my organizations
// @Description Returns the organizations in which the caller holds a live seat, newest seat first, with the caller's role in each.
// @Tags organizations
// @Produce json
// @Security SessionAuth
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next by the previous page"
// @Success 200 {object} httpapi.List[organization.OrganizationResponse]
// @Failure 400 {object} httperror.Response "Invalid paging parameters"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations [get]
func (h *handler) listOrganizations(c *gin.Context) {
	console, ok := authn.Console(c)
	if !ok {
		h.d.Fail(c, errNotSignedIn)
		return
	}
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.ListOrganizations(c.Request.Context(), console, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, func(m Membership) uuid.UUID { return m.Seat.ID }, newMembershipResponse))
}

// getOrganization returns the organization named in the URL.
// @Summary Get an organization
// @Description Returns the organization and the caller's role in it. Any member may call it.
// @Tags organizations
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Success 200 {object} OrganizationResponse
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id} [get]
func (h *handler) getOrganization(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newOrganizationResponse(caller.Organization, caller.Seat.Role))
}

// renameOrganization changes the display name of the organization named in the URL.
// @Summary Rename an organization
// @Description Changes the display name. Status, KYB fields, legal name, slug and country cannot be changed by the business. Needs the admin role. Sending the current name again changes nothing.
// @Tags organizations
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param body body UpdateOrganizationRequest true "New display name"
// @Success 200 {object} OrganizationResponse
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Admin role required"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 422 {object} httperror.Response "Blank display name"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id} [patch]
func (h *handler) renameOrganization(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req UpdateOrganizationRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	org, err := h.svc.RenameOrganization(c.Request.Context(), caller, req.DisplayName)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newOrganizationResponse(org, caller.Seat.Role))
}

// listLegalAcceptances lists the legal documents the organization has accepted.
// @Summary List legal acceptances
// @Description Returns the document versions the organization has accepted, newest first. Any member may call it.
// @Tags legal
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next by the previous page"
// @Success 200 {object} httpapi.List[organization.LegalAcceptanceResponse]
// @Failure 400 {object} httperror.Response "Invalid paging parameters"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/legal-acceptances [get]
func (h *handler) listLegalAcceptances(c *gin.Context) {
	listOf(h, c, h.svc.ListLegalAcceptances, func(r model.LegalAcceptance) uuid.UUID { return r.ID }, newLegalAcceptanceResponse)
}

// acceptLegal records that the organization accepts one version of a legal document.
// @Summary Accept a legal document
// @Description Records who accepted the document version and from which address. Needs the admin role. Each document version is accepted once per organization: a repeat answers 200 with the first acceptance.
// @Tags legal
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param body body AcceptLegalRequest true "Document and version"
// @Success 201 {object} LegalAcceptanceResponse "Accepted now"
// @Success 200 {object} LegalAcceptanceResponse "Already accepted earlier"
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Admin role required"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 422 {object} httperror.Response "Blank version"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/legal-acceptances [post]
func (h *handler) acceptLegal(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req AcceptLegalRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	row, created, err := h.svc.AcceptLegal(c.Request.Context(), caller, req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	c.JSON(status, newLegalAcceptanceResponse(row))
}

// auditFilterOf reads the paging and filter query parameters of an audit trail request.
func auditFilterOf(c *gin.Context, scopeType string, scopeID int) (AuditFilter, error) {
	page, err := httpapi.PageOf(c)
	if err != nil {
		return AuditFilter{}, err
	}
	f := AuditFilter{
		ScopeType:  scopeType,
		ScopeID:    scopeID,
		Limit:      page.Limit,
		Action:     c.Query(actionParam),
		TargetType: c.Query(targetTypeParam),
		TargetID:   c.Query(targetIDParam),
	}
	if raw := c.Query(beforeParam); raw != "" {
		f.Before, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || f.Before < 1 {
			return f, httperror.BadRequest("before must be a seq returned as next")
		}
	}
	if (f.TargetType == "") != (f.TargetID == "") {
		return f, httperror.BadRequest("target_type and target_id must be given together")
	}
	return f, nil
}

// auditTrail replies with one page of the audit trail of the given scope.
func (h *handler) auditTrail(c *gin.Context, scopeType string, scopeID int) {
	f, err := auditFilterOf(c, scopeType, scopeID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	entries, err := h.svc.ListAuditEvents(c.Request.Context(), f)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out := httpapi.List[AuditEventResponse]{Items: make([]AuditEventResponse, 0, len(entries))}
	if len(entries) > f.Limit {
		entries = entries[:f.Limit]
		out.Next = strconv.FormatInt(entries[len(entries)-1].Event.Seq, 10)
	}
	for _, entry := range entries {
		out.Items = append(out.Items, newAuditEventResponse(entry))
	}
	c.JSON(http.StatusOK, out)
}

// listOrganizationAuditEvents lists the audit trail of the organization named in the URL.
// @Summary List an organization's audit events
// @Description Returns the organization's audit trail, newest first, paged by seq. Each entry carries its before and after detail unless that detail was erased, and its chain hashes in hex. Needs the admin role.
// @Tags audit
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param before query int false "Return entries with a seq below this one; use the next value of the previous page"
// @Param action query string false "Only entries with this action"
// @Param target_type query string false "Only entries about this kind of target; needs target_id"
// @Param target_id query string false "Only entries about this target; needs target_type"
// @Success 200 {object} httpapi.List[organization.AuditEventResponse]
// @Failure 400 {object} httperror.Response "Invalid paging or filter parameters"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Admin role required"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/audit-events [get]
func (h *handler) listOrganizationAuditEvents(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	h.auditTrail(c, audit.ScopeOrg, caller.Organization.ID)
}

// listAppAuditEvents lists the audit trail of the app named in the URL.
// @Summary List an app's audit events
// @Description Returns the app's audit trail, newest first, paged by seq. Each entry carries its before and after detail unless that detail was erased, and its chain hashes in hex. Needs the admin role in the organization that owns the app.
// @Tags audit
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param before query int false "Return entries with a seq below this one; use the next value of the previous page"
// @Param action query string false "Only entries with this action"
// @Param target_type query string false "Only entries about this kind of target; needs target_id"
// @Param target_id query string false "Only entries about this target; needs target_type"
// @Success 200 {object} httpapi.List[organization.AuditEventResponse]
// @Failure 400 {object} httperror.Response "Invalid paging or filter parameters"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Admin role required"
// @Failure 404 {object} httperror.Response "Unknown organization or app, or not a member"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/audit-events [get]
func (h *handler) listAppAuditEvents(c *gin.Context) {
	app, ok := authn.App(c)
	if !ok {
		h.d.Fail(c, httperror.NotFound("app not found"))
		return
	}
	h.auditTrail(c, audit.ScopeApp, app.AppID)
}

// keyListAppAuditEvents answers GET /v1/audit-events for an API key with the same rules as the console route.
// @Summary List an app's audit events
// @Description Returns the app's audit trail, newest first, paged by seq. Each entry carries its before and after detail unless that detail was erased, and its chain hashes in hex. With an API key it needs a secret key with the audit:read scope.
// @Tags audit
// @Produce json
// @Security APIKeyAuth
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param before query int false "Return entries with a seq below this one; use the next value of the previous page"
// @Param action query string false "Only entries with this action"
// @Param target_type query string false "Only entries about this kind of target; needs target_id"
// @Param target_id query string false "Only entries about this target; needs target_type"
// @Success 200 {object} httpapi.List[organization.AuditEventResponse]
// @Failure 400 {object} httperror.Response "Invalid paging or filter parameters"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the audit:read scope"
// @Failure 404 {object} httperror.Response "Unknown organization or app, or not a member"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /v1/audit-events [get]
func (h *handler) keyListAppAuditEvents(c *gin.Context) {
	h.listAppAuditEvents(c)
}
