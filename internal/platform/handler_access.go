// Staff handlers for the market catalog, break-glass access grants, audit trails and usage. The audit list
// reads the trail named in the query and includes the erasable detail only for the platform trail; an app's
// detail is served by a separate route that needs a live access grant. Another route rechecks part of a
// trail's hash chain, and one reports what was metered for an app in a month.

package platform

import (
	"net/http"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// listMarkets returns one page of the market catalog.
// @Summary List markets
// @Description Lists the global market catalog newest first. Any staff member may read.
// @Tags admin-markets
// @Produce json
// @Security StaffAuth
// @Param venue query string false "Only this venue"
// @Param product query string false "Only this product" Enums(perps, spot, predictions)
// @Param status query string false "Only this status" Enums(listed, reduce_only, delisted)
// @Param limit query int false "Page size, 1 to 200"
// @Param after query string false "Cursor returned as next"
// @Success 200 {object} httpapi.List[platform.MarketView]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Router /admin/v1/markets [get]
func (h handler) listMarkets(c *gin.Context) {
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	f := marketFilter{Venue: c.Query("venue")}
	if f.Product, err = queryChoice(c, "product", marketProducts); err != nil {
		h.d.Fail(c, err)
		return
	}
	if f.Status, err = queryChoice(c, "status", marketStatuses); err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.listMarkets(c.Request.Context(), f, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, func(m model.Market) uuid.UUID { return m.ID }, marketView))
}

// createMarket adds a market to the catalog.
// @Summary Add a market
// @Description Engineer or admin. Venue, product and symbol together are unique. A spot market's venue_max_leverage is always 1: leave it out or send 1. The market is staff owned (status_source staff), so the catalog sync never changes its status or leverage; an identical repeat on a sync owned market takes it over. Safe to retry: an identical repeat returns the existing row with 200, the same market with a different leverage limit answers 409.
// @Tags admin-markets
// @Accept json
// @Produce json
// @Security StaffAuth
// @Param Idempotency-Key header string true "Unique key for this write"
// @Param body body CreateMarketRequest true "Market"
// @Success 201 {object} MarketView
// @Success 200 {object} MarketView "The same market already existed"
// @Failure 400 {object} httperror.Response "Invalid body or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller lacks the engineer role"
// @Failure 409 {object} httperror.Response "Market exists with different values"
// @Failure 422 {object} httperror.Response "Invalid venue, symbol or leverage, or a spot leverage other than 1"
// @Router /admin/v1/markets [post]
func (h handler) createMarket(c *gin.Context) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	var req CreateMarketRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	row, created, err := h.svc.createMarket(c.Request.Context(), by, req)
	h.reply(c, httpapi.CreatedStatus(created), marketView(row), err)
}

// updateMarket changes a market's status or venue leverage limit.
// @Summary Change a market
// @Description Engineer, risk or admin. Changes the status or the venue leverage limit; the product can never change, and a spot market's limit stays 1. The market becomes staff owned, so the catalog sync stops changing its status and leverage, unless status_source sync hands it back (its miss count restarts). Sending the same values again changes nothing.
// @Tags admin-markets
// @Accept json
// @Produce json
// @Security StaffAuth
// @Param market_id path string true "Market id"
// @Param body body UpdateMarketRequest true "Fields to change"
// @Success 200 {object} MarketView
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller lacks the engineer or risk role"
// @Failure 404 {object} httperror.Response "Market not found"
// @Failure 422 {object} httperror.Response "Invalid leverage or an attempt to change the product"
// @Router /admin/v1/markets/{market_id} [patch]
func (h handler) updateMarket(c *gin.Context) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	id, err := httpapi.ParamID(c, "market_id")
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req UpdateMarketRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	row, err := h.svc.updateMarket(c.Request.Context(), by, id, req)
	h.reply(c, http.StatusOK, marketView(row), err)
}

// createGrant approves a colleague's break-glass access to one app.
// @Summary Approve break-glass access
// @Description Two-person rule: the caller is the approver and must not be the person receiving access, who must be active staff. expires_in is in seconds, above 0 and at most 8 hours. Write access can only be approved by risk, compliance or admin. The grant is written to the platform trail and to the app's own trail.
// @Tags admin-access-grants
// @Accept json
// @Produce json
// @Security StaffAuth
// @Param Idempotency-Key header string true "Unique key for this write"
// @Param body body CreateGrantRequest true "Grant"
// @Success 201 {object} GrantView
// @Failure 400 {object} httperror.Response "Invalid body or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller may not approve write access"
// @Failure 422 {object} httperror.Response "Self approval, lifetime out of range, unknown app or inactive staff member"
// @Router /admin/v1/access-grants [post]
func (h handler) createGrant(c *gin.Context) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	var req CreateGrantRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	view, err := h.svc.createGrant(c.Request.Context(), by, req)
	h.reply(c, http.StatusCreated, view, err)
}

// listGrants returns one page of break-glass access grants.
// @Summary List access grants
// @Description Lists break-glass access grants newest first. Any staff member may read.
// @Tags admin-access-grants
// @Produce json
// @Security StaffAuth
// @Param app_id query string false "Only grants on this app"
// @Param platform_user_id query string false "Only grants held by this staff member"
// @Param live query bool false "Only grants that are not revoked and not expired"
// @Param limit query int false "Page size, 1 to 200"
// @Param after query string false "Cursor returned as next"
// @Success 200 {object} httpapi.List[platform.GrantView]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 404 {object} httperror.Response "App not found"
// @Router /admin/v1/access-grants [get]
func (h handler) listGrants(c *gin.Context) {
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	appID, err := queryID(c, "app_id")
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	staffID, err := queryID(c, "platform_user_id")
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, apps, err := h.svc.listGrants(c.Request.Context(), appID, staffID, c.Query("live") == "true", page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page,
		func(g model.PlatformAccessGrant) uuid.UUID { return g.ID },
		func(g model.PlatformAccessGrant) GrantView { return grantView(g, apps[g.AppID]) },
	))
}

// revokeGrant ends a break-glass access grant early.
// @Summary Revoke an access grant
// @Description Only the approver, the holder or an admin may revoke. A grant that is already revoked is returned unchanged.
// @Tags admin-access-grants
// @Produce json
// @Security StaffAuth
// @Param grant_id path string true "Grant id"
// @Success 200 {object} GrantView
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller is not the approver, the holder or an admin"
// @Failure 404 {object} httperror.Response "Grant not found"
// @Router /admin/v1/access-grants/{grant_id}/revoke [post]
func (h handler) revokeGrant(c *gin.Context) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	id, err := httpapi.ParamID(c, "grant_id")
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	view, err := h.svc.revokeGrant(c.Request.Context(), by, id)
	h.reply(c, http.StatusOK, view, err)
}

// auditPage reads the paging and filters of an audit list from the URL.
func auditPage(c *gin.Context) (auditFilter, int64, int, error) {
	f := auditFilter{Action: c.Query("action"), TargetType: c.Query("target_type"), TargetID: c.Query("target_id")}
	page, err := httpapi.PageOf(c)
	if err != nil {
		return f, 0, 0, err
	}
	before, err := querySeq(c, "before", 0)
	return f, before, page.Limit, err
}

// trail finds the audit chain named by the scope_type and scope_id in the URL.
func (h handler) trail(c *gin.Context, by caller) (trail, error) {
	scopeType, err := queryChoice(c, "scope_type", auditScopeTypes)
	if err != nil {
		return trail{}, err
	}
	if scopeType == "" {
		return trail{}, httperror.BadRequest("scope_type is required")
	}
	return h.svc.trailOf(c.Request.Context(), by, scopeType, c.Query("scope_id"))
}

// listAudit returns one page of an audit trail.
// @Summary List audit events
// @Description Lists one audit trail newest first. The platform trail is open to any staff member and includes detail. An organization's or app's trail needs the compliance or risk role and shows metadata only; an app's detail is tenant data served under /admin/v1/apps/{app_id}/data/audit-events.
// @Tags admin-audit
// @Produce json
// @Security StaffAuth
// @Param scope_type query string true "Which trail" Enums(platform, org, app)
// @Param scope_id query string false "Organization or app id; required for org and app"
// @Param action query string false "Only this action"
// @Param target_type query string false "Only this kind of target"
// @Param target_id query string false "Only this target"
// @Param limit query int false "Page size, 1 to 200"
// @Param before query int false "Cursor returned as next: only events with a lower sequence number"
// @Success 200 {object} httpapi.List[platform.AuditEventView]
// @Failure 400 {object} httperror.Response "Invalid scope, filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller lacks the compliance or risk role"
// @Failure 404 {object} httperror.Response "Organization or app not found"
// @Router /admin/v1/audit-events [get]
func (h handler) listAudit(c *gin.Context) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	f, before, limit, err := auditPage(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	t, err := h.trail(c, by)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	views, next, err := h.svc.listAudit(c.Request.Context(), t, f, before, limit, t.ScopeType == audit.ScopePlatform)
	h.reply(c, http.StatusOK, httpapi.List[AuditEventView]{Items: views, Next: next}, err)
}

// listAppAudit returns one page of an app's audit trail with its detail.
// @Summary List an app's audit events with detail
// @Description Tenant data: needs a live break-glass read grant on the app. Lists the app's audit trail newest first, including the before and after detail of each event.
// @Tags admin-audit
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Param action query string false "Only this action"
// @Param target_type query string false "Only this kind of target"
// @Param target_id query string false "Only this target"
// @Param limit query int false "Page size, 1 to 200"
// @Param before query int false "Cursor returned as next: only events with a lower sequence number"
// @Success 200 {object} httpapi.List[platform.AuditEventView]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "No live access grant for this app"
// @Failure 404 {object} httperror.Response "App not found"
// @Router /admin/v1/apps/{app_id}/data/audit-events [get]
func (h handler) listAppAudit(c *gin.Context) {
	app, ok := h.app(c)
	if !ok {
		return
	}
	f, before, limit, err := auditPage(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	t := trail{ScopeType: audit.ScopeApp, ScopeID: app.AppID}
	views, next, err := h.svc.listAudit(c.Request.Context(), t, f, before, limit, true)
	h.reply(c, http.StatusOK, httpapi.List[AuditEventView]{Items: views, Next: next}, err)
}

// verifyAudit rechecks part of an audit chain.
// @Summary Verify an audit chain
// @Description Recomputes the hash of each event in a range, checks every link to the event before it and, when the range reaches the end of the chain, the chain head. Reports the first broken sequence number, if any. Check a long chain in steps by passing to_seq plus one as the next from_seq. An organization's or app's chain needs the compliance or risk role.
// @Tags admin-audit
// @Produce json
// @Security StaffAuth
// @Param scope_type query string true "Which trail" Enums(platform, org, app)
// @Param scope_id query string false "Organization or app id; required for org and app"
// @Param from_seq query int false "First sequence number to check, 1 by default"
// @Param limit query int false "How many events to check, 1 to 200"
// @Success 200 {object} VerifyView
// @Failure 400 {object} httperror.Response "Invalid scope or range"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller lacks the compliance or risk role"
// @Failure 404 {object} httperror.Response "Organization or app not found"
// @Router /admin/v1/audit/verify [get]
func (h handler) verifyAudit(c *gin.Context) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	fromSeq, err := querySeq(c, "from_seq", 1)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	t, err := h.trail(c, by)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	view, err := h.svc.verify(c.Request.Context(), t, fromSeq, page.Limit)
	h.reply(c, http.StatusOK, view, err)
}

// usage returns what was metered for the app named in the URL in one month.
// @Summary Show an app's usage
// @Description Returns every metered quantity of the app for one month. Any staff member may read.
// @Tags admin-apps
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Param period query string false "Month as YYYY-MM; the current month by default"
// @Success 200 {object} UsageReport
// @Failure 400 {object} httperror.Response "Invalid period"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 404 {object} httperror.Response "App not found"
// @Router /admin/v1/apps/{app_id}/usage [get]
func (h handler) usage(c *gin.Context) {
	app, ok := h.app(c)
	if !ok {
		return
	}
	report, err := h.svc.usage(c.Request.Context(), app, c.Query("period"))
	h.reply(c, http.StatusOK, report, err)
}
