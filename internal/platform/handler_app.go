// Staff handlers for apps: list and show them, take one live, suspend, unsuspend or close it, switch its
// signing kill switch on or off, list the capability requests waiting for review and record a decision on one.
// Each action runs on the app the sign-in checks loaded from the URL and replies with the app afterwards.

package platform

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// appAction is one staff action on an app that returns the app as it is afterwards.
type appAction func(ctx context.Context, by caller, app model.App) (model.App, error)

// actOnApp runs one staff action on the app named in the URL and replies with the app.
func (h handler) actOnApp(c *gin.Context, act appAction) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	app, ok := h.app(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	app, err := act(ctx, by, app)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	view, err := h.svc.showApp(ctx, app)
	h.reply(c, http.StatusOK, view, err)
}

// actOnAppWithReason reads the reason from the body, then runs one staff action on the app named in the URL.
func (h handler) actOnAppWithReason(c *gin.Context, act func(ctx context.Context, by caller, appID int, reason string) (model.App, error)) {
	var req ReasonRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	h.actOnApp(c, func(ctx context.Context, by caller, app model.App) (model.App, error) {
		return act(ctx, by, app.AppID, req.Reason)
	})
}

// listApps returns one page of apps across all organizations.
// @Summary List apps
// @Description Lists apps newest first. Any staff member may read.
// @Tags admin-apps
// @Produce json
// @Security StaffAuth
// @Param status query string false "Only this status" Enums(draft, live, suspended, closed)
// @Param organization_id query string false "Only apps of this organization"
// @Param limit query int false "Page size, 1 to 200"
// @Param after query string false "Cursor returned as next"
// @Success 200 {object} httpapi.List[platform.AppView]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 404 {object} httperror.Response "Organization not found"
// @Router /admin/v1/apps [get]
func (h handler) listApps(c *gin.Context) {
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	status, err := queryChoice(c, "status", appStatuses)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	orgID, err := queryID(c, "organization_id")
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	ctx := c.Request.Context()
	rows, err := h.svc.listApps(ctx, status, orgID, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	orgs, err := h.svc.orgPublicIDs(ctx, rows)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page,
		func(a model.App) uuid.UUID { return a.PublicID },
		func(a model.App) AppView { return appView(a, orgs[a.OrganizationID]) },
	))
}

// showApp returns the app named in the URL.
// @Summary Show an app
// @Description Returns the app itself, without any tenant data. Any staff member may read.
// @Tags admin-apps
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Success 200 {object} AppView
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 404 {object} httperror.Response "App not found"
// @Router /admin/v1/apps/{app_id} [get]
func (h handler) showApp(c *gin.Context) {
	h.actOnApp(c, func(_ context.Context, _ caller, app model.App) (model.App, error) {
		return app, nil
	})
}

// goLive moves a draft app to live.
// @Summary Take an app live
// @Description Compliance, risk or admin. Moves a draft app to live and stamps live_at, only when its organization is active with an approved business check. An app that is already live is returned unchanged. A real change sends the app.status_changed webhook event.
// @Tags admin-apps
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Success 200 {object} AppView
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller lacks the compliance or risk role"
// @Failure 404 {object} httperror.Response "App not found"
// @Failure 409 {object} httperror.Response "App is not a draft or its organization is not ready"
// @Router /admin/v1/apps/{app_id}/go-live [post]
func (h handler) goLive(c *gin.Context) {
	h.actOnApp(c, func(ctx context.Context, by caller, app model.App) (model.App, error) {
		return h.svc.goLive(ctx, by, app.AppID)
	})
}

// suspendApp moves a live app to suspended.
// @Summary Suspend an app
// @Description Compliance, risk or admin. Moves a live app to suspended. An app that is already suspended is returned unchanged. A real change sends the app.status_changed webhook event.
// @Tags admin-apps
// @Accept json
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Param body body ReasonRequest true "Why the app is suspended"
// @Success 200 {object} AppView
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller lacks the compliance or risk role"
// @Failure 404 {object} httperror.Response "App not found"
// @Failure 409 {object} httperror.Response "App is not live"
// @Router /admin/v1/apps/{app_id}/suspend [post]
func (h handler) suspendApp(c *gin.Context) {
	h.actOnAppWithReason(c, h.svc.suspendApp)
}

// unsuspendApp moves a suspended app back to live.
// @Summary Lift an app's suspension
// @Description Compliance, risk or admin. Moves a suspended app back to live. An app that is already live is returned unchanged. A real change sends the app.status_changed webhook event.
// @Tags admin-apps
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Success 200 {object} AppView
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller lacks the compliance or risk role"
// @Failure 404 {object} httperror.Response "App not found"
// @Failure 409 {object} httperror.Response "App is not suspended"
// @Router /admin/v1/apps/{app_id}/unsuspend [post]
func (h handler) unsuspendApp(c *gin.Context) {
	h.actOnApp(c, func(ctx context.Context, by caller, app model.App) (model.App, error) {
		return h.svc.unsuspendApp(ctx, by, app.AppID)
	})
}

// closeApp closes an app for good.
// @Summary Close an app
// @Description Compliance, risk or admin. Closes an app from any status; closing is final. An app that is already closed is returned unchanged. A real change sends the app.status_changed webhook event.
// @Tags admin-apps
// @Accept json
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Param body body ReasonRequest true "Why the app is closed"
// @Success 200 {object} AppView
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller lacks the compliance or risk role"
// @Failure 404 {object} httperror.Response "App not found"
// @Router /admin/v1/apps/{app_id}/close [post]
func (h handler) closeApp(c *gin.Context) {
	h.actOnAppWithReason(c, h.svc.closeApp)
}

// pauseSigning switches on an app's kill switch.
// @Summary Pause signing for an app
// @Description Risk, engineer or admin. Switches on the app's kill switch in the caller's name. An app that is already paused is returned unchanged.
// @Tags admin-apps
// @Accept json
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Param body body ReasonRequest true "Why signing is paused"
// @Success 200 {object} AppView
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller lacks the risk or engineer role"
// @Failure 404 {object} httperror.Response "App not found"
// @Router /admin/v1/apps/{app_id}/signing/pause [post]
func (h handler) pauseSigning(c *gin.Context) {
	h.actOnAppWithReason(c, h.svc.pauseSigning)
}

// resumeSigning switches off an app's kill switch.
// @Summary Resume signing for an app
// @Description Risk, engineer or admin. Switches off the app's kill switch whoever switched it on. An app that is not paused is returned unchanged.
// @Tags admin-apps
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Success 200 {object} AppView
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller lacks the risk or engineer role"
// @Failure 404 {object} httperror.Response "App not found"
// @Router /admin/v1/apps/{app_id}/signing/resume [post]
func (h handler) resumeSigning(c *gin.Context) {
	h.actOnApp(c, func(ctx context.Context, by caller, app model.App) (model.App, error) {
		return h.svc.resumeSigning(ctx, by, app.AppID)
	})
}

// listQueue returns one page of capability rows in one status across all apps.
// @Summary List capabilities by status
// @Description Capability rows in one status across all apps, oldest first. The status defaults to restricted, the products staff have blocked. Any staff member may read.
// @Tags admin-capabilities
// @Produce json
// @Security StaffAuth
// @Param platform_status query string false "Status to list, restricted by default" Enums(active, restricted)
// @Param limit query int false "Page size, 1 to 200"
// @Param cursor query string false "Cursor returned as next"
// @Success 200 {object} httpapi.List[platform.CapabilityView]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Router /admin/v1/capabilities [get]
func (h handler) listQueue(c *gin.Context) {
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	status, err := queryChoice(c, "platform_status", decisionStates)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	if status == "" {
		status = capabilityRestricted
	}
	views, next, err := h.svc.listQueue(c.Request.Context(), status, c.Query("cursor"), page.Limit)
	h.reply(c, http.StatusOK, httpapi.List[CapabilityView]{Items: views, Next: next}, err)
}

// listCapabilities returns every capability of the app named in the URL.
// @Summary List an app's capabilities
// @Description Returns every capability row of the app: one per product it has switched on or staff have decided on. Any staff member may read.
// @Tags admin-capabilities
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Success 200 {object} httpapi.List[platform.CapabilityView]
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 404 {object} httperror.Response "App not found"
// @Router /admin/v1/apps/{app_id}/capabilities [get]
func (h handler) listCapabilities(c *gin.Context) {
	app, ok := h.app(c)
	if !ok {
		return
	}
	rows, err := h.svc.listCapabilities(c.Request.Context(), app)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	views := make([]CapabilityView, 0, len(rows))
	for _, row := range rows {
		views = append(views, capabilityView(row, app.PublicID))
	}
	c.JSON(http.StatusOK, httpapi.List[CapabilityView]{Items: views})
}

// decide restricts one capability of an app or lifts the restriction, and sets its limits.
// @Summary Restrict or restore a capability
// @Description Risk, compliance or admin. A business switches its products on without approval; this is the block staff keep. restricted switches the matching product off in the same step and stops it being switched on, and needs a reason; active lifts the restriction. Either may set the leverage ceiling and jurisdictions. The caller is recorded as the decider and the row is created if the app has none. A later decision replaces an earlier one and an identical repeat changes nothing. A change of status sends the app.product_restricted or app.product_restored webhook and is emailed to the app's owners and admins.
// @Tags admin-capabilities
// @Accept json
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Param capability path string true "Capability" Enums(perps, spot, predictions, copy_trading)
// @Param body body DecisionRequest true "Decision"
// @Success 200 {object} CapabilityView
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller lacks the risk or compliance role"
// @Failure 404 {object} httperror.Response "App or capability not found"
// @Failure 422 {object} httperror.Response "Missing reason or invalid values"
// @Router /admin/v1/apps/{app_id}/capabilities/{capability}/decision [put]
func (h handler) decide(c *gin.Context) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	app, ok := h.app(c)
	if !ok {
		return
	}
	var req DecisionRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	row, err := h.svc.decide(c.Request.Context(), by, app, c.Param("capability"), req)
	h.reply(c, http.StatusOK, capabilityView(row, app.PublicID), err)
}
