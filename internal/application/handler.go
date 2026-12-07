// Serves the app routes: create, list, get, update, and pause and resume signing. The handlers take the
// organization, the app and the signed-in user that the sign-in checks saved on the request, never from the
// body. Create answers 201 for a new app and 200 when the same app is sent again.

package application

import (
	"net/http"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// handler turns HTTP requests into calls on the service and writes the replies.
type handler struct {
	d   httpapi.Deps
	svc *service
}

// callerOf returns the signed-in console user behind the request.
func callerOf(c *gin.Context) (caller, error) {
	u, ok := authn.Console(c)
	if !ok {
		return caller{}, httperror.Unauthorized("unauthorized")
	}
	return caller{actor: authn.Actor(c), userID: u.User.ID}, nil
}

// appOf returns the app named in the URL, already checked to belong to the caller's organization.
func appOf(c *gin.Context) (model.App, error) {
	app, ok := authn.App(c)
	if !ok {
		return model.App{}, httperror.NotFound("app not found")
	}
	return app, nil
}

// appAndCaller returns the app named in the URL and the console user changing it.
func appAndCaller(c *gin.Context) (model.App, caller, error) {
	app, err := appOf(c)
	if err != nil {
		return model.App{}, caller{}, err
	}
	by, err := callerOf(c)
	return app, by, err
}

// appID names an app row by its public id for paging.
func appID(a model.App) uuid.UUID {
	return a.PublicID
}

// createApp adds a draft app to the organization.
// @Summary Create an app
// @Description Creates a draft app in the organization. Needs the admin role and an Idempotency-Key header. Sending the same name and slug again returns the existing app; a slug used by another app answers 409.
// @Tags apps
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param Idempotency-Key header string true "Unique key that makes the request safe to retry"
// @Param request body createAppRequest true "App to create"
// @Success 201 {object} appResponse
// @Success 200 {object} appResponse "The app already existed"
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response
// @Failure 422 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps [post]
func (h *handler) createApp(c *gin.Context) {
	org, ok := authn.Org(c)
	if !ok {
		h.d.Fail(c, httperror.NotFound("organization not found"))
		return
	}
	by, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req createAppRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	app, created, err := h.svc.createApp(c.Request.Context(), org.Organization, by, req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	c.JSON(status, newAppResponse(app))
}

// listApps lists the organization's apps.
// @Summary List apps
// @Description Lists the organization's apps, newest first. Any member may read.
// @Tags apps
// @Produce json
// @Param org_id path string true "Organization id"
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next by the previous page"
// @Success 200 {object} httpapi.List[application.appResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps [get]
func (h *handler) listApps(c *gin.Context) {
	org, ok := authn.Org(c)
	if !ok {
		h.d.Fail(c, httperror.NotFound("organization not found"))
		return
	}
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.listApps(c.Request.Context(), org.Organization, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, appID, newAppResponse))
}

// getApp returns one app.
// @Summary Get an app
// @Description Returns one app of the organization, including whether its signing is paused. Any member may read.
// @Tags apps
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} appResponse
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id} [get]
func (h *handler) getApp(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newAppResponse(app))
}

// updateApp changes an app's name.
// @Summary Update an app
// @Description Changes the app's name. Status, slug and Privy ids cannot be changed here. Needs the admin role. Sending the same values again changes nothing.
// @Tags apps
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param request body updateAppRequest true "Fields to change"
// @Success 200 {object} appResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response "The app is closed"
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id} [patch]
func (h *handler) updateApp(c *gin.Context) {
	app, by, err := appAndCaller(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req updateAppRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.updateApp(c.Request.Context(), app, by, req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newAppResponse(out))
}

// pauseSigning switches the app's kill switch on.
// @Summary Pause signing
// @Description Kill switch: stops all signing for the app and records who paused it and why. Needs the operator role. Pausing an app that is already paused succeeds and changes nothing.
// @Tags apps
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param request body pauseRequest true "Why signing is being paused"
// @Success 200 {object} appResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response "The app is closed"
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/signing/pause [post]
func (h *handler) pauseSigning(c *gin.Context) {
	app, by, err := appAndCaller(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req pauseRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.pauseSigning(c.Request.Context(), app, by, req.Reason)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newAppResponse(out))
}

// resumeSigning switches the app's kill switch off.
// @Summary Resume signing
// @Description Lifts a pause that someone in the business set. Needs the admin role and a recent second factor check. A pause set by UltraFinance staff or by the system cannot be lifted here and answers 403. Resuming an app that is not paused succeeds and changes nothing.
// @Tags apps
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} appResponse
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response "Not allowed, second factor needed (code mfa_required), or the pause was set by UltraFinance"
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response "The app is closed"
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/signing/resume [post]
func (h *handler) resumeSigning(c *gin.Context) {
	app, by, err := appAndCaller(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.resumeSigning(c.Request.Context(), app, by)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newAppResponse(out))
}
