// The console handlers of the Logs and Analytics pages. They work out the app from what the sign-in checks
// saved, read and check the filters and paging values from the query, and reply with JSON.

package apilog

import (
	"net/http"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// handler serves the console's Logs and Analytics routes.
type handler struct {
	d   httpapi.Deps
	svc *service
}

// appID returns the id of the app named in the URL.
func appID(c *gin.Context) (int, error) {
	app, ok := authn.App(c)
	if !ok {
		return 0, httperror.NotFound("app not found")
	}
	return app.AppID, nil
}

// listLogs replies with one page of the app's API request logs.
// @Summary List API request logs
// @Description Lists the app's API requests, newest first: method, path, status, time taken and the key used. Requests older than API_LOG_RETENTION (30 days by default) are deleted. Any member may read.
// @Tags logs
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param status query string false "Status class: 2xx, 3xx, 4xx or 5xx"
// @Param path query string false "Only paths that start with this"
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next by the previous page"
// @Success 200 {object} httpapi.List[apilog.logResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/logs [get]
func (h *handler) listLogs(c *gin.Context) {
	id, err := appID(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	filter, err := filterOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.logs(c.Request.Context(), id, filter, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, func(r model.APIRequestLog) uuid.UUID { return r.ID }, toLogResponse))
}

// analytics replies with the app's daily request totals for the asked range.
// @Summary API analytics
// @Description Daily request count, client and server errors, server error rate and median time taken for the last 7, 30 or 90 days, oldest first, in UTC. Worked out from the stored request logs, which are kept for API_LOG_RETENTION (30 days by default), so days older than that show zero. Any member may read.
// @Tags logs
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param range query string false "7d, 30d or 90d (default 30d)"
// @Success 200 {object} apilog.analyticsResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/analytics [get]
func (h *handler) analytics(c *gin.Context) {
	id, err := appID(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	name := c.DefaultQuery(rangeQuery, defaultRange)
	if _, ok := ranges[name]; !ok {
		h.d.Fail(c, httperror.BadRequest("range must be 7d, 30d or 90d"))
		return
	}
	out, err := h.svc.analytics(c.Request.Context(), id, name, store.Now())
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// filterOf reads the status class and path prefix filters from the query.
func filterOf(c *gin.Context) (logFilter, error) {
	f := logFilter{PathPrefix: c.Query(pathQuery)}
	if raw := c.Query(statusQuery); raw != "" {
		lowest, ok := statusClasses[raw]
		if !ok {
			return f, httperror.BadRequest("status must be 2xx, 3xx, 4xx or 5xx")
		}
		f.MinStatus = lowest
	}
	return f, nil
}

// keyListLogs answers GET /v1/logs for an API key with the same rules as the console route.
// @Summary List API request logs
// @Description Lists the app's API requests, newest first: method, path, status, time taken and the key used. Requests older than API_LOG_RETENTION (30 days by default) are deleted. With an API key it needs a secret key with the logs:read scope.
// @Tags logs
// @Produce json
// @Param status query string false "Status class: 2xx, 3xx, 4xx or 5xx"
// @Param path query string false "Only paths that start with this"
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next by the previous page"
// @Success 200 {object} httpapi.List[apilog.logResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the logs:read scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/logs [get]
func (h *handler) keyListLogs(c *gin.Context) {
	h.listLogs(c)
}

// keyAnalytics answers GET /v1/analytics for an API key with the same rules as the console route.
// @Summary API analytics
// @Description Daily request count, client and server errors, server error rate and median time taken for the last 7, 30 or 90 days, oldest first, in UTC. Worked out from the stored request logs, which are kept for API_LOG_RETENTION (30 days by default), so days older than that show zero. With an API key it needs a secret key with the logs:read scope.
// @Tags logs
// @Produce json
// @Param range query string false "7d, 30d or 90d (default 30d)"
// @Success 200 {object} apilog.analyticsResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the logs:read scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/analytics [get]
func (h *handler) keyAnalytics(c *gin.Context) {
	h.analytics(c)
}
