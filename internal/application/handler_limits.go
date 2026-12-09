// Serves the routes for tier limits (the limits in force now, every saved version of one tier, and saving a
// new version), for one month of metered usage and for the list of staff access grants. The tier number is
// read from the URL and anything outside 0 to 9 answers "not found".

package application

import (
	"net/http"
	"strconv"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// maxTier is the highest tier number the database accepts.
const maxTier = 9

// tierOf reads the tier number from the URL and answers not found when it is not one.
func tierOf(c *gin.Context) (int16, error) {
	n, err := strconv.Atoi(c.Param("tier"))
	if err != nil || n < 0 || n > maxTier {
		return 0, httperror.NotFound("tier not found")
	}
	return int16(n), nil
}

// tierLimitID names a tier limit row for paging.
func tierLimitID(l model.TierLimit) uuid.UUID {
	return l.ID
}

// accessGrantID names an access grant row for paging.
func accessGrantID(g model.PlatformAccessGrant) uuid.UUID {
	return g.ID
}

// listTierLimits lists the limits that apply right now for each tier.
// @Summary List tier limits in force
// @Description Lists, for each KYC tier, the newest saved version that has already taken effect. Any member may read.
// @Tags tier limits
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} httpapi.List[application.tierLimitResponse]
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/tier-limits [get]
func (h *handler) listTierLimits(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.currentTierLimits(c.Request.Context(), app)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, unpaged(rows, newTierLimitResponse))
}

// listTierVersions lists every saved version of one tier's limits.
// @Summary List versions of a tier's limits
// @Description Lists every saved version of one tier's limits, newest first, including versions that have not taken effect yet. Any member may read.
// @Tags tier limits
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param tier path int true "Tier number, 0 to 9"
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next by the previous page"
// @Success 200 {object} httpapi.List[application.tierLimitResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/tier-limits/{tier}/versions [get]
func (h *handler) listTierVersions(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	tier, err := tierOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.listTierVersions(c.Request.Context(), app, tier, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, tierLimitID, newTierLimitResponse))
}

// saveTierLimit stores a new version of one tier's limits.
// @Summary Save a new version of a tier's limits
// @Description Saves a new, unchangeable version of one tier's limits; it applies from effective_at (now when left out). A limit left out means no limit; spot_enabled and perps_enabled say which products customers on the tier may open orders in, and each is on when left out. Needs the admin role, a recent second factor check and an Idempotency-Key header. max_leverage may not be above the ceiling UltraFinance set for perps on this app.
// @Tags tier limits
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param tier path int true "Tier number, 0 to 9"
// @Param Idempotency-Key header string true "Unique key that makes the request safe to retry"
// @Param request body tierLimitRequest true "The tier's limits"
// @Success 201 {object} tierLimitResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response "Not allowed, or second factor needed (code mfa_required)"
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response
// @Failure 422 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/tier-limits/{tier} [post]
func (h *handler) saveTierLimit(c *gin.Context) {
	app, by, err := appAndCaller(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	tier, err := tierOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req tierLimitRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	row, err := h.svc.saveTierLimit(c.Request.Context(), app, by, tier, req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusCreated, newTierLimitResponse(row))
}

// listUsage lists the app's metered usage for one month.
// @Summary List usage
// @Description Lists the app's metered quantities for one month. Any member may read.
// @Tags usage
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param period query string false "Month as YYYY-MM (default: the current month)"
// @Success 200 {object} httpapi.List[application.usageResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/usage [get]
func (h *handler) listUsage(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.listUsage(c.Request.Context(), app, c.Query("period"))
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, unpaged(rows, newUsageResponse))
}

// listAccessGrants lists every time platform staff were given access to the app's data.
// @Summary List staff access grants
// @Description Lists every break-glass grant UltraFinance staff held or hold on this app: who, scope, reason, ticket, who approved it, when, expiry and revocation. Newest first. Any member may read.
// @Tags access grants
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next by the previous page"
// @Success 200 {object} httpapi.List[application.accessGrantResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/access-grants [get]
func (h *handler) listAccessGrants(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, staff, err := h.svc.listAccessGrants(c.Request.Context(), app, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, accessGrantID, func(row model.PlatformAccessGrant) accessGrantResponse {
		return newAccessGrantResponse(row, staff)
	}))
}

// keyListTierLimits answers GET /v1/tier-limits for an API key with the same rules as the console route.
// @Summary List tier limits in force
// @Description Lists, for each KYC tier, the newest saved version that has already taken effect. With an API key it needs a secret key with the apps:read scope.
// @Tags tier limits
// @Produce json
// @Success 200 {object} httpapi.List[application.tierLimitResponse]
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the apps:read scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/tier-limits [get]
func (h *handler) keyListTierLimits(c *gin.Context) {
	h.listTierLimits(c)
}

// keyListTierVersions answers GET /v1/tier-limits/{tier}/versions for an API key with the same rules as the console route.
// @Summary List versions of a tier's limits
// @Description Lists every saved version of one tier's limits, newest first, including versions that have not taken effect yet. With an API key it needs a secret key with the apps:read scope.
// @Tags tier limits
// @Produce json
// @Param tier path int true "Tier number, 0 to 9"
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next by the previous page"
// @Success 200 {object} httpapi.List[application.tierLimitResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the apps:read scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/tier-limits/{tier}/versions [get]
func (h *handler) keyListTierVersions(c *gin.Context) {
	h.listTierVersions(c)
}

// keySaveTierLimit answers POST /v1/tier-limits/{tier} for an API key with the same rules as the console route.
// @Summary Save a new version of a tier's limits
// @Description Saves a new, unchangeable version of one tier's limits; it applies from effective_at (now when left out). A limit left out means no limit; spot_enabled and perps_enabled say which products customers on the tier may open orders in, and each is on when left out. max_leverage may not be above the ceiling UltraFinance set for perps on this app. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the apps:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags tier limits
// @Accept json
// @Produce json
// @Param tier path int true "Tier number, 0 to 9"
// @Param Idempotency-Key header string true "Unique key that makes the request safe to retry"
// @Param request body tierLimitRequest true "The tier's limits"
// @Success 201 {object} tierLimitResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the apps:write scope"
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response
// @Failure 422 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/tier-limits/{tier} [post]
func (h *handler) keySaveTierLimit(c *gin.Context) {
	h.saveTierLimit(c)
}

// keyListUsage answers GET /v1/usage for an API key with the same rules as the console route.
// @Summary List usage
// @Description Lists the app's metered quantities for one month. With an API key it needs a secret key with the apps:read scope.
// @Tags usage
// @Produce json
// @Param period query string false "Month as YYYY-MM (default: the current month)"
// @Success 200 {object} httpapi.List[application.usageResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the apps:read scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/usage [get]
func (h *handler) keyListUsage(c *gin.Context) {
	h.listUsage(c)
}

// keyListAccessGrants answers GET /v1/access-grants for an API key with the same rules as the console route.
// @Summary List staff access grants
// @Description Lists every break-glass grant UltraFinance staff held or hold on this app: who, scope, reason, ticket, who approved it, when, expiry and revocation. Newest first. With an API key it needs a secret key with the audit:read scope.
// @Tags access grants
// @Produce json
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next by the previous page"
// @Success 200 {object} httpapi.List[application.accessGrantResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the audit:read scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/access-grants [get]
func (h *handler) keyListAccessGrants(c *gin.Context) {
	h.listAccessGrants(c)
}
