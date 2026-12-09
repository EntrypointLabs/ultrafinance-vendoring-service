// Handlers for the console and for platform staff. The console reads and saves the app's copy trading settings,
// pages through saved versions by version number, reads the app's copy volume from routing, lists traders and
// follows, and approves, pauses, resumes and delists traders. Staff get read-only lists of an app's traders and follows.

package copytrading

import (
	"context"
	"net/http"
	"strconv"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// getSettings replies with the copy trading settings in force for the app.
// @Summary Get the copy trading settings in force
// @Description Returns the saved settings version with the highest number that has already taken effect. Any member of the organization may read it.
// @Tags copy trading
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} settingsResponse
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app, or no settings saved yet"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/copy/settings [get]
func (h *handler) getSettings(c *gin.Context) {
	who, err := h.who(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	settings, err := h.svc.currentSettings(c.Request.Context(), who.appID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, toSettingsResponse(settings))
}

// getVolume replies with how much of the app's copy trading was placed or skipped over the last days.
// @Summary Get copy trading volume
// @Description Returns the USD volume and count of copy orders routing placed for the app over the last days, the count it skipped, and copied_share_pct: the share of copy orders that were placed, with one decimal, null when there were none. Any member of the organization may read it.
// @Tags copy trading
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param days query int false "Days to look back, 1 to 90, default 30"
// @Success 200 {object} volumeResponse
// @Failure 400 {object} httperror.Response "days is not a number from 1 to 90"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Failure 502 {object} httperror.Response "Routing failed (upstream_error)"
// @Failure 503 {object} httperror.Response "Routing is not configured (routing_not_configured)"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/copy/volume [get]
func (h *handler) getVolume(c *gin.Context) {
	who, err := h.who(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	days := defaultVolumeDays
	if raw := c.Query(daysQuery); raw != "" {
		if days, err = strconv.Atoi(raw); err != nil || days < 1 || days > maxVolumeDays {
			h.d.Fail(c, httperror.BadRequest("days must be a number from 1 to "+strconv.Itoa(maxVolumeDays)))
			return
		}
	}
	out, err := h.svc.volume(c.Request.Context(), who.appID, days)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// listSettingsVersions replies with one page of the app's saved settings versions, newest first.
// @Summary List copy trading settings versions
// @Description Returns every saved settings version from the highest version down, including versions that have not taken effect yet. Pass the returned next value as before_version to read the following page.
// @Tags copy trading
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param before_version query int false "Only versions below this one"
// @Success 200 {object} httpapi.List[copytrading.settingsResponse]
// @Failure 400 {object} httperror.Response "Invalid limit or before_version"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/copy/settings/versions [get]
func (h *handler) listSettingsVersions(c *gin.Context) {
	who, err := h.who(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	before, err := httpapi.BeforeVersion(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.settingsVersions(c.Request.Context(), who.appID, before, page.Limit)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewVersionList(rows, page.Limit, func(s model.CopySettings) int { return s.Version }, toSettingsResponse))
}

// saveSettings saves the app's copy trading settings as a new version.
// @Summary Save copy trading settings
// @Description Saves the full set of rules as a new immutable version; earlier versions are never changed. Every rule of the settings is checked first, copy_perps, copy_spot and copy_predictions may only be true for products the app has enabled, and max_leverage may not exceed the app's perps leverage ceiling. Leave effective_at out to apply the settings now. Saving rules identical to the latest version returns that version with 200 and adds nothing. Needs the admin role, a recent second factor and an Idempotency-Key.
// @Tags copy trading
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body settingsRequest true "The full settings"
// @Success 201 {object} settingsResponse "New version saved"
// @Success 200 {object} settingsResponse "Nothing changed; the latest version is returned"
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an admin, or a recent second factor check is required"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 409 {object} httperror.Response "Saved by someone else at the same time, or the Idempotency-Key is still running"
// @Failure 422 {object} httperror.Response "A rule of the settings is broken, or copy trading is not enabled for this app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/copy/settings [post]
func (h *handler) saveSettings(c *gin.Context) {
	who, err := h.who(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req settingsRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	settings, isNew, err := h.svc.saveSettings(c.Request.Context(), who, req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	created(c, isNew, toSettingsResponse(settings))
}

// consoleListTraders replies with one page of the app's traders for the console.
// @Summary List traders
// @Description Lists the app's traders in every state, newest first, optionally narrowed to one status.
// @Tags copy trading
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param status query string false "Only traders in this state" Enums(in_review, listed, paused, delisted)
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[copytrading.traderResponse]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/copy/traders [get]
func (h *handler) consoleListTraders(c *gin.Context) {
	h.listTradersByStatus(c)
}

// consoleGetTrader replies with one of the app's traders for the console.
// @Summary Get a trader
// @Description Returns one trader of the app in any state.
// @Tags copy trading
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param trader_id path string true "Trader id"
// @Success 200 {object} traderResponse
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app or trader"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/copy/traders/{trader_id} [get]
func (h *handler) consoleGetTrader(c *gin.Context) {
	h.showTrader(c)
}

// approveTrader lists a trader who was waiting for review.
// @Summary Approve a trader
// @Description Moves a trader from in_review to listed, stamps listed_at and sends the copy.trader.listed webhook event once. Approving a trader who is already listed changes nothing and returns it. Needs the operator role.
// @Tags copy trading
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param trader_id path string true "Trader id"
// @Success 200 {object} traderResponse
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an operator"
// @Failure 404 {object} httperror.Response "Unknown app or trader"
// @Failure 409 {object} httperror.Response "The trader is paused or delisted"
// @Failure 422 {object} httperror.Response "Copy trading is not enabled for this app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/copy/traders/{trader_id}/approve [post]
func (h *handler) approveTrader(c *gin.Context) {
	act(h, c, traderParam, toTraderResponse, h.svc.approveTrader)
}

// rejectTrader turns down a trader who applied and is waiting for review.
// @Summary Reject a trader
// @Description Moves a trader from in_review to delisted, which is final: the customer cannot register as a trader again. Rejecting a trader who is already delisted changes nothing and returns it. Needs the operator role.
// @Tags copy trading
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param trader_id path string true "Trader id"
// @Success 200 {object} traderResponse
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an operator"
// @Failure 404 {object} httperror.Response "Unknown app or trader"
// @Failure 409 {object} httperror.Response "The trader is listed or paused"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/copy/traders/{trader_id}/reject [post]
func (h *handler) rejectTrader(c *gin.Context) {
	act(h, c, traderParam, toTraderResponse, h.svc.rejectTrader)
}

// pauseTrader hides a listed trader from new copiers.
// @Summary Pause a trader
// @Description Moves a trader from listed to paused, stamps paused_at and keeps the reason code. Existing follows are left as they are; new ones are refused. Pausing a trader who is already paused changes nothing and returns it. Needs the operator role.
// @Tags copy trading
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param trader_id path string true "Trader id"
// @Param request body reasonRequest true "Why the trader is paused"
// @Success 200 {object} traderResponse
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an operator"
// @Failure 404 {object} httperror.Response "Unknown app or trader"
// @Failure 409 {object} httperror.Response "The trader is in review or delisted"
// @Failure 422 {object} httperror.Response "Invalid reason code"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/copy/traders/{trader_id}/pause [post]
func (h *handler) pauseTrader(c *gin.Context) {
	actWithReason(h, c, traderParam, toTraderResponse, h.svc.pauseTrader)
}

// resumeTrader lists a paused trader again.
// @Summary Resume a trader
// @Description Moves a trader from paused back to listed and clears the pause. Resuming a trader who is already listed changes nothing and returns it. Needs the operator role.
// @Tags copy trading
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param trader_id path string true "Trader id"
// @Success 200 {object} traderResponse
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an operator"
// @Failure 404 {object} httperror.Response "Unknown app or trader"
// @Failure 409 {object} httperror.Response "The trader is in review or delisted"
// @Failure 422 {object} httperror.Response "Copy trading is not enabled for this app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/copy/traders/{trader_id}/resume [post]
func (h *handler) resumeTrader(c *gin.Context) {
	act(h, c, traderParam, toTraderResponse, h.svc.resumeTrader)
}

// delistTrader takes a trader off the list for good.
// @Summary Delist a trader
// @Description Moves a trader from any state to delisted, which is final, and in the same step stops every follow of that trader with the stop reason trader_delisted. Delisting a trader who is already delisted changes nothing and returns it. Needs the operator role.
// @Tags copy trading
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param trader_id path string true "Trader id"
// @Success 200 {object} traderResponse
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an operator"
// @Failure 404 {object} httperror.Response "Unknown app or trader"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/copy/traders/{trader_id}/delist [post]
func (h *handler) delistTrader(c *gin.Context) {
	act(h, c, traderParam, toTraderResponse, func(ctx context.Context, who caller, id uuid.UUID) (model.CopyTrader, error) {
		return h.svc.delistTrader(ctx, who, id, "copy_trader.delisted")
	})
}

// consoleListFollows replies with one page of the app's follows for the console.
// @Summary List follows
// @Description Lists the app's follows, newest first, optionally narrowed by trader, copier and status.
// @Tags copy trading
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param copy_trader_id query string false "Only follows of this trader"
// @Param copier_customer_id query string false "Only follows by this customer"
// @Param status query string false "Only follows in this state" Enums(active, paused, stopped)
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[copytrading.followResponse]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/copy/follows [get]
func (h *handler) consoleListFollows(c *gin.Context) {
	h.listFollows(c, false)
}

// adminListTraders replies with one page of an app's traders for platform staff.
// @Summary List an app's traders (staff)
// @Description Lists the app's traders in every state, newest first, optionally narrowed to one status. Needs a live read access grant on the app.
// @Tags copy trading
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Param status query string false "Only traders in this state" Enums(in_review, listed, paused, delisted)
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[copytrading.traderResponse]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "No live access grant for this app"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /admin/v1/apps/{app_id}/data/copy/traders [get]
func (h *handler) adminListTraders(c *gin.Context) {
	h.listTradersByStatus(c)
}

// adminListFollows replies with one page of an app's follows for platform staff.
// @Summary List an app's follows (staff)
// @Description Lists the app's follows, newest first, optionally narrowed by trader, copier and status. Needs a live read access grant on the app.
// @Tags copy trading
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Param copy_trader_id query string false "Only follows of this trader"
// @Param copier_customer_id query string false "Only follows by this customer"
// @Param status query string false "Only follows in this state" Enums(active, paused, stopped)
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[copytrading.followResponse]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "No live access grant for this app"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /admin/v1/apps/{app_id}/data/copy/follows [get]
func (h *handler) adminListFollows(c *gin.Context) {
	h.listFollows(c, false)
}

// keyGetSettings answers GET /v1/copy/settings for an API key with the same rules as the console route.
// @Summary Get the copy trading settings in force
// @Description Returns the saved settings version with the highest number that has already taken effect. With an API key it needs a secret key with the copy:read scope.
// @Tags copy trading
// @Produce json
// @Security APIKeyAuth
// @Success 200 {object} settingsResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the copy:read scope"
// @Failure 404 {object} httperror.Response "Unknown app, or no settings saved yet"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/settings [get]
func (h *handler) keyGetSettings(c *gin.Context) {
	h.getSettings(c)
}

// keyGetVolume answers GET /v1/copy/volume for an API key with the same rules as the console route.
// @Summary Get copy trading volume
// @Description Returns the USD volume and count of copy orders routing placed for the app over the last days, the count it skipped, and copied_share_pct: the share of copy orders that were placed, with one decimal, null when there were none. With an API key it needs a secret key with the copy:read scope.
// @Tags copy trading
// @Produce json
// @Security APIKeyAuth
// @Param days query int false "Days to look back, 1 to 90, default 30"
// @Success 200 {object} volumeResponse
// @Failure 400 {object} httperror.Response "days is not a number from 1 to 90"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the copy:read scope"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Failure 502 {object} httperror.Response "Routing failed (upstream_error)"
// @Failure 503 {object} httperror.Response "Routing is not configured (routing_not_configured)"
// @Router /v1/copy/volume [get]
func (h *handler) keyGetVolume(c *gin.Context) {
	h.getVolume(c)
}

// keyListSettingsVersions answers GET /v1/copy/settings/versions for an API key with the same rules as the console route.
// @Summary List copy trading settings versions
// @Description Returns every saved settings version from the highest version down, including versions that have not taken effect yet. Pass the returned next value as before_version to read the following page. With an API key it needs a secret key with the copy:read scope.
// @Tags copy trading
// @Produce json
// @Security APIKeyAuth
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param before_version query int false "Only versions below this one"
// @Success 200 {object} httpapi.List[copytrading.settingsResponse]
// @Failure 400 {object} httperror.Response "Invalid limit or before_version"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the copy:read scope"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/settings/versions [get]
func (h *handler) keyListSettingsVersions(c *gin.Context) {
	h.listSettingsVersions(c)
}

// keySaveSettings answers POST /v1/copy/settings for an API key with the same rules as the console route.
// @Summary Save copy trading settings
// @Description Saves the full set of rules as a new immutable version; earlier versions are never changed. Every rule of the settings is checked first, copy_perps, copy_spot and copy_predictions may only be true for products the app has enabled, and max_leverage may not exceed the app's perps leverage ceiling. Leave effective_at out to apply the settings now. Saving rules identical to the latest version returns that version with 200 and adds nothing. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the copy:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags copy trading
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body settingsRequest true "The full settings"
// @Success 201 {object} settingsResponse "New version saved"
// @Success 200 {object} settingsResponse "Nothing changed; the latest version is returned"
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the copy:write scope"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 409 {object} httperror.Response "Saved by someone else at the same time, or the Idempotency-Key is still running"
// @Failure 422 {object} httperror.Response "A rule of the settings is broken, or copy trading is not enabled for this app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/settings [post]
func (h *handler) keySaveSettings(c *gin.Context) {
	h.saveSettings(c)
}

// keyApproveTrader answers POST /v1/copy/traders/{trader_id}/approve for an API key with the same rules as the console route.
// @Summary Approve a trader
// @Description Moves a trader from in_review to listed, stamps listed_at and sends the copy.trader.listed webhook event once. Approving a trader who is already listed changes nothing and returns it. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the copy:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags copy trading
// @Produce json
// @Security APIKeyAuth
// @Param trader_id path string true "Trader id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} traderResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the copy:write scope"
// @Failure 404 {object} httperror.Response "Unknown app or trader"
// @Failure 409 {object} httperror.Response "The trader is paused or delisted"
// @Failure 422 {object} httperror.Response "Copy trading is not enabled for this app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/traders/{trader_id}/approve [post]
func (h *handler) keyApproveTrader(c *gin.Context) {
	h.approveTrader(c)
}

// keyRejectTrader answers POST /v1/copy/traders/{trader_id}/reject for an API key with the same rules as the console route.
// @Summary Reject a trader
// @Description Moves a trader from in_review to delisted, which is final: the customer cannot register as a trader again. Rejecting a trader who is already delisted changes nothing and returns it. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the copy:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags copy trading
// @Produce json
// @Security APIKeyAuth
// @Param trader_id path string true "Trader id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} traderResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the copy:write scope"
// @Failure 404 {object} httperror.Response "Unknown app or trader"
// @Failure 409 {object} httperror.Response "The trader is listed or paused"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/traders/{trader_id}/reject [post]
func (h *handler) keyRejectTrader(c *gin.Context) {
	h.rejectTrader(c)
}

// keyPauseTrader answers POST /v1/copy/traders/{trader_id}/pause for an API key with the same rules as the console route.
// @Summary Pause a trader
// @Description Moves a trader from listed to paused, stamps paused_at and keeps the reason code. Existing follows are left as they are; new ones are refused. Pausing a trader who is already paused changes nothing and returns it. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the copy:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags copy trading
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param trader_id path string true "Trader id"
// @Param request body reasonRequest true "Why the trader is paused"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} traderResponse
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the copy:write scope"
// @Failure 404 {object} httperror.Response "Unknown app or trader"
// @Failure 409 {object} httperror.Response "The trader is in review or delisted"
// @Failure 422 {object} httperror.Response "Invalid reason code"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/traders/{trader_id}/pause [post]
func (h *handler) keyPauseTrader(c *gin.Context) {
	h.pauseTrader(c)
}

// keyResumeTrader answers POST /v1/copy/traders/{trader_id}/resume for an API key with the same rules as the console route.
// @Summary Resume a trader
// @Description Moves a trader from paused back to listed and clears the pause. Resuming a trader who is already listed changes nothing and returns it. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the copy:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags copy trading
// @Produce json
// @Security APIKeyAuth
// @Param trader_id path string true "Trader id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} traderResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the copy:write scope"
// @Failure 404 {object} httperror.Response "Unknown app or trader"
// @Failure 409 {object} httperror.Response "The trader is in review or delisted"
// @Failure 422 {object} httperror.Response "Copy trading is not enabled for this app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/traders/{trader_id}/resume [post]
func (h *handler) keyResumeTrader(c *gin.Context) {
	h.resumeTrader(c)
}

// keyDelistTrader answers POST /v1/copy/traders/{trader_id}/delist for an API key with the same rules as the console route.
// @Summary Delist a trader
// @Description Moves a trader from any state to delisted, which is final, and in the same step stops every follow of that trader with the stop reason trader_delisted. Delisting a trader who is already delisted changes nothing and returns it. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the copy:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags copy trading
// @Produce json
// @Security APIKeyAuth
// @Param trader_id path string true "Trader id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} traderResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the copy:write scope"
// @Failure 404 {object} httperror.Response "Unknown app or trader"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/traders/{trader_id}/delist [post]
func (h *handler) keyDelistTrader(c *gin.Context) {
	h.delistTrader(c)
}
