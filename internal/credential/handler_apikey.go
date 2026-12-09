// Serves the API key routes: create, list, get, revoke and rotate. Create and rotate reply once with the
// full token and tell clients not to cache it; every other reply shows the key without any secret part.

package credential

import (
	"net/http"
	"strconv"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	_ "github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// createAPIKey makes a new API key.
// @Summary Create an API key
// @Description Makes a secret, publishable or agent key. A publishable key may hold markets:read alone; any other scope answers 422. The token in the response ("key_id.secret", or just the key id for a publishable key) is shown only this once. A live key can only be made for a live app: a draft app, whose business is not verified yet, answers 409 business_not_verified and takes test keys only. Needs the admin role and a recent second factor check. Retry safely with the same Idempotency-Key.
// @Tags api-keys
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param Idempotency-Key header string true "Unique key for safe retries"
// @Param body body CreateAPIKeyRequest true "Key settings"
// @Success 201 {object} CreatedAPIKeyResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response "A live key for an app that is not live yet"
// @Failure 422 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/api-keys [post]
func (h handler) createAPIKey(c *gin.Context) {
	by, ok := h.caller(c)
	var req CreateAPIKeyRequest
	if !ok || !h.body(c, &req, false) {
		return
	}
	row, token, err := h.svc.CreateAPIKey(c.Request.Context(), by, req)
	sendSecret(h, c, CreatedAPIKeyResponse{APIKeyResponse: newAPIKeyResponse(row), Token: token}, err)
}

// listAPIKeys lists the app's API keys.
// @Summary List API keys
// @Description Lists the app's keys, newest first, without any secret material. Revoked keys are left out unless include_revoked is true. Any member of the organization may call it.
// @Tags api-keys
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param kind query string false "Only keys of this kind" Enums(secret, publishable, agent)
// @Param include_revoked query bool false "Also list revoked keys"
// @Param limit query int false "Page size, 1 to 200"
// @Param after query string false "Cursor returned as next"
// @Success 200 {object} httpapi.List[credential.APIKeyResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 422 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/api-keys [get]
func (h handler) listAPIKeys(c *gin.Context) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	page, ok := h.page(c)
	if !ok {
		return
	}
	includeRevoked := false
	if raw := c.Query(includeRevokedFlag); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			h.d.Fail(c, httperror.BadRequest(includeRevokedFlag+" must be true or false"))
			return
		}
		includeRevoked = parsed
	}
	rows, err := h.svc.ListAPIKeys(c.Request.Context(), by.AppID, page, c.Query(kindQuery), includeRevoked)
	sendList(h, c, rows, page, err, func(r model.APIKey) uuid.UUID { return r.ID }, newAPIKeyResponse)
}

// getAPIKey shows one API key.
// @Summary Get an API key
// @Description Shows one key of the app by its row id, without any secret material. Any member of the organization may call it.
// @Tags api-keys
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param api_key_id path string true "API key row id (uuid)"
// @Success 200 {object} APIKeyResponse
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/api-keys/{api_key_id} [get]
func (h handler) getAPIKey(c *gin.Context) {
	by, id, ok := h.target(c, apiKeyParam)
	if !ok {
		return
	}
	row, err := h.svc.GetAPIKey(c.Request.Context(), by.AppID, id)
	send(h, c, http.StatusOK, row, err, newAPIKeyResponse)
}

// revokeAPIKey revokes an API key.
// @Summary Revoke an API key
// @Description Stops a key from working for good. Needs the admin role. Revoking a revoked key changes nothing.
// @Tags api-keys
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param api_key_id path string true "API key row id (uuid)"
// @Param body body RevokeAPIKeyRequest true "Why the key is revoked"
// @Success 200 {object} APIKeyResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 422 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/api-keys/{api_key_id}/revoke [post]
func (h handler) revokeAPIKey(c *gin.Context) {
	by, id, ok := h.target(c, apiKeyParam)
	var req RevokeAPIKeyRequest
	if !ok || !h.body(c, &req, false) {
		return
	}
	row, err := h.svc.RevokeAPIKey(c.Request.Context(), by, id, req)
	send(h, c, http.StatusOK, row, err, newAPIKeyResponse)
}

// rotateAPIKey replaces an API key with a new one.
// @Summary Rotate an API key
// @Description Makes a new key with the same settings and returns its token once. The old key is revoked at once, or keeps working for expire_old_in (at most 168h) when that is given. Needs the admin role and a recent second factor check. Retry safely with the same Idempotency-Key; rotating an already rotated key with a new Idempotency-Key answers 409 and names the successor. A key holding a scope its kind may no longer have (a publishable key may hold markets:read alone) answers 422; make a new key instead.
// @Tags api-keys
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param api_key_id path string true "API key row id (uuid)"
// @Param Idempotency-Key header string true "Unique key for safe retries"
// @Param body body RotateAPIKeyRequest false "How long the old key keeps working"
// @Success 201 {object} CreatedAPIKeyResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response
// @Failure 422 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/api-keys/{api_key_id}/rotate [post]
func (h handler) rotateAPIKey(c *gin.Context) {
	by, id, ok := h.target(c, apiKeyParam)
	var req RotateAPIKeyRequest
	if !ok || !h.body(c, &req, true) {
		return
	}
	row, token, err := h.svc.RotateAPIKey(c.Request.Context(), by, id, req)
	sendSecret(h, c, CreatedAPIKeyResponse{APIKeyResponse: newAPIKeyResponse(row), Token: token}, err)
}
