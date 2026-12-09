// Serves the route another backend service calls to check an API key its own caller sent, with the same checks
// the /v1 key guard runs. A key that is unknown, wrong, expired, revoked or not accepted by its app is 401
// invalid_api_key; a key used from an address or website it does not allow is 403 with the kit's reason code.

package credential

import (
	"errors"
	"net/http"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
)

// CodeInvalidAPIKey is the error code sent when a key passed on by another service cannot be used at all.
const CodeInvalidAPIKey = "invalid_api_key"

// verifyAPIKey checks an API key for another backend service.
// @Summary Verify an API key (internal)
// @Description Checks an API key another service's caller presented, exactly as the /v1 key guard does: the secret, expiry, revocation, the app accepting the key, an agent key's agent being active, and the caller's address (secret and agent keys) or website or mobile app (publishable keys). An agent key also returns its agent_id, the agent's limits (agent_spend_limit_usd_day, agent_order_limit_usd, agent_max_leverage) and agent_allowed_markets, each left out when the agent has none, and agent_access (api, mcp or both), the channel its keys may be used on; the caller enforces these. An agent past its expires_at answers 401 agent_expired. Records the key's last use. Needs a service token with the vendoring:read scope. Read-only, so no Idempotency-Key. Failed checks here never lock the calling service out.
// @Tags internal api-keys
// @Accept json
// @Produce json
// @Security ServiceAuth
// @Param body body VerifyAPIKeyRequest true "The caller's token and where the caller came from"
// @Success 200 {object} VerifiedAPIKeyResponse
// @Failure 400 {object} httperror.Response "Bad body"
// @Failure 401 {object} httperror.Response "invalid_api_key: unknown, wrong, expired or revoked key, or the app does not accept it; agent_expired: the key's agent is past its expiry; or a missing or invalid service token"
// @Failure 403 {object} httperror.Response "ip_not_allowed or origin_not_allowed; or the service token lacks the scope"
// @Failure 422 {object} httperror.Response "Bad field"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /internal/v1/api-keys/verify [post]
func (h handler) verifyAPIKey(c *gin.Context) {
	var req VerifyAPIKeyRequest
	if !h.body(c, &req, false) {
		return
	}
	client := audit.ClientFrom(c.Request.Context())
	client.IP = req.IP
	ctx := audit.WithClient(c.Request.Context(), client)
	app, key, err := h.guards.VerifyKey(ctx, apikey.Request{Token: req.Token, Origin: req.Origin, BundleID: req.BundleID, IP: req.IP})
	if err != nil {
		h.d.Fail(c, verifyRefusal(err))
		return
	}
	c.JSON(http.StatusOK, newVerifiedAPIKeyResponse(app, key))
}

// verifyRefusal turns a refused key into 401 invalid_api_key, or the kit's 403 for an address or website refusal; any other error passes through.
func verifyRefusal(err error) error {
	if errors.Is(err, apikey.ErrDenied) || errors.Is(err, apikey.ErrAppUnavailable) || errors.Is(err, apikey.ErrAgentInactive) {
		return httperror.New(http.StatusUnauthorized, CodeInvalidAPIKey, "this API key cannot be used")
	}
	if he := apikey.Refusal(err); he != nil {
		return he
	}
	return err
}
