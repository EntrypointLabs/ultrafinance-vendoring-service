// Handlers for the routes a business's servers call with an API key: register, rename, reprice and withdraw a
// trader, and start, pause, resume and stop a follow. Each reads the request, calls the service and replies.
// The trader list shows listed traders only. Publishable keys hold markets:read alone, so they never reach these
// routes; should one get through, it is still told a trader that is not listed does not exist.

package copytrading

import (
	"context"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// registerTrader makes one of the app's customers a trader that others can copy.
// @Summary Register a trader
// @Description Makes a customer of the app a trader. The customer must be active with a clear risk state and meet the minimum tier and account age of the settings in force. performance_fee_pct is only accepted when the settings let traders set their fee, and may not exceed the settings' cap. The trader is listed at once when the settings approve automatically, otherwise it waits in review. A customer who already is a trader gets that trader back with 200. Needs a secret key with the copy:write scope and an Idempotency-Key. A trader listed at once sends the copy.trader.listed webhook event.
// @Tags copy trading
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body traderRegisterRequest true "The customer and their public name"
// @Success 201 {object} traderResponse "Trader created"
// @Success 200 {object} traderResponse "The customer already is a trader"
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, a test key (test_key_read_only), or the key lacks the copy:write scope"
// @Failure 404 {object} httperror.Response "Unknown customer"
// @Failure 409 {object} httperror.Response "Public name taken, or the customer was delisted as a trader"
// @Failure 422 {object} httperror.Response "The customer or the fee breaks a rule, or copy trading is not enabled or set up for this app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/traders [post]
func (h *handler) registerTrader(c *gin.Context) {
	who, err := h.who(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req traderRegisterRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	trader, isNew, err := h.svc.registerTrader(c.Request.Context(), who, req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	created(c, isNew, toTraderResponse(trader))
}

// apiListTraders replies with one page of the app's listed traders.
// @Summary List listed traders
// @Description Lists the traders of the app that are listed and open to copiers, newest first. Needs a secret or agent key with the copy:read scope; publishable keys are refused.
// @Tags copy trading
// @Produce json
// @Security APIKeyAuth
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[copytrading.traderResponse]
// @Failure 400 {object} httperror.Response "Invalid page"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "The key lacks the copy:read scope or is publishable"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/traders [get]
func (h *handler) apiListTraders(c *gin.Context) {
	h.listTraders(c, traderFilter{Status: traderListed})
}

// apiGetTrader replies with one of the app's traders.
// @Summary Get a trader
// @Description Returns one trader of the app, in any state. Needs a secret or agent key with the copy:read scope; publishable keys are refused.
// @Tags copy trading
// @Produce json
// @Security APIKeyAuth
// @Param trader_id path string true "Trader id"
// @Success 200 {object} traderResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "The key lacks the copy:read scope or is publishable"
// @Failure 404 {object} httperror.Response "Unknown trader"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/traders/{trader_id} [get]
func (h *handler) apiGetTrader(c *gin.Context) {
	act(h, c, traderParam, toTraderResponse, func(ctx context.Context, who caller, id uuid.UUID) (model.CopyTrader, error) {
		return h.keyTrader(ctx, who.appID, id)
	})
}

// keyTrader returns one of the app's traders as the request's API key may see it: a publishable key only sees listed traders.
func (h *handler) keyTrader(ctx context.Context, appID int, id uuid.UUID) (model.CopyTrader, error) {
	key, _ := authn.KeyFromContext(ctx)
	trader, err := h.svc.trader(ctx, appID, id)
	if err == nil && key.Key.Kind == apikey.KindPublishable && trader.Status != traderListed {
		return trader, httperror.NotFound("trader not found")
	}
	return trader, err
}

// updateTrader changes a trader's public name, their own fee, or both.
// @Summary Update a trader
// @Description Changes the public name, the trader's own performance fee, or both. The name must be 3 to 24 characters and not used by another trader of the app that is not delisted, ignoring case. The fee is only accepted when the settings in force let traders set it, and may not exceed their cap. Sending the values the trader already has changes nothing. Needs a secret key with the copy:write scope and an Idempotency-Key.
// @Tags copy trading
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param trader_id path string true "Trader id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body traderUpdateRequest true "The fields to change"
// @Success 200 {object} traderResponse
// @Failure 400 {object} httperror.Response "Invalid input, or nothing to change"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, a test key (test_key_read_only), or the key lacks the copy:write scope"
// @Failure 404 {object} httperror.Response "Unknown trader"
// @Failure 409 {object} httperror.Response "Public name taken, or the trader is delisted"
// @Failure 422 {object} httperror.Response "The name or fee breaks a rule, or copy trading is not enabled for this app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/traders/{trader_id} [patch]
func (h *handler) updateTrader(c *gin.Context) {
	var req traderUpdateRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	act(h, c, traderParam, toTraderResponse, func(ctx context.Context, who caller, id uuid.UUID) (model.CopyTrader, error) {
		return h.svc.updateTrader(ctx, who, id, req)
	})
}

// withdrawTrader lets a trader take themself off the list for good.
// @Summary Withdraw a trader
// @Description The trader delists themself: the trader becomes delisted, which is final, and every follow of that trader is stopped with the stop reason trader_delisted. Withdrawing a trader who is already delisted changes nothing and returns it. Needs a secret key with the copy:write scope and an Idempotency-Key.
// @Tags copy trading
// @Produce json
// @Security APIKeyAuth
// @Param trader_id path string true "Trader id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} traderResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, a test key (test_key_read_only), or the key lacks the copy:write scope"
// @Failure 404 {object} httperror.Response "Unknown trader"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/traders/{trader_id}/withdraw [post]
func (h *handler) withdrawTrader(c *gin.Context) {
	act(h, c, traderParam, toTraderResponse, func(ctx context.Context, who caller, id uuid.UUID) (model.CopyTrader, error) {
		return h.svc.delistTrader(ctx, who, id, "copy_trader.withdrawn")
	})
}

// startFollow makes a customer start copying a trader.
// @Summary Start a follow
// @Description Makes a customer copy a listed trader of the same app. The copier must be active with a clear risk state and may not be the trader. The mode must be allowed by the settings in force; ratio mode needs ratio and the other modes need amount_usd of at least the settings' minimum. max_leverage, max_slippage_bps and stop_loss_pct default to the settings' limits and may not be looser than them. The follow records the settings version it started under. A copier who already has a follow on that trader that is not stopped gets it back with 200. Needs a secret key with the copy:write scope and an Idempotency-Key.
// @Tags copy trading
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body followRequest true "Who copies whom and with which limits"
// @Success 201 {object} followResponse "Follow started"
// @Success 200 {object} followResponse "The copier already follows this trader"
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, a test key (test_key_read_only), or the key lacks the copy:write scope"
// @Failure 404 {object} httperror.Response "Unknown customer or trader"
// @Failure 422 {object} httperror.Response "The follow breaks a rule, or copy trading is not enabled or set up for this app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/follows [post]
func (h *handler) startFollow(c *gin.Context) {
	who, err := h.who(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req followRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	follow, isNew, err := h.svc.startFollow(c.Request.Context(), who, req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	created(c, isNew, toFollowResponse(follow))
}

// apiListFollows replies with one page of one customer's follows.
// @Summary List a customer's follows
// @Description Lists the follows of one copier, newest first, optionally narrowed by trader and status. Needs a secret key with the copy:read scope.
// @Tags copy trading
// @Produce json
// @Security APIKeyAuth
// @Param copier_customer_id query string true "The customer whose follows to list"
// @Param copy_trader_id query string false "Only follows of this trader"
// @Param status query string false "Only follows in this state" Enums(active, paused, stopped)
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[copytrading.followResponse]
// @Failure 400 {object} httperror.Response "Missing copier_customer_id, or invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the copy:read scope"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/follows [get]
func (h *handler) apiListFollows(c *gin.Context) {
	h.listFollows(c, true)
}

// apiGetFollow replies with one of the app's follows.
// @Summary Get a follow
// @Description Returns one follow of the app. Needs a secret key with the copy:read scope.
// @Tags copy trading
// @Produce json
// @Security APIKeyAuth
// @Param follow_id path string true "Follow id"
// @Success 200 {object} followResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the copy:read scope"
// @Failure 404 {object} httperror.Response "Unknown follow"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/follows/{follow_id} [get]
func (h *handler) apiGetFollow(c *gin.Context) {
	h.showFollow(c)
}

// pauseFollow stops a follow from copying new trades until it is resumed.
// @Summary Pause a follow
// @Description Moves a follow from active to paused. Pausing a follow that is already paused changes nothing and returns it. Needs a secret key with the copy:write scope and an Idempotency-Key.
// @Tags copy trading
// @Produce json
// @Security APIKeyAuth
// @Param follow_id path string true "Follow id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} followResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, a test key (test_key_read_only), or the key lacks the copy:write scope"
// @Failure 404 {object} httperror.Response "Unknown follow"
// @Failure 409 {object} httperror.Response "The follow is stopped"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/follows/{follow_id}/pause [post]
func (h *handler) pauseFollow(c *gin.Context) {
	act(h, c, followParam, toFollowResponse, h.svc.pauseFollow)
}

// resumeFollow lets a paused follow copy trades again.
// @Summary Resume a follow
// @Description Moves a follow from paused back to active. Resuming a follow that is already active changes nothing and returns it. Needs a secret key with the copy:write scope and an Idempotency-Key.
// @Tags copy trading
// @Produce json
// @Security APIKeyAuth
// @Param follow_id path string true "Follow id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} followResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, a test key (test_key_read_only), or the key lacks the copy:write scope"
// @Failure 404 {object} httperror.Response "Unknown follow"
// @Failure 409 {object} httperror.Response "The follow is stopped"
// @Failure 422 {object} httperror.Response "Copy trading is not enabled for this app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/follows/{follow_id}/resume [post]
func (h *handler) resumeFollow(c *gin.Context) {
	act(h, c, followParam, toFollowResponse, h.svc.resumeFollow)
}

// stopFollow ends a follow for good.
// @Summary Stop a follow
// @Description Moves a follow from active or paused to stopped, which is final, stamps stopped_at and keeps the reason code. Stopping a follow that is already stopped changes nothing and returns it. Needs a secret key with the copy:write scope and an Idempotency-Key.
// @Tags copy trading
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param follow_id path string true "Follow id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body reasonRequest true "Why the follow is stopped"
// @Success 200 {object} followResponse
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, a test key (test_key_read_only), or the key lacks the copy:write scope"
// @Failure 404 {object} httperror.Response "Unknown follow"
// @Failure 422 {object} httperror.Response "Invalid reason code"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/copy/follows/{follow_id}/stop [post]
func (h *handler) stopFollow(c *gin.Context) {
	actWithReason(h, c, followParam, toFollowResponse, h.svc.stopFollow)
}
