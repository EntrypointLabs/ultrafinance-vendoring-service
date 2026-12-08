// Handlers for the wallet-backed routes. Each reads the app from what the sign-in checks saved, checks the
// query or body, and hands the call to the service.

package walletapi

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/gin-gonic/gin"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// handler turns requests into wallet calls and writes the replies.
type handler struct {
	d   httpapi.Deps
	svc *service
}

// appOf returns the app named in the URL.
func appOf(c *gin.Context) (model.App, error) {
	app, ok := authn.App(c)
	if !ok {
		return model.App{}, httperror.NotFound("app not found")
	}
	return app, nil
}

// pageQuery checks the limit and after values and returns them as the wallet's query.
func pageQuery(c *gin.Context) (url.Values, error) {
	page, err := httpapi.PageOf(c)
	if err != nil {
		return nil, err
	}
	q := url.Values{"limit": {strconv.Itoa(page.Limit)}}
	if c.Query("after") != "" {
		q.Set("after", page.After.String())
	}
	return q, nil
}

// listPayouts lists the app's payouts.
// @Summary List payouts
// @Description Lists the app's payouts from the wallet service, newest first. Any member may read. Answers 503 wallet_not_configured when this service has no WALLET_URL, and 502 upstream_error when the wallet fails.
// @Tags wallet
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[walletapi.PayoutView]
// @Failure 400 {object} httperror.Response "Invalid page"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/payouts [get]
func (h *handler) listPayouts(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	q, err := pageQuery(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.payouts(c.Request.Context(), app.AppID, q)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// listDestinations lists the app's payout destinations.
// @Summary List payout destinations
// @Description Lists the bank accounts and USDC addresses the app can be paid out to, from the wallet service. Any member may read. Answers 503 wallet_not_configured when this service has no WALLET_URL, and 502 upstream_error when the wallet fails.
// @Tags wallet
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[walletapi.DestinationView]
// @Failure 400 {object} httperror.Response "Invalid page"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/payout-destinations [get]
func (h *handler) listDestinations(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	q, err := pageQuery(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.destinations(c.Request.Context(), app.AppID, q)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// listRewards lists the app's referral rewards.
// @Summary List referral rewards
// @Description Lists the app's referral rewards from the wallet service, oldest first, optionally narrowed by recipient, referral and status. Amounts are USDC base units. Any member may read. Answers 503 wallet_not_configured when this service has no WALLET_URL, and 502 upstream_error when the wallet fails.
// @Tags wallet
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param customer_id query string false "Only rewards for this customer"
// @Param referral_id query string false "Only rewards of this referral"
// @Param status query string false "Only rewards in this state" Enums(pending, payable, paid, released, cancelled)
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[walletapi.RewardView]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/referral-rewards [get]
func (h *handler) listRewards(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	q, err := pageQuery(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	for _, name := range []string{"customer_id", "referral_id"} {
		id, err := httpapi.QueryID(c, name)
		if err != nil {
			h.d.Fail(c, err)
			return
		}
		if c.Query(name) != "" {
			q.Set(name, id.String())
		}
	}
	if status := c.Query("status"); status != "" {
		if !slices.Contains(rewardStatuses, status) {
			h.d.Fail(c, httperror.BadRequest("status must be pending, payable, paid, released or cancelled"))
			return
		}
		q.Set("status", status)
	}
	out, err := h.svc.rewards(c.Request.Context(), app.AppID, q)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// treasury shows the app's balances held by the wallet.
// @Summary Get treasury balances
// @Description Returns the app's money per unit from the wallet service: spendable treasury, fee revenue and what is held for payouts, each in base units. Any member may read. Answers 503 wallet_not_configured when this service has no WALLET_URL, and 502 upstream_error when the wallet fails.
// @Tags wallet
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} TreasuryView
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/treasury [get]
func (h *handler) treasury(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.treasury(c.Request.Context(), app.AppID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// treasuryNetworks shows what the app holds on each chain.
// @Summary Get holdings per network
// @Description Returns, from the wallet service, what the app's customer wallets, venue accounts and deposit addresses hold on each chain, per unit, in base units with the unit's decimals. The treasury itself sits in UltraFinance's shared reserve and is not split by chain; see the treasury route. Any member may read. Answers 503 wallet_not_configured when this service has no WALLET_URL, and 502 upstream_error when the wallet fails.
// @Tags wallet
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} NetworksView
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/treasury/networks [get]
func (h *handler) treasuryNetworks(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.networks(c.Request.Context(), app.AppID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// payoutApprovals lists the app's open payouts and their signing progress.
// @Summary List payouts waiting for approval
// @Description Lists the app's payouts still requested, held or sending, newest first, at most 200, with the console user who asked for each. A payout the reserve pays waits for UltraFinance's reserve signers: proposal_status is the state of its reserve transaction, signatures how many signers approved it and threshold how many it needs; they are null and 0 while it has no reserve transaction, or when the till pays it. Signers approve outside the console, so this list has no approve action. Any member may read. Answers 503 wallet_not_configured when this service has no WALLET_URL, and 502 upstream_error when the wallet fails.
// @Tags wallet
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} httpapi.List[walletapi.ApprovalView]
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/payout-approvals [get]
func (h *handler) payoutApprovals(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.approvals(c.Request.Context(), app.AppID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// markPaid records that the business paid a reward released to it.
// @Summary Mark a referral reward paid
// @Description For an app whose referral rewards the business pays itself: records that it paid a released reward, with its own payment reference. Safe to repeat. Needs the operator role, a recent second factor and an Idempotency-Key. Answers 503 wallet_not_configured when this service has no WALLET_URL.
// @Tags wallet
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param reward_id path string true "Reward id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body markPaidRequest false "The business's own payment reference"
// @Success 200 {object} RewardView
// @Failure 400 {object} httperror.Response "Invalid body or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an operator, or a recent second factor check is required"
// @Failure 404 {object} httperror.Response "Unknown app or reward"
// @Failure 409 {object} httperror.Response "Not released to the business, or the Idempotency-Key is still running"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/referral-rewards/{reward_id}/paid [post]
func (h *handler) markPaid(c *gin.Context) {
	var req markPaidRequest
	if c.Request.ContentLength != 0 {
		if err := httpapi.Bind(c, &req); err != nil {
			h.d.Fail(c, err)
			return
		}
	}
	h.rewardAction(c, rewardWrite{path: "paid", action: actionRewardPaid}, req)
}

// cancelReward cancels a reward still inside its holding period.
// @Summary Cancel a referral reward
// @Description Cancels a reward while it is pending, inside its holding period. Cancelling a cancelled reward returns it. Needs the operator role, a recent second factor and an Idempotency-Key. Answers 503 wallet_not_configured when this service has no WALLET_URL.
// @Tags wallet
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param reward_id path string true "Reward id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} RewardView
// @Failure 400 {object} httperror.Response "Missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an operator, or a recent second factor check is required"
// @Failure 404 {object} httperror.Response "Unknown app or reward"
// @Failure 409 {object} httperror.Response "No longer cancellable, or the Idempotency-Key is still running"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/referral-rewards/{reward_id}/cancel [post]
func (h *handler) cancelReward(c *gin.Context) {
	h.rewardAction(c, rewardWrite{path: "cancel", action: actionRewardCancelled}, nil)
}

// rewardAction checks the reward id and sends the write to the wallet with the derived retry key.
func (h *handler) rewardAction(c *gin.Context, w rewardWrite, body any) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	id, err := httpapi.ParamID(c, rewardParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.rewardAction(c.Request.Context(), app.AppID, authn.Actor(c), id.String(), w, body, forwardKey(c, app))
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// addDestination adds a bank account or USDC address the business can be paid out to.
// @Summary Add a payout destination
// @Description Adds a bank account (kind bank, with provider and provider_account_ref) or a USDC address (kind usdc, with chain_id and address) the app can be paid out to. API keys may list destinations and pay out to them but never add one. Needs the admin role, a recent second factor and an Idempotency-Key; the same key returns the same destination. Answers 201 with the destination, also when the wallet already had it. Answers 503 wallet_not_configured when this service has no WALLET_URL.
// @Tags wallet
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body destinationRequest true "The destination"
// @Success 201 {object} DestinationView
// @Failure 400 {object} httperror.Response "Invalid body or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an admin, or a recent second factor check is required"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 409 {object} httperror.Response "The Idempotency-Key is still running or was used for another body"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/payout-destinations [post]
func (h *handler) addDestination(c *gin.Context) {
	var req destinationRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	user, ok := authn.Console(c)
	if !ok {
		h.d.Fail(c, httperror.Unauthorized("unauthorized"))
		return
	}
	body := walletDestinationRequest{destinationRequest: req, RequestedBy: user.User.ID}
	out, err := h.svc.addDestination(c.Request.Context(), app.AppID, authn.Actor(c), body, forwardKey(c, app))
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusCreated, out)
}

// removeDestination removes a payout destination so no new payout can go to it.
// @Summary Remove a payout destination
// @Description Removes a payout destination; payouts already made to it keep their history. Removing a removed destination returns it. Answers 409 while a payout to it is still open. Needs the admin role, a recent second factor and an Idempotency-Key. Answers 503 wallet_not_configured when this service has no WALLET_URL.
// @Tags wallet
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param destination_id path string true "Destination id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} DestinationView
// @Failure 400 {object} httperror.Response "Missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an admin, or a recent second factor check is required"
// @Failure 404 {object} httperror.Response "Unknown app or destination"
// @Failure 409 {object} httperror.Response "A payout to it is still open, or the Idempotency-Key is still running"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/payout-destinations/{destination_id} [delete]
func (h *handler) removeDestination(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	id, err := httpapi.ParamID(c, destinationParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.removeDestination(c.Request.Context(), app.AppID, authn.Actor(c), id.String(), forwardKey(c, app))
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// forwardKey derives the retry key sent to the wallet from the caller, the app and the request's own key, so a console retry repeats the same wallet call.
func forwardKey(c *gin.Context, app model.App) string {
	return upstream.ForwardKey(authn.Principal(c), app.PublicID.String(), c.GetHeader(middleware.IdempotencyKeyHeader))
}
