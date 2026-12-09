// Handlers for the wallet-backed routes. Each reads the app from what the sign-in checks saved, checks the
// query or body, and hands the call to the service.

package walletapi

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// CodeApproverRole is the error code sent when an admin decides on a payout for an app whose rule lets only owners.
const CodeApproverRole = "approver_role"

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

// treasuryActivity lists the transactions that changed the app's money.
// @Summary List treasury activity
// @Description Lists, from the wallet service, the ledger transactions that changed the app's treasury, fee revenue or held-for-payout balances, newest first: deposits, allocations, deallocations, payouts, fees and other changes such as referral rewards and reversals. Each row gives what it added to each balance, negative when it took from it, in base units of unit. Read-only; any member may read. Answers 503 wallet_not_configured when this service has no WALLET_URL, and 502 upstream_error when the wallet fails.
// @Tags wallet
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param type query string false "Only this kind of activity" Enums(deposit, allocation, deallocation, payout, fee, other)
// @Param from query string false "Only activity at or after this time, RFC 3339"
// @Param to query string false "Only activity before this time, RFC 3339"
// @Param limit query int false "Page size, 1 to 200, default 50"
// @Param after query string false "Cursor: the next value of the previous page"
// @Success 200 {object} httpapi.List[TreasuryActivityView]
// @Failure 400 {object} httperror.Response "Invalid type, time or paging value"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/treasury/activity [get]
func (h *handler) treasuryActivity(c *gin.Context) {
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
	if err := activityFilter(c, q); err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.activity(c.Request.Context(), app.AppID, q)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// activityFilter checks the type and time filters of a treasury activity read and adds the ones given to q.
func activityFilter(c *gin.Context, q url.Values) error {
	if kind := c.Query("type"); kind != "" {
		if !slices.Contains(activityTypes, kind) {
			return httperror.BadRequest("type must be deposit, allocation, deallocation, payout, fee or other")
		}
		q.Set("type", kind)
	}
	for _, name := range []string{"from", "to"} {
		v := c.Query(name)
		if v == "" {
			continue
		}
		if _, err := time.Parse(time.RFC3339, v); err != nil {
			return httperror.BadRequest(name + " must be an RFC 3339 time")
		}
		q.Set(name, v)
	}
	return nil
}

// listUnattributed lists the transfers that reached the app's addresses but were not credited.
// @Summary List unattributed deposits
// @Description Lists, from the wallet service, the transfers that reached one of the app's addresses but were not credited, newest first: anything other than USDC, or a deposit the wallet could not match. UltraFinance staff claim or return them. Read-only; any member may read. Answers 503 wallet_not_configured when this service has no WALLET_URL, and 502 upstream_error when the wallet fails.
// @Tags wallet
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param limit query int false "Page size, 1 to 200, default 50"
// @Param after query string false "Cursor: the next value of the previous page"
// @Success 200 {object} httpapi.List[UnattributedView]
// @Failure 400 {object} httperror.Response "Invalid paging value"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/treasury/unattributed [get]
func (h *handler) listUnattributed(c *gin.Context) {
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
	out, err := h.svc.unattributed(c.Request.Context(), app.AppID, q)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// listDepositAddresses lists the app's USDC deposit addresses without making any.
// @Summary List deposit addresses
// @Description Lists, from the wallet service, the app's USDC deposit addresses, one per chain (Base and Solana). Only USDC is credited automatically; anything else sent to them is held as unattributed. Read-only; any member may read. Answers 503 wallet_not_configured when this service has no WALLET_URL, and 502 upstream_error when the wallet fails.
// @Tags wallet
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} DepositAddressesView
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/treasury/deposit-addresses [get]
func (h *handler) listDepositAddresses(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.depositAddresses(c.Request.Context(), app.AppID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// createDepositAddresses makes the app's missing deposit addresses and returns all of them.
// @Summary Create deposit addresses
// @Description Asks the wallet service to make the app's USDC deposit address on every offered chain that has none yet, and returns them all; an existing address is returned as it is, so repeating it is safe. Needs the admin role, a recent second factor and an Idempotency-Key. Answers 503 not_configured while UltraFinance's platform wallets are not set up, and 503 wallet_not_configured when this service has no WALLET_URL.
// @Tags wallet
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} DepositAddressesView
// @Failure 400 {object} httperror.Response "Missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an admin, or a recent second factor check is required"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 409 {object} httperror.Response "The Idempotency-Key is still running"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The platform wallets or the wallet service are not set up"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/treasury/deposit-addresses [post]
func (h *handler) createDepositAddresses(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.createDepositAddresses(c.Request.Context(), app.AppID, authn.Actor(c), forwardKey(c, app))
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// payoutApprovals lists the app's open payouts and their signing progress.
// @Summary List payouts waiting for approval
// @Description Lists the app's payouts still requested, held or sending, newest first, at most 200, with the console user who asked for each. approvals_required is how many members must approve a payout before it is sent (0 when the app's approval rule did not apply to it), awaiting_approval says whether it still waits for them, decisions lists who approved or rejected it so far and approved_at is set once enough did; approve or reject it with the routes under payouts/{payout_id}. A payout the reserve pays then waits for UltraFinance's reserve signers: proposal_status is the state of its reserve transaction, signatures how many signers approved it and threshold how many it needs; they are null and 0 while it has no reserve transaction, or when the till pays it. Reserve signers approve outside the console. Any member may read. Answers 503 wallet_not_configured when this service has no WALLET_URL, and 502 upstream_error when the wallet fails.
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

// getApprovalPolicy returns the app's rule for which payouts wait for the team's approval.
// @Summary Get the payout approval rule
// @Description Returns which payouts wait for the team's approval before they are sent: those of threshold_usd or more need approvals_required members to approve (0 means approvals are off), and admins_may_approve says whether admins may approve as well as owners. updated_by and updated_at are null while no rule was ever saved. Any member may read. Answers 503 wallet_not_configured when this service has no WALLET_URL, and 502 upstream_error when the wallet fails.
// @Tags wallet
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} ApprovalPolicyView
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/payout-approval-policy [get]
func (h *handler) getApprovalPolicy(c *gin.Context) {
	app, err := appOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.approvalPolicy(c.Request.Context(), app.AppID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// saveApprovalPolicy stores the app's rule for which payouts wait for the team's approval.
// @Summary Save the payout approval rule
// @Description Sets which payouts wait for the team's approval. A payout of threshold_usd or more (USDC counts one to one) made after the save waits until approvals_required different members approve it; the wallet holds its money meanwhile and sends nothing. approvals_required is 0 to switch approvals off, otherwise 1 to 3. Owners may always approve; admins_may_approve lets admins approve too. Nobody approves a payout made with an API key they created, so the organization must have at least one more person who may approve than approvals_required (422 otherwise). Payouts made before the save keep the rule they were made under. It does not change UltraFinance's reserve signers, who still sign any payout the reserve pays. Needs the owner role, a recent second factor and an Idempotency-Key. Saving the same rule again changes nothing.
// @Tags wallet
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body approvalPolicyRequest true "The rule"
// @Success 200 {object} ApprovalPolicyView
// @Failure 400 {object} httperror.Response "Invalid body or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an owner, or a recent second factor check is required"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 422 {object} httperror.Response "Too few people may approve, or the threshold is not an amount"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/payout-approval-policy [put]
func (h *handler) saveApprovalPolicy(c *gin.Context) {
	var req approvalPolicyRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	app, user, org, err := h.decider(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	body := walletPolicyRequest{approvalPolicyRequest: req, RequestedBy: user}
	out, err := h.svc.saveApprovalPolicy(c.Request.Context(), org.Organization, app.AppID, authn.Actor(c), body, forwardKey(c, app))
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// decider returns the app, the signed-in console user and their seat for a write about payout approvals.
func (h *handler) decider(c *gin.Context) (model.App, uuid.UUID, authn.OrgCaller, error) {
	app, err := appOf(c)
	if err != nil {
		return model.App{}, uuid.Nil, authn.OrgCaller{}, err
	}
	user, isSignedIn := authn.Console(c)
	org, isMember := authn.Org(c)
	if !isSignedIn || !isMember {
		return model.App{}, uuid.Nil, authn.OrgCaller{}, httperror.Unauthorized("unauthorized")
	}
	return app, user.User.ID, org, nil
}

// approvePayout records the caller's approval of a payout waiting for the team.
// @Summary Approve a payout
// @Description Records the caller's approval of a payout that waits for the team's approval. Once approvals_required different members approved it, the wallet sends it like any other payout, sends the payout.approved webhook and the person whose API key made it is emailed. Owners may approve; admins too when the app's approval rule says admins_may_approve (403 approver_role otherwise). Nobody approves a payout made with an API key they created (409 own_request). Approving twice counts once. A payout that is not waiting answers 409 too. Needs the admin role or higher, a recent second factor and an Idempotency-Key.
// @Tags wallet
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param payout_id path string true "Payout id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} ApprovalView
// @Failure 400 {object} httperror.Response "Missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "approver_role, or a recent second factor check is required"
// @Failure 404 {object} httperror.Response "Unknown app or payout"
// @Failure 409 {object} httperror.Response "own_request, or the payout is not waiting for approval"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/payouts/{payout_id}/approve [post]
func (h *handler) approvePayout(c *gin.Context) {
	h.decide(c, decisionWrite{path: "approve", action: actionPayoutApproved}, "")
}

// rejectPayout records the caller's rejection of a payout waiting for the team, which cancels it.
// @Summary Reject a payout
// @Description Rejects a payout that waits for the team's approval: the wallet cancels it, releases the money it held, sends the payout.failed webhook with failure_code rejected and the payout.rejected webhook, and the person whose API key made it is emailed. One rejection is enough, and the person whose API key made the payout may reject it too. Owners may reject; admins too when the app's approval rule says admins_may_approve (403 approver_role otherwise). Rejecting twice changes nothing. A payout that is not waiting answers 409. Needs the admin role or higher, a recent second factor and an Idempotency-Key.
// @Tags wallet
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param payout_id path string true "Payout id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body rejectRequest false "Why it is rejected"
// @Success 200 {object} ApprovalView
// @Failure 400 {object} httperror.Response "Invalid body or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "approver_role, or a recent second factor check is required"
// @Failure 404 {object} httperror.Response "Unknown app or payout"
// @Failure 409 {object} httperror.Response "The payout is not waiting for approval"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The wallet is not configured"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/payouts/{payout_id}/reject [post]
func (h *handler) rejectPayout(c *gin.Context) {
	var req rejectRequest
	if c.Request.ContentLength != 0 {
		if err := httpapi.Bind(c, &req); err != nil {
			h.d.Fail(c, err)
			return
		}
	}
	h.decide(c, decisionWrite{path: "reject", action: actionPayoutRejected}, strings.TrimSpace(req.Reason))
}

// decide checks the caller may approve payouts under the app's rule and passes their decision to the wallet; an admin refused by the rule gets a transient refusal, since owners may change the rule.
func (h *handler) decide(c *gin.Context, w decisionWrite, reason string) {
	app, user, org, err := h.decider(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	id, err := httpapi.ParamID(c, payoutParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	ctx := c.Request.Context()
	if org.Member.Role != authn.RoleOwner {
		policy, err := h.svc.approvalPolicy(ctx, app.AppID)
		if err != nil {
			h.d.Fail(c, err)
			return
		}
		if !policy.AdminsMayApprove {
			h.d.Fail(c, httperror.New(http.StatusForbidden, CodeApproverRole, "only owners may approve or reject payouts for this app").AsTransient())
			return
		}
	}
	body := walletDecisionRequest{DecidedBy: user, Reason: reason}
	out, err := h.svc.decide(ctx, app.AppID, authn.Actor(c), id.String(), w, body, forwardKey(c, app))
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

// requestPayout asks for a payout to one of the app's active destinations.
// @Summary Request a payout
// @Description Pays the app out of its treasury or fee revenue to one of its active payout destinations, through the same wallet path as POST /v1/payouts: the destination must have passed its 24-hour wait, the amount and fee are held at once, the app's payout approval rule may hold it for its people's approval (the requester cannot approve their own), and a payout from the reserve waits for the signers. Without asset_id a payout to a USDC destination is made in USDC on its chain. Its status shows in the payouts list. Needs the admin role, a recent second factor and an Idempotency-Key; the same key returns the same payout. Answers 503 not_configured while the platform wallets are not set up, and 503 wallet_not_configured when this service has no WALLET_URL.
// @Tags wallet
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body payoutRequest true "The payout"
// @Success 201 {object} PayoutView
// @Failure 400 {object} httperror.Response "Invalid body or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 402 {object} httperror.Response "Treasury or fee revenue too small"
// @Failure 403 {object} httperror.Response "Not an admin, or a recent second factor check is required"
// @Failure 404 {object} httperror.Response "Unknown app or destination"
// @Failure 409 {object} httperror.Response "Conflicts with the current state, or the Idempotency-Key was used for another body"
// @Failure 422 {object} httperror.Response "The destination is not usable yet or the amount is not allowed"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 502 {object} httperror.Response "The wallet failed"
// @Failure 503 {object} httperror.Response "The platform wallets or the wallet service are not set up"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/payouts [post]
func (h *handler) requestPayout(c *gin.Context) {
	var req payoutRequest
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
	body := walletPayoutRequest{payoutRequest: req, RequestedBy: user.User.ID}
	out, err := h.svc.requestPayout(c.Request.Context(), app.AppID, authn.Actor(c), body, forwardKey(c, app))
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusCreated, out)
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
