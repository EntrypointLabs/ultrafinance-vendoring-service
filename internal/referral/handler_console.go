// Handlers for the console and for platform staff. The console reads and saves the app's referral settings,
// lists, adds and switches codes, lists referrals and approves or voids them. Staff get read-only lists of an
// app's codes and referrals.

package referral

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// getSettings replies with the referral settings in force for the console.
// @Summary Get the referral settings in force
// @Description Returns the saved settings version with the highest number that has already taken effect. Any member of the organization may read it.
// @Tags referrals
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} settingsResponse
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app, or no settings saved yet"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/referral-settings [get]
func (h *handler) getSettings(c *gin.Context) {
	h.showSettings(c)
}

// listSettingsVersions replies with one page of the app's saved referral settings versions, newest first.
// @Summary List referral settings versions
// @Description Returns every saved settings version from the highest down, including versions that have not taken effect yet. Pass the returned next value as before_version to read the following page.
// @Tags referrals
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param before_version query int false "Only versions below this one"
// @Success 200 {object} httpapi.List[referral.settingsResponse]
// @Failure 400 {object} httperror.Response "Invalid limit or before_version"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/referral-settings/versions [get]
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
	c.JSON(http.StatusOK, httpapi.NewVersionList(rows, page.Limit, func(s model.ReferralSettings) int { return s.Version }, toSettingsResponse))
}

// saveSettings saves the app's referral settings as a new version.
// @Summary Save referral settings
// @Description Saves the full set of referral rules as a new immutable version; earlier versions are never changed and each referral keeps the version it was made under. A reward left out is switched off. payout_mode auto has UltraFinance pay rewards into the customer's balance, from the app's fee revenue first and then its treasury; business has the app told by webhook so it pays its customers itself. Rewards wait hold_days before they are paid, so the business can cancel them. fee_share_pct is the referrer's share of the trading fee each referee pays, for fee_share_days (left out means for good); referee_discount_pct is taken off that fee for the referee for referee_discount_days. Fixed bonuses go to bonus_recipient (referrer by default). referrer_cap_usd caps what one referrer earns for good; app_monthly_cap_usd caps what the app pays in one calendar month (UTC). Leave effective_at out to apply the settings now. Saving rules identical to the latest version returns that version with 200 and adds nothing. Needs the admin role, a recent second factor and an Idempotency-Key.
// @Tags referrals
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
// @Failure 422 {object} httperror.Response "A rule of the settings is broken"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/referral-settings [post]
func (h *handler) saveSettings(c *gin.Context) {
	create(h, c, toSettingsResponse, h.svc.saveSettings)
}

// consoleListCodes replies with one page of the app's codes for the console.
// @Summary List referral codes
// @Description Lists the app's codes, newest first, optionally narrowed by owner, kind and status.
// @Tags referrals
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param customer_id query string false "Only codes of this customer"
// @Param kind query string false "Only codes of this kind" Enums(auto, custom)
// @Param status query string false "Only codes in this state" Enums(active, disabled)
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[referral.codeResponse]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/referral-codes [get]
func (h *handler) consoleListCodes(c *gin.Context) {
	h.listCodes(c)
}

// consoleListReferrals replies with one page of the app's referrals for the console.
// @Summary List referrals
// @Description Lists the app's referrals, newest first, optionally narrowed by referrer, referee and status. Use status=review to see the referrals waiting for a decision.
// @Tags referrals
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param referrer_customer_id query string false "Only referrals made by this customer"
// @Param referee_customer_id query string false "Only the referral of this customer"
// @Param status query string false "Only referrals in this state" Enums(active, review, void)
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[referral.referralResponse]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/referrals [get]
func (h *handler) consoleListReferrals(c *gin.Context) {
	h.listReferrals(c)
}

// consoleGetReferral replies with one of the app's referrals for the console.
// @Summary Get a referral
// @Description Returns one referral of the app in any state.
// @Tags referrals
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param referral_id path string true "Referral id"
// @Success 200 {object} referralResponse
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app or referral"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/referrals/{referral_id} [get]
func (h *handler) consoleGetReferral(c *gin.Context) {
	h.showReferral(c)
}

// approveReferral lets a referral that waited in review count.
// @Summary Approve a referral
// @Description Moves a referral from review to active, so it earns from now on, and sends referral.linked. Approving a referral that is already active changes nothing and returns it. Needs the operator role.
// @Tags referrals
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param referral_id path string true "Referral id"
// @Success 200 {object} referralResponse
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an operator"
// @Failure 404 {object} httperror.Response "Unknown app or referral"
// @Failure 409 {object} httperror.Response "The referral is void, or was changed by someone else at the same time"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/referrals/{referral_id}/approve [post]
func (h *handler) approveReferral(c *gin.Context) {
	act(h, c, referralParam, toReferralResponse, h.svc.approve)
}

// consoleVoidReferral ends a referral for good from the console.
// @Summary Void a referral
// @Description Ends the referral for good, from active or review: it earns nothing more and the wallet service cancels its rewards that are not paid yet. Sends referral.voided. Voiding a referral that is already void changes nothing and returns it. Needs the operator role.
// @Tags referrals
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param referral_id path string true "Referral id"
// @Param request body reasonRequest true "Why the referral is voided"
// @Success 200 {object} referralResponse
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an operator"
// @Failure 404 {object} httperror.Response "Unknown app or referral"
// @Failure 409 {object} httperror.Response "Changed by someone else at the same time"
// @Failure 422 {object} httperror.Response "Invalid reason code"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/referrals/{referral_id}/void [post]
func (h *handler) consoleVoidReferral(c *gin.Context) {
	h.voidReferral(c)
}

// consoleAutoCode returns a customer's auto code from the console, making it on first request.
// @Summary Get or make a customer's auto code
// @Description Returns the customer's auto code, an 8 character code, making it when they have none yet; a disabled auto code is returned as it is. Making one needs referrals to be switched on and the customer to be active and not blocked. Needs the operator role, a recent second factor and an Idempotency-Key. Audited as referral_code.created.
// @Tags referrals
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body autoCodeRequest true "The customer"
// @Success 201 {object} codeResponse "Code made"
// @Success 200 {object} codeResponse "The customer already has an auto code"
// @Failure 400 {object} httperror.Response "Invalid input or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an operator, or a recent second factor check is required"
// @Failure 404 {object} httperror.Response "Unknown app or customer"
// @Failure 409 {object} httperror.Response "The Idempotency-Key is still running"
// @Failure 422 {object} httperror.Response "Referrals are switched off, or the customer may not refer"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/referral-codes/auto [post]
func (h *handler) consoleAutoCode(c *gin.Context) {
	h.autoCode(c)
}

// consoleCustomCode adds a custom code owned by one customer from the console.
// @Summary Add a custom code
// @Description Adds a code such as a vanity code for an influencer, owned by one customer, with its own rates and an optional use limit; a rate left out means the settings in force. The code is 4 to 32 letters, digits, underscores or hyphens and must not match any code of the app ignoring case, including disabled ones. Sending the same code for the same customer again returns it with 200. Needs referrals to be switched on, the admin role, a recent second factor and an Idempotency-Key. Audited as referral_code.created.
// @Tags referrals
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body customCodeRequest true "The code, its owner and its own rates"
// @Success 201 {object} codeResponse "Code added"
// @Success 200 {object} codeResponse "The same code was already added for this customer"
// @Failure 400 {object} httperror.Response "Invalid input or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an admin, or a recent second factor check is required"
// @Failure 404 {object} httperror.Response "Unknown app or customer"
// @Failure 409 {object} httperror.Response "The code is taken, or the Idempotency-Key is still running"
// @Failure 422 {object} httperror.Response "A rate or the code breaks a rule, referrals are switched off, or the customer may not refer"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/referral-codes [post]
func (h *handler) consoleCustomCode(c *gin.Context) {
	h.customCode(c)
}

// consoleDisableCode stops a code from being used for new referrals, from the console.
// @Summary Disable a referral code
// @Description Stops the code from being used for new referrals. Referrals already made with it keep their terms. Disabling a code that is already disabled changes nothing and returns it. Needs the operator role, a recent second factor and an Idempotency-Key. Audited as referral_code.disabled.
// @Tags referrals
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param code_id path string true "Code id"
// @Success 200 {object} codeResponse
// @Failure 400 {object} httperror.Response "Missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an operator, or a recent second factor check is required"
// @Failure 404 {object} httperror.Response "Unknown app or code"
// @Failure 409 {object} httperror.Response "Changed by someone else at the same time, or the Idempotency-Key is still running"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/referral-codes/{code_id}/disable [post]
func (h *handler) consoleDisableCode(c *gin.Context) {
	h.disableCode(c)
}

// consoleEnableCode lets a disabled code be used again, from the console.
// @Summary Enable a referral code
// @Description Lets a disabled code be used for new referrals again. Enabling a code that is already active changes nothing and returns it. Needs the operator role, a recent second factor and an Idempotency-Key. Audited as referral_code.enabled.
// @Tags referrals
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param code_id path string true "Code id"
// @Success 200 {object} codeResponse
// @Failure 400 {object} httperror.Response "Missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an operator, or a recent second factor check is required"
// @Failure 404 {object} httperror.Response "Unknown app or code"
// @Failure 409 {object} httperror.Response "Changed by someone else at the same time, or the Idempotency-Key is still running"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/referral-codes/{code_id}/enable [post]
func (h *handler) consoleEnableCode(c *gin.Context) {
	h.enableCode(c)
}

// adminListCodes replies with one page of an app's codes for platform staff.
// @Summary List an app's referral codes (staff)
// @Description Lists the app's codes, newest first, optionally narrowed by owner, kind and status. Needs a live read access grant on the app.
// @Tags referrals
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Param customer_id query string false "Only codes of this customer"
// @Param kind query string false "Only codes of this kind" Enums(auto, custom)
// @Param status query string false "Only codes in this state" Enums(active, disabled)
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[referral.codeResponse]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "No live access grant for this app"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /admin/v1/apps/{app_id}/data/referral-codes [get]
func (h *handler) adminListCodes(c *gin.Context) {
	h.listCodes(c)
}

// adminListReferrals replies with one page of an app's referrals for platform staff.
// @Summary List an app's referrals (staff)
// @Description Lists the app's referrals, newest first, optionally narrowed by referrer, referee and status. Needs a live read access grant on the app.
// @Tags referrals
// @Produce json
// @Security StaffAuth
// @Param app_id path string true "App id"
// @Param referrer_customer_id query string false "Only referrals made by this customer"
// @Param referee_customer_id query string false "Only the referral of this customer"
// @Param status query string false "Only referrals in this state" Enums(active, review, void)
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[referral.referralResponse]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "No live access grant for this app"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /admin/v1/apps/{app_id}/data/referrals [get]
func (h *handler) adminListReferrals(c *gin.Context) {
	h.listReferrals(c)
}

// keyListSettingsVersions answers GET /v1/referral-settings/versions for an API key with the same rules as the console route.
// @Summary List referral settings versions
// @Description Returns every saved settings version from the highest down, including versions that have not taken effect yet. Pass the returned next value as before_version to read the following page. With an API key it needs a secret key with the referral:read scope.
// @Tags referrals
// @Produce json
// @Security APIKeyAuth
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param before_version query int false "Only versions below this one"
// @Success 200 {object} httpapi.List[referral.settingsResponse]
// @Failure 400 {object} httperror.Response "Invalid limit or before_version"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the referral:read scope"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/referral-settings/versions [get]
func (h *handler) keyListSettingsVersions(c *gin.Context) {
	h.listSettingsVersions(c)
}

// keySaveSettings answers POST /v1/referral-settings for an API key with the same rules as the console route.
// @Summary Save referral settings
// @Description Saves the full set of referral rules as a new immutable version; earlier versions are never changed and each referral keeps the version it was made under. A reward left out is switched off. payout_mode auto has UltraFinance pay rewards into the customer's balance, from the app's fee revenue first and then its treasury; business has the app told by webhook so it pays its customers itself. Rewards wait hold_days before they are paid, so the business can cancel them. fee_share_pct is the referrer's share of the trading fee each referee pays, for fee_share_days (left out means for good); referee_discount_pct is taken off that fee for the referee for referee_discount_days. Fixed bonuses go to bonus_recipient (referrer by default). referrer_cap_usd caps what one referrer earns for good; app_monthly_cap_usd caps what the app pays in one calendar month (UTC). Leave effective_at out to apply the settings now. Saving rules identical to the latest version returns that version with 200 and adds nothing. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the referral:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags referrals
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body settingsRequest true "The full settings"
// @Success 201 {object} settingsResponse "New version saved"
// @Success 200 {object} settingsResponse "Nothing changed; the latest version is returned"
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the referral:write scope"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 409 {object} httperror.Response "Saved by someone else at the same time, or the Idempotency-Key is still running"
// @Failure 422 {object} httperror.Response "A rule of the settings is broken"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/referral-settings [post]
func (h *handler) keySaveSettings(c *gin.Context) {
	h.saveSettings(c)
}

// keyApproveReferral answers POST /v1/referrals/{referral_id}/approve for an API key with the same rules as the console route.
// @Summary Approve a referral
// @Description Moves a referral from review to active, so it earns from now on, and sends referral.linked. Approving a referral that is already active changes nothing and returns it. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the referral:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags referrals
// @Produce json
// @Security APIKeyAuth
// @Param referral_id path string true "Referral id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} referralResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the referral:write scope"
// @Failure 404 {object} httperror.Response "Unknown app or referral"
// @Failure 409 {object} httperror.Response "The referral is void, or was changed by someone else at the same time"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/referrals/{referral_id}/approve [post]
func (h *handler) keyApproveReferral(c *gin.Context) {
	h.approveReferral(c)
}
