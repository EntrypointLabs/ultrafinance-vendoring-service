// Handlers for the routes a business's servers call with a secret API key: read the settings in force, get or
// make a customer's auto code, add custom codes and switch them off and on, attach a referee to a referrer, void
// a referral, and list or read codes and referrals.

package referral

import (
	"context"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// apiGetSettings replies with the referral settings in force.
// @Summary Get the referral settings in force
// @Description Returns the saved referral settings version with the highest number that has already taken effect. Needs a secret key with the referral:read scope.
// @Tags referrals
// @Produce json
// @Security APIKeyAuth
// @Success 200 {object} settingsResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the referral:read scope"
// @Failure 404 {object} httperror.Response "No settings saved yet"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/referral-settings [get]
func (h *handler) apiGetSettings(c *gin.Context) {
	h.showSettings(c)
}

// autoCode returns a customer's auto code, making it on first request.
// @Summary Get or make a customer's auto code
// @Description Returns the customer's auto code, an 8 character code, making it when they have none yet; a disabled auto code is returned as it is. Making one needs referrals to be switched on and the customer to be active and not blocked. Needs a secret key with the referral:write scope and an Idempotency-Key.
// @Tags referrals
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body autoCodeRequest true "The customer"
// @Success 201 {object} codeResponse "Code made"
// @Success 200 {object} codeResponse "The customer already has an auto code"
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, a test key (test_key_read_only), or the key lacks the referral:write scope"
// @Failure 404 {object} httperror.Response "Unknown customer"
// @Failure 422 {object} httperror.Response "Referrals are switched off, or the customer may not refer"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/referral-codes/auto [post]
func (h *handler) autoCode(c *gin.Context) {
	create(h, c, toCodeResponse, func(ctx context.Context, who caller, req autoCodeRequest) (model.ReferralCode, bool, error) {
		return h.svc.autoCode(ctx, who, req.CustomerID)
	})
}

// customCode adds a custom code owned by one customer.
// @Summary Add a custom code
// @Description Adds a code such as a vanity code for an influencer, owned by one customer, with its own rates and an optional use limit; a rate left out means the settings in force. The code is 4 to 32 letters, digits, underscores or hyphens and must not match any code of the app ignoring case, including disabled ones. Sending the same code for the same customer again returns it with 200. Needs referrals to be switched on, a secret key with the referral:write scope and an Idempotency-Key.
// @Tags referrals
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body customCodeRequest true "The code, its owner and its own rates"
// @Success 201 {object} codeResponse "Code added"
// @Success 200 {object} codeResponse "The same code was already added for this customer"
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, a test key (test_key_read_only), or the key lacks the referral:write scope"
// @Failure 404 {object} httperror.Response "Unknown customer"
// @Failure 409 {object} httperror.Response "The code is taken"
// @Failure 422 {object} httperror.Response "A rate or the code breaks a rule, referrals are switched off, or the customer may not refer"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/referral-codes [post]
func (h *handler) customCode(c *gin.Context) {
	create(h, c, toCodeResponse, h.svc.customCode)
}

// apiListCodes replies with one page of the app's codes.
// @Summary List referral codes
// @Description Lists the app's codes, newest first, optionally narrowed by owner, kind and status. Needs a secret key with the referral:read scope.
// @Tags referrals
// @Produce json
// @Security APIKeyAuth
// @Param customer_id query string false "Only codes of this customer"
// @Param kind query string false "Only codes of this kind" Enums(auto, custom)
// @Param status query string false "Only codes in this state" Enums(active, disabled)
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[referral.codeResponse]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the referral:read scope"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/referral-codes [get]
func (h *handler) apiListCodes(c *gin.Context) {
	h.listCodes(c)
}

// apiGetCode replies with one of the app's codes.
// @Summary Get a referral code
// @Description Returns one code of the app. Needs a secret key with the referral:read scope.
// @Tags referrals
// @Produce json
// @Security APIKeyAuth
// @Param code_id path string true "Code id"
// @Success 200 {object} codeResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the referral:read scope"
// @Failure 404 {object} httperror.Response "Unknown code"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/referral-codes/{code_id} [get]
func (h *handler) apiGetCode(c *gin.Context) {
	h.showCode(c)
}

// disableCode stops a code from being used for new referrals.
// @Summary Disable a referral code
// @Description Stops the code from being used for new referrals. Referrals already made with it keep their terms. Disabling a code that is already disabled changes nothing and returns it. Needs a secret key with the referral:write scope and an Idempotency-Key.
// @Tags referrals
// @Produce json
// @Security APIKeyAuth
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param code_id path string true "Code id"
// @Success 200 {object} codeResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, a test key (test_key_read_only), or the key lacks the referral:write scope"
// @Failure 404 {object} httperror.Response "Unknown code"
// @Failure 409 {object} httperror.Response "Changed by someone else at the same time"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/referral-codes/{code_id}/disable [post]
func (h *handler) disableCode(c *gin.Context) {
	act(h, c, codeParam, toCodeResponse, h.svc.disableCode)
}

// enableCode lets a disabled code be used again.
// @Summary Enable a referral code
// @Description Lets a disabled code be used for new referrals again. Enabling a code that is already active changes nothing and returns it. Needs a secret key with the referral:write scope and an Idempotency-Key.
// @Tags referrals
// @Produce json
// @Security APIKeyAuth
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param code_id path string true "Code id"
// @Success 200 {object} codeResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, a test key (test_key_read_only), or the key lacks the referral:write scope"
// @Failure 404 {object} httperror.Response "Unknown code"
// @Failure 409 {object} httperror.Response "Changed by someone else at the same time"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/referral-codes/{code_id}/enable [post]
func (h *handler) enableCode(c *gin.Context) {
	act(h, c, codeParam, toCodeResponse, h.svc.enableCode)
}

// link attaches a referee to the customer whose code they used.
// @Summary Attach a referee
// @Description Links the referee to the owner of the code, ignoring case. The link is made once and never moves: sending the same code for the same referee again returns the link with 200, another code answers 409. A customer cannot use their own code and two customers cannot refer each other. Pass the sign-up address and device id when you have them: when either was already seen with the same referrer, the referral waits in review (status review, referral.flagged) until an operator approves or voids it; otherwise it is active at once (referral.linked). They are kept only as fingerprints and erased with the referee. Needs referrals to be switched on, a secret key with the referral:write scope and an Idempotency-Key.
// @Tags referrals
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body linkRequest true "The code and the referee"
// @Success 201 {object} referralResponse "Referral made"
// @Success 200 {object} referralResponse "The referee was already linked with this code"
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, a test key (test_key_read_only), or the key lacks the referral:write scope"
// @Failure 404 {object} httperror.Response "Unknown code or referee"
// @Failure 409 {object} httperror.Response "The referee was already referred with another code"
// @Failure 422 {object} httperror.Response "Self-referral, a reverse link, a disabled or used up code, a customer who may not take part, or referrals are switched off"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/referrals [post]
func (h *handler) link(c *gin.Context) {
	create(h, c, toReferralResponse, h.svc.link)
}

// apiListReferrals replies with one page of the app's referrals.
// @Summary List referrals
// @Description Lists the app's referrals, newest first, optionally narrowed by referrer, referee and status. Needs a secret key with the referral:read scope.
// @Tags referrals
// @Produce json
// @Security APIKeyAuth
// @Param referrer_customer_id query string false "Only referrals made by this customer"
// @Param referee_customer_id query string false "Only the referral of this customer"
// @Param status query string false "Only referrals in this state" Enums(active, review, void)
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "The next value of the previous page"
// @Success 200 {object} httpapi.List[referral.referralResponse]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the referral:read scope"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/referrals [get]
func (h *handler) apiListReferrals(c *gin.Context) {
	h.listReferrals(c)
}

// apiGetReferral replies with one of the app's referrals.
// @Summary Get a referral
// @Description Returns one referral of the app. Needs a secret key with the referral:read scope.
// @Tags referrals
// @Produce json
// @Security APIKeyAuth
// @Param referral_id path string true "Referral id"
// @Success 200 {object} referralResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the referral:read scope"
// @Failure 404 {object} httperror.Response "Unknown referral"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/referrals/{referral_id} [get]
func (h *handler) apiGetReferral(c *gin.Context) {
	h.showReferral(c)
}

// apiVoidReferral ends a referral for good.
// @Summary Void a referral
// @Description Ends the referral for good, from active or review: it earns nothing more and the wallet service cancels its rewards that are not paid yet. Sends referral.voided. Voiding a referral that is already void changes nothing and returns it. Needs a secret key with the referral:write scope and an Idempotency-Key.
// @Tags referrals
// @Accept json
// @Produce json
// @Security APIKeyAuth
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param referral_id path string true "Referral id"
// @Param request body reasonRequest true "Why the referral is voided"
// @Success 200 {object} referralResponse
// @Failure 400 {object} httperror.Response "Invalid input"
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, a test key (test_key_read_only), or the key lacks the referral:write scope"
// @Failure 404 {object} httperror.Response "Unknown referral"
// @Failure 409 {object} httperror.Response "Changed by someone else at the same time"
// @Failure 422 {object} httperror.Response "Invalid reason code"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /v1/referrals/{referral_id}/void [post]
func (h *handler) apiVoidReferral(c *gin.Context) {
	h.voidReferral(c)
}

// voidReferral reads the reason code and ends the referral named in the URL.
func (h *handler) voidReferral(c *gin.Context) {
	var req reasonRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	act(h, c, referralParam, toReferralResponse, func(ctx context.Context, who caller, id uuid.UUID) (model.Referral, error) {
		return h.svc.void(ctx, who, id, req.ReasonCode)
	})
}
