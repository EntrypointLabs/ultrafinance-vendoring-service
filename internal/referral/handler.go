// Shared pieces of the referral HTTP handlers. It works out which app a request is about and who sent it from
// what the sign-in checks saved, runs one change on the row named in the URL and replies with it, and reads the
// list filters from the query. The read handlers here serve the console, the API and staff alike.

package referral

import (
	"context"
	"net/http"
	"slices"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// handler serves the referral routes for the console, the API and platform staff.
type handler struct {
	d   httpapi.Deps
	svc *service
}

// who returns the app the request is about and the caller to name in the audit trail.
func (h *handler) who(c *gin.Context) (caller, error) {
	app, ok := authn.App(c)
	if !ok {
		return caller{}, httperror.Unauthorized("unauthorized")
	}
	who := caller{appID: app.AppID, actor: authn.Actor(c)}
	if console, ok := authn.Console(c); ok {
		who.userID = console.User.ID
	}
	return who, nil
}

// act runs one change on the row named in the URL and replies with the changed row.
func act[R, T any](h *handler, c *gin.Context, param string, convert func(R) T, do func(ctx context.Context, who caller, id uuid.UUID) (R, error)) {
	who, err := h.who(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	id, err := httpapi.ParamID(c, param)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	row, err := do(c.Request.Context(), who, id)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, convert(row))
}

// create reads the body, runs a write that may find its row already there, and replies 201 for a new row and 200 for a repeat.
func create[Q, R, T any](h *handler, c *gin.Context, convert func(R) T, do func(ctx context.Context, who caller, req Q) (R, bool, error)) {
	who, err := h.who(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req Q
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	row, isNew, err := do(c.Request.Context(), who, req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(httpapi.CreatedStatus(isNew), convert(row))
}

// showSettings replies with the referral settings in force.
func (h *handler) showSettings(c *gin.Context) {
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

// listCodes replies with one page of the app's codes that match the query filters.
func (h *handler) listCodes(c *gin.Context) {
	who, err := h.who(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	list, err := h.codePage(c.Request.Context(), who.appID, c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, list)
}

// codePage reads the code filters and page from the query and returns that page of the app's codes.
func (h *handler) codePage(ctx context.Context, appID int, q httpapi.Query) (httpapi.List[codeResponse], error) {
	var none httpapi.List[codeResponse]
	filter := codeFilter{Kind: q.Query(kindQuery), Status: q.Query(statusQuery)}
	if err := oneOf(kindQuery, filter.Kind, codeAuto, codeCustom); err != nil {
		return none, err
	}
	if err := oneOf(statusQuery, filter.Status, codeActive, codeDisabled); err != nil {
		return none, err
	}
	var err error
	if filter.CustomerID, err = httpapi.QueryID(q, customerQuery); err != nil {
		return none, err
	}
	page, err := httpapi.PageOf(q)
	if err != nil {
		return none, err
	}
	rows, err := h.svc.codes(ctx, appID, filter, page)
	if err != nil {
		return none, err
	}
	return httpapi.NewList(rows, page, func(r model.ReferralCode) uuid.UUID { return r.ID }, toCodeResponse), nil
}

// showCode replies with the code named in the URL.
func (h *handler) showCode(c *gin.Context) {
	act(h, c, codeParam, toCodeResponse, func(ctx context.Context, who caller, id uuid.UUID) (model.ReferralCode, error) {
		return h.svc.code(ctx, who.appID, id)
	})
}

// listReferrals replies with one page of the app's referrals that match the query filters.
func (h *handler) listReferrals(c *gin.Context) {
	who, err := h.who(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	list, err := h.referralPage(c.Request.Context(), who.appID, c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, list)
}

// referralPage reads the referral filters and page from the query and returns that page of the app's referrals.
func (h *handler) referralPage(ctx context.Context, appID int, q httpapi.Query) (httpapi.List[referralResponse], error) {
	var none httpapi.List[referralResponse]
	filter := referralFilter{Status: q.Query(statusQuery)}
	if err := oneOf(statusQuery, filter.Status, referralActive, referralReview, referralVoid); err != nil {
		return none, err
	}
	var err error
	if filter.ReferrerID, err = httpapi.QueryID(q, referrerQuery); err != nil {
		return none, err
	}
	if filter.RefereeID, err = httpapi.QueryID(q, refereeQuery); err != nil {
		return none, err
	}
	page, err := httpapi.PageOf(q)
	if err != nil {
		return none, err
	}
	rows, err := h.svc.referrals(ctx, appID, filter, page)
	if err != nil {
		return none, err
	}
	return httpapi.NewList(rows, page, func(r model.Referral) uuid.UUID { return r.ID }, toReferralResponse), nil
}

// showReferral replies with the referral named in the URL.
func (h *handler) showReferral(c *gin.Context) {
	act(h, c, referralParam, toReferralResponse, func(ctx context.Context, who caller, id uuid.UUID) (model.Referral, error) {
		return h.svc.referral(ctx, who.appID, id)
	})
}

// oneOf returns a bad request error unless an optional query value is empty or one of the allowed values.
func oneOf(name, value string, allowed ...string) error {
	if value == "" {
		return nil
	}
	if slices.Contains(allowed, value) {
		return nil
	}
	return httperror.BadRequest(name + " is not one of the allowed values")
}
