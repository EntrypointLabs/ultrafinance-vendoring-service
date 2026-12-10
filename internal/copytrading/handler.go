// Shared pieces of the copy trading HTTP handlers. It works out which app a request is about and who sent it
// from what the sign-in checks saved, runs one change on the row named in the URL and replies with it, answers
// 201 for a new row and 200 for a repeat, and reads the list filters and paging values from the query.

package copytrading

import (
	"context"
	"net/http"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the URL and query parameter names the handlers read.
const (
	traderParam = "trader_id"
	followParam = "follow_id"
	statusQuery = "status"
	traderQuery = "copy_trader_id"
	copierQuery = "copier_customer_id"
)

// handler serves the copy trading routes for the console, the API and platform staff.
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
	return caller{appID: app.AppID, actor: authn.Actor(c), userID: authn.ConsoleUserID(c)}, nil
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

// actWithReason reads the reason code from the body and then runs one change on the row named in the URL.
func actWithReason[R, T any](h *handler, c *gin.Context, param string, convert func(R) T, do func(ctx context.Context, who caller, id uuid.UUID, reason string) (R, error)) {
	var req reasonRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	act(h, c, param, convert, func(ctx context.Context, who caller, id uuid.UUID) (R, error) {
		return do(ctx, who, id, req.ReasonCode)
	})
}

// created replies with a new row, or with the row that was already there when the request was a repeat.
func created[T any](c *gin.Context, isNew bool, body T) {
	status := http.StatusOK
	if isNew {
		status = http.StatusCreated
	}
	c.JSON(status, body)
}

// listTraders replies with one page of the app's traders that match the filter.
func (h *handler) listTraders(c *gin.Context, filter traderFilter) {
	who, err := h.who(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	list, err := h.traderPage(c.Request.Context(), who.appID, filter, c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, list)
}

// traderPage reads the page from the query and returns that page of the app's traders that match the filter.
func (h *handler) traderPage(ctx context.Context, appID int, filter traderFilter, q httpapi.Query) (httpapi.List[traderResponse], error) {
	page, err := httpapi.PageOf(q)
	if err != nil {
		return httpapi.List[traderResponse]{}, err
	}
	rows, err := h.svc.traders(ctx, appID, filter, page)
	if err != nil {
		return httpapi.List[traderResponse]{}, err
	}
	return httpapi.NewList(rows, page, func(t model.CopyTrader) uuid.UUID { return t.ID }, toTraderResponse), nil
}

// listTradersByStatus reads the optional status filter and replies with one page of the app's traders.
func (h *handler) listTradersByStatus(c *gin.Context) {
	status, err := traderStatusOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	h.listTraders(c, traderFilter{Status: status})
}

// traderStatusOf reads the optional trader status filter from the query.
func traderStatusOf(c *gin.Context) (string, error) {
	status := c.Query(statusQuery)
	switch status {
	case "", traderInReview, traderListed, traderPaused, traderDelisted:
		return status, nil
	}
	return "", httperror.BadRequest("status must be one of in_review, listed, paused, delisted")
}

// showTrader replies with the trader named in the URL.
func (h *handler) showTrader(c *gin.Context) {
	act(h, c, traderParam, toTraderResponse, func(ctx context.Context, who caller, id uuid.UUID) (model.CopyTrader, error) {
		return h.svc.trader(ctx, who.appID, id)
	})
}

// listFollows replies with one page of the app's follows; the copier filter can be made compulsory.
func (h *handler) listFollows(c *gin.Context, needCopier bool) {
	who, err := h.who(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	filter, err := followFilterOf(c, needCopier)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.follows(c.Request.Context(), who.appID, filter, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, func(f model.CopyFollow) uuid.UUID { return f.ID }, toFollowResponse))
}

// showFollow replies with the follow named in the URL.
func (h *handler) showFollow(c *gin.Context) {
	act(h, c, followParam, toFollowResponse, func(ctx context.Context, who caller, id uuid.UUID) (model.CopyFollow, error) {
		return h.svc.follow(ctx, who.appID, id)
	})
}

// followFilterOf reads the trader, copier and status filters of a follows list from the query.
func followFilterOf(c *gin.Context, needCopier bool) (followFilter, error) {
	var filter followFilter
	var err error
	if filter.TraderID, err = httpapi.QueryID(c, traderQuery); err != nil {
		return filter, err
	}
	if filter.CopierID, err = httpapi.QueryID(c, copierQuery); err != nil {
		return filter, err
	}
	if needCopier && filter.CopierID == uuid.Nil {
		return filter, httperror.BadRequest(copierQuery + " is required")
	}
	filter.Status = c.Query(statusQuery)
	switch filter.Status {
	case "", followActive, followPaused, followStopped:
		return filter, nil
	}
	return filter, httperror.BadRequest("status must be one of active, paused, stopped")
}
