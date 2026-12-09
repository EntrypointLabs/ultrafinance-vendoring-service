// Holds the pieces every handler in this package shares: the URL parameter names, reading the caller and
// the app saved by the sign-in checks, reading an id, a body or paging parameters, and writing one row or a
// page of rows. sendSecret writes a reply that carries a one-time secret with "Cache-Control: no-store".

package credential

import (
	"net/http"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// These are the URL parameter and query names this package reads, the header that stops secrets being cached, and where and how long routing is asked what agents spent today.
const (
	agentParam         = "agent_id"
	apiKeyParam        = "api_key_id"
	webhookParam       = "webhook_id"
	deliveryParam      = "delivery_id"
	statusQuery        = "status"
	kindQuery          = "kind"
	includeRevokedFlag = "include_revoked"
	cacheControl       = "Cache-Control"
	noStore            = "no-store"
	agentSpendPath     = "/v1/internal/agent-spend"
	noSpend            = "0.00"
	spendTimeout       = 3 * time.Second
)

// handler serves the console routes for agents, API keys and webhook endpoints, reading what agents spent today through the routing client.
type handler struct {
	d       httpapi.Deps
	svc     *Service
	guards  *authn.Guards
	routing *upstream.Client
	samples SampleSource
}

// caller reads the signed-in console user and the app in the URL, and answers the request itself when either is missing.
func (h handler) caller(c *gin.Context) (Caller, bool) {
	app, ok := authn.App(c)
	if !ok {
		h.d.Fail(c, httperror.Unauthorized("unauthorized"))
		return Caller{}, false
	}
	return Caller{AppID: app.AppID, UserID: authn.ConsoleUserID(c), Actor: authn.Actor(c)}, true
}

// target reads the caller and the row id in the URL, and answers the request itself when either is bad.
func (h handler) target(c *gin.Context, param string) (Caller, uuid.UUID, bool) {
	by, ok := h.caller(c)
	if !ok {
		return Caller{}, uuid.Nil, false
	}
	id, err := httpapi.ParamID(c, param)
	if err != nil {
		h.d.Fail(c, err)
		return Caller{}, uuid.Nil, false
	}
	return by, id, true
}

// body reads the JSON body into v and answers the request itself when it is bad; an empty body is fine when optional.
func (h handler) body(c *gin.Context, v any, optional bool) bool {
	if optional && c.Request.ContentLength == 0 {
		return true
	}
	if err := httpapi.Bind(c, v); err != nil {
		h.d.Fail(c, err)
		return false
	}
	return true
}

// page reads the paging query parameters and answers the request itself when they are bad.
func (h handler) page(c *gin.Context) (store.Page, bool) {
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return page, false
	}
	return page, true
}

// send writes one row in its console shape, or the error if there is one.
func send[R, T any](h handler, c *gin.Context, status int, row R, err error, convert func(R) T) {
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(status, convert(row))
}

// sendQueued writes a 202 reply naming the event that was queued, or the error if there is one.
func sendQueued(h handler, c *gin.Context, row QueuedEvent, err error) {
	send(h, c, http.StatusAccepted, row, err, newQueuedEventResponse)
}

// sendSecret writes a reply that carries a one-time secret and tells clients and proxies not to keep it.
func sendSecret(h handler, c *gin.Context, reply any, err error) {
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.Header(cacheControl, noStore)
	c.JSON(http.StatusCreated, reply)
}

// sendList writes one page of rows in their console shape, or the error if there is one.
func sendList[R, T any](h handler, c *gin.Context, rows []R, page store.Page, err error, id func(R) uuid.UUID, convert func(R) T) {
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, id, convert))
}
