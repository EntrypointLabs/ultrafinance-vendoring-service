// Serves the webhook routes: create, list, get, update, disable, enable, delete, rotate the signing secret,
// send a test ping, list the event names, list delivery attempts and resend one. Create and rotate reply once
// with the plain signing secret and tell clients not to cache it; every other reply leaves the secret out.

package credential

import (
	"context"
	"net/http"
	"slices"

	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// createWebhook registers a webhook endpoint.
// @Summary Create a webhook endpoint
// @Description Registers a public https address that receives the chosen events. The signing secret in the response is shown only this once. Needs the admin role. Retry safely with the same Idempotency-Key.
// @Tags webhooks
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param Idempotency-Key header string true "Unique key for safe retries"
// @Param body body CreateWebhookRequest true "Address and events"
// @Success 201 {object} WebhookSecretResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 422 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/webhooks [post]
func (h handler) createWebhook(c *gin.Context) {
	by, ok := h.caller(c)
	var req CreateWebhookRequest
	if !ok || !h.body(c, &req, false) {
		return
	}
	row, plain, err := h.svc.CreateWebhook(c.Request.Context(), by, req)
	sendSecret(h, c, WebhookSecretResponse{WebhookResponse: newWebhookResponse(row), Secret: plain}, err)
}

// listEventTypes lists the event names an endpoint can subscribe to.
// @Summary List webhook event types
// @Description Lists every event name a webhook endpoint can subscribe to; "*" means all events. testable lists the events a test send can send a sample of. Any member of the organization may call it.
// @Tags webhooks
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} EventTypesResponse
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/webhooks/event-types [get]
func (h handler) listEventTypes(c *gin.Context) {
	c.JSON(http.StatusOK, EventTypesResponse{Items: EventTypes(), Testable: h.samples.Testable()})
}

// listWebhooks lists the app's webhook endpoints.
// @Summary List webhook endpoints
// @Description Lists the app's webhook endpoints, newest first, without their signing secrets. Any member of the organization may call it.
// @Tags webhooks
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param limit query int false "Page size, 1 to 200"
// @Param after query string false "Cursor returned as next"
// @Success 200 {object} httpapi.List[credential.WebhookResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/webhooks [get]
func (h handler) listWebhooks(c *gin.Context) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	page, ok := h.page(c)
	if !ok {
		return
	}
	rows, err := h.svc.ListWebhooks(c.Request.Context(), by.AppID, page)
	sendList(h, c, rows, page, err, func(r model.WebhookEndpoint) uuid.UUID { return r.ID }, newWebhookResponse)
}

// getWebhook shows one webhook endpoint.
// @Summary Get a webhook endpoint
// @Description Shows one webhook endpoint of the app, without its signing secret. Any member of the organization may call it.
// @Tags webhooks
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param webhook_id path string true "Webhook endpoint id"
// @Success 200 {object} WebhookResponse
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/webhooks/{webhook_id} [get]
func (h handler) getWebhook(c *gin.Context) {
	by, id, ok := h.target(c, webhookParam)
	if !ok {
		return
	}
	row, err := h.svc.GetWebhook(c.Request.Context(), by.AppID, id)
	send(h, c, http.StatusOK, row, err, newWebhookResponse)
}

// updateWebhook changes a webhook endpoint's address or events.
// @Summary Update a webhook endpoint
// @Description Changes the address or the event list of a webhook endpoint. Fields left out stay as they are. Needs the admin role. Sending the same values again changes nothing.
// @Tags webhooks
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param webhook_id path string true "Webhook endpoint id"
// @Param body body UpdateWebhookRequest true "Fields to change"
// @Success 200 {object} WebhookResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 422 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/webhooks/{webhook_id} [patch]
func (h handler) updateWebhook(c *gin.Context) {
	by, id, ok := h.target(c, webhookParam)
	var req UpdateWebhookRequest
	if !ok || !h.body(c, &req, false) {
		return
	}
	row, err := h.svc.UpdateWebhook(c.Request.Context(), by, id, req)
	send(h, c, http.StatusOK, row, err, newWebhookResponse)
}

// disableWebhook turns a webhook endpoint off.
// @Summary Disable a webhook endpoint
// @Description Stops deliveries to a webhook endpoint. Needs the operator role. Disabling a disabled endpoint changes nothing.
// @Tags webhooks
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param webhook_id path string true "Webhook endpoint id"
// @Success 200 {object} WebhookResponse
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/webhooks/{webhook_id}/disable [post]
func (h handler) disableWebhook(c *gin.Context) {
	h.moveWebhook(c, h.svc.DisableWebhook)
}

// enableWebhook turns a webhook endpoint back on.
// @Summary Enable a webhook endpoint
// @Description Turns a disabled webhook endpoint back on and clears its failure count. Needs the operator role. Enabling an active endpoint changes nothing.
// @Tags webhooks
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param webhook_id path string true "Webhook endpoint id"
// @Success 200 {object} WebhookResponse
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/webhooks/{webhook_id}/enable [post]
func (h handler) enableWebhook(c *gin.Context) {
	h.moveWebhook(c, h.svc.EnableWebhook)
}

// deleteWebhook stops a webhook endpoint for good.
// @Summary Delete a webhook endpoint
// @Description Stops deliveries to a webhook endpoint for good and hides it from every other route, keeping its delivery history. Needs the admin role. Deleting a deleted endpoint changes nothing and answers the same.
// @Tags webhooks
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param webhook_id path string true "Webhook endpoint id"
// @Success 200 {object} WebhookResponse
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/webhooks/{webhook_id}/delete [post]
func (h handler) deleteWebhook(c *gin.Context) {
	h.moveWebhook(c, h.svc.DeleteWebhook)
}

// testWebhook queues a test.ping, or a sample of one event type the endpoint subscribes to, for a webhook endpoint.
// @Summary Send a test event
// @Description Queues one test event for this endpoint, active or disabled, signed like every other event: test.ping by default, or, with event_type, a realistic sample of that event built the same way as the real one, with made-up ids and amounts. A sample can be sent for any event the endpoint subscribes to that is in testable of the event types list. Every test send carries "test": true in the body next to type, so a receiver can tell it from a real event. It is sent once and its outcome shows up in the endpoint's deliveries. Needs the operator role. Retry safely with the same Idempotency-Key; a new key queues another test.
// @Tags webhooks
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param webhook_id path string true "Webhook endpoint id"
// @Param Idempotency-Key header string true "Unique key for safe retries"
// @Param request body TestEventRequest false "The event type to send a sample of; test.ping when left out"
// @Success 202 {object} QueuedEventResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 422 {object} httperror.Response "event_type is not testable or the endpoint does not subscribe to it"
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/webhooks/{webhook_id}/test [post]
func (h handler) testWebhook(c *gin.Context) {
	by, id, ok := h.target(c, webhookParam)
	if !ok {
		return
	}
	var req TestEventRequest
	if !h.body(c, &req, true) {
		return
	}
	key := c.GetHeader(middleware.IdempotencyKeyHeader)
	if req.EventType == "" || req.EventType == TopicTestPing {
		row, err := h.svc.TestWebhook(c.Request.Context(), by, id, key)
		sendQueued(h, c, row, err)
		return
	}
	if !slices.Contains(h.samples.Testable(), req.EventType) {
		h.d.Fail(c, invalid("event_type", "must be test.ping or an event type listed as testable"))
		return
	}
	app, _ := authn.App(c)
	data, err := h.samples.Sample(c.Request.Context(), app, req.EventType)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	row, err := h.svc.TestEvent(c.Request.Context(), by, id, key, req.EventType, data)
	sendQueued(h, c, row, err)
}

// resendDelivery queues a fresh attempt of one delivery's event.
// @Summary Resend a delivery
// @Description Queues one more attempt of the delivery's event to this endpoint, with the same event id so the receiver can drop repeats. It is sent once, even if an earlier attempt succeeded, and shows up as a new delivery. Needs the operator role. Retry safely with the same Idempotency-Key; a new key queues another attempt.
// @Tags webhooks
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param webhook_id path string true "Webhook endpoint id"
// @Param delivery_id path string true "Delivery id"
// @Param Idempotency-Key header string true "Unique key for safe retries"
// @Success 202 {object} QueuedEventResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/webhooks/{webhook_id}/deliveries/{delivery_id}/resend [post]
func (h handler) resendDelivery(c *gin.Context) {
	by, id, ok := h.target(c, webhookParam)
	if !ok {
		return
	}
	deliveryID, err := httpapi.ParamID(c, deliveryParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	row, err := h.svc.ResendDelivery(c.Request.Context(), by, id, deliveryID, c.GetHeader(middleware.IdempotencyKeyHeader))
	sendQueued(h, c, row, err)
}

// rotateWebhookSecret gives a webhook endpoint a new signing secret.
// @Summary Rotate a webhook signing secret
// @Description Stores a new signing secret and returns it once. The previous secret stays valid for the configured grace time so receivers can switch over. Needs the admin role and a recent second factor check. Retry safely with the same Idempotency-Key.
// @Tags webhooks
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param webhook_id path string true "Webhook endpoint id"
// @Param Idempotency-Key header string true "Unique key for safe retries"
// @Success 201 {object} WebhookSecretResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/webhooks/{webhook_id}/rotate-secret [post]
func (h handler) rotateWebhookSecret(c *gin.Context) {
	by, id, ok := h.target(c, webhookParam)
	if !ok {
		return
	}
	row, plain, err := h.svc.RotateWebhookSecret(c.Request.Context(), by, id)
	sendSecret(h, c, WebhookSecretResponse{WebhookResponse: newWebhookResponse(row), Secret: plain}, err)
}

// listDeliveries lists the delivery attempts made to a webhook endpoint.
// @Summary List webhook deliveries
// @Description Lists the delivery attempts made to one webhook endpoint, newest first. Any member of the organization may call it.
// @Tags webhooks
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param webhook_id path string true "Webhook endpoint id"
// @Param limit query int false "Page size, 1 to 200"
// @Param after query string false "Cursor returned as next"
// @Success 200 {object} httpapi.List[credential.DeliveryResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/webhooks/{webhook_id}/deliveries [get]
func (h handler) listDeliveries(c *gin.Context) {
	by, id, ok := h.target(c, webhookParam)
	if !ok {
		return
	}
	page, ok := h.page(c)
	if !ok {
		return
	}
	rows, err := h.svc.ListDeliveries(c.Request.Context(), by.AppID, id, page)
	sendList(h, c, rows, page, err, func(r model.WebhookDelivery) uuid.UUID { return r.ID }, newDeliveryResponse)
}

// moveWebhook runs one status change on the endpoint named in the URL and writes the endpoint back.
func (h handler) moveWebhook(c *gin.Context, move func(context.Context, Caller, uuid.UUID) (model.WebhookEndpoint, error)) {
	by, id, ok := h.target(c, webhookParam)
	if !ok {
		return
	}
	row, err := move(c.Request.Context(), by, id)
	send(h, c, http.StatusOK, row, err, newWebhookResponse)
}

// keyListWebhooks answers GET /v1/webhooks for an API key with the same rules as the console route.
// @Summary List webhook endpoints
// @Description Lists the app's webhook endpoints, newest first, without their signing secrets. With an API key it needs a secret key with the webhooks:read scope.
// @Tags webhooks
// @Produce json
// @Param limit query int false "Page size, 1 to 200"
// @Param after query string false "Cursor returned as next"
// @Success 200 {object} httpapi.List[credential.WebhookResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the webhooks:read scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/webhooks [get]
func (h handler) keyListWebhooks(c *gin.Context) {
	h.listWebhooks(c)
}

// keyListEventTypes answers GET /v1/webhooks/event-types for an API key with the same rules as the console route.
// @Summary List webhook event types
// @Description Lists every event name a webhook endpoint can subscribe to; "*" means all events. testable lists the events a test send can send a sample of. With an API key it needs a secret key with the webhooks:read scope.
// @Tags webhooks
// @Produce json
// @Success 200 {object} EventTypesResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the webhooks:read scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/webhooks/event-types [get]
func (h handler) keyListEventTypes(c *gin.Context) {
	h.listEventTypes(c)
}

// keyGetWebhook answers GET /v1/webhooks/{webhook_id} for an API key with the same rules as the console route.
// @Summary Get a webhook endpoint
// @Description Shows one webhook endpoint of the app, without its signing secret. With an API key it needs a secret key with the webhooks:read scope.
// @Tags webhooks
// @Produce json
// @Param webhook_id path string true "Webhook endpoint id"
// @Success 200 {object} WebhookResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the webhooks:read scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/webhooks/{webhook_id} [get]
func (h handler) keyGetWebhook(c *gin.Context) {
	h.getWebhook(c)
}

// keyListDeliveries answers GET /v1/webhooks/{webhook_id}/deliveries for an API key with the same rules as the console route.
// @Summary List webhook deliveries
// @Description Lists the delivery attempts made to one webhook endpoint, newest first. With an API key it needs a secret key with the webhooks:read scope.
// @Tags webhooks
// @Produce json
// @Param webhook_id path string true "Webhook endpoint id"
// @Param limit query int false "Page size, 1 to 200"
// @Param after query string false "Cursor returned as next"
// @Success 200 {object} httpapi.List[credential.DeliveryResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the webhooks:read scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/webhooks/{webhook_id}/deliveries [get]
func (h handler) keyListDeliveries(c *gin.Context) {
	h.listDeliveries(c)
}

// keyUpdateWebhook answers PATCH /v1/webhooks/{webhook_id} for an API key with the same rules as the console route.
// @Summary Update a webhook endpoint
// @Description Changes the address or the event list of a webhook endpoint. Fields left out stay as they are. Sending the same values again changes nothing. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the webhooks:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags webhooks
// @Accept json
// @Produce json
// @Param webhook_id path string true "Webhook endpoint id"
// @Param body body UpdateWebhookRequest true "Fields to change"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} WebhookResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the webhooks:write scope"
// @Failure 404 {object} httperror.Response
// @Failure 422 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/webhooks/{webhook_id} [patch]
func (h handler) keyUpdateWebhook(c *gin.Context) {
	h.updateWebhook(c)
}

// keyDisableWebhook answers POST /v1/webhooks/{webhook_id}/disable for an API key with the same rules as the console route.
// @Summary Disable a webhook endpoint
// @Description Stops deliveries to a webhook endpoint. Disabling a disabled endpoint changes nothing. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the webhooks:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags webhooks
// @Produce json
// @Param webhook_id path string true "Webhook endpoint id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} WebhookResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the webhooks:write scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/webhooks/{webhook_id}/disable [post]
func (h handler) keyDisableWebhook(c *gin.Context) {
	h.disableWebhook(c)
}

// keyEnableWebhook answers POST /v1/webhooks/{webhook_id}/enable for an API key with the same rules as the console route.
// @Summary Enable a webhook endpoint
// @Description Turns a disabled webhook endpoint back on and clears its failure count. Enabling an active endpoint changes nothing. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the webhooks:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags webhooks
// @Produce json
// @Param webhook_id path string true "Webhook endpoint id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} WebhookResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the webhooks:write scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/webhooks/{webhook_id}/enable [post]
func (h handler) keyEnableWebhook(c *gin.Context) {
	h.enableWebhook(c)
}

// keyDeleteWebhook answers POST /v1/webhooks/{webhook_id}/delete for an API key with the same rules as the console route.
// @Summary Delete a webhook endpoint
// @Description Stops deliveries to a webhook endpoint for good and hides it from every other route, keeping its delivery history. Deleting a deleted endpoint changes nothing and answers the same. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the webhooks:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags webhooks
// @Produce json
// @Param webhook_id path string true "Webhook endpoint id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} WebhookResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the webhooks:write scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/webhooks/{webhook_id}/delete [post]
func (h handler) keyDeleteWebhook(c *gin.Context) {
	h.deleteWebhook(c)
}

// keyTestWebhook answers POST /v1/webhooks/{webhook_id}/test for an API key with the same rules as the console route.
// @Summary Send a test event
// @Description Queues one test event for this endpoint, active or disabled, signed like every other event: test.ping by default, or, with event_type, a realistic sample of an event the endpoint subscribes to (see testable in the event types list). Every test send carries "test": true in the body. It is sent once and its outcome shows up in the endpoint's deliveries. Retry safely with the same Idempotency-Key; a new key queues another test. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the webhooks:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags webhooks
// @Accept json
// @Produce json
// @Param webhook_id path string true "Webhook endpoint id"
// @Param Idempotency-Key header string true "Unique key for safe retries"
// @Param request body TestEventRequest false "The event type to send a sample of; test.ping when left out"
// @Success 202 {object} QueuedEventResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the webhooks:write scope"
// @Failure 404 {object} httperror.Response
// @Failure 422 {object} httperror.Response "event_type is not testable or the endpoint does not subscribe to it"
// @Security APIKeyAuth
// @Router /v1/webhooks/{webhook_id}/test [post]
func (h handler) keyTestWebhook(c *gin.Context) {
	h.testWebhook(c)
}

// keyResendDelivery answers POST /v1/webhooks/{webhook_id}/deliveries/{delivery_id}/resend for an API key with the same rules as the console route.
// @Summary Resend a delivery
// @Description Queues one more attempt of the delivery's event to this endpoint, with the same event id so the receiver can drop repeats. It is sent once, even if an earlier attempt succeeded, and shows up as a new delivery. Retry safely with the same Idempotency-Key; a new key queues another attempt. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the webhooks:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags webhooks
// @Produce json
// @Param webhook_id path string true "Webhook endpoint id"
// @Param delivery_id path string true "Delivery id"
// @Param Idempotency-Key header string true "Unique key for safe retries"
// @Success 202 {object} QueuedEventResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the webhooks:write scope"
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/webhooks/{webhook_id}/deliveries/{delivery_id}/resend [post]
func (h handler) keyResendDelivery(c *gin.Context) {
	h.resendDelivery(c)
}
