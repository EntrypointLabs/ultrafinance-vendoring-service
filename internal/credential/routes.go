// Lists every console route for an app's agents, API keys and webhook endpoints. Each route is added to the
// router that has already checked the caller and the app, with the role it needs. Making or rotating a key
// and rotating a webhook secret also need a second factor, and every create and rotate, a webhook test ping
// and a delivery resend need an Idempotency-Key.

package credential

import (
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// Register adds this package's routes to the service.
func Register(d httpapi.Deps, r httpapi.Routes) {
	h := handler{d: d, svc: NewService(d.DB.DB, d.Sealer, d.Cfg.Secrets.WebhookSecretGrace)}
	g := r.Guards
	admin, operator := g.Role(authn.RoleAdmin), g.Role(authn.RoleOperator)

	agents := r.OrgApp.Group("/agents")
	agents.POST("", admin, g.Idempotency(), h.createAgent)
	agents.GET("", h.listAgents)
	agents.POST("/pause-all", operator, h.pauseAllAgents)
	agents.POST("/resume-all", operator, h.resumeAllAgents)
	agents.GET("/:"+agentParam, h.getAgent)
	agents.PATCH("/:"+agentParam, admin, h.updateAgent)
	agents.POST("/:"+agentParam+"/pause", operator, h.pauseAgent)
	agents.POST("/:"+agentParam+"/resume", operator, h.resumeAgent)
	agents.POST("/:"+agentParam+"/retire", admin, h.retireAgent)

	keys := r.OrgApp.Group("/api-keys")
	strictKeys := keys.Group("", g.Strict(authn.LimitAPIKey)...)
	strictKeys.POST("", admin, g.MFA(), g.Idempotency(), h.createAPIKey)
	keys.GET("", h.listAPIKeys)
	keys.GET("/:"+apiKeyParam, h.getAPIKey)
	keys.POST("/:"+apiKeyParam+"/revoke", admin, h.revokeAPIKey)
	strictKeys.POST("/:"+apiKeyParam+"/rotate", admin, g.MFA(), g.Idempotency(), h.rotateAPIKey)

	webhooks := r.OrgApp.Group("/webhooks")
	webhooks.POST("", admin, g.MFA(), g.Idempotency(), h.createWebhook)
	webhooks.GET("/event-types", h.listEventTypes)
	webhooks.GET("", h.listWebhooks)
	webhooks.GET("/:"+webhookParam, h.getWebhook)
	webhooks.PATCH("/:"+webhookParam, admin, h.updateWebhook)
	webhooks.POST("/:"+webhookParam+"/disable", operator, h.disableWebhook)
	webhooks.POST("/:"+webhookParam+"/enable", operator, h.enableWebhook)
	webhooks.POST("/:"+webhookParam+"/delete", admin, h.deleteWebhook)
	webhooks.POST("/:"+webhookParam+"/test", operator, g.Idempotency(), h.testWebhook)
	webhooks.POST("/:"+webhookParam+"/rotate-secret", admin, g.MFA(), g.Idempotency(), h.rotateWebhookSecret)
	webhooks.GET("/:"+webhookParam+"/deliveries", h.listDeliveries)
	webhooks.POST("/:"+webhookParam+"/deliveries/:"+deliveryParam+"/resend", operator, g.Idempotency(), h.resendDelivery)
}
