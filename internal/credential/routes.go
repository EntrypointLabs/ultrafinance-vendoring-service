// Lists every console route for an app's agents, API keys and webhook endpoints, each behind the role it needs, the
// internal key check, and the webhook and agent routes open to API keys. Key, webhook and agent changes that widen
// access need a second factor; creates, rotates, test sends and resends need an Idempotency-Key.

package credential

import (
	"github.com/EntrypointLabs/ultrafinance-kit/apikey"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// Register returns the module that adds this package's routes, reading what agents spent today through the routing client and sending test events with the payloads samples gives.
func Register(routing *upstream.Client, samples SampleSource) httpapi.Module {
	return func(d httpapi.Deps, r httpapi.Routes) {
		h := handler{d: d, svc: NewService(d.DB.DB, d.Sealer, d.Cfg.Secrets.WebhookSecretGrace), guards: r.Guards, routing: routing, samples: samples}
		register(h, r)
	}
}

// register adds the console routes, the internal key check and the API key routes.
func register(h handler, r httpapi.Routes) {
	g := r.Guards
	admin, operator := g.Role(authn.RoleAdmin), g.Role(authn.RoleOperator)

	agents := r.OrgApp.Group("/agents")
	agents.POST("", admin, g.MFA(), g.Idempotency(), h.createAgent)
	agents.GET("", h.listAgents)
	agents.POST("/pause-all", operator, h.pauseAllAgents)
	agents.POST("/resume-all", operator, h.resumeAllAgents)
	agents.GET("/:"+agentParam, h.getAgent)
	agents.PATCH("/:"+agentParam, admin, g.MFA(), h.updateAgent)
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

	r.KeyCheck.POST("/api-keys/verify", h.verifyAPIKey)

	webhooks := r.OrgApp.Group("/webhooks")
	webhooks.POST("", admin, g.MFA(), g.Idempotency(), h.createWebhook)
	webhooks.GET("/event-types", h.listEventTypes)
	webhooks.GET("", h.listWebhooks)
	webhooks.GET("/:"+webhookParam, h.getWebhook)
	webhooks.PATCH("/:"+webhookParam, admin, g.MFA(), h.updateWebhook)
	webhooks.POST("/:"+webhookParam+"/disable", operator, h.disableWebhook)
	webhooks.POST("/:"+webhookParam+"/enable", operator, h.enableWebhook)
	webhooks.POST("/:"+webhookParam+"/delete", admin, h.deleteWebhook)
	webhooks.POST("/:"+webhookParam+"/test", operator, g.Idempotency(), h.testWebhook)
	webhooks.POST("/:"+webhookParam+"/rotate-secret", admin, g.MFA(), g.Idempotency(), h.rotateWebhookSecret)
	webhooks.GET("/:"+webhookParam+"/deliveries", h.listDeliveries)
	webhooks.POST("/:"+webhookParam+"/deliveries/:"+deliveryParam+"/resend", operator, g.Idempotency(), h.resendDelivery)

	registerAPI(h, r)
}

// registerAPI adds the API key routes that read and manage webhooks and agents; creating them, rotating secrets and resuming agents stay in the console.
func registerAPI(h handler, r httpapi.Routes) {
	g := r.Guards
	hooksRead := r.API.Group("/webhooks", g.KeyRead(apikey.ScopeWebhooksRead)...)
	hooksRead.GET("", h.keyListWebhooks)
	hooksRead.GET("/event-types", h.keyListEventTypes)
	hooksRead.GET("/:"+webhookParam, h.keyGetWebhook)
	hooksRead.GET("/:"+webhookParam+"/deliveries", h.keyListDeliveries)
	hooksWrite := r.API.Group("/webhooks/:"+webhookParam, g.KeyWrite(apikey.ScopeWebhooksWrite)...)
	hooksWrite.PATCH("", h.keyUpdateWebhook)
	hooksWrite.POST("/disable", h.keyDisableWebhook)
	hooksWrite.POST("/enable", h.keyEnableWebhook)
	hooksWrite.POST("/delete", h.keyDeleteWebhook)
	hooksWrite.POST("/test", h.keyTestWebhook)
	hooksWrite.POST("/deliveries/:"+deliveryParam+"/resend", h.keyResendDelivery)
	agentsRead := r.API.Group("/agents", g.KeyRead(apikey.ScopeAgentsRead)...)
	agentsRead.GET("", h.keyListAgents)
	agentsRead.GET("/:"+agentParam, h.keyGetAgent)
	agentsWrite := r.API.Group("/agents", g.KeyWrite(apikey.ScopeAgentsWrite)...)
	agentsWrite.POST("/pause-all", h.keyPauseAllAgents)
	agentsWrite.POST("/:"+agentParam+"/pause", h.keyPauseAgent)
	agentsWrite.POST("/:"+agentParam+"/retire", h.keyRetireAgent)
}
