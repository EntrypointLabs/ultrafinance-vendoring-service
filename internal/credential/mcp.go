// The webhook and agent tools the MCP server offers: switch a webhook endpoint off or on, and pause one agent or
// every agent. Each needs a live secret server key with webhooks:write or agents:write; repeating one changes nothing.

package credential

import (
	"context"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/mcp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// Tools returns the webhook and agent tools for the MCP server.
func Tools(d httpapi.Deps) []mcp.Tool {
	svc := NewService(d.DB.DB, d.Sealer, d.Cfg.Secrets.WebhookSecretGrace)
	by := func(ctx context.Context, app model.App) Caller {
		return Caller{AppID: app.AppID, Actor: mcp.Actor(ctx)}
	}
	webhook := func(move func(context.Context, Caller, uuid.UUID) (model.WebhookEndpoint, error)) func(context.Context, model.App, uuid.UUID, mcp.Args) (WebhookResponse, error) {
		return func(ctx context.Context, app model.App, id uuid.UUID, _ mcp.Args) (WebhookResponse, error) {
			row, err := move(ctx, by(ctx, app), id)
			return newWebhookResponse(row), err
		}
	}
	return []mcp.Tool{
		mcp.OnID("disable_webhook", "Stops deliveries to a webhook endpoint until it is enabled again.", apikey.ScopeWebhooksWrite, webhookParam, nil, webhook(svc.DisableWebhook)),
		mcp.OnID("enable_webhook", "Turns a disabled webhook endpoint back on and clears its failure count.", apikey.ScopeWebhooksWrite, webhookParam, nil, webhook(svc.EnableWebhook)),
		mcp.OnID("pause_agent", "Pauses one active agent so its keys stop working until someone resumes it in the console.", apikey.ScopeAgentsWrite, agentParam, nil,
			func(ctx context.Context, app model.App, id uuid.UUID, _ mcp.Args) (AgentResponse, error) {
				row, err := svc.PauseAgent(ctx, by(ctx, app), id)
				return newAgentResponse(row), err
			}),
		mcp.Setting("pause_all_agents", "Pauses every active agent of the app and lists the agents it paused.", apikey.ScopeAgentsWrite, nil,
			func(ctx context.Context, app model.App, _ mcp.Args) (any, error) {
				rows, err := svc.PauseAllAgents(ctx, by(ctx, app))
				return newAgentsMovedResponse(rows), err
			}),
	}
}
