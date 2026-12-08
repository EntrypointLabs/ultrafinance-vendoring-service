// The copy trading tools the MCP server offers: the settings in force, the listed traders and one trader with
// copy:read (the settings also need a secret key), and approving, pausing and resuming a trader with a live secret
// server key and copy:write. Each runs the same service in process; repeating a change changes nothing.

package copytrading

import (
	"context"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/mcp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// Tools returns the copy trading tools for the MCP server.
func Tools(d httpapi.Deps) []mcp.Tool {
	h := &handler{d: d, svc: &service{db: d.DB.DB}}
	return []mcp.Tool{
		{
			Name:        "get_copy_settings",
			Description: "Returns the copy trading settings in force for the app.",
			Scope:       apikey.ScopeCopyRead,
			Secret:      true,
			Call: func(ctx context.Context, app model.App, _ mcp.Args) (any, error) {
				settings, err := h.svc.currentSettings(ctx, app.AppID)
				return toSettingsResponse(settings), err
			},
		},
		{
			Name:        "list_copy_traders",
			Description: "Lists the app's listed copy traders, newest first.",
			Params:      mcp.PageParams,
			Scope:       apikey.ScopeCopyRead,
			Call: func(ctx context.Context, app model.App, args mcp.Args) (any, error) {
				return h.traderPage(ctx, app.AppID, traderFilter{Status: traderListed}, args)
			},
		},
		{
			Name:        "get_copy_trader",
			Description: "Returns one of the app's copy traders; a publishable key only sees listed traders.",
			Params:      []mcp.Param{{Name: traderParam, Description: "Trader id", Required: true}},
			Scope:       apikey.ScopeCopyRead,
			Call: func(ctx context.Context, app model.App, args mcp.Args) (any, error) {
				id, err := args.ID(traderParam)
				if err != nil {
					return nil, err
				}
				trader, err := h.keyTrader(ctx, app.AppID, id)
				return toTraderResponse(trader), err
			},
		},
		mcp.OnID("approve_copy_trader", "Lists a trader who waits in review; approving a listed trader changes nothing.", apikey.ScopeCopyWrite, traderParam, nil, h.traderTool(h.svc.approveTrader)),
		mcp.OnID("pause_copy_trader", "Hides a listed trader from new copiers and records why; existing follows go on.", apikey.ScopeCopyWrite, traderParam,
			[]mcp.Param{{Name: "reason_code", Description: "Short code for why, such as risk_review", Required: true}},
			func(ctx context.Context, app model.App, id uuid.UUID, args mcp.Args) (traderResponse, error) {
				row, err := h.svc.pauseTrader(ctx, toolCaller(ctx, app), id, args.Query("reason_code"))
				return toTraderResponse(row), err
			}),
		mcp.OnID("resume_copy_trader", "Lists a paused trader again.", apikey.ScopeCopyWrite, traderParam, nil, h.traderTool(h.svc.resumeTrader)),
	}
}

// toolCaller is the API key behind a tool call, as the copy trading service records it.
func toolCaller(ctx context.Context, app model.App) caller {
	return caller{appID: app.AppID, actor: mcp.Actor(ctx)}
}

// traderTool turns a trader change into the body of a tool that acts on the trader id argument.
func (h *handler) traderTool(change func(context.Context, caller, uuid.UUID) (model.CopyTrader, error)) func(context.Context, model.App, uuid.UUID, mcp.Args) (traderResponse, error) {
	return func(ctx context.Context, app model.App, id uuid.UUID, _ mcp.Args) (traderResponse, error) {
		row, err := change(ctx, toolCaller(ctx, app), id)
		return toTraderResponse(row), err
	}
}
