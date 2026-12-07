// The read-only copy trading tools the MCP server offers: the settings in force, the listed traders and one
// trader. Traders need the copy:read scope, like the matching REST routes; the settings also need a secret key.
// Each runs the same service in process.

package copytrading

import (
	"context"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/mcp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// Tools returns the read-only copy trading tools for the MCP server.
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
	}
}
