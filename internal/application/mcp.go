// The app tools the MCP server offers: read the app and its trading fee with apps:read, and pause signing with a
// live secret server key and apps:write. Pausing an app that is already paused changes nothing.

package application

import (
	"context"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/mcp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// Tools returns the app tools for the MCP server.
func Tools(d httpapi.Deps) []mcp.Tool {
	svc := &service{db: d.DB.DB}
	return []mcp.Tool{
		{
			Name:        "get_app",
			Description: "Returns the app, including whether its signing is paused.",
			Scope:       apikey.ScopeAppsRead,
			Secret:      true,
			Call: func(_ context.Context, app model.App, _ mcp.Args) (any, error) {
				return newAppResponse(app), nil
			},
		},
		{
			Name:        "get_trading_fee",
			Description: "Returns the trading fee in force for the app, in tenths of a basis point.",
			Scope:       apikey.ScopeAppsRead,
			Secret:      true,
			Call: func(ctx context.Context, app model.App, _ mcp.Args) (any, error) {
				row, err := svc.currentTradingFee(ctx, app.AppID)
				return newTradingFeeResponse(row), err
			},
		},
		mcp.Setting("pause_signing", "Kill switch: stops all signing for the app and records why. Only someone in the console can resume it.", apikey.ScopeAppsWrite,
			[]mcp.Param{{Name: "reason", Description: "Why signing is paused", Required: true}},
			func(ctx context.Context, app model.App, args mcp.Args) (any, error) {
				out, err := svc.pauseSigning(ctx, app, caller{actor: mcp.Actor(ctx)}, args.Query("reason"))
				return newAppResponse(out), err
			}),
	}
}
