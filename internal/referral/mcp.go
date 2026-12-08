// The referral tools the MCP server offers: the settings in force, and listing or reading codes and referrals with a
// secret key and referral:read, and approving a referral with a live secret server key and referral:write. Each
// runs the same service and filters in process.

package referral

import (
	"context"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/mcp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// Tools returns the referral tools for the MCP server.
func Tools(d httpapi.Deps) []mcp.Tool {
	h := &handler{d: d, svc: &service{db: d.DB.DB}}
	tool := func(name, description string, params []mcp.Param, call func(ctx context.Context, app model.App, args mcp.Args) (any, error)) mcp.Tool {
		return mcp.Tool{Name: name, Description: description, Params: params, Scope: apikey.ScopeReferralRead, Secret: true, Call: call}
	}
	return []mcp.Tool{
		tool("get_referral_settings", "Returns the referral settings in force for the app.", nil,
			func(ctx context.Context, app model.App, _ mcp.Args) (any, error) {
				settings, err := h.svc.currentSettings(ctx, app.AppID)
				return toSettingsResponse(settings), err
			}),
		tool("list_referral_codes", "Lists the app's referral codes, newest first, optionally narrowed by owner, kind (auto, custom) and status (active, disabled).",
			append([]mcp.Param{
				{Name: customerQuery, Description: "Only codes of this customer"},
				{Name: kindQuery, Description: "auto or custom"},
				{Name: statusQuery, Description: "active or disabled"},
			}, mcp.PageParams...),
			func(ctx context.Context, app model.App, args mcp.Args) (any, error) {
				return h.codePage(ctx, app.AppID, args)
			}),
		tool("get_referral_code", "Returns one of the app's referral codes.",
			[]mcp.Param{{Name: codeParam, Description: "Code id", Required: true}},
			func(ctx context.Context, app model.App, args mcp.Args) (any, error) {
				id, err := args.ID(codeParam)
				if err != nil {
					return nil, err
				}
				row, err := h.svc.code(ctx, app.AppID, id)
				return toCodeResponse(row), err
			}),
		tool("list_referrals", "Lists the app's referrals, newest first, optionally narrowed by referrer, referee and status (active, review, void).",
			append([]mcp.Param{
				{Name: referrerQuery, Description: "Only referrals made by this customer"},
				{Name: refereeQuery, Description: "Only the referral of this customer"},
				{Name: statusQuery, Description: "active, review or void"},
			}, mcp.PageParams...),
			func(ctx context.Context, app model.App, args mcp.Args) (any, error) {
				return h.referralPage(ctx, app.AppID, args)
			}),
		tool("get_referral", "Returns one of the app's referrals.",
			[]mcp.Param{{Name: referralParam, Description: "Referral id", Required: true}},
			func(ctx context.Context, app model.App, args mcp.Args) (any, error) {
				id, err := args.ID(referralParam)
				if err != nil {
					return nil, err
				}
				row, err := h.svc.referral(ctx, app.AppID, id)
				return toReferralResponse(row), err
			}),
		mcp.OnID("approve_referral", "Lets a referral that waits in review count from now on; approving an active referral changes nothing.", apikey.ScopeReferralWrite, referralParam, nil,
			func(ctx context.Context, app model.App, id uuid.UUID, _ mcp.Args) (referralResponse, error) {
				row, err := h.svc.approve(ctx, caller{appID: app.AppID, actor: mcp.Actor(ctx)}, id)
				return toReferralResponse(row), err
			}),
	}
}
