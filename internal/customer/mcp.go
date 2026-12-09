// The customer tools the MCP server offers: list the app's customers and read one, with their wallets, with customers:read, and set a
// customer's risk state with a live secret server key and customers:write. Each runs the same service in process.

package customer

import (
	"context"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/mcp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// Tools returns the source of the customer tools for the MCP server, reading customer wallets through wallets.
func Tools(wallets *upstream.Client) func(httpapi.Deps) []mcp.Tool {
	return func(d httpapi.Deps) []mcp.Tool {
		return tools(handler{d: d, svc: NewService(d.DB.DB, d.Cfg.Secrets), wallets: wallets})
	}
}

// tools lists the customer tools served by the given handler.
func tools(h handler) []mcp.Tool {
	filters := []mcp.Param{
		{Name: "status", Description: "Only customers in this state"},
		{Name: "risk_state", Description: "Only customers in this risk state"},
		{Name: "ref", Description: "Only the customer with this business reference"},
	}
	return []mcp.Tool{
		{
			Name:        "list_customers",
			Description: "Lists the app's customers, newest first, optionally narrowed by status, risk state or reference. Each customer lists its wallets; send a wallet's address to trading as account.",
			Params:      append(filters, mcp.PageParams...),
			Scope:       apikey.ScopeCustomersRead,
			Call: func(ctx context.Context, app model.App, args mcp.Args) (any, error) {
				page, err := httpapi.PageOf(args)
				if err != nil {
					return nil, err
				}
				return h.page(ctx, app, filterOf(args, true), page, h.addWallets)
			},
		},
		{
			Name:        "get_customer",
			Description: "Returns one of the app's customers with its wallets; send a wallet's address to trading as account.",
			Params:      []mcp.Param{{Name: customerParam, Description: "Customer id", Required: true}},
			Scope:       apikey.ScopeCustomersRead,
			Call: func(ctx context.Context, app model.App, args mcp.Args) (any, error) {
				id, err := args.ID(customerParam)
				if err != nil {
					return nil, err
				}
				return h.one(ctx, app, id, h.addWallets)
			},
		},
		mcp.OnID("set_customer_risk_state", "Sets a customer's risk state to clear, review or blocked and records the reason; setting the current state changes nothing.", apikey.ScopeCustomersWrite, customerParam,
			[]mcp.Param{
				{Name: "risk_state", Description: "The new risk state", Required: true, Enum: []string{riskClear, riskReview, riskBlocked}},
				{Name: "reason", Description: "Why, at most 500 bytes", Required: true},
			},
			func(ctx context.Context, app model.App, id uuid.UUID, args mcp.Args) (CustomerView, error) {
				row, err := h.svc.SetRiskState(ctx, app, mcp.Actor(ctx), id, RiskStateRequest{RiskState: args.Query("risk_state"), Reason: args.Query("reason")})
				return toView(row), err
			}),
	}
}
