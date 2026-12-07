// The read-only customer tools the MCP server offers: list the app's customers and read one. Each needs the
// customers:read scope, like the matching REST routes, and runs the same service and filters in process.

package customer

import (
	"context"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/mcp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// Tools returns the read-only customer tools for the MCP server.
func Tools(d httpapi.Deps) []mcp.Tool {
	h := handler{d: d, svc: NewService(d.DB.DB, d.Cfg.Secrets)}
	filters := []mcp.Param{
		{Name: "status", Description: "Only customers in this state"},
		{Name: "risk_state", Description: "Only customers in this risk state"},
		{Name: "ref", Description: "Only the customer with this business reference"},
	}
	return []mcp.Tool{
		{
			Name:        "list_customers",
			Description: "Lists the app's customers, newest first, optionally narrowed by status, risk state or reference.",
			Params:      append(filters, mcp.PageParams...),
			Scope:       apikey.ScopeCustomersRead,
			Call: func(ctx context.Context, app model.App, args mcp.Args) (any, error) {
				page, err := httpapi.PageOf(args)
				if err != nil {
					return nil, err
				}
				return h.page(ctx, app, filterOf(args, true), page)
			},
		},
		{
			Name:        "get_customer",
			Description: "Returns one of the app's customers.",
			Params:      []mcp.Param{{Name: customerParam, Description: "Customer id", Required: true}},
			Scope:       apikey.ScopeCustomersRead,
			Call: func(ctx context.Context, app model.App, args mcp.Args) (any, error) {
				id, err := args.ID(customerParam)
				if err != nil {
					return nil, err
				}
				row, err := h.svc.Get(ctx, app, id)
				return toView(row), err
			},
		},
	}
}
