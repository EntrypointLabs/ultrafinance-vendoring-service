// Wires the console's Overview and trading Analytics routes under an organization's app, where any member of the
// organization may read them. Trading figures come from the wallet service; API health from the request logs.

package dashboard

import (
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// Register returns the module that adds the overview, trading analytics, open interest, liquidations and cohorts routes, reading the wallet through wallet.
func Register(wallet *upstream.Client) httpapi.Module {
	return func(d httpapi.Deps, r httpapi.Routes) {
		h := &handler{d: d, svc: &service{db: d.DB.DB, wallet: wallet}}
		r.OrgApp.GET("/overview", h.overview)
		r.OrgApp.GET("/trading-analytics", h.tradingAnalytics)
		r.OrgApp.GET("/trading-analytics/open-interest", h.openInterest)
		r.OrgApp.GET("/trading-analytics/liquidations", h.liquidations)
		r.OrgApp.GET("/trading-analytics/cohorts", h.cohorts)
	}
}
