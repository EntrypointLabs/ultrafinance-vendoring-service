// Lists every console route for apps and for what an app offers: signing pause and resume, trusted networks and websites, capabilities,
// products, markets, tier limits, the trading fee, usage and staff access grants, plus the one API key route that reads the fee. Each route is added to the router that has
// already checked the caller, with the role, second factor and Idempotency-Key checks it needs.

package application

import (
	"github.com/EntrypointLabs/ultrafinance-kit/apikey"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// Register adds this package's routes to the service.
func Register(d httpapi.Deps, r httpapi.Routes) {
	h := &handler{d: d, svc: &service{db: d.DB.DB}}
	g := r.Guards
	admin := g.Role(authn.RoleAdmin)

	r.Console.GET("/markets", h.listCatalog)

	r.Org.POST("/apps", admin, g.Idempotency(), h.createApp)
	r.Org.GET("/apps", h.listApps)

	r.OrgApp.GET("", h.getApp)
	r.OrgApp.PATCH("", admin, h.updateApp)
	r.OrgApp.POST("/signing/pause", g.Role(authn.RoleOperator), h.pauseSigning)
	r.OrgApp.POST("/signing/resume", admin, g.MFA(), h.resumeSigning)
	r.OrgApp.GET("/access", h.getAccess)
	r.OrgApp.PUT("/access", admin, g.MFA(), h.setAccess)

	r.OrgApp.GET("/capabilities", h.listCapabilities)
	r.OrgApp.PUT("/capabilities/:capability", admin, h.requestCapability)
	r.OrgApp.GET("/products", h.listProducts)
	r.OrgApp.PUT("/products/:product", admin, h.setProduct)
	r.OrgApp.GET("/markets", h.listMarkets)
	r.OrgApp.PUT("/markets/:market_id", admin, h.setMarket)

	r.OrgApp.GET("/tier-limits", h.listTierLimits)
	r.OrgApp.GET("/tier-limits/:tier/versions", h.listTierVersions)
	r.OrgApp.POST("/tier-limits/:tier", admin, g.MFA(), g.Idempotency(), h.saveTierLimit)
	r.OrgApp.GET("/trading-fee", h.getTradingFee)
	r.OrgApp.GET("/trading-fee/versions", h.listTradingFeeVersions)
	r.OrgApp.POST("/trading-fee", admin, g.MFA(), g.Idempotency(), h.saveTradingFee)
	r.API.GET("/trading-fee", g.SecretKey(), g.Scope(apikey.ScopeReferralRead), h.apiGetTradingFee)

	r.OrgApp.GET("/usage", h.listUsage)
	r.OrgApp.GET("/access-grants", h.listAccessGrants)
}
