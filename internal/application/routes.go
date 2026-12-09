// Lists every route for apps and what an app offers: signing pause and resume, trusted networks and websites,
// capabilities, products, markets, tier limits, the trading fee, the trading policy, usage and staff access grants.
// The everyday ones are also open to API keys: reads to a secret key with the scope, changes to a live secret server
// key with the scope and a retry key. Fees, limits and the policy use apps:*.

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
	r.OrgApp.PATCH("", admin, g.MFA(), h.updateApp)
	r.OrgApp.POST("/signing/pause", g.Role(authn.RoleOperator), h.pauseSigning)
	r.OrgApp.POST("/signing/resume", admin, g.MFA(), h.resumeSigning)
	r.OrgApp.GET("/access", h.getAccess)
	r.OrgApp.PUT("/access", admin, g.MFA(), h.setAccess)

	r.OrgApp.GET("/capabilities", h.listCapabilities)
	r.OrgApp.GET("/products", h.listProducts)
	r.OrgApp.PUT("/products/:product", admin, g.MFA(), h.setProduct)
	r.OrgApp.GET("/markets", h.listMarkets)
	r.OrgApp.PUT("/markets/:market_id", admin, g.MFA(), h.setMarket)

	r.OrgApp.GET("/tier-limits", h.listTierLimits)
	r.OrgApp.GET("/tier-limits/:tier/versions", h.listTierVersions)
	r.OrgApp.POST("/tier-limits/:tier", admin, g.MFA(), g.Idempotency(), h.saveTierLimit)
	r.OrgApp.GET("/trading-fee", h.getTradingFee)
	r.OrgApp.GET("/trading-fee/versions", h.listTradingFeeVersions)
	r.OrgApp.POST("/trading-fee", admin, g.MFA(), g.Idempotency(), h.saveTradingFee)
	r.OrgApp.GET("/trading-policy", h.getTradingPolicy)
	r.OrgApp.PUT("/trading-policy", admin, g.MFA(), g.Idempotency(), h.saveTradingPolicy)

	r.OrgApp.GET("/usage", h.listUsage)
	r.OrgApp.GET("/access-grants", h.listAccessGrants)

	registerAPI(h, r)
}

// registerAPI adds the API key routes for the app's everyday settings.
func registerAPI(h *handler, r httpapi.Routes) {
	g := r.Guards
	appsRead := r.API.Group("", g.KeyRead(apikey.ScopeAppsRead)...)
	appsRead.GET("/app", h.keyGetApp)
	appsRead.GET("/capabilities", h.keyListCapabilities)
	appsRead.GET("/products", h.keyListProducts)
	appsRead.GET("/tier-limits", h.keyListTierLimits)
	appsRead.GET("/tier-limits/:tier/versions", h.keyListTierVersions)
	appsRead.GET("/trading-fee", h.apiGetTradingFee)
	appsRead.GET("/trading-fee/versions", h.keyListTradingFeeVersions)
	appsRead.GET("/trading-policy", h.keyGetTradingPolicy)
	appsRead.GET("/usage", h.keyListUsage)
	r.API.GET("/access-grants", append(g.KeyRead(apikey.ScopeAuditRead), h.keyListAccessGrants)...)
	appsWrite := r.API.Group("", g.KeyWrite(apikey.ScopeAppsWrite)...)
	appsWrite.PATCH("/app", h.keyUpdateApp)
	appsWrite.POST("/app/signing/pause", h.keyPauseSigning)
	appsWrite.PUT("/products/:product", h.keySetProduct)
	appsWrite.POST("/tier-limits/:tier", h.keySaveTierLimit)
	appsWrite.POST("/trading-fee", h.keySaveTradingFee)
	appsWrite.PUT("/trading-policy", h.keySaveTradingPolicy)
	marketsRead := r.API.Group("/markets", g.KeyRead(apikey.ScopeMarketsRead)...)
	marketsRead.GET("", h.keyListMarkets)
	marketsRead.GET("/catalog", h.keyListCatalog)
	r.API.PUT("/markets/:market_id", append(g.KeyWrite(apikey.ScopeMarketsWrite), h.keySetMarket)...)
}
