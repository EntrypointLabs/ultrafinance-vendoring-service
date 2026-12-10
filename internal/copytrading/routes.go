// Wires the copy trading routes onto the shared routers. Console routes sit under an organization's app, with
// saving settings limited to admins with a second factor and trader decisions to operators. API key routes
// need the copy read or write scope, a secret key for follows and all writes, a live key and a retry key on writes.
// Platform staff get two read-only lists that need a live access grant.

package copytrading

import (
	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/gin-gonic/gin"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// Register returns the module that adds this package's routes, reading customers' figures from the wallet.
func Register(wallet *upstream.Client) httpapi.Module {
	return func(d httpapi.Deps, r httpapi.Routes) {
		h := &handler{d: d, svc: &service{db: d.DB.DB, wallet: wallet}}
		g := r.Guards
		registerConsole(h, r.OrgApp, g)
		registerAPI(h, r.API, g)
		r.AdminData.GET("/copy/traders", h.adminListTraders)
		r.AdminData.GET("/copy/follows", h.adminListFollows)
	}
}

// registerConsole adds the routes the business uses from the console to set rules and manage traders.
func registerConsole(h *handler, r gin.IRouter, g *authn.Guards) {
	r.GET("/copy/settings", h.getSettings)
	r.GET("/copy/settings/versions", h.listSettingsVersions)
	r.POST("/copy/settings", g.Role(authn.RoleAdmin), g.MFA(), g.Idempotency(), h.saveSettings)
	r.GET("/copy/traders", h.consoleListTraders)
	r.GET("/copy/traders/:"+traderParam, h.consoleGetTrader)
	r.GET("/copy/follows", h.consoleListFollows)
	r.GET("/copy/orders", h.consoleListOrders)
	r.GET("/copy/stats", h.consoleStats)
	r.GET("/copy/stats/traders", h.consoleTraderStats)
	operator := r.Group("/copy/traders/:"+traderParam, g.Role(authn.RoleOperator))
	operator.POST("/approve", h.approveTrader)
	operator.POST("/reject", h.rejectTrader)
	operator.POST("/pause", h.pauseTrader)
	operator.POST("/resume", h.resumeTrader)
	operator.POST("/delist", h.delistTrader)
}

// registerAPI adds the routes the business's servers call with an API key to run traders and follows.
func registerAPI(h *handler, r gin.IRouter, g *authn.Guards) {
	reads := r.Group("/copy", g.Scope(apikey.ScopeCopyRead))
	reads.GET("/traders", h.apiListTraders)
	reads.GET("/traders/:"+traderParam, h.apiGetTrader)
	private := reads.Group("", g.SecretKey())
	private.GET("/follows", h.apiListFollows)
	private.GET("/follows/:"+followParam, h.apiGetFollow)
	private.GET("/orders", h.apiListOrders)
	writes := r.Group("/copy", g.SecretWrite(apikey.ScopeCopyWrite)...)
	writes.POST("/traders", h.registerTrader)
	writes.PATCH("/traders/:"+traderParam, h.updateTrader)
	writes.POST("/traders/:"+traderParam+"/withdraw", h.withdrawTrader)
	writes.POST("/follows", h.startFollow)
	writes.POST("/follows/:"+followParam+"/pause", h.pauseFollow)
	writes.POST("/follows/:"+followParam+"/resume", h.resumeFollow)
	writes.POST("/follows/:"+followParam+"/stop", h.stopFollow)
	settings := r.Group("/copy/settings", g.KeyRead(apikey.ScopeCopyRead)...)
	settings.GET("", h.keyGetSettings)
	settings.GET("/versions", h.keyListSettingsVersions)
	stats := r.Group("/copy/stats", g.KeyRead(apikey.ScopeCopyRead)...)
	stats.GET("", h.keyStats)
	stats.GET("/traders", h.keyTraderStats)
	r.POST("/copy/settings", append(g.KeyWrite(apikey.ScopeCopyWrite), h.keySaveSettings)...)
	decide := r.Group("/copy/traders/:"+traderParam, g.KeyWrite(apikey.ScopeCopyWrite)...)
	decide.POST("/approve", h.keyApproveTrader)
	decide.POST("/reject", h.keyRejectTrader)
	decide.POST("/pause", h.keyPauseTrader)
	decide.POST("/resume", h.keyResumeTrader)
	decide.POST("/delist", h.keyDelistTrader)
}
