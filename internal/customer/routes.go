// Lists every customer route for the four kinds of caller: API keys of the business, console users, platform
// staff holding an access grant, and other backend services. Each group is added to the router that has
// already checked that caller, with the scope, role or grant it needs; API key writes replay from the app's
// stored answers when the same Idempotency-Key is sent again.

package customer

import (
	"github.com/EntrypointLabs/ultrafinance-kit/apikey"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// Register adds this package's routes to the service.
func Register(d httpapi.Deps, r httpapi.Routes) {
	h := handler{d: d, svc: NewService(d.DB.DB, d.Cfg.Secrets)}
	registerAPI(h, r)
	registerConsole(h, r)
	registerAdmin(h, r)
	registerInternal(h, r)
}

// registerAPI adds the routes business servers call with an API key.
func registerAPI(h handler, r httpapi.Routes) {
	g := r.Guards
	read := g.Scope(apikey.ScopeCustomersRead)
	r.API.GET("/customers", read, h.apiList)
	r.API.GET("/customers/:"+customerParam, read, h.apiGet)
	write := r.API.Group("", g.SecretKey(), g.Scope(apikey.ScopeCustomersWrite), g.KeyIdempotency())
	write.POST("/customers", h.apiCreate)
	write.PATCH("/customers/:"+customerParam, h.apiUpdate)
	write.POST("/customers/:"+customerParam+"/freeze", h.apiFreeze)
	write.POST("/customers/:"+customerParam+"/unfreeze", h.apiUnfreeze)
	write.POST("/customers/:"+customerParam+"/close", h.apiClose)
	write.POST("/customers/:"+customerParam+"/erase", h.apiErase)
	r.API.PUT("/customers/:"+customerParam+"/risk-state", append(g.KeyWrite(apikey.ScopeCustomersWrite), h.keyRiskState)...)
}

// registerConsole adds the routes console users call for one app of their organization.
func registerConsole(h handler, r httpapi.Routes) {
	r.OrgApp.GET("/customers", h.consoleList)
	r.OrgApp.GET("/customers/:"+customerParam, h.consoleGet)
	write := r.OrgApp.Group("", r.Guards.Role(authn.RoleOperator))
	write.POST("/customers/:"+customerParam+"/freeze", h.consoleFreeze)
	write.POST("/customers/:"+customerParam+"/unfreeze", h.consoleUnfreeze)
	write.PUT("/customers/:"+customerParam+"/risk-state", r.Guards.MFA(), h.consoleRiskState)
}

// registerAdmin adds the routes platform staff call while they hold a live access grant on the app.
func registerAdmin(h handler, r httpapi.Routes) {
	g := r.Guards
	r.AdminData.GET("/customers", h.adminList)
	r.AdminData.GET("/customers/:"+customerParam, h.adminGet)
	write := r.AdminData.Group("", g.Grant(authn.GrantWrite), g.StaffRole(authn.StaffRisk, authn.StaffCompliance))
	write.POST("/customers/:"+customerParam+"/freeze", h.adminFreeze)
	write.POST("/customers/:"+customerParam+"/unfreeze", h.adminUnfreeze)
	write.PUT("/customers/:"+customerParam+"/risk-state", h.adminRiskState)
}

// registerInternal adds the route other backend services call to read a customer.
func registerInternal(h handler, r httpapi.Routes) {
	r.Internal.GET("/apps/:"+authn.AppParam+"/customers/:"+customerParam, h.internalGet)
}
