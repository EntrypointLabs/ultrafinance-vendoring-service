// Wires the referral routes. Console routes sit under an organization's app: settings and custom codes need an
// admin with a second factor, other code changes an operator with a second factor, and referral decisions an
// operator. API key routes need a secret key with the referral scopes, and a retry key on writes. Staff get two
// read-only lists behind a live access grant.

package referral

import (
	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/gin-gonic/gin"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// Register adds this package's routes to the service.
func Register(d httpapi.Deps, r httpapi.Routes) {
	h := &handler{d: d, svc: &service{db: d.DB.DB}}
	g := r.Guards
	registerConsole(h, r.OrgApp, g)
	registerAPI(h, r.API, g)
	r.AdminData.GET("/referral-codes", h.adminListCodes)
	r.AdminData.GET("/referrals", h.adminListReferrals)
}

// registerConsole adds the routes the business uses from the console to set rules and decide on referrals.
func registerConsole(h *handler, r gin.IRouter, g *authn.Guards) {
	r.GET("/referral-settings", h.getSettings)
	r.GET("/referral-settings/versions", h.listSettingsVersions)
	r.POST("/referral-settings", g.Role(authn.RoleAdmin), g.MFA(), g.Idempotency(), h.saveSettings)
	r.GET("/referral-codes", h.consoleListCodes)
	r.POST("/referral-codes", g.Role(authn.RoleAdmin), g.MFA(), g.Idempotency(), h.consoleCustomCode)
	codes := r.Group("/referral-codes", g.Role(authn.RoleOperator), g.MFA(), g.Idempotency())
	codes.POST("/auto", h.consoleAutoCode)
	codes.POST("/:"+codeParam+"/disable", h.consoleDisableCode)
	codes.POST("/:"+codeParam+"/enable", h.consoleEnableCode)
	r.GET("/referrals", h.consoleListReferrals)
	r.GET("/referrals/:"+referralParam, h.consoleGetReferral)
	operator := r.Group("/referrals/:"+referralParam, g.Role(authn.RoleOperator))
	operator.POST("/approve", h.approveReferral)
	operator.POST("/void", h.consoleVoidReferral)
}

// registerAPI adds the routes the business's servers call with a secret API key to manage codes and referrals.
func registerAPI(h *handler, r gin.IRouter, g *authn.Guards) {
	reads := r.Group("", g.SecretKey(), g.Scope(apikey.ScopeReferralRead))
	reads.GET("/referral-settings", h.apiGetSettings)
	reads.GET("/referral-settings/versions", h.keyListSettingsVersions)
	reads.GET("/referral-codes", h.apiListCodes)
	reads.GET("/referral-codes/:"+codeParam, h.apiGetCode)
	reads.GET("/referrals", h.apiListReferrals)
	reads.GET("/referrals/:"+referralParam, h.apiGetReferral)
	writes := r.Group("", g.SecretKey(), g.Scope(apikey.ScopeReferralWrite), g.KeyIdempotency())
	writes.POST("/referral-codes/auto", h.autoCode)
	writes.POST("/referral-codes", h.customCode)
	writes.POST("/referral-codes/:"+codeParam+"/disable", h.disableCode)
	writes.POST("/referral-codes/:"+codeParam+"/enable", h.enableCode)
	writes.POST("/referrals", h.link)
	writes.POST("/referrals/:"+referralParam+"/void", h.apiVoidReferral)
	settings := r.Group("", g.KeyWrite(apikey.ScopeReferralWrite)...)
	settings.POST("/referral-settings", h.keySaveSettings)
	settings.POST("/referrals/:"+referralParam+"/approve", h.keyApproveReferral)
}
