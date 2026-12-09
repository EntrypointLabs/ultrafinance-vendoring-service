// Wires the staff routes onto the admin routers and says which staff roles may use each write: admins manage
// staff, compliance changes organizations and reviews business checks, compliance or risk review apps and capabilities, risk or engineers
// work the signing kill switch, engineers add markets. Creating routes also carry a retry key check. An app's
// audit detail sits on the router that needs a live access grant.

package platform

import (
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// Register adds this package's routes to the service.
func Register(d httpapi.Deps, r httpapi.Routes) {
	h := handler{d: d, svc: newService(d.DB.DB)}
	g := r.Guards
	adminOnly := g.StaffRole()
	compliance := g.StaffRole(authn.StaffCompliance)
	appReview := g.StaffRole(authn.StaffCompliance, authn.StaffRisk)
	killSwitch := g.StaffRole(authn.StaffRisk, authn.StaffEngineer)

	r.Admin.GET("/me", h.me)
	r.Admin.GET("/platform-users", h.listStaff)
	r.Admin.POST("/platform-users", adminOnly, g.Idempotency(), h.createStaff)
	r.Admin.PATCH("/platform-users/:user_id", adminOnly, h.updateStaff)

	r.Admin.GET("/organizations", h.listOrgs)
	r.Admin.GET("/organizations/:"+authn.OrgParam, h.showOrg)
	r.Admin.POST("/organizations/:"+authn.OrgParam+"/status", compliance, h.setOrgStatus)
	r.Admin.POST("/organizations/:"+authn.OrgParam+"/kyb", compliance, h.setOrgKYB)

	r.Admin.GET("/business-checks", h.listChecks)
	r.Admin.GET("/organizations/:"+authn.OrgParam+"/business-check", h.showCheck)
	r.Admin.POST("/organizations/:"+authn.OrgParam+"/business-check/request-documents", compliance, h.requestDocuments)
	r.Admin.POST("/organizations/:"+authn.OrgParam+"/business-check/approve", compliance, h.approveCheck)
	r.Admin.POST("/organizations/:"+authn.OrgParam+"/business-check/reject", compliance, h.rejectCheck)
	r.Admin.POST("/organizations/:"+authn.OrgParam+"/business-check/documents/:"+documentParam+"/link", compliance, h.documentLink)
	r.Public.GET(documentPath+":"+tokenParam, h.downloadDocument)

	r.Admin.GET("/apps", h.listApps)
	r.AdminApp.GET("", h.showApp)
	r.AdminApp.POST("/go-live", appReview, h.goLive)
	r.AdminApp.POST("/suspend", appReview, h.suspendApp)
	r.AdminApp.POST("/unsuspend", appReview, h.unsuspendApp)
	r.AdminApp.POST("/close", appReview, h.closeApp)
	r.AdminApp.POST("/signing/pause", killSwitch, h.pauseSigning)
	r.AdminApp.POST("/signing/resume", killSwitch, h.resumeSigning)
	r.AdminApp.GET("/usage", h.usage)

	r.Admin.GET("/capabilities", h.listQueue)
	r.AdminApp.GET("/capabilities", h.listCapabilities)
	r.AdminApp.PUT("/capabilities/:capability/decision", g.StaffRole(authn.StaffRisk, authn.StaffCompliance), h.decide)

	r.Admin.GET("/markets", h.listMarkets)
	r.Admin.POST("/markets", g.StaffRole(authn.StaffEngineer), g.Idempotency(), h.createMarket)
	r.Admin.PATCH("/markets/:market_id", g.StaffRole(authn.StaffEngineer, authn.StaffRisk), h.updateMarket)

	r.Admin.POST("/access-grants", g.Idempotency(), h.createGrant)
	r.Admin.GET("/access-grants", h.listGrants)
	r.Admin.POST("/access-grants/:grant_id/revoke", h.revokeGrant)

	r.Admin.GET("/audit-events", h.listAudit)
	r.Admin.GET("/audit/verify", h.verifyAudit)
	r.AdminData.GET("/audit-events", h.listAppAudit)
}
