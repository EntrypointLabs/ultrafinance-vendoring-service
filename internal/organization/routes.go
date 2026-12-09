// Lists every console route for organizations, members, invites, sign-in rules, session limits, single sign-on settings and sign-in, legal
// documents and audit trails, plus the app audit trail for a secret API key with audit:read. Each route is added to the router that has already checked the caller, and the
// role, second factor, Idempotency-Key and rate limit checks a route needs are attached to it here. Routes
// that act for the person rather than one organization refuse single sign-on sessions.

package organization

import (
	"github.com/EntrypointLabs/ultrafinance-kit/apikey"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// Register adds this package's routes to the service.
func Register(d httpapi.Deps, r httpapi.Routes) {
	h := &handler{d: d, svc: NewService(d.DB.DB, d.Cfg.Console, d.IDP, d.Cfg.Stytch.SSOConnectionLimit, d.Sealer)}
	g := r.Guards
	admin, owner, mfa, own, signIn := g.Role(authn.RoleAdmin), g.Role(authn.RoleOwner), g.MFA(), g.NoSSO(), r.Open.Group("", g.Strict(authn.LimitSignIn)...)

	r.Open.GET("/invites/lookup", h.lookupInvite)
	signIn.POST("/auth/sso/begin", h.beginSSO)
	signIn.POST("/auth/sso/finish", h.finishSSO)

	r.Console.POST("/organizations", own, g.Idempotency(), h.createOrganization)
	r.Console.GET("/organizations", h.listOrganizations)
	r.Console.GET("/invites", own, h.listMyInvites)
	r.Console.POST("/invites/accept", own, h.acceptInvite)
	r.Console.POST("/invites/:"+inviteParam+"/accept", own, h.acceptInviteByID)
	r.Console.POST("/invites/:"+inviteParam+"/decline", own, h.declineInvite)

	r.Org.GET("", h.getOrganization)
	r.Org.PATCH("", admin, h.renameOrganization)

	r.Org.GET("/members", h.listMembers)
	r.Org.POST("/members/leave", h.leave)
	r.Org.PATCH("/members/:"+memberParam, admin, mfa, h.changeMemberRole)
	r.Org.POST("/members/:"+memberParam+"/remove", admin, mfa, h.removeMember)

	r.Org.GET("/invites", admin, h.listInvites)
	r.Org.POST("/invites", admin, g.Idempotency(), h.createInvite)
	r.Org.POST("/invites/:"+inviteParam+"/resend", admin, g.Idempotency(), h.resendInvite)
	r.Org.POST("/invites/:"+inviteParam+"/revoke", admin, h.revokeInvite)

	r.Org.GET("/sso-connections", owner, h.listSSOConnections)
	r.Org.POST("/sso-connections", owner, mfa, g.Idempotency(), h.createSSOConnection)
	r.Org.GET("/sso-connections/:"+ssoParam, owner, h.getSSOConnection)
	r.Org.PATCH("/sso-connections/:"+ssoParam, owner, mfa, h.updateSSOConnection)
	r.Org.POST("/sso-connections/:"+ssoParam+"/sync", owner, mfa, h.syncSSOConnection)
	r.Org.POST("/sso-connections/:"+ssoParam+"/test", owner, h.testSSOConnection)
	r.Org.POST("/sso-connections/:"+ssoParam+"/disable", owner, mfa, h.disableSSOConnection)

	r.Org.GET("/signin-rules", h.getSignInRules)
	r.Org.PUT("/signin-rules", owner, mfa, h.saveSignInRules)

	r.Org.GET("/session-limits", h.getSessionLimits)
	r.Org.PUT("/session-limits", owner, mfa, g.Idempotency(), h.saveSessionLimits)

	r.Org.GET("/legal-acceptances", h.listLegalAcceptances)
	r.Org.POST("/legal-acceptances", admin, h.acceptLegal)

	r.Org.GET("/audit-events", admin, h.listOrganizationAuditEvents)
	r.OrgApp.GET("/audit-events", admin, h.listAppAuditEvents)
	r.API.GET("/audit-events", append(g.KeyRead(apikey.ScopeAuditRead), h.keyListAppAuditEvents)...)
}
