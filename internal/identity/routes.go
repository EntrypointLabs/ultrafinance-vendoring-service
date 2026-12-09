// Builds the identity service and its routes: the three ways to sign in on the open console router, and profile,
// sessions, passkeys and second factors on the signed-in one, of which an SSO session reaches only profile and sign-out.
// Changing how a user signs in needs a recent second factor, except a person's first factor shortly after an email or
// Google sign-in. Sign-in and second factor routes carry the strict limits.

package identity

import (
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// Register adds this package's routes to the service.
func Register(d httpapi.Deps, r httpapi.Routes) {
	svc, err := NewService(d.DB.DB, d.Log, d.Sealer, d.Cfg.Console, d.IDP, NewLimits(r.Guards))
	if err != nil {
		d.Log.Error("identity routes not registered", zap.Error(err))
		return
	}
	h := handler{d: d, svc: svc}
	g := r.Guards
	own, mfa, enrol := g.NoSSO(), g.MFA(), g.MFAOrFirstFactor()
	signIn, secondFactor := r.Open.Group("", g.Strict(authn.LimitSignIn)...), r.Console.Group("", g.Strict(authn.LimitMFA)...)
	signIn.POST("/auth/email/begin", h.emailBegin)
	signIn.POST("/auth/email/finish", h.emailFinish)
	signIn.POST("/auth/google/begin", h.googleBegin)
	signIn.POST("/auth/google/finish", h.googleFinish)
	signIn.POST("/auth/login/begin", h.loginBegin)
	signIn.POST("/auth/login/finish", h.loginFinish)
	r.Console.GET("/me", h.me)
	r.Console.POST("/auth/logout", h.logout)
	r.Console.GET("/sessions", own, h.sessions)
	r.Console.DELETE("/sessions/:session_id", own, h.revokeSession)
	r.Console.POST("/sessions/revoke-others", own, h.revokeOtherSessions)
	r.Console.POST("/session/organization", own, h.pin)
	r.Console.GET("/passkeys", own, h.passkeys)
	r.Console.POST("/passkeys/begin", own, enrol, h.passkeyBegin)
	secondFactor.POST("/passkeys/finish", own, enrol, h.passkeyFinish)
	r.Console.PATCH("/passkeys/:passkey_id", own, mfa, h.renamePasskey)
	r.Console.POST("/passkeys/:passkey_id/revoke", own, mfa, h.revokePasskey)
	r.Console.POST("/mfa/totp", own, enrol, h.totpStart)
	secondFactor.POST("/mfa/totp/confirm", own, enrol, h.totpConfirm)
	secondFactor.POST("/mfa/verify", own, h.verify)
	r.Console.POST("/mfa/totp/revoke", own, mfa, h.totpRevoke)
	r.Console.POST("/mfa/recovery-codes", own, mfa, h.recoveryCodes)
}
