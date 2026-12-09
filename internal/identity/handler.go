// The HTTP handlers of the identity routes. Each one reads the signed-in caller saved by the session guard,
// binds the JSON body or URL id, calls the matching service method and writes the result or the mapped error.
// The "// @" lines above each handler are read by swag to build the API reference.

package identity

import (
	"net/http"

	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// handler turns HTTP requests into calls on the identity service.
type handler struct {
	d   httpapi.Deps
	svc *Service
}

// caller returns the signed-in user of the request, or sends an unauthorized reply when there is none.
func (h handler) caller(c *gin.Context) (authn.ConsoleCaller, bool) {
	caller, ok := authn.Console(c)
	if !ok {
		h.d.Fail(c, auth.ErrUnauthenticated)
	}
	return caller, ok
}

// reply sends the value as JSON with the given status, or the matching error reply when err is set.
func (h handler) reply(c *gin.Context, status int, v any, err error) {
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(status, v)
}

// done sends an empty success reply, or the matching error reply when err is set.
func (h handler) done(c *gin.Context, err error) {
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// bindOptional reads the JSON body into v when there is one and reports whether the request may continue.
func (h handler) bindOptional(c *gin.Context, v any) bool {
	if c.Request.ContentLength == 0 {
		return true
	}
	return h.bind(c, v)
}

// bind reads the JSON body into v and reports whether the request may continue.
func (h handler) bind(c *gin.Context, v any) bool {
	if err := httpapi.Bind(c, v); err != nil {
		h.d.Fail(c, err)
		return false
	}
	return true
}

// clientOf describes the browser that sent the request.
func clientOf(c *gin.Context) Client {
	return middleware.ClientOf(c)
}

// signedIn sends the reply to a finished sign-in: 201 when it created the login, 200 otherwise.
func (h handler) signedIn(c *gin.Context, out SignedIn, created bool, err error) {
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	h.reply(c, status, out, err)
}

// emailBegin emails a sign-in code.
// @Summary Begin email sign-in
// @Description Emails a one-time code to the address. This is both sign-in and sign-up: the answer is the same empty 204 whether or not the email already has a login, and nothing is looked up. Public; rate limited per client IP. At most 5 codes are sent to one email address in any 15 minutes: past that the answer is still 204 but no code is sent.
// @Tags identity
// @Accept json
// @Param body body EmailBeginRequest true "Email"
// @Success 204
// @Failure 400 {object} httperror.Response
// @Failure 422 {object} httperror.Response "The provider refused the email"
// @Failure 429 {object} httperror.Response
// @Failure 503 {object} httperror.Response "sign_in_unavailable"
// @Router /console/v1/auth/email/begin [post]
func (h handler) emailBegin(c *gin.Context) {
	var req EmailBeginRequest
	if !h.bind(c, &req) {
		return
	}
	h.done(c, h.svc.BeginEmail(c.Request.Context(), req.Email))
}

// emailFinish checks the emailed code and opens a session.
// @Summary Finish email sign-in
// @Description Checks the emailed code and opens a session. The first sign-in for an email creates the console login and answers 201; later ones answer 200. full_name is used only when the login is created, and when it is left out the part of the email before the @ is used. The email is marked verified. The session token is returned only here. The session's auth_method is email_code and its second factor check is NOT passed: routes that need one answer 403 mfa_required until the person verifies with a passkey sign-in or an authenticator code. A person with no passkey and no authenticator app may add their first one for a few minutes after this sign-in. A code works once, so sending the same request again answers 401 and never creates a second login. A wrong, expired or used code and a locked login all answer the same 401. After 10 wrong codes for one email address in any 15 minutes every finish for that address answers that 401, the right code included, until the window has passed. If the login existed before its email was ever proven, this first proof revokes all its passkeys, authenticator app, recovery codes and other sessions; the person then adds a first factor like a new user.
// @Tags identity
// @Accept json
// @Produce json
// @Param body body EmailFinishRequest true "Email, code and, for a first sign-in, an optional full name"
// @Success 200 {object} SignedIn
// @Success 201 {object} SignedIn "The login was created"
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 429 {object} httperror.Response
// @Failure 503 {object} httperror.Response "sign_in_unavailable"
// @Router /console/v1/auth/email/finish [post]
func (h handler) emailFinish(c *gin.Context) {
	var req EmailFinishRequest
	if !h.bind(c, &req) {
		return
	}
	out, created, err := h.svc.FinishEmail(c.Request.Context(), req, clientOf(c))
	h.signedIn(c, out, created, err)
}

// googleBegin returns the address that starts a Google sign-in.
// @Summary Begin Google sign-in
// @Description Returns the address to send the browser to for Google sign-in. The caller makes a random PKCE code verifier, keeps it in the browser and sends its code challenge (the base64url SHA-256 of the verifier) here. After Google, the browser lands on the console's callback page with a one-time token to send to the finish step together with the verifier. Nothing is stored. Public; rate limited per client IP.
// @Tags identity
// @Accept json
// @Produce json
// @Param body body GoogleBeginRequest true "PKCE code challenge"
// @Success 200 {object} GoogleBeginResponse
// @Failure 400 {object} httperror.Response
// @Failure 429 {object} httperror.Response
// @Failure 503 {object} httperror.Response "sign_in_unavailable"
// @Router /console/v1/auth/google/begin [post]
func (h handler) googleBegin(c *gin.Context) {
	var req GoogleBeginRequest
	if !h.bind(c, &req) {
		return
	}
	out, err := h.svc.BeginGoogle(req.CodeChallenge)
	h.reply(c, http.StatusOK, out, err)
}

// googleFinish checks the provider's token and opens a session.
// @Summary Finish Google sign-in
// @Description Checks the one-time token from the Google callback together with the code verifier whose challenge started the flow, and opens a session. The verifier is required, so a token from a flow started in another browser cannot sign anyone in. The first sign-in for an email creates the console login with the name Google gives and answers 201; later ones answer 200. The email is marked verified. The session's auth_method is google and its second factor check is NOT passed, exactly as for email sign-in. A token works once, so sending the same request again answers 401 and never creates a second login. Every failure answers the same 401.
// @Tags identity
// @Accept json
// @Produce json
// @Param body body GoogleFinishRequest true "Token from the callback and the PKCE code verifier"
// @Success 200 {object} SignedIn
// @Success 201 {object} SignedIn "The login was created"
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 429 {object} httperror.Response
// @Failure 503 {object} httperror.Response "sign_in_unavailable"
// @Router /console/v1/auth/google/finish [post]
func (h handler) googleFinish(c *gin.Context) {
	var req GoogleFinishRequest
	if !h.bind(c, &req) {
		return
	}
	out, created, err := h.svc.FinishGoogle(c.Request.Context(), req, clientOf(c))
	h.signedIn(c, out, created, err)
}

// loginBegin starts a passkey sign-in.
// @Summary Begin passkey sign-in
// @Description Starts a passkey sign-in. Returns WebAuthn request options and an opaque ceremony value. The answer is the same whether or not the optional email belongs to anyone; when an email is sent, the finish step only succeeds for that person's passkey.
// @Tags identity
// @Accept json
// @Produce json
// @Param body body LoginBeginRequest false "Optional email"
// @Success 200 {object} CeremonyResponse
// @Failure 400 {object} httperror.Response
// @Failure 429 {object} httperror.Response
// @Router /console/v1/auth/login/begin [post]
func (h handler) loginBegin(c *gin.Context) {
	var req LoginBeginRequest
	if !h.bindOptional(c, &req) {
		return
	}
	out, err := h.svc.BeginLogin(req.Email)
	h.reply(c, http.StatusOK, out, err)
}

// loginFinish verifies the passkey answer and opens a session.
// @Summary Finish passkey sign-in
// @Description Verifies the browser's passkey answer and opens a session. The session token is returned only here. Every failure answers 401 with the same message. A ceremony value works once: replaying a finished sign-in is refused. The passkey must verify the user (biometric or PIN); an answer without user verification is refused. Every session opened with a passkey therefore starts with its second factor check passed, and that check goes stale after the MFA window.
// @Tags identity
// @Accept json
// @Produce json
// @Param body body LoginFinishRequest true "Ceremony value and the browser's credential"
// @Success 200 {object} SignedIn
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 429 {object} httperror.Response
// @Router /console/v1/auth/login/finish [post]
func (h handler) loginFinish(c *gin.Context) {
	var req LoginFinishRequest
	if !h.bind(c, &req) {
		return
	}
	out, err := h.svc.FinishLogin(c.Request.Context(), req, clientOf(c))
	h.reply(c, http.StatusOK, out, err)
}

// me returns the signed-in user and their organizations.
// @Summary Current user
// @Description Returns the signed-in user, the organizations they hold a live seat in with their role, which second factors are set up, and the current session.
// @Tags identity
// @Produce json
// @Security SessionAuth
// @Success 200 {object} MeView
// @Failure 401 {object} httperror.Response
// @Router /console/v1/me [get]
func (h handler) me(c *gin.Context) {
	caller, ok := h.caller(c)
	if !ok {
		return
	}
	out, err := h.svc.Me(c.Request.Context(), caller)
	h.reply(c, http.StatusOK, out, err)
}

// logout ends the current session.
// @Summary Sign out
// @Description Revokes the session used for this request. Safe to repeat.
// @Tags identity
// @Security SessionAuth
// @Success 204
// @Failure 401 {object} httperror.Response
// @Router /console/v1/auth/logout [post]
func (h handler) logout(c *gin.Context) {
	caller, ok := h.caller(c)
	if !ok {
		return
	}
	h.done(c, h.svc.Logout(c.Request.Context(), caller))
}

// sessions lists the caller's live sessions.
// @Summary List sessions
// @Description Lists the caller's own live sessions, newest first, marking the one used for this request. Not available to a single sign-on session (403 sso_session).
// @Tags identity
// @Produce json
// @Security SessionAuth
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next"
// @Success 200 {object} httpapi.List[identity.SessionView]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response "sso_session"
// @Router /console/v1/sessions [get]
func (h handler) sessions(c *gin.Context) {
	caller, ok := h.caller(c)
	if !ok {
		return
	}
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, orgs, err := h.svc.Sessions(c.Request.Context(), caller, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	id := func(s model.ConsoleSession) uuid.UUID { return s.ID }
	view := func(s model.ConsoleSession) SessionView { return sessionView(s, orgs, caller.Session.ID) }
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, id, view))
}

// revokeSession ends one of the caller's sessions.
// @Summary Revoke a session
// @Description Revokes one of the caller's own sessions. Safe to repeat. Sessions of other users answer 404. Not available to a single sign-on session (403 sso_session).
// @Tags identity
// @Security SessionAuth
// @Param session_id path string true "Session id"
// @Success 204
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response "sso_session"
// @Failure 404 {object} httperror.Response
// @Router /console/v1/sessions/{session_id} [delete]
func (h handler) revokeSession(c *gin.Context) {
	caller, ok := h.caller(c)
	if !ok {
		return
	}
	id, err := httpapi.ParamID(c, "session_id")
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	h.done(c, h.svc.RevokeSession(c.Request.Context(), caller, id))
}

// revokeOtherSessions ends every session of the caller except the current one.
// @Summary Revoke all other sessions
// @Description Revokes every live session of the caller except the one used for this request, and says how many it ended. Safe to repeat: a second call ends none. Not available to a single sign-on session (403 sso_session).
// @Tags identity
// @Produce json
// @Security SessionAuth
// @Success 200 {object} RevokedSessions
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response "sso_session"
// @Router /console/v1/sessions/revoke-others [post]
func (h handler) revokeOtherSessions(c *gin.Context) {
	caller, ok := h.caller(c)
	if !ok {
		return
	}
	n, err := h.svc.RevokeOtherSessions(c.Request.Context(), caller)
	h.reply(c, http.StatusOK, RevokedSessions{Revoked: n}, err)
}

// pin ties the session to one organization or removes the tie.
// @Summary Pin the session to an organization
// @Description Pins the current session to one organization the caller is a live member of, so it can only reach that organization, or removes the pin when organization_id is null. Safe to repeat. A single sign-on session stays tied to its organization and cannot use this route (403 sso_session).
// @Tags identity
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param body body PinRequest true "Organization id, or null to unpin"
// @Success 200 {object} SessionView
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response "sso_session"
// @Failure 404 {object} httperror.Response
// @Router /console/v1/session/organization [post]
func (h handler) pin(c *gin.Context) {
	caller, ok := h.caller(c)
	if !ok {
		return
	}
	var req PinRequest
	if !h.bind(c, &req) {
		return
	}
	out, err := h.svc.Pin(c.Request.Context(), caller, req.OrganizationID)
	h.reply(c, http.StatusOK, out, err)
}

// passkeys lists the caller's live passkeys.
// @Summary List passkeys
// @Description Lists the caller's own live passkeys, newest first. Not available to a single sign-on session (403 sso_session).
// @Tags identity
// @Produce json
// @Security SessionAuth
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next"
// @Success 200 {object} httpapi.List[identity.PasskeyView]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response "sso_session"
// @Router /console/v1/passkeys [get]
func (h handler) passkeys(c *gin.Context) {
	caller, ok := h.caller(c)
	if !ok {
		return
	}
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.Passkeys(c.Request.Context(), caller, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	id := func(p model.ConsolePasskey) uuid.UUID { return p.ID }
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, id, newPasskeyView))
}

// passkeyBegin starts adding another passkey.
// @Summary Begin adding a passkey
// @Description Starts adding a passkey for the caller. Needs a recent second factor check. A person with no passkey and no confirmed authenticator app may instead add their first passkey on a session started by email code or Google in the last 10 minutes. Returns WebAuthn creation options and an opaque ceremony value.
// @Tags identity
// @Produce json
// @Security SessionAuth
// @Success 200 {object} CeremonyResponse
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response "mfa_required, or sso_session for a single sign-on session"
// @Router /console/v1/passkeys/begin [post]
func (h handler) passkeyBegin(c *gin.Context) {
	caller, ok := h.caller(c)
	if !ok {
		return
	}
	out, err := h.svc.BeginPasskey(c.Request.Context(), caller)
	h.reply(c, http.StatusOK, out, err)
}

// passkeyFinish verifies and stores the new passkey.
// @Summary Finish adding a passkey
// @Description Verifies the browser's new passkey, which must have verified its user, and stores it. Needs a recent second factor check, or is the first factor of a person who has none, on a session started by email code or Google in the last 10 minutes; in that case the session's second factor check is marked passed, because the person has just proven the new passkey. Sending the same request again returns the same passkey without creating another.
// @Tags identity
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param body body RegisterFinishRequest true "Ceremony value, the browser's credential and an optional label"
// @Success 201 {object} PasskeyView
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response "mfa_required, or sso_session for a single sign-on session"
// @Failure 409 {object} httperror.Response "Passkey already registered to another login"
// @Router /console/v1/passkeys/finish [post]
func (h handler) passkeyFinish(c *gin.Context) {
	caller, ok := h.caller(c)
	if !ok {
		return
	}
	var req RegisterFinishRequest
	if !h.bind(c, &req) {
		return
	}
	out, err := h.svc.FinishPasskey(c.Request.Context(), caller, authn.Actor(c), req)
	h.reply(c, http.StatusCreated, out, err)
}

// revokePasskey retires one of the caller's passkeys.
// @Summary Revoke a passkey
// @Description Revokes one of the caller's own passkeys so it can no longer sign in. Needs a recent second factor check. The last live passkey cannot be revoked. Safe to repeat.
// @Tags identity
// @Produce json
// @Security SessionAuth
// @Param passkey_id path string true "Passkey id"
// @Success 200 {object} PasskeyView
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response "mfa_required, or sso_session for a single sign-on session"
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response "Last live passkey"
// @Router /console/v1/passkeys/{passkey_id}/revoke [post]
func (h handler) revokePasskey(c *gin.Context) {
	caller, ok := h.caller(c)
	if !ok {
		return
	}
	id, err := httpapi.ParamID(c, "passkey_id")
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.RevokePasskey(c.Request.Context(), caller, authn.Actor(c), id)
	h.reply(c, http.StatusOK, out, err)
}

// renamePasskey gives one of the caller's passkeys a new name.
// @Summary Rename a passkey
// @Description Changes the label of one of the caller's own live passkeys, so they can tell their devices apart. The label is trimmed and must be 1 to 100 characters. Needs a recent second factor check. Sending the current label changes nothing; a revoked passkey answers 409. Written to the trail of each organization the person holds a seat in as console_passkey.renamed.
// @Tags identity
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param passkey_id path string true "Passkey id"
// @Param body body RenamePasskeyRequest true "The new label"
// @Success 200 {object} PasskeyView
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response "mfa_required, or sso_session for a single sign-on session"
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response "The passkey is revoked"
// @Router /console/v1/passkeys/{passkey_id} [patch]
func (h handler) renamePasskey(c *gin.Context) {
	caller, ok := h.caller(c)
	if !ok {
		return
	}
	id, err := httpapi.ParamID(c, "passkey_id")
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req RenamePasskeyRequest
	if !h.bind(c, &req) {
		return
	}
	out, err := h.svc.RenamePasskey(c.Request.Context(), caller, authn.Actor(c), id, req)
	h.reply(c, http.StatusOK, out, err)
}

// totpStart begins authenticator app enrolment.
// @Summary Start authenticator app enrolment
// @Description Creates an unconfirmed authenticator app enrolment and returns its secret and otpauth link once. Needs a recent second factor check (a fresh passkey sign-in counts). A person with no passkey and no confirmed authenticator app may instead start on a session started by email code or Google in the last 10 minutes. Calling it again replaces the unconfirmed attempt with a new secret, so there is never more than one. Answers 409 when a confirmed authenticator app already exists.
// @Tags identity
// @Produce json
// @Security SessionAuth
// @Success 201 {object} TOTPEnrolment
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response "mfa_required, or sso_session for a single sign-on session"
// @Failure 409 {object} httperror.Response
// @Router /console/v1/mfa/totp [post]
func (h handler) totpStart(c *gin.Context) {
	caller, ok := h.caller(c)
	if !ok {
		return
	}
	out, err := h.svc.StartTOTP(c.Request.Context(), caller, authn.Actor(c))
	h.reply(c, http.StatusCreated, out, err)
}

// totpConfirm finishes authenticator app enrolment.
// @Summary Confirm authenticator app enrolment
// @Description Confirms the enrolment with a code from the app. Needs a recent second factor check and does not itself count as one. The one exception is a person with no other factor confirming their first app on a session started by email code or Google in the last 10 minutes: that marks the session's second factor check as passed. Safe to repeat once confirmed.
// @Tags identity
// @Accept json
// @Security SessionAuth
// @Param body body TOTPCodeRequest true "Six digit code"
// @Success 204
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response "mfa_required, or sso_session for a single sign-on session"
// @Failure 422 {object} httperror.Response "Wrong or reused code, or nothing to confirm"
// @Failure 429 {object} httperror.Response "too_many_attempts"
// @Router /console/v1/mfa/totp/confirm [post]
func (h handler) totpConfirm(c *gin.Context) {
	caller, ok := h.caller(c)
	if !ok {
		return
	}
	var req TOTPCodeRequest
	if !h.bind(c, &req) {
		return
	}
	h.done(c, h.svc.ConfirmTOTP(c.Request.Context(), caller, authn.Actor(c), req.Code))
}

// verify passes this session's second factor check.
// @Summary Pass the second factor check
// @Description Checks an authenticator app code or a one-time recovery code and marks this session's second factor check as passed, which routes needing a recent check rely on. Each code works once; a recovery code is used up.
// @Tags identity
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param body body VerifyRequest true "Exactly one of code or recovery_code"
// @Success 200 {object} MFAResult
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response "sso_session"
// @Failure 422 {object} httperror.Response "Wrong or reused code, or no authenticator app set up"
// @Failure 429 {object} httperror.Response "too_many_attempts after five wrong authenticator codes in 5 minutes, or rate_limited"
// @Router /console/v1/mfa/verify [post]
func (h handler) verify(c *gin.Context) {
	caller, ok := h.caller(c)
	if !ok {
		return
	}
	var req VerifyRequest
	if !h.bind(c, &req) {
		return
	}
	out, err := h.svc.Verify(c.Request.Context(), caller, authn.Actor(c), req)
	h.reply(c, http.StatusOK, out, err)
}

// totpRevoke removes the caller's authenticator app.
// @Summary Revoke the authenticator app
// @Description Removes the caller's authenticator app enrolment and revokes their recovery codes with it. Needs a recent second factor check. Safe to repeat.
// @Tags identity
// @Security SessionAuth
// @Success 204
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response "mfa_required, or sso_session for a single sign-on session"
// @Router /console/v1/mfa/totp/revoke [post]
func (h handler) totpRevoke(c *gin.Context) {
	caller, ok := h.caller(c)
	if !ok {
		return
	}
	h.done(c, h.svc.RevokeTOTP(c.Request.Context(), caller, authn.Actor(c)))
}

// recoveryCodes replaces the caller's recovery codes.
// @Summary Regenerate recovery codes
// @Description Replaces the caller's recovery codes with a fresh set and returns them once; the old set stops working. Needs a recent second factor check.
// @Tags identity
// @Produce json
// @Security SessionAuth
// @Success 201 {object} RecoveryCodes
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response "mfa_required, or sso_session for a single sign-on session"
// @Router /console/v1/mfa/recovery-codes [post]
func (h handler) recoveryCodes(c *gin.Context) {
	caller, ok := h.caller(c)
	if !ok {
		return
	}
	out, err := h.svc.RegenerateRecoveryCodes(c.Request.Context(), caller, authn.Actor(c))
	h.reply(c, http.StatusCreated, out, err)
}
