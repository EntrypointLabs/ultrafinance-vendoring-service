// Serves the invite routes: create, list, resend and revoke for admins, a lookup by token that needs no
// sign-in, and for a signed-in person the list of open invites sent to their verified email, accept by token
// or by id, and decline by id. The token itself is only ever sent in the replies to create and resend and in
// the invite email they queue.

package organization

import (
	"net/http"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the URL and query parameter names of the invite routes and the longest token they read.
const (
	inviteParam    = "invite_id"
	tokenParam     = "token"
	maxTokenLength = 128
)

// createInvite invites an email address into the organization named in the URL.
// @Summary Invite someone
// @Description Creates an invite, emails the invited address a link with the token (CONSOLE_INVITE_URL?token=...), and returns the token once so the inviter may also share it; only a fingerprint of the token is stored. The email is queued in the same transaction and sent in the background, retried on failure, and sent once however often the request is retried. Needs the admin role; only an owner may invite an admin. Requires an Idempotency-Key header; a retry with the same key replays the first answer and queues no second email.
// @Tags invites
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param Idempotency-Key header string true "Unique key that makes the request safe to retry"
// @Param body body CreateInviteRequest true "Who to invite and with which role"
// @Success 201 {object} CreatedInviteResponse
// @Failure 400 {object} httperror.Response "Invalid body or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Admin role required, or owner role required to invite an admin"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 409 {object} httperror.Response "An open invite exists for this email, or the email already belongs to a member"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/invites [post]
func (h *handler) createInvite(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req CreateInviteRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	invite, token, err := h.svc.CreateInvite(c.Request.Context(), caller, req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusCreated, CreatedInviteResponse{InviteResponse: newInviteResponse(invite), Token: token})
}

// listInvites lists the invites of the organization named in the URL.
// @Summary List invites
// @Description Returns the organization's invites, newest first, with a status of pending, accepted, revoked or expired. Tokens are never returned. Needs the admin role.
// @Tags invites
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next by the previous page"
// @Success 200 {object} httpapi.List[organization.InviteResponse]
// @Failure 400 {object} httperror.Response "Invalid paging parameters"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Admin role required"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/invites [get]
func (h *handler) listInvites(c *gin.Context) {
	listOf(h, c, h.svc.ListInvites, func(i model.OrgInvite) uuid.UUID { return i.ID }, newInviteResponse)
}

// revokeInvite closes an invite that has not been accepted.
// @Summary Revoke an invite
// @Description Makes the invite's token useless. Needs the admin role. Revoking an invite twice changes nothing; an accepted invite cannot be revoked.
// @Tags invites
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param invite_id path string true "Invite id"
// @Success 200 {object} InviteResponse
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Admin role required"
// @Failure 404 {object} httperror.Response "Unknown organization or invite"
// @Failure 409 {object} httperror.Response "The invite was already accepted"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/invites/{invite_id}/revoke [post]
func (h *handler) revokeInvite(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	inviteID, err := httpapi.ParamID(c, inviteParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	invite, err := h.svc.RevokeInvite(c.Request.Context(), caller, inviteID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newInviteResponse(invite))
}

// resendInvite gives an open or expired invite a new token and lifetime.
// @Summary Resend an invite
// @Description Gives an invite that is neither accepted nor revoked a new token and a full new lifetime, emails the invited address the new link and returns the token once; the old link stops working and an older email not yet sent is dropped. Needs the admin role; only an owner may resend an admin invite. A second resend within a minute answers 429 with code invite_resent_recently; an invite already emailed 5 times in the last 24 hours, its first email included, answers 429 with code invite_send_limit. Requires an Idempotency-Key header; a retry with the same key replays the first answer and queues no second email.
// @Tags invites
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param invite_id path string true "Invite id"
// @Param Idempotency-Key header string true "Unique key that makes the request safe to retry"
// @Success 200 {object} CreatedInviteResponse
// @Failure 400 {object} httperror.Response "Missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Admin role required, or owner role required for an admin invite"
// @Failure 404 {object} httperror.Response "Unknown organization or invite"
// @Failure 409 {object} httperror.Response "The invite was accepted or revoked, or the email already belongs to a member"
// @Failure 429 {object} httperror.Response "Sent less than a minute ago, emailed 5 times in 24 hours, or rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/invites/{invite_id}/resend [post]
func (h *handler) resendInvite(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	inviteID, err := httpapi.ParamID(c, inviteParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	invite, token, err := h.svc.ResendInvite(c.Request.Context(), caller, inviteID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, CreatedInviteResponse{InviteResponse: newInviteResponse(invite), Token: token})
}

// lookupInvite shows what an invite token offers, for the accept screen.
// @Summary Look up an invite
// @Description Returns the organization's display name, the invited email and the role for an open invite. Needs no sign-in; rate limited per client IP. Unknown, expired, revoked and already used tokens all answer the same 404.
// @Tags invites
// @Produce json
// @Param token query string true "Invite token"
// @Success 200 {object} InviteLookupResponse
// @Failure 400 {object} httperror.Response "Missing token"
// @Failure 404 {object} httperror.Response "No open invite for this token"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/invites/lookup [get]
func (h *handler) lookupInvite(c *gin.Context) {
	token := c.Query(tokenParam)
	if token == "" || len(token) > maxTokenLength {
		h.d.Fail(c, httperror.BadRequest("token is required"))
		return
	}
	found, err := h.svc.LookupInvite(c.Request.Context(), token)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, InviteLookupResponse{
		OrganizationDisplayName: found.OrganizationDisplayName,
		Email:                   found.Invite.Email,
		Role:                    found.Invite.Role,
		ExpiresAt:               found.Invite.ExpiresAt,
	})
}

// listMyInvites lists the open invites sent to the signed-in person's email.
// @Summary List my invites
// @Description Returns the invites sent to the caller's own email that can still be accepted (not accepted, revoked or expired), newest first, each with the inviting organization's display name. This is how a person finds an invite whatever happened to the email. The caller's email must be verified, which happens by signing in with an emailed code or Google; otherwise the answer is 403 with code email_not_verified. A single sign-on session is refused with code sso_session.
// @Tags invites
// @Produce json
// @Security SessionAuth
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next by the previous page"
// @Success 200 {object} httpapi.List[organization.MyInviteResponse]
// @Failure 400 {object} httperror.Response "Invalid paging parameters"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Email not verified, or a single sign-on session"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/invites [get]
func (h *handler) listMyInvites(c *gin.Context) {
	console, ok := authn.Console(c)
	if !ok {
		h.d.Fail(c, errNotSignedIn)
		return
	}
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.ListMyInvites(c.Request.Context(), console.User, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, func(l InviteLookup) uuid.UUID { return l.Invite.ID }, newMyInviteResponse))
}

// joined replies with the organization a person joined and their seat, or with the error that stopped it.
func (h *handler) joined(c *gin.Context, joined Membership, err error) {
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	member, err := h.svc.MemberOf(c.Request.Context(), joined.Seat)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, AcceptInviteResponse{
		Organization: newMembershipResponse(joined),
		Member:       newMemberResponse(member),
	})
}

// acceptInvite gives the signed-in user the seat an invite offers.
// @Summary Accept an invite
// @Description The signed-in user's email must be verified (by signing in with an emailed code or Google) and must be the invited email, and the invite must be open. Creates the seat with the invite's role and marks the invite accepted in one transaction. A user who already holds a live seat keeps it and the invite is just marked accepted. Accepting the same invite again answers the same. A single sign-on session is refused with code sso_session.
// @Tags invites
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param body body AcceptInviteRequest true "Invite token"
// @Success 200 {object} AcceptInviteResponse
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Email not verified, the invite was sent to a different email address, or a single sign-on session"
// @Failure 404 {object} httperror.Response "Unknown, expired or revoked invite"
// @Failure 409 {object} httperror.Response "The invite was used and the seat it gave is gone"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/invites/accept [post]
func (h *handler) acceptInvite(c *gin.Context) {
	console, ok := authn.Console(c)
	if !ok {
		h.d.Fail(c, errNotSignedIn)
		return
	}
	var req AcceptInviteRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	joined, err := h.svc.AcceptInvite(c.Request.Context(), console.User, authn.Actor(c), req.Token)
	h.joined(c, joined, err)
}

// acceptInviteByID gives the signed-in user the seat of one of the invites listed for their email.
// @Summary Accept one of my invites
// @Description Accepts an invite by the id shown in the list of the caller's invites, under the same rules as accepting by token: the caller's email must be verified and must be the invited email. An invite sent to anybody else answers 404, like one that does not exist. Accepting the same invite again answers the same. A single sign-on session is refused with code sso_session.
// @Tags invites
// @Produce json
// @Security SessionAuth
// @Param invite_id path string true "Invite id"
// @Success 200 {object} AcceptInviteResponse
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Email not verified, or a single sign-on session"
// @Failure 404 {object} httperror.Response "Unknown, expired or revoked invite, or one sent to another email"
// @Failure 409 {object} httperror.Response "The invite was used and the seat it gave is gone"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/invites/{invite_id}/accept [post]
func (h *handler) acceptInviteByID(c *gin.Context) {
	console, ok := authn.Console(c)
	if !ok {
		h.d.Fail(c, errNotSignedIn)
		return
	}
	id, err := httpapi.ParamID(c, inviteParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	joined, err := h.svc.AcceptInviteByID(c.Request.Context(), console.User, authn.Actor(c), id)
	h.joined(c, joined, err)
}

// declineInvite lets the signed-in person turn down one of the invites listed for their email.
// @Summary Decline one of my invites
// @Description Turns down an invite sent to the caller's verified email, closing it as revoked so its token stops working. Declining a declined or revoked invite changes nothing and answers the same; an accepted invite answers 409. An invite sent to anybody else answers 404, like one that does not exist. A single sign-on session is refused with code sso_session.
// @Tags invites
// @Produce json
// @Security SessionAuth
// @Param invite_id path string true "Invite id"
// @Success 200 {object} InviteResponse
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Email not verified, or a single sign-on session"
// @Failure 404 {object} httperror.Response "Unknown invite, or one sent to another email"
// @Failure 409 {object} httperror.Response "The invite was already accepted"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/invites/{invite_id}/decline [post]
func (h *handler) declineInvite(c *gin.Context) {
	console, ok := authn.Console(c)
	if !ok {
		h.d.Fail(c, errNotSignedIn)
		return
	}
	id, err := httpapi.ParamID(c, inviteParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	invite, err := h.svc.DeclineInvite(c.Request.Context(), console.User, authn.Actor(c), id)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newInviteResponse(invite))
}
