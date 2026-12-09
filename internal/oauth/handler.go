// Serves the OAuth endpoints MCP clients call, which answer errors in the RFC 6749 shape and never cache tokens, and
// the console routes the consent page uses to show a sign-in request and approve or deny it. Browsers may call the
// metadata, registration, token and revocation endpoints from any website; BrowserOpen tells the CORS check which.

package oauth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// handler serves the OAuth endpoints and the consent routes, giving approved keys the scopes of the MCP tools.
type handler struct {
	d          httpapi.Deps
	svc        *Service
	readScopes []string
	allScopes  []string
}

// BrowserOpen reports whether a path is one any website may call from a browser: the metadata documents, registration and the token and revocation endpoints.
func BrowserOpen(path string) bool {
	return strings.HasPrefix(path, httpapi.ResourceMetadataPath) || strings.HasPrefix(path, ServerMetadataPath) ||
		strings.HasPrefix(path, OpenIDPath) || path == RegisterPath || path == TokenPath || path == RevokePath
}

// resourceMetadata serves the protected resource metadata of the MCP endpoint.
// @Summary MCP protected resource metadata
// @Description RFC 9728 metadata naming the MCP endpoint and its authorization server. Served at the root path and with the MCP path appended. Public; any website may read it.
// @Tags oauth
// @Produce json
// @Success 200 {object} ResourceMetadata
// @Router /.well-known/oauth-protected-resource [get]
// @Router /.well-known/oauth-protected-resource/mcp [get]
func (h handler) resourceMetadata(c *gin.Context) {
	c.JSON(http.StatusOK, h.svc.ResourceMetadata())
}

// serverMetadata serves the authorization server metadata.
// @Summary OAuth authorization server metadata
// @Description RFC 8414 metadata listing the authorize, token, registration and revocation endpoints, PKCE S256, public clients and the one scope, mcp. Also served as openid-configuration for clients that look there. Public; any website may read it.
// @Tags oauth
// @Produce json
// @Success 200 {object} ServerMetadata
// @Router /.well-known/oauth-authorization-server [get]
// @Router /.well-known/openid-configuration [get]
func (h handler) serverMetadata(c *gin.Context) {
	c.JSON(http.StatusOK, h.svc.ServerMetadata())
}

// register registers an MCP client.
// @Summary Register an MCP client
// @Description RFC 7591 dynamic registration. Redirect addresses must be https, http on localhost or an app's own scheme. Every client is public: it gets no secret and proves itself with PKCE. The same name and redirect addresses always give the same client_id, so registering again is safe. Public; any website may call it.
// @Tags oauth
// @Accept json
// @Produce json
// @Param body body RegisterRequest true "Client metadata"
// @Success 201 {object} RegisterResponse
// @Failure 400 {object} ErrorResponse
// @Router /oauth/register [post]
func (h handler) register(c *gin.Context) {
	var req RegisterRequest
	if err := json.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		h.oauthFail(c, fail(http.StatusBadRequest, "invalid_client_metadata", "the body is not a JSON client registration"))
		return
	}
	out, err := h.svc.Register(c.Request.Context(), req)
	if err != nil {
		h.oauthFail(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusCreated, out)
}

// authorize starts a sign-in and sends the browser to the console consent page.
// @Summary Start an MCP sign-in
// @Description OAuth 2.1 authorization endpoint. Needs response_type=code, a registered client_id and redirect_uri, and a PKCE S256 code_challenge; resource, when sent, must name the MCP endpoint. Redirects to the console consent page, or back to the client with an error. An unknown client or redirect address is answered here instead, since the browser cannot safely be sent there.
// @Tags oauth
// @Produce json
// @Param response_type query string true "Must be code"
// @Param client_id query string true "Registered client id"
// @Param redirect_uri query string false "A registered redirect address"
// @Param code_challenge query string true "PKCE S256 challenge"
// @Param code_challenge_method query string true "Must be S256"
// @Param state query string false "Sent back to the client unchanged"
// @Param scope query string false "Granted as mcp"
// @Param resource query string false "The MCP endpoint address"
// @Success 302
// @Failure 400 {object} ErrorResponse
// @Router /oauth/authorize [get]
func (h handler) authorize(c *gin.Context) {
	var req authorizeRequest
	if err := c.ShouldBindQuery(&req); err != nil {
		h.oauthFail(c, invalidRequest("the query could not be read"))
		return
	}
	ctx := c.Request.Context()
	client, redirectURI, err := h.svc.Client(ctx, req.ClientID, req.RedirectURI)
	if err != nil {
		h.oauthFail(c, err)
		return
	}
	consent, err := h.svc.Begin(ctx, client, redirectURI, req)
	if oe, ok := errors.AsType[*oauthError](err); ok {
		redirect(c, h.svc.ErrorRedirect(redirectURI, req.State, oe))
		return
	}
	if err != nil {
		h.oauthFail(c, err)
		return
	}
	redirect(c, consent)
}

// redirect sends the browser to another address with a 302 status that is never cached.
func redirect(c *gin.Context, to string) {
	c.Header("Location", to)
	c.Header("Cache-Control", "no-store")
	c.Status(http.StatusFound)
}

// token swaps a code or a refresh token for new tokens.
// @Summary Get MCP tokens
// @Description OAuth 2.1 token endpoint for public clients. grant_type=authorization_code needs code, code_verifier and client_id, and redirect_uri when the authorize request sent one; grant_type=refresh_token needs refresh_token and client_id. A refresh token works once and comes back replaced; a code or refresh token sent twice revokes the whole grant. resource, when sent, must name the MCP endpoint. Public; any website may call it.
// @Tags oauth
// @Accept x-www-form-urlencoded
// @Produce json
// @Param grant_type formData string true "authorization_code or refresh_token"
// @Param client_id formData string true "Registered client id"
// @Param code formData string false "The one-time code"
// @Param code_verifier formData string false "The PKCE verifier"
// @Param redirect_uri formData string false "The redirect address of the authorize request"
// @Param refresh_token formData string false "The refresh token"
// @Param resource formData string false "The MCP endpoint address"
// @Success 200 {object} TokenResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Router /oauth/token [post]
func (h handler) token(c *gin.Context) {
	var req tokenRequest
	if !h.bindForm(c, &req, &req.ClientID) {
		return
	}
	out, err := h.svc.Token(c.Request.Context(), req)
	if err != nil {
		h.oauthFail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// revoke ends the grant behind a token the client holds.
// @Summary Revoke an MCP token
// @Description RFC 7009 token revocation for public clients. Send token, either an access token or a refresh token, and client_id. Revoking either kind ends the whole grant at once: every access and refresh token issued from it stops working and the API key made at approval is revoked. The answer is 200 with an empty body whenever the request is well formed, also for a token that is unknown, expired, already swapped, already revoked or issued to another client, none of which changes anything, so the call is safe to repeat. token_type_hint is accepted and ignored: both kinds are always searched. Public; any website may call it.
// @Tags oauth
// @Accept x-www-form-urlencoded
// @Produce json
// @Param token formData string true "The access token or refresh token to revoke"
// @Param client_id formData string true "Registered client id"
// @Param token_type_hint formData string false "access_token or refresh_token; ignored"
// @Success 200
// @Failure 400 {object} ErrorResponse "No token, or the body is not a form (invalid_request)"
// @Failure 401 {object} ErrorResponse "A token that still works was sent with no client_id (invalid_client)"
// @Router /oauth/revoke [post]
func (h handler) revoke(c *gin.Context) {
	var req revokeRequest
	if !h.bindForm(c, &req, &req.ClientID) {
		return
	}
	if err := h.svc.Revoke(c.Request.Context(), req); err != nil {
		h.oauthFail(c, err)
		return
	}
	c.Status(http.StatusOK)
}

// bindForm stops the reply being cached and reads a form into req, taking an empty client id from the Basic header; it answers a body that is no form itself and reports false.
func (h handler) bindForm(c *gin.Context, req any, clientID *string) bool {
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")
	if err := c.ShouldBindWith(req, binding.FormPost); err != nil {
		h.oauthFail(c, invalidRequest("send the request as a form"))
		return false
	}
	if id, _, ok := c.Request.BasicAuth(); ok && *clientID == "" {
		*clientID, _ = url.QueryUnescape(id)
	}
	return true
}

// oauthFail answers an OAuth error in its own shape, and any other error as a server error in the same shape.
func (h handler) oauthFail(c *gin.Context, err error) {
	if oe, ok := errors.AsType[*oauthError](err); ok {
		c.AbortWithStatusJSON(oe.status, oe.body)
		return
	}
	he := h.d.Errors.Map(err)
	if he.Status >= http.StatusInternalServerError {
		h.d.Fail(c, err)
		return
	}
	c.AbortWithStatusJSON(he.Status, ErrorResponse{Code: "invalid_request", Description: he.Message})
}

// getRequest shows a sign-in request on the consent page.
// @Summary Show an MCP sign-in request
// @Description Shows the client asking for access, where the browser goes afterwards and whether the request is still pending. request_id is the handle the authorize endpoint put in the consent page address. Any signed-in console user may call it.
// @Tags oauth
// @Produce json
// @Param request_id path string true "Sign-in request handle"
// @Success 200 {object} RequestView
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/oauth/requests/{request_id} [get]
func (h handler) getRequest(c *gin.Context) {
	out, err := h.svc.Request(c.Request.Context(), c.Param(requestParam))
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// approve lets an MCP client act for the app in the URL.
// @Summary Approve an MCP sign-in
// @Description Lets the MCP client act for this app and returns the client address carrying a one-time code. The first approval makes a secret API key labelled "MCP: <client name>" holding the scopes of the read-only MCP tools, or of every MCP tool for access=full, in the chosen mode; the connector has exactly that key's access, and revoking the key cuts it off. Approving again as the same user for the same app, until the code is used, returns a fresh code and makes no second key, so the call is safe to retry; no Idempotency-Key is taken, since the reply must never be stored. Needs the admin role and a recent second factor check.
// @Tags oauth
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param request_id path string true "Sign-in request handle"
// @Param body body ApproveRequest true "Mode and access"
// @Success 200 {object} RedirectResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/oauth/requests/{request_id}/approve [post]
func (h handler) approve(c *gin.Context) {
	app, ok := authn.App(c)
	var req ApproveRequest
	if !ok {
		h.d.Fail(c, httperror.Unauthorized("unauthorized"))
		return
	}
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	scopes := h.readScopes
	if req.Access == accessFull {
		scopes = h.allScopes
	}
	by := credential.Caller{AppID: app.AppID, UserID: authn.ConsoleUserID(c), Actor: authn.Actor(c)}
	out, err := h.svc.Approve(c.Request.Context(), c.Param(requestParam), by, req, slices.Clone(scopes))
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, out)
}

// deny refuses a sign-in request.
// @Summary Deny an MCP sign-in
// @Description Refuses the request and returns the client address carrying access_denied. Denying again gives the same answer; a request already approved answers 409. Any signed-in console user may call it.
// @Tags oauth
// @Produce json
// @Param request_id path string true "Sign-in request handle"
// @Success 200 {object} RedirectResponse
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/oauth/requests/{request_id}/deny [post]
func (h handler) deny(c *gin.Context) {
	userID := authn.ConsoleUserID(c)
	if userID == nil {
		h.d.Fail(c, httperror.Unauthorized("unauthorized"))
		return
	}
	out, err := h.svc.Deny(c.Request.Context(), c.Param(requestParam), *userID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}
