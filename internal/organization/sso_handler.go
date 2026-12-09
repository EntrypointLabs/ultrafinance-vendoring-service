// Serves the single sign-on routes: list, get, create, update, sync and disable a configuration for owners, and
// the two open routes that begin and finish a sign-in through one. Each handler reads the caller, the id
// from the URL and the JSON body and passes them to the service; finish then has package identity open the
// session, so every session is created in one place.

package organization

import (
	"net/http"

	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/identity"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// ssoParam is the URL parameter naming a single sign-on configuration.
const ssoParam = "id"

// listSSOConnections lists the single sign-on configurations of the organization named in the URL.
// @Summary List SSO connections
// @Description Returns the organization's single sign-on configurations, newest first. live is true for the one people can sign in through: not disabled and stored at the identity provider. The IT setup values are not part of the list; create, update and sync return them. Any member may call it.
// @Tags sso
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param limit query int false "Page size, 1 to 200 (default 50)"
// @Param after query string false "Cursor returned as next by the previous page"
// @Success 200 {object} httpapi.List[organization.SSOConnectionResponse]
// @Failure 400 {object} httperror.Response "Invalid paging parameters"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/sso-connections [get]
func (h *handler) listSSOConnections(c *gin.Context) {
	listOf(h, c, h.svc.ListSSOConnections, func(r model.SSOConnection) uuid.UUID { return r.ID }, newSSOConnectionResponse)
}

// saved replies with a configuration and the IT team's values, or with the error that stopped it.
func (h *handler) saved(c *gin.Context, status int, saved SavedSSO, err error) {
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(status, newSavedSSOResponse(saved))
}

// connectionID reads the caller and the configuration id from the URL, or replies with the error and reports false.
func (h *handler) connectionID(c *gin.Context) (Caller, uuid.UUID, bool) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return caller, uuid.Nil, false
	}
	id, err := httpapi.ParamID(c, ssoParam)
	if err != nil {
		h.d.Fail(c, err)
		return caller, uuid.Nil, false
	}
	return caller, id, true
}

// getSSOConnection returns one single sign-on configuration as it is stored.
// @Summary Get an SSO connection
// @Description Returns one configuration exactly as it is stored. It is a plain read: nothing is sent to the identity provider and nothing is written. The response has no setup; the values the customer's IT team needs (ACS URL, audience URI, attribute names) come from the identity provider and are returned by create, update and sync. Needs the owner role.
// @Tags sso
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param id path string true "SSO connection id"
// @Success 200 {object} SSOConnectionResponse
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Owner role needed"
// @Failure 404 {object} httperror.Response "Unknown organization or connection"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/sso-connections/{id} [get]
func (h *handler) getSSOConnection(c *gin.Context) {
	caller, id, ok := h.connectionID(c)
	if !ok {
		return
	}
	conn, err := h.svc.GetSSOConnection(c.Request.Context(), caller.Organization.ID, id)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newSSOConnectionResponse(conn))
}

// syncSSOConnection saves a stored single sign-on configuration at the identity provider again and returns the IT team's values.
// @Summary Sync an SSO connection
// @Description Saves the stored configuration at the identity provider again and returns it with, in setup, the values the customer's IT team enters in their own identity provider: the ACS URL, the audience URI and the attribute names to send. Use it to read those values again, or to finish a create or update that stopped half way. Nothing stored here changes except that a connection which was not live yet becomes live, under the same rules as create: the organization must be a verified business (422), the connection limit and the domains are checked (409). A disabled connection is returned as it is, with no setup. Needs the owner role and a recent second factor check. Safe to repeat: sending it again changes nothing.
// @Tags sso
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param id path string true "SSO connection id"
// @Success 200 {object} SSOConnectionResponse
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Owner role or second factor needed"
// @Failure 404 {object} httperror.Response "Unknown organization or connection"
// @Failure 409 {object} httperror.Response "Connection limit reached, or a domain is used by another organization"
// @Failure 422 {object} httperror.Response "The organization is not a verified business, or the identity provider refused the configuration"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 503 {object} httperror.Response "The identity provider is switched off or cannot be reached; send the request again"
// @Router /console/v1/organizations/{org_id}/sso-connections/{id}/sync [post]
func (h *handler) syncSSOConnection(c *gin.Context) {
	caller, id, ok := h.connectionID(c)
	if !ok {
		return
	}
	saved, err := h.svc.SyncSSOConnection(c.Request.Context(), caller, id)
	h.saved(c, http.StatusOK, saved, err)
}

// testSSOConnection checks one single sign-on configuration against the identity provider.
// @Summary Test an SSO connection
// @Description Checks a stored configuration without signing anybody in and changes nothing. passed is true only when every check passed; each check has a name, passed and a detail that says what was found. The checks are switched_on (the configuration is not disabled and exists at the identity provider), certificate (the saved signing certificate can be read and is in date), provider (the identity provider holds the connection and it is active) and in_sync (its entity ID, sign-on URL and certificate there match what is saved here). A switched off configuration reports only switched_on, failed. A provider that is switched off or cannot be reached fails the provider check instead of failing the request. It does not prove a person can sign in; for that, sign in through it from a private window. Each test is written to the trail as sso_connection.tested. Needs the owner role.
// @Tags sso
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param id path string true "SSO connection id"
// @Success 200 {object} SSOTestResponse
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Owner role needed"
// @Failure 404 {object} httperror.Response "Unknown organization or connection"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/sso-connections/{id}/test [post]
func (h *handler) testSSOConnection(c *gin.Context) {
	caller, id, ok := h.connectionID(c)
	if !ok {
		return
	}
	out, err := h.svc.TestSSOConnection(c.Request.Context(), caller, id)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

// createSSOConnection stores a single sign-on configuration for the organization named in the URL and saves it at the identity provider.
// @Summary Create an SSO connection
// @Description Stores a SAML single sign-on configuration and saves it at the identity provider, so members can sign in through it. The response carries, in setup, the values the customer's IT team enters in their own identity provider (ACS URL, audience URI, attribute names). Rules: protocol must be saml (oidc answers 422 for now); sso_url must be https; certificate must be one PEM encoded X.509 certificate; the organization must be a verified business, meaning status active and business verification approved (422 otherwise, and nothing is stored); each domain must be a lowercase domain name that is not a public mailbox provider such as gmail.com or outlook.com, on which an active member of the organization has a verified email, and must not be used by another organization's live single sign-on (409); enforced must be false, because enforcing needs a first sign-in through the connection. An organization has one connection that is not disabled (a different one answers 409), and the service keeps a fixed number of connections in total (409 when reached). The row is stored first and the identity provider second: if the provider cannot be reached the answer is 503, the connection is listed with live false, and sending the same request again finishes it without creating a second one. Needs the owner role and a recent second factor check. Requires an Idempotency-Key header; a retry with the same key replays the first answer.
// @Tags sso
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param Idempotency-Key header string true "Unique key that makes the request safe to retry"
// @Param body body CreateSSOConnectionRequest true "Configuration to store"
// @Success 201 {object} SSOConnectionResponse
// @Failure 400 {object} httperror.Response "Invalid body or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Owner role or second factor needed"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 409 {object} httperror.Response "The organization already has a connection, the connection limit is reached, or a domain is used by another organization"
// @Failure 422 {object} httperror.Response "A field breaks a rule, the organization is not a verified business, a public mailbox domain or oidc was asked for, or the identity provider refused the configuration"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 503 {object} httperror.Response "The identity provider is switched off or cannot be reached; send the request again"
// @Router /console/v1/organizations/{org_id}/sso-connections [post]
func (h *handler) createSSOConnection(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req CreateSSOConnectionRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	saved, err := h.svc.CreateSSOConnection(c.Request.Context(), caller, req)
	h.saved(c, http.StatusCreated, saved, err)
}

// updateSSOConnection changes a stored single sign-on configuration.
// @Summary Update an SSO connection
// @Description Changes the fields that are sent and leaves the rest as they are, under the same rules as creating one, so a public mailbox domain and an organization that is not a verified business both answer 422. For a connection that is not disabled the result is saved at the identity provider first and stored here second, so a request that failed half way is finished by sending it again; an empty body just brings the provider back in step and returns the setup values. enforced can be switched on only for a live connection that somebody has already signed in through, so a broken configuration cannot lock the members out; owners are never locked out. A disabled connection cannot be enforced, and a saml connection cannot be changed to oidc. Needs the owner role and a recent second factor check. Sending values the connection already has changes nothing.
// @Tags sso
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param id path string true "SSO connection id"
// @Param body body UpdateSSOConnectionRequest true "Fields to change"
// @Success 200 {object} SSOConnectionResponse
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Owner role or second factor needed"
// @Failure 404 {object} httperror.Response "Unknown organization or connection"
// @Failure 409 {object} httperror.Response "Connection limit reached, or a domain is used by another organization"
// @Failure 422 {object} httperror.Response "A field breaks a rule, the organization is not a verified business, or the identity provider refused the configuration"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 503 {object} httperror.Response "The identity provider is switched off or cannot be reached; send the request again"
// @Router /console/v1/organizations/{org_id}/sso-connections/{id} [patch]
func (h *handler) updateSSOConnection(c *gin.Context) {
	caller, id, ok := h.connectionID(c)
	if !ok {
		return
	}
	var req UpdateSSOConnectionRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	saved, err := h.svc.UpdateSSOConnection(c.Request.Context(), caller, id, req)
	h.saved(c, http.StatusOK, saved, err)
}

// disableSSOConnection switches a stored single sign-on configuration off.
// @Summary Disable an SSO connection
// @Description Marks the connection as disabled, stops enforcing it and ends every session that was started through it, then removes it at the identity provider, which frees its place under the connection limit. The connection is switched off here first: if the identity provider cannot be reached the answer is 503 but nobody can sign in through the connection any more, and sending the request again finishes the removal. A disabled connection stays disabled; create a new one to use single sign-on again. Needs the owner role and a recent second factor check. Disabling a connection twice changes nothing.
// @Tags sso
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param id path string true "SSO connection id"
// @Success 200 {object} SSOConnectionResponse
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Owner role or second factor needed"
// @Failure 404 {object} httperror.Response "Unknown organization or connection"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 503 {object} httperror.Response "Disabled here, but the identity provider could not be reached; send the request again"
// @Router /console/v1/organizations/{org_id}/sso-connections/{id}/disable [post]
func (h *handler) disableSSOConnection(c *gin.Context) {
	caller, id, ok := h.connectionID(c)
	if !ok {
		return
	}
	conn, err := h.svc.DisableSSOConnection(c.Request.Context(), caller, id)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, newSSOConnectionResponse(conn))
}

// beginSSO returns the address that starts a single sign-on.
// @Summary Begin single sign-on
// @Description Starts a sign-in through an organization's own identity provider. Send either organization_slug or an email; with an email, only its domain is used and it must be listed by exactly one live connection. Also send code_challenge, the base64url SHA-256 of a random code verifier the browser keeps for the finish step. Returns the address to send the browser to. When no single sign-on can be started the answer is always the same 404, whether the organization or domain is unknown, has no live connection or is ambiguous; nothing is ever said about whether a person or an email exists. Public; rate limited per client IP.
// @Tags identity
// @Accept json
// @Produce json
// @Param body body SSOBeginRequest true "Organization slug or email, and the code challenge"
// @Success 200 {object} SSOBeginResponse
// @Failure 400 {object} httperror.Response "Invalid body, both or neither of organization_slug and email, or a malformed code challenge"
// @Failure 404 {object} httperror.Response "No single sign-on can be started for this organization or email"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 503 {object} httperror.Response "The identity provider is switched off or cannot be reached"
// @Router /console/v1/auth/sso/begin [post]
func (h *handler) beginSSO(c *gin.Context) {
	var req SSOBeginRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	start, err := h.svc.BeginSSO(c.Request.Context(), req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, SSOBeginResponse{URL: start})
}

// finishSSO checks the token the identity provider sent back and opens a session tied to the organization.
// @Summary Finish single sign-on
// @Description Takes the token the identity provider sent the browser back with and the code verifier whose challenge was sent to begin, and opens a session. The sign-in is accepted only when the connection that vouched is live and belongs to the organization the provider names, the email is on one of that connection's domains, and the email belongs to an existing active user who holds an active seat in that organization; no user or seat is ever created here. The session is tied to that organization and connection for good, has auth_method sso, starts with its second factor check passed, and cannot reach the person's own credentials, sessions or invites. The session token is returned only here. Every refusal, a missing code verifier included, answers the same 401 as any failed sign-in. Public; rate limited per client IP.
// @Tags identity
// @Accept json
// @Produce json
// @Param body body SSOFinishRequest true "Provider token and code verifier"
// @Success 200 {object} identity.SignedIn
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Sign-in failed"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 503 {object} httperror.Response "The identity provider is switched off or cannot be reached"
// @Router /console/v1/auth/sso/finish [post]
func (h *handler) finishSSO(c *gin.Context) {
	var req SSOFinishRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	ctx := c.Request.Context()
	client := middleware.ClientOf(c)
	signIn, err := h.svc.FinishSSO(ctx, req, client)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := identity.MintSSOSession(ctx, h.d.DB.DB, h.d.Log, h.d.Cfg.Console.SessionTTL, signIn)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}
