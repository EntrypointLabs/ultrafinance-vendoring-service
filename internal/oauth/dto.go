// The names, bodies and replies of the OAuth sign-in MCP clients use: the protected resource and authorization server
// metadata, client registration, the token reply, the revoke request and the OAuth error body, which follow RFC 6749
// rather than the service's own error shape, plus the console's view of a sign-in request and the choices on approval.

package oauth

import (
	"net/http"
	"time"
)

// These are the one scope MCP clients get, the token prefixes, the token kinds and the request states.
const (
	ScopeMCP       = "mcp"
	accessPrefix   = "ufoa_"
	refreshPrefix  = "ufor_"
	codePrefix     = "ufoc_"
	clientPrefix   = "ufc_"
	tokenLength    = 43
	kindAccess     = "access"
	kindRefresh    = "refresh"
	statusPending  = "pending"
	statusApproved = "approved"
	statusDenied   = "denied"
	accessRead     = "read"
	accessFull     = "full"
	requestParam   = "request_id"
	labelPrefix    = "MCP: "
	maxLabel       = 100
	maxState       = 500
	maxRedirects   = 10
	defaultName    = "MCP client"
)

// These are the paths of the OAuth endpoints and metadata documents.
const (
	AuthorizePath      = "/oauth/authorize"
	TokenPath          = "/oauth/token"
	RevokePath         = "/oauth/revoke"
	RegisterPath       = "/oauth/register"
	ServerMetadataPath = "/.well-known/oauth-authorization-server"
	OpenIDPath         = "/.well-known/openid-configuration"
)

// These are the grant types, the response type, the PKCE method and the client authentication method the server supports.
const (
	grantCode     = "authorization_code"
	grantRefresh  = "refresh_token"
	responseCode  = "code"
	methodS256    = "S256"
	authNone      = "none"
	tokenTypeName = "Bearer"
)

// ResourceMetadata is the RFC 9728 document naming the MCP endpoint and the server that signs clients in for it.
type ResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ResourceName           string   `json:"resource_name"`
}

// ServerMetadata is the RFC 8414 document listing the sign-in endpoints and what they support.
type ServerMetadata struct {
	Issuer                                 string   `json:"issuer"`
	AuthorizationEndpoint                  string   `json:"authorization_endpoint"`
	TokenEndpoint                          string   `json:"token_endpoint"`
	RegistrationEndpoint                   string   `json:"registration_endpoint"`
	RevocationEndpoint                     string   `json:"revocation_endpoint"`
	ScopesSupported                        []string `json:"scopes_supported"`
	ResponseTypesSupported                 []string `json:"response_types_supported"`
	ResponseModesSupported                 []string `json:"response_modes_supported"`
	GrantTypesSupported                    []string `json:"grant_types_supported"`
	TokenEndpointAuthMethodsSupported      []string `json:"token_endpoint_auth_methods_supported"`
	RevocationEndpointAuthMethodsSupported []string `json:"revocation_endpoint_auth_methods_supported"`
	CodeChallengeMethodsSupported          []string `json:"code_challenge_methods_supported"`
	AuthorizationResponseISSSupported      bool     `json:"authorization_response_iss_parameter_supported"`
}

// RegisterRequest is an RFC 7591 client registration; only the redirect addresses and the name are kept.
type RegisterRequest struct {
	RedirectURIs            []string `json:"redirect_uris"`
	ClientName              string   `json:"client_name"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	Scope                   string   `json:"scope"`
}

// RegisterResponse is the registered client: always a public client that proves itself with PKCE instead of a secret.
type RegisterResponse struct {
	ClientID                string   `json:"client_id"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	Scope                   string   `json:"scope"`
}

// TokenResponse is a new access token and the refresh token that replaces it when it runs out.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

// ErrorResponse is the OAuth error body: a code such as invalid_grant and a description.
type ErrorResponse struct {
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

// oauthError is an OAuth error with the HTTP status it is answered with.
type oauthError struct {
	status int
	body   ErrorResponse
}

// Error returns the OAuth code and description.
func (e *oauthError) Error() string {
	return e.body.Code + ": " + e.body.Description
}

// fail builds an OAuth error with the given status, code and description.
func fail(status int, code, description string) *oauthError {
	return &oauthError{status: status, body: ErrorResponse{Code: code, Description: description}}
}

// invalidRequest is a 400 invalid_request error.
func invalidRequest(description string) *oauthError {
	return fail(http.StatusBadRequest, "invalid_request", description)
}

// invalidClient is a 401 invalid_client error, for a request that names no client or one nobody registered.
func invalidClient(description string) *oauthError {
	return fail(http.StatusUnauthorized, "invalid_client", description)
}

// invalidGrant is a 400 invalid_grant error, for a code or refresh token that cannot be used.
func invalidGrant(description string) *oauthError {
	return fail(http.StatusBadRequest, "invalid_grant", description)
}

// authorizeRequest is what an MCP client sends to the authorize endpoint.
type authorizeRequest struct {
	ResponseType        string `form:"response_type"`
	ClientID            string `form:"client_id"`
	RedirectURI         string `form:"redirect_uri"`
	State               string `form:"state"`
	Scope               string `form:"scope"`
	CodeChallenge       string `form:"code_challenge"`
	CodeChallengeMethod string `form:"code_challenge_method"`
	Resource            string `form:"resource"`
}

// tokenRequest is what an MCP client sends to the token endpoint, for either grant.
type tokenRequest struct {
	GrantType    string `form:"grant_type"`
	ClientID     string `form:"client_id"`
	Code         string `form:"code"`
	RedirectURI  string `form:"redirect_uri"`
	CodeVerifier string `form:"code_verifier"`
	RefreshToken string `form:"refresh_token"`
	Resource     string `form:"resource"`
}

// revokeRequest is what an MCP client sends to the revocation endpoint; the token type hint is not read, since one lookup finds either kind.
type revokeRequest struct {
	Token    string `form:"token"`
	ClientID string `form:"client_id"`
}

// RequestView is a sign-in request as the console's consent page shows it; redirect_host is where the browser goes afterwards.
type RequestView struct {
	ClientName   string    `json:"client_name"`
	RedirectURI  string    `json:"redirect_uri"`
	RedirectHost string    `json:"redirect_host"`
	Scope        string    `json:"scope"`
	Status       string    `json:"status" enums:"pending,approved,denied"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// ApproveRequest is what the console user chooses when approving: live or test, and read-only or full access to the MCP tools.
type ApproveRequest struct {
	Mode   string `json:"mode" binding:"required,oneof=live test"`
	Access string `json:"access" binding:"required,oneof=read full"`
}

// RedirectResponse is where the console sends the browser to hand the answer back to the MCP client.
type RedirectResponse struct {
	RedirectTo string `json:"redirect_to"`
}
