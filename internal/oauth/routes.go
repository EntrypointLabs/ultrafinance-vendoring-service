// Wires the OAuth sign-in: the metadata documents, registration, authorize, token and revoke endpoints at the root, no
// sign-in, the consent page's routes under the console, and approval under the app with the admin role, a recent second
// factor and the strict key limit, as making an API key needs. Approved keys get the scopes of the MCP tools given.

package oauth

import (
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/mcp"
)

// Register returns the module that serves the OAuth sign-in with svc, giving approved keys the scopes the tools of the sources need.
func Register(svc *Service, sources ...func(httpapi.Deps) []mcp.Tool) httpapi.Module {
	return func(d httpapi.Deps, r httpapi.Routes) {
		tools := mcp.Collect(d, sources...)
		h := handler{d: d, svc: svc, readScopes: mcp.Scopes(tools, false), allScopes: mcp.Scopes(tools, true)}
		g := r.Guards
		for _, path := range []string{httpapi.ResourceMetadataPath, httpapi.ResourceMetadataPath + mcp.Path, httpapi.ResourceMetadataPath + "/v1" + mcp.Path} {
			r.Public.GET(path, h.resourceMetadata)
		}
		for _, path := range []string{ServerMetadataPath, OpenIDPath} {
			r.Public.GET(path, h.serverMetadata)
		}
		r.Public.POST(RegisterPath, h.register)
		r.Public.GET(AuthorizePath, h.authorize)
		r.Public.POST(TokenPath, h.token)
		r.Public.POST(RevokePath, h.revoke)

		r.Console.GET("/oauth/requests/:"+requestParam, h.getRequest)
		r.Console.POST("/oauth/requests/:"+requestParam+"/deny", h.deny)
		approve := append(g.Strict(authn.LimitAPIKey), g.Role(authn.RoleAdmin), g.MFA(), h.approve)
		r.OrgApp.POST("/oauth/requests/:"+requestParam+"/approve", approve...)
	}
}
