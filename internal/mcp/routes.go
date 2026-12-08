// Wires the MCP endpoint onto the API key router: POST /v1/mcp answers JSON-RPC messages with the tools every
// domain package hands over. GET and DELETE answer 405, since the server opens no event stream and keeps no
// session. The console reads and switches the app's tools and lists the keys using MCP under an organization's app.

package mcp

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// Path is where the MCP endpoint sits under /v1.
const Path = "/mcp"

// Register returns the module that serves the MCP endpoint with the tools each source gives.
func Register(sources ...func(httpapi.Deps) []Tool) httpapi.Module {
	return func(d httpapi.Deps, r httpapi.Routes) {
		h := &handler{d: d}
		for _, source := range sources {
			h.tools = append(h.tools, source(d)...)
		}
		r.API.POST(Path, h.serve)
		r.API.GET(Path, notAllowed)
		r.API.DELETE(Path, notAllowed)
		r.OrgApp.GET(Path+"/tools", h.listTools)
		r.OrgApp.PUT(Path+"/tools", r.Guards.Role(authn.RoleAdmin), r.Guards.MFA(), r.Guards.Idempotency(), h.setTools)
		r.OrgApp.GET(Path+"/sessions", h.listSessions)
	}
}

// notAllowed answers 405 for the methods the endpoint does not serve.
func notAllowed(c *gin.Context) {
	c.Header("Allow", http.MethodPost)
	c.Status(http.StatusMethodNotAllowed)
}
