// Wires the MCP endpoint onto the MCP router, which takes an API key or an MCP access token: POST /v1/mcp answers
// JSON-RPC messages with the tools every domain package hands over. GET and DELETE answer 405, since the server opens
// no event stream and keeps no session. The console reads and switches the app's tools and lists the keys using MCP
// under an organization's app. Collect and Scopes hand the tools, and the key scopes they need, to the OAuth sign-in.

package mcp

import (
	"net/http"
	"slices"

	"github.com/gin-gonic/gin"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// Path is where the MCP endpoint sits under /v1.
const Path = "/mcp"

// Register returns the module that serves the MCP endpoint with the tools each source gives.
func Register(sources ...func(httpapi.Deps) []Tool) httpapi.Module {
	return func(d httpapi.Deps, r httpapi.Routes) {
		h := &handler{d: d, tools: Collect(d, sources...)}
		r.MCP.POST(Path, h.serve)
		r.MCP.GET(Path, notAllowed)
		r.MCP.DELETE(Path, notAllowed)
		r.OrgApp.GET(Path+"/tools", h.listTools)
		r.OrgApp.PUT(Path+"/tools", r.Guards.Role(authn.RoleAdmin), r.Guards.MFA(), r.Guards.Idempotency(), h.setTools)
		r.OrgApp.GET(Path+"/sessions", h.listSessions)
	}
}

// Collect returns every tool the sources hand over, in the order they hand them over.
func Collect(d httpapi.Deps, sources ...func(httpapi.Deps) []Tool) []Tool {
	var tools []Tool
	for _, source := range sources {
		tools = append(tools, source(d)...)
	}
	return tools
}

// Scopes returns the API key scopes the tools need, sorted and without repeats, leaving out those of tools that change something unless writes is set.
func Scopes(tools []Tool, writes bool) []string {
	var out []string
	for _, t := range tools {
		if t.Write && !writes {
			continue
		}
		out = append(out, t.Scope)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// notAllowed answers 405 for the methods the endpoint does not serve.
func notAllowed(c *gin.Context) {
	c.Header("Allow", http.MethodPost)
	c.Status(http.StatusMethodNotAllowed)
}
