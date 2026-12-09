// One router per kind of caller, handed to each module. Every group runs a rate limit by address (MCP gives a token
// its own allowance once it has signed in), the lockout (not KeyCheck or MCP, whose 401s are a key another service
// passed on or an MCP client's sign-in probe), a timeout and a
// body limit, then its sign-in guard and a rate limit by caller; narrower groups add seat, app and staff checks, and
// Deps hooks run first on /v1. Also serves health, probes, the API reference and, when signing tokens, its public keys.

package httpapi

import (
	"context"
	"net/http"
	"slices"

	"github.com/EntrypointLabs/ultrafinance-kit/apidocs"
	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/filestore"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/config"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
)

// ScopeInternalRead is the scope another backend service must hold to call the internal routes.
const ScopeInternalRead = "vendoring:read"

// ResourceMetadataPath is where the MCP endpoint's OAuth protected resource metadata is served.
const ResourceMetadataPath = "/.well-known/oauth-protected-resource"

// Deps holds what every part of the service needs, including its own token public keys, the checks that degrade health, what turns MCP access tokens into API keys and the private store for business check documents, nil when none is configured.
type Deps struct {
	DB        *postgres.DB
	Log       *zap.Logger
	Sealer    secret.Sealer
	Cfg       config.Config
	Errors    *httperror.Mapper
	IDP       idp.Provider
	APIHooks  []gin.HandlerFunc
	JWKS      http.Handler
	Degraded  []func(context.Context) bool
	MCPTokens authn.TokenResolver
	Documents filestore.PrivateStore
}

// Fail logs the error and sends the matching error reply.
func (d Deps) Fail(c *gin.Context, err error) {
	d.Errors.Handle(c, err, d.Log)
}

// Routes holds one router per kind of caller, each already behind the right sign-in checks; Public sits at the root with no sign-in and MCP takes an API key or an MCP access token.
type Routes struct {
	Public    gin.IRouter
	Open      gin.IRouter
	Console   gin.IRouter
	Org       gin.IRouter
	OrgApp    gin.IRouter
	API       gin.IRouter
	MCP       gin.IRouter
	Admin     gin.IRouter
	AdminApp  gin.IRouter
	AdminData gin.IRouter
	Internal  gin.IRouter
	KeyCheck  gin.IRouter
	Guards    *authn.Guards
}

// Module is one part of the service that adds its routes.
type Module func(Deps, Routes)

// Register adds the health check, the API reference pages and every module's routes to the router; with no identity provider given it uses the disabled one.
func Register(r gin.IRouter, d Deps, g *authn.Guards, spec string, modules ...Module) {
	if d.IDP == nil {
		d.IDP = idp.Disabled()
	}
	r.Use(middleware.ClientInfo())
	limit := g.RateLimit()
	r.GET(HealthPath, limit, health(d, g))
	r.GET(ReadyPath, limit, health(d, g))
	r.GET(LivePath, live)
	if d.JWKS != nil {
		r.GET(auth.JWKSPath, limit, gin.WrapH(d.JWKS))
	}
	apidocs.Register(r, DocsTitle, spec, limit)
	common := []gin.HandlerFunc{g.RateLimit(), g.Lockout(), Timeout(d.Cfg.Server.RequestTimeout), BodyLimit(d.Cfg.Server.MaxBodyBytes)}

	console := r.Group("/console/v1", common...)
	signedIn := console.Group("", g.Session(), limit)
	org := signedIn.Group("/organizations/:"+authn.OrgParam, g.Member())

	admin := r.Group("/admin/v1", common...)
	admin.Use(g.Staff()...)
	admin.Use(limit)

	mcp := []gin.HandlerFunc{g.MCPRateLimit(), Timeout(d.Cfg.Server.RequestTimeout), BodyLimit(d.Cfg.Server.MaxBodyBytes), g.MCP(d.MCPTokens, d.Cfg.MCP.OAuthIssuer+ResourceMetadataPath), limit}
	routes := Routes{
		Public:    r.Group("", common...),
		Open:      console,
		Console:   signedIn,
		Org:       org,
		OrgApp:    org.Group("/apps/:"+authn.AppParam, g.OrgApp()),
		API:       r.Group("/v1", slices.Concat(d.APIHooks, common, []gin.HandlerFunc{g.APIKey(), limit})...),
		MCP:       r.Group("/v1", slices.Concat(d.APIHooks, mcp)...),
		Admin:     admin,
		AdminApp:  admin.Group("/apps/:"+authn.AppParam, g.StaffApp()),
		AdminData: admin.Group("/apps/:"+authn.AppParam+"/data", g.Grant(authn.GrantRead)),
		Internal:  r.Group("/internal/v1", append(common, g.Service(ScopeInternalRead), limit)...),
		KeyCheck:  r.Group("/internal/v1", g.RateLimit(), Timeout(d.Cfg.Server.RequestTimeout), BodyLimit(d.Cfg.Server.MaxBodyBytes), g.Service(ScopeInternalRead), limit),
		Guards:    g,
	}
	for _, module := range modules {
		module(d, routes)
	}
}

// live replies that the process is running, without touching the database, so a slow database never restarts it.
// @Summary Liveness probe
// @Description Answers 200 while the process runs. Does not check the database. Public.
// @Tags health
// @Produce json
// @Success 200 {object} map[string]string
// @Router /livez [get]
func live(c *gin.Context) {
	c.JSON(http.StatusOK, map[string]string{"status": "ok"})
}

// health replies that the service and its database are up, and "degraded" while the business Redis is down or a degraded check says so.
// @Summary Health check
// @Description Liveness probe that also pings the database. Answers {"status":"degraded"} while the business Redis is down and Postgres counts rate limits in its place, while a market sync venue has been failing for longer than MARKET_SYNC_STALE_AFTER, or while a market listed event has waited longer than MARKET_POLICY_STALE_AFTER. Public; rate limited per client IP.
// @Tags health
// @Produce json
// @Success 200 {object} map[string]string
// @Failure 503 {object} httperror.Response
// @Router /healthz [get]
// @Router /readyz [get]
func health(d Deps, g *authn.Guards) gin.HandlerFunc {
	return func(c *gin.Context) {
		if err := d.DB.Health(c.Request.Context()); err != nil {
			d.Fail(c, httperror.New(http.StatusServiceUnavailable, "unavailable", "database unavailable").Wrap(err))
			return
		}
		if g.Degraded() || slices.ContainsFunc(d.Degraded, func(check func(context.Context) bool) bool { return check(c.Request.Context()) }) {
			c.JSON(http.StatusOK, map[string]string{"status": "degraded"})
			return
		}
		c.JSON(http.StatusOK, map[string]string{"status": "ok"})
	}
}
