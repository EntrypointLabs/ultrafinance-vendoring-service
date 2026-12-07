// The role and grant names and the types under which the guards save a caller on a request, plus the functions
// handlers use to read them back: Staff, Console, Org, App and Key. RoleAtLeast compares organization roles by
// their place in a fixed order. Actor turns whoever is signed in (staff, console user, agent, API key or
// another service) into the audit actor, and Principal turns that into the text used for rate limits and
// retry keys.

package authn

import (
	"context"
	"slices"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/idempotency"
	"github.com/gin-gonic/gin"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the organization roles, from most to least powerful.
const (
	RoleOwner    = "owner"
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleViewer   = "viewer"
)

// These are the platform staff roles.
const (
	StaffSupport    = "support"
	StaffRisk       = "risk"
	StaffCompliance = "compliance"
	StaffEngineer   = "engineer"
	StaffAdmin      = "admin"
)

// These are the two levels of break-glass access staff can hold on one app.
const (
	GrantRead  = "read"
	GrantWrite = "write"
)

// roleOrder lists the organization roles from least to most powerful.
var roleOrder = []string{RoleViewer, RoleOperator, RoleAdmin, RoleOwner}

// These are the private keys under which callers are saved on a request.
type (
	staffKey   struct{}
	consoleKey struct{}
	orgKey     struct{}
	appKey     struct{}
	apiKeyKey  struct{}
)

// ConsoleCaller is a signed-in console user and the browser session they used; FirstFactor is set when they were let through only to add their first second factor.
type ConsoleCaller struct {
	User        model.ConsoleUser
	Session     model.ConsoleSession
	FirstFactor bool
}

// OrgCaller is the organization named in the URL and the caller's seat in it.
type OrgCaller struct {
	Organization model.Organization
	Member       model.OrgMember
}

// KeyCaller is the API key a business server or app used, the app it belongs to and the route it called.
type KeyCaller struct {
	App    model.App
	Key    model.APIKey
	Method string
	Path   string
}

// RoleAtLeast reports whether a role is the same as or more powerful than the wanted role.
func RoleAtLeast(role, want string) bool {
	return slices.Index(roleOrder, role) >= slices.Index(roleOrder, want) && slices.Contains(roleOrder, want)
}

// Staff returns the platform staff member who sent the request.
func Staff(c *gin.Context) (model.PlatformUser, bool) {
	v, ok := c.Get(staffKey{})
	if !ok {
		return model.PlatformUser{}, false
	}
	u, ok := v.(model.PlatformUser)
	return u, ok
}

// Console returns the signed-in console user who sent the request.
func Console(c *gin.Context) (ConsoleCaller, bool) {
	v, ok := c.Get(consoleKey{})
	if !ok {
		return ConsoleCaller{}, false
	}
	u, ok := v.(ConsoleCaller)
	return u, ok
}

// Org returns the organization in the URL and the caller's seat in it.
func Org(c *gin.Context) (OrgCaller, bool) {
	v, ok := c.Get(orgKey{})
	if !ok {
		return OrgCaller{}, false
	}
	o, ok := v.(OrgCaller)
	return o, ok
}

// App returns the app the request is about, whichever kind of caller sent it.
func App(c *gin.Context) (model.App, bool) {
	v, ok := c.Get(appKey{})
	if !ok {
		return model.App{}, false
	}
	a, ok := v.(model.App)
	return a, ok
}

// Key returns the API key that sent the request.
func Key(c *gin.Context) (KeyCaller, bool) {
	return KeyFromContext(c.Request.Context())
}

// KeyFromContext returns the API key saved on a request's context.
func KeyFromContext(ctx context.Context) (KeyCaller, bool) {
	k, ok := ctx.Value(apiKeyKey{}).(KeyCaller)
	return k, ok
}

// Actor describes whoever sent the request for the audit trail; where it came from travels on the context.
func Actor(c *gin.Context) audit.Actor {
	if u, ok := Staff(c); ok {
		return audit.Actor{Type: audit.ActorPlatformUser, ID: u.ID.String()}
	}
	if u, ok := Console(c); ok {
		return audit.Actor{Type: audit.ActorConsoleUser, ID: u.User.ID.String()}
	}
	if k, ok := Key(c); ok {
		if k.Key.AgentID != nil {
			return audit.Actor{Type: audit.ActorAgent, ID: k.Key.AgentID.String()}
		}
		return audit.Actor{Type: audit.ActorAPIKey, ID: k.Key.ID.String()}
	}
	if claims, ok := auth.ClaimsFrom(c); ok && claims.Kind == auth.Service {
		return audit.Actor{Type: audit.ActorSystem, ID: "service:" + claims.Subject}
	}
	return audit.Actor{Type: audit.ActorSystem}
}

// Principal returns a short text naming the caller, used to keep rate limits and retry keys apart.
func Principal(c *gin.Context) string {
	a := Actor(c)
	if a.ID == "" {
		return ""
	}
	return a.Type + ":" + a.ID
}

// IdempotencyCaller names the app and API key a request belongs to, for the kit's retry-key store.
func IdempotencyCaller(ctx context.Context) (idempotency.Caller, bool) {
	k, ok := KeyFromContext(ctx)
	if !ok {
		return idempotency.Caller{}, false
	}
	return idempotency.Caller{AppID: k.App.AppID, APIKeyID: &k.Key.ID, Method: k.Method, Path: k.Path}, true
}
