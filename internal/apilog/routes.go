// Wires the Logs and Analytics routes onto the console router under an organization's app, where any member of the
// organization may read them, and onto /v1 for a secret API key with logs:read. The recorder that fills the table is
// hooked onto /v1 by the caller.

package apilog

import (
	"github.com/EntrypointLabs/ultrafinance-kit/apikey"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// Register adds this package's routes to the service.
func Register(d httpapi.Deps, r httpapi.Routes) {
	h := &handler{d: d, svc: &service{db: d.DB.DB}}
	r.OrgApp.GET("/logs", h.listLogs)
	r.OrgApp.GET("/analytics", h.analytics)
	keys := r.API.Group("", r.Guards.KeyRead(apikey.ScopeLogsRead)...)
	keys.GET("/logs", h.keyListLogs)
	keys.GET("/analytics", h.keyAnalytics)
}
