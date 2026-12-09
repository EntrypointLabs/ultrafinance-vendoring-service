// Lists the console routes of an organization's business check. Any member may read it; saving details, uploading or
// removing a document and sending it need the admin role. The upload route alone takes a body larger than the usual
// limit, and is safe to repeat because the same file of the same kind is only kept once.

package businesscheck

import (
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// documentParam is the URL parameter that names a document.
const documentParam = "document_id"

// Register adds this package's routes to the service.
func Register(d httpapi.Deps, r httpapi.Routes) {
	h := &handler{d: d, svc: NewService(d.DB.DB, d.Documents, d.Log)}
	admin := r.Guards.Role(authn.RoleAdmin)

	r.Org.GET("/business-check", h.get)
	r.Org.PUT("/business-check", admin, h.save)
	r.Org.POST("/business-check/documents", admin, httpapi.LargeBody(MaxUploadBodyBytes), h.addDocument)
	r.Org.POST("/business-check/documents/:"+documentParam+"/remove", admin, h.removeDocument)
	r.Org.POST("/business-check/submit", admin, h.submit)
}
