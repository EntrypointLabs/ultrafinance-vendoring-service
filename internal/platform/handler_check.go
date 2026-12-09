// Serves the staff routes for reviewing business checks, and the public download a short-lived document link opens.
// A link holds a sealed token naming one document and its expiry, so it works without a staff token until it runs out.

package platform

import (
	"fmt"
	"net/http"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/businesscheck"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the URL parameters, the path of the download route, how long a link works and the reply headers of a download.
const (
	documentParam       = "document_id"
	tokenParam          = "token"
	documentPath        = "/business-check-documents/"
	documentLinkTTL     = 5 * time.Minute
	headerDisposition   = "Content-Disposition"
	headerNoSniff       = "X-Content-Type-Options"
	headerCacheControl  = "Cache-Control"
	headerForwardedHTTP = "X-Forwarded-Proto"
	schemeHTTPS         = "https"
)

// checkStatuses lists the business check states a list can be narrowed to.
var checkStatuses = []string{businesscheck.StatusInProgress, businesscheck.StatusSubmitted, businesscheck.StatusDocumentsNeeded, businesscheck.StatusApproved, businesscheck.StatusRejected}

var errLinkExpired = httperror.NotFound("this link is not valid or has expired")

// documentGrant is what a download link's token holds: the document and when the link stops working.
type documentGrant struct {
	DocumentID uuid.UUID `json:"d"`
	ExpiresAt  time.Time `json:"e"`
}

// checkView turns a reviewed check into its reply shape.
func checkView(r reviewedCheck) CheckView {
	return CheckView{Organization: orgView(r.Org), Response: businesscheck.NewResponse(r.Org, r.Check, r.Found, r.Documents)}
}

// review runs one staff change on the business check of the organization named in the URL and answers the check.
func (h handler) review(c *gin.Context, change func(by caller, org uuid.UUID) (reviewedCheck, error)) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	id, err := httpapi.ParamID(c, authn.OrgParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	row, err := change(by, id)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, checkView(row))
}

// listChecks returns one page of business checks.
// @Summary List business checks
// @Description Lists the business checks organizations have started, newest organization first, each with its organization, business details, owners and directors and documents. Filter by status to work the review queue (status=submitted). Any staff member may read.
// @Tags admin-business-checks
// @Produce json
// @Security StaffAuth
// @Param status query string false "Only this status" Enums(in_progress, submitted, documents_needed, approved, rejected)
// @Param limit query int false "Page size, 1 to 200"
// @Param after query string false "Cursor returned as next"
// @Success 200 {object} httpapi.List[platform.CheckView]
// @Failure 400 {object} httperror.Response "Invalid filter or page"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Router /admin/v1/business-checks [get]
func (h handler) listChecks(c *gin.Context) {
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	status, err := queryChoice(c, "status", checkStatuses)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	rows, err := h.svc.listChecks(c.Request.Context(), status, page)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.NewList(rows, page, func(r reviewedCheck) uuid.UUID { return r.Org.PublicID }, checkView))
}

// showCheck returns one organization's business check.
// @Summary Show a business check
// @Description Returns one organization's business check with its business details, owners and directors and documents. An organization that never started one shows status not_started, or the outcome staff recorded on it. Any staff member may read.
// @Tags admin-business-checks
// @Produce json
// @Security StaffAuth
// @Param org_id path string true "Organization id"
// @Success 200 {object} CheckView
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 404 {object} httperror.Response "Organization not found"
// @Router /admin/v1/organizations/{org_id}/business-check [get]
func (h handler) showCheck(c *gin.Context) {
	id, err := httpapi.ParamID(c, authn.OrgParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	row, err := h.svc.showCheck(c.Request.Context(), id)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, checkView(row))
}

// requestDocuments asks a business for more documents.
// @Summary Ask a business for more documents
// @Description Compliance or admin. Moves a business check that is in review (submitted) to documents_needed, shows the business what is needed in its console, lets it change the check again and emails its owners (business_documents_needed). The business sends the check again when it has uploaded them. Asking again with other wording replaces the ask and emails again; the same ask again changes nothing.
// @Tags admin-business-checks
// @Accept json
// @Produce json
// @Security StaffAuth
// @Param org_id path string true "Organization id"
// @Param body body RequestDocumentsRequest true "What is needed"
// @Success 200 {object} CheckView
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller lacks the compliance role"
// @Failure 404 {object} httperror.Response "Organization not found, or it has not started a business check"
// @Failure 409 {object} httperror.Response "The check is not in review"
// @Router /admin/v1/organizations/{org_id}/business-check/request-documents [post]
func (h handler) requestDocuments(c *gin.Context) {
	var req RequestDocumentsRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	h.review(c, func(by caller, org uuid.UUID) (reviewedCheck, error) {
		return h.svc.requestDocuments(c.Request.Context(), by, org, req)
	})
}

// approveCheck approves a business check and takes the business live.
// @Summary Approve a business check
// @Description Compliance or admin. Approves a business check that is in review (submitted). In one step it marks the organization verified (kyb_status approved), activates a pending organization and moves each of its draft apps to live, so its live keys start working; its owners are emailed (business_verified) and its apps get the organization.business_check_changed and app.status_changed webhooks. Every step is written to the audit trails. Approving an approved check changes nothing; any other state answers 409.
// @Tags admin-business-checks
// @Produce json
// @Security StaffAuth
// @Param org_id path string true "Organization id"
// @Success 200 {object} CheckView
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller lacks the compliance role"
// @Failure 404 {object} httperror.Response "Organization not found, or it has not started a business check"
// @Failure 409 {object} httperror.Response "The check is not in review"
// @Router /admin/v1/organizations/{org_id}/business-check/approve [post]
func (h handler) approveCheck(c *gin.Context) {
	h.review(c, func(by caller, org uuid.UUID) (reviewedCheck, error) {
		return h.svc.decideCheck(c.Request.Context(), by, org, kybApproved, "", businesscheck.StatusSubmitted)
	})
}

// rejectCheck rejects a business check with a reason.
// @Summary Reject a business check
// @Description Compliance or admin. Rejects a business check that is in review or waiting for documents, with a reason the business sees in its console and in the email to its owners (business_rejected), and its apps get the organization.business_check_changed webhook. The business may then change the check and send it again. Rejecting a rejected check changes nothing; any other state answers 409.
// @Tags admin-business-checks
// @Accept json
// @Produce json
// @Security StaffAuth
// @Param org_id path string true "Organization id"
// @Param body body ReasonRequest true "Why the check is rejected"
// @Success 200 {object} CheckView
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller lacks the compliance role"
// @Failure 404 {object} httperror.Response "Organization not found, or it has not started a business check"
// @Failure 409 {object} httperror.Response "The check is not in review or waiting for documents"
// @Router /admin/v1/organizations/{org_id}/business-check/reject [post]
func (h handler) rejectCheck(c *gin.Context) {
	var req ReasonRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	h.review(c, func(by caller, org uuid.UUID) (reviewedCheck, error) {
		if _, err := requiredText("reason", req.Reason); err != nil {
			return reviewedCheck{}, err
		}
		return h.svc.decideCheck(c.Request.Context(), by, org, kybRejected, req.Reason, businesscheck.StatusSubmitted, businesscheck.StatusDocumentsNeeded)
	})
}

// documentLink makes a short-lived download link for one document.
// @Summary Make a download link for a document
// @Description Compliance or admin. Returns a link that downloads one document of an organization's business check for five minutes, without a staff token, so it can be opened in a browser. The files have no other address. Each call is written to the audit trails (business_check.document_opened) and makes a new link.
// @Tags admin-business-checks
// @Produce json
// @Security StaffAuth
// @Param org_id path string true "Organization id"
// @Param document_id path string true "Document id"
// @Success 200 {object} DocumentLinkView
// @Failure 401 {object} httperror.Response "Missing or invalid staff token"
// @Failure 403 {object} httperror.Response "Caller lacks the compliance role"
// @Failure 404 {object} httperror.Response "Organization or document not found"
// @Failure 503 {object} httperror.Response "Document storage is not set up"
// @Router /admin/v1/organizations/{org_id}/business-check/documents/{document_id}/link [post]
func (h handler) documentLink(c *gin.Context) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	if h.d.Documents == nil {
		h.d.Fail(c, businesscheck.ErrDocumentsNotConfigured)
		return
	}
	orgID, err := httpapi.ParamID(c, authn.OrgParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	documentID, err := httpapi.ParamID(c, documentParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	row, err := h.svc.openDocument(c.Request.Context(), by, orgID, documentID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	grant := documentGrant{DocumentID: row.ID, ExpiresAt: store.Now().Add(documentLinkTTL)}
	token, err := secret.SealToken(h.d.Sealer, grant)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	scheme := "http"
	if c.Request.TLS != nil || c.GetHeader(headerForwardedHTTP) == schemeHTTPS {
		scheme = schemeHTTPS
	}
	c.Header(headerCacheControl, "no-store")
	c.JSON(http.StatusOK, DocumentLinkView{URL: scheme + "://" + c.Request.Host + documentPath + token, ExpiresAt: grant.ExpiresAt})
}

// downloadDocument sends the file a download link names.
// @Summary Download a business check document
// @Description Sends the file a staff download link names, as an attachment with the file type the service detected at upload. The link carries its own sealed token and works for five minutes; an altered, expired or unknown link answers 404, as does a document removed since. No sign-in.
// @Tags admin-business-checks
// @Produce application/pdf
// @Produce png
// @Produce jpeg
// @Param token path string true "The token of a download link"
// @Success 200 {file} binary
// @Failure 404 {object} httperror.Response "The link is not valid or has expired"
// @Failure 503 {object} httperror.Response "Document storage is not set up"
// @Router /business-check-documents/{token} [get]
func (h handler) downloadDocument(c *gin.Context) {
	if h.d.Documents == nil {
		h.d.Fail(c, businesscheck.ErrDocumentsNotConfigured)
		return
	}
	var grant documentGrant
	if err := secret.OpenToken(h.d.Sealer, c.Param(tokenParam), &grant); err != nil || !grant.ExpiresAt.After(store.Now()) {
		h.d.Fail(c, errLinkExpired)
		return
	}
	row, err := businesscheck.LiveDocument(c.Request.Context(), h.d.DB.DB, grant.DocumentID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	data, err := h.d.Documents.Get(c.Request.Context(), row.ObjectKey)
	if err != nil {
		h.d.Fail(c, fmt.Errorf("platform: reading a document: %w", err))
		return
	}
	c.Header(headerDisposition, fmt.Sprintf("attachment; filename=%q", row.FileName))
	c.Header(headerNoSniff, "nosniff")
	c.Header(headerCacheControl, "no-store")
	c.Data(http.StatusOK, row.ContentType, data)
}
