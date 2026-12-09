// Serves the console routes of the business check. Each handler takes the member the sign-in checks saved on the
// request, reads the body, calls the service and answers the whole business check as JSON.

package businesscheck

import (
	"net/http"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// handler serves this package's routes on top of the service.
type handler struct {
	d   httpapi.Deps
	svc *Service
}

var errNotSignedIn = httperror.Unauthorized("unauthorized")

// callerOf returns the signed-in member acting on the organization named in the URL.
func callerOf(c *gin.Context) (Caller, error) {
	console, signedIn := authn.Console(c)
	org, member := authn.Org(c)
	if !signedIn || !member {
		return Caller{}, errNotSignedIn
	}
	return Caller{UserID: console.User.ID, Organization: org.Organization, Actor: authn.Actor(c)}, nil
}

// reply sends the business check with the given status, or the error.
func (h *handler) reply(c *gin.Context, status int, out Response, err error) {
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(status, out)
}

// get returns the organization's business check.
// @Summary Get the business check
// @Description Returns the organization's business check: its status (not_started, in_progress, submitted, documents_needed, approved or rejected), the business details, the owners and directors, the uploaded documents, what is still missing before it can be sent, what staff asked for and the reason of a rejection. An organization that has not started shows its own legal name and country. Live keys work only once the status is approved. Any member may call it.
// @Tags business-check
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Success 200 {object} Response
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/business-check [get]
func (h *handler) get(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.Get(c.Request.Context(), caller.Organization)
	h.reply(c, http.StatusOK, out, err)
}

// save stores the business details and the owners and directors.
// @Summary Save the business details
// @Description Saves the legal name, the country of registration (two-letter code) and the full list of owners and directors, each with a full name and the role owner or director. The first save starts the check (in_progress). Allowed until the check is sent, again when staff ask for more documents and after a rejection; otherwise it answers 409. Needs the admin role. Sending the same values again changes nothing.
// @Tags business-check
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param body body SaveRequest true "The business details"
// @Success 200 {object} Response
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Admin role needed"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 409 {object} httperror.Response "The check is in review or already decided"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/business-check [put]
func (h *handler) save(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req SaveRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.Save(c.Request.Context(), caller, req)
	h.reply(c, http.StatusOK, out, err)
}

// addDocument stores one uploaded document.
// @Summary Upload a document
// @Description Adds one document to the business check. kind is certificate_of_incorporation, proof_of_address (both required before sending) or other. The file travels as standard base64 in content_base64 and may be at most 5 MB. The service works out the file type from the bytes and accepts only PDF, PNG and JPEG. The file is kept in a private store and is never given a public link. Allowed while the check can be changed; otherwise it answers 409. Needs the admin role. Uploading the same file of the same kind again adds nothing and answers 200 instead of 201. A check holds at most 20 documents.
// @Tags business-check
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param body body UploadRequest true "The document"
// @Success 200 {object} Response "The same file was already uploaded"
// @Success 201 {object} Response
// @Failure 400 {object} httperror.Response "Invalid body"
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Admin role needed"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 409 {object} httperror.Response "The check is in review or already decided"
// @Failure 413 {object} httperror.Response "The document is larger than 5 MB"
// @Failure 415 {object} httperror.Response "The document is not a PDF, PNG or JPEG file"
// @Failure 422 {object} httperror.Response "The check already holds 20 documents"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 503 {object} httperror.Response "Document storage is not set up"
// @Router /console/v1/organizations/{org_id}/business-check/documents [post]
func (h *handler) addDocument(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req UploadRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	out, added, err := h.svc.AddDocument(c.Request.Context(), caller, req)
	h.reply(c, httpapi.CreatedStatus(added), out, err)
}

// removeDocument takes one document off the business check.
// @Summary Remove a document
// @Description Takes a document off the business check and deletes its file. Allowed while the check can be changed; otherwise it answers 409. Needs the admin role. Removing a document that is already removed changes nothing.
// @Tags business-check
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param document_id path string true "Document id"
// @Success 200 {object} Response
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Admin role needed"
// @Failure 404 {object} httperror.Response "Unknown organization, document, or not a member"
// @Failure 409 {object} httperror.Response "The check is in review or already decided"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/business-check/documents/{document_id}/remove [post]
func (h *handler) removeDocument(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	id, err := httpapi.ParamID(c, documentParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.RemoveDocument(c.Request.Context(), caller, id)
	h.reply(c, http.StatusOK, out, err)
}

// submit sends the business check to UltraFinance for review.
// @Summary Send the business check for review
// @Description Sends the business check to UltraFinance. It needs at least one owner or director, a certificate of incorporation and a proof of address; otherwise it answers 422 naming what is missing. The check is then locked while in review, the organization's kyb_status becomes in_review and its owners are emailed and its apps get the organization.business_check_changed webhook. Needs the admin role. Sending a check that is already in review or approved changes nothing.
// @Tags business-check
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Success 200 {object} Response
// @Failure 401 {object} httperror.Response "Not signed in"
// @Failure 403 {object} httperror.Response "Admin role needed"
// @Failure 404 {object} httperror.Response "Unknown organization or not a member"
// @Failure 422 {object} httperror.Response "Details or documents are missing"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Router /console/v1/organizations/{org_id}/business-check/submit [post]
func (h *handler) submit(c *gin.Context) {
	caller, err := callerOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out, err := h.svc.Submit(c.Request.Context(), caller)
	h.reply(c, http.StatusOK, out, err)
}
