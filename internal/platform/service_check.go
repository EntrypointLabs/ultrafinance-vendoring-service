// Staff rules for reviewing business checks: list and read them, ask for more documents, approve or reject, and
// note each document a staff member opens. A decision locks the organization, is refused from a state it does not
// fit, changes nothing when repeated, and is written to the organization's trail and the platform trail.

package platform

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/email"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/businesscheck"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/notice"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// uploadByLayout is how the day to upload by is written in a request.
const uploadByLayout = "2006-01-02"

var errNoCheck = httperror.NotFound("this organization has not started a business check")

// reviewedCheck is one organization's business check with its documents, as the staff routes read it.
type reviewedCheck struct {
	Org       model.Organization
	Check     model.BusinessCheck
	Found     bool
	Documents []model.BusinessCheckDocument
}

// listChecks returns one page of business checks, newest organization first, each with its organization and documents, and one extra row to show whether more follow.
func (s *service) listChecks(ctx context.Context, status string, page store.Page) ([]reviewedCheck, error) {
	after, err := afterID(page, func(publicID uuid.UUID) (int, error) {
		org, err := s.repo.orgByPublicID(ctx, s.db, publicID, false)
		return org.ID, err
	})
	if err != nil {
		return nil, err
	}
	checks, err := businesscheck.List(ctx, s.db, status, after, page.Limit+1)
	if err != nil {
		return nil, err
	}
	ids := make([]int, 0, len(checks))
	for _, check := range checks {
		ids = append(ids, check.OrganizationID)
	}
	orgs, err := s.repo.orgsByIDs(ctx, s.db, ids)
	if err != nil {
		return nil, err
	}
	documents, err := businesscheck.LiveDocuments(ctx, s.db, ids...)
	if err != nil {
		return nil, err
	}
	byID := make(map[int]model.Organization, len(orgs))
	for _, org := range orgs {
		byID[org.ID] = org
	}
	out := make([]reviewedCheck, 0, len(checks))
	for _, check := range checks {
		row := reviewedCheck{Org: byID[check.OrganizationID], Check: check, Found: true, Documents: []model.BusinessCheckDocument{}}
		for _, d := range documents {
			if d.OrganizationID == check.OrganizationID {
				row.Documents = append(row.Documents, d)
			}
		}
		out = append(out, row)
	}
	return out, nil
}

// showCheck returns one organization's business check with its documents; an organization that never started one shows the outcome recorded on it.
func (s *service) showCheck(ctx context.Context, publicID uuid.UUID) (reviewedCheck, error) {
	org, err := s.repo.orgByPublicID(ctx, s.db, publicID, false)
	if err != nil {
		return reviewedCheck{}, err
	}
	return s.readCheck(ctx, s.db, org)
}

// readCheck loads an organization's check and documents as the given connection sees them.
func (s *service) readCheck(ctx context.Context, db bun.IDB, org model.Organization) (reviewedCheck, error) {
	out := reviewedCheck{Org: org}
	var err error
	if out.Check, out.Found, err = businesscheck.Find(ctx, db, org.ID); err != nil {
		return out, err
	}
	out.Documents, err = businesscheck.LiveDocuments(ctx, db, org.ID)
	return out, err
}

// reviewCheck locks an organization, hands its started check to change inside one transaction and returns the check as it then stands.
func (s *service) reviewCheck(ctx context.Context, publicID uuid.UUID, change func(ctx context.Context, tx bun.Tx, org model.Organization, check model.BusinessCheck) (model.Organization, error)) (reviewedCheck, error) {
	var out reviewedCheck
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		org, err := s.repo.orgByPublicID(ctx, tx, publicID, true)
		if err != nil {
			return err
		}
		check, found, err := businesscheck.Find(ctx, tx, org.ID)
		if err != nil {
			return err
		}
		if !found {
			return errNoCheck
		}
		if org, err = change(ctx, tx, org, check); err != nil {
			return err
		}
		out, err = s.readCheck(ctx, tx, org)
		return err
	})
	return out, err
}

// decideCheck approves or rejects a business check: an approval needs a check in review, a rejection one in review or waiting for documents, and the same decision again changes nothing.
func (s *service) decideCheck(ctx context.Context, by caller, publicID uuid.UUID, to, reason string, from ...string) (reviewedCheck, error) {
	reason = strings.TrimSpace(reason)
	return s.reviewCheck(ctx, publicID, func(ctx context.Context, tx bun.Tx, org model.Organization, check model.BusinessCheck) (model.Organization, error) {
		if check.Status == to {
			return org, nil
		}
		allowed := false
		for _, status := range from {
			allowed = allowed || check.Status == status
		}
		if !allowed {
			return org, httperror.Conflict("a business check that is " + check.Status + " cannot be " + to)
		}
		return s.applyKYB(ctx, tx, by, org, to, org.KYBCaseRef, reason)
	})
}

// requestDocuments asks a business for more documents on a check in review, unlocks the check for it and emails its owners what is needed; the same ask again changes nothing.
func (s *service) requestDocuments(ctx context.Context, by caller, publicID uuid.UUID, req RequestDocumentsRequest) (reviewedCheck, error) {
	needed, err := requiredText("needed", req.Needed)
	if err != nil {
		return reviewedCheck{}, err
	}
	var uploadBy *time.Time
	if req.UploadBy != "" {
		day, err := time.Parse(uploadByLayout, req.UploadBy)
		if err != nil {
			return reviewedCheck{}, httperror.BadRequest("upload_by must be a day written as YYYY-MM-DD")
		}
		uploadBy = &day
	}
	return s.reviewCheck(ctx, publicID, func(ctx context.Context, tx bun.Tx, org model.Organization, check model.BusinessCheck) (model.Organization, error) {
		now := store.Now()
		next, changed, err := businesscheck.AskForDocuments(ctx, tx, check, needed, uploadBy, now)
		if err != nil || !changed {
			return org, err
		}
		event := audit.Org(org.ID, by.Actor, "business_check.documents_requested", targetCheck, org.PublicID.String()).
			With(map[string]string{"status": check.Status}, map[string]string{"status": next.Status, "upload_by": req.UploadBy}).
			Because(needed)
		if err := record(ctx, tx, withPlatform(event)...); err != nil {
			return org, err
		}
		data := map[string]any{"Org": org.DisplayName, "Needed": needed, "UploadBy": req.UploadBy}
		return org, notice.ToOwners(ctx, tx, org.ID, email.BusinessDocumentsNeeded, fmt.Sprintf("%s:%d", org.PublicID, now.UnixMicro()), data)
	})
}

// openDocument returns one live document of an organization's check and writes to both trails that the staff member asked to open it.
func (s *service) openDocument(ctx context.Context, by caller, publicID, documentID uuid.UUID) (model.BusinessCheckDocument, error) {
	var out model.BusinessCheckDocument
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		org, err := s.repo.orgByPublicID(ctx, tx, publicID, false)
		if err != nil {
			return err
		}
		if out, err = businesscheck.DocumentOf(ctx, tx, org.ID, documentID); err != nil {
			return err
		}
		if out.RemovedAt != nil {
			return httperror.NotFound("document not found")
		}
		event := audit.Org(org.ID, by.Actor, "business_check.document_opened", targetDocument, out.ID.String())
		return record(ctx, tx, withPlatform(event)...)
	})
	return out, err
}
