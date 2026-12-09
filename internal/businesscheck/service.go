// Package businesscheck holds the business check (KYB) an organization passes before it may go live. The business
// saves its details, uploads documents into a private bucket and sends the check; it can change it until it is sent
// and again when staff ask for more documents or reject it. Staff decide through package platform, which uses the
// exported helpers here. Every change locks the organization row and writes its audit event in the same transaction.
package businesscheck

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/email"
	"github.com/EntrypointLabs/ultrafinance-kit/filestore"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/notice"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the states a business check moves through; not_started is an organization with no check yet.
const (
	StatusNotStarted      = "not_started"
	StatusInProgress      = "in_progress"
	StatusSubmitted       = "submitted"
	StatusDocumentsNeeded = "documents_needed"
	StatusApproved        = "approved"
	StatusRejected        = "rejected"
)

// These are the kinds of document a business can upload; the first two are required.
const (
	KindCertificate    = "certificate_of_incorporation"
	KindProofOfAddress = "proof_of_address"
	KindOther          = "other"
)

// These are the outcomes kept on the organization row, which every service reads.
const (
	kybNotStarted = "not_started"
	kybInReview   = "in_review"
	kybApproved   = "approved"
	kybRejected   = "rejected"
)

// These are the limits on an upload, the audit names this package writes and the name of the missing people step.
const (
	MaxDocumentBytes       = 5 << 20
	MaxUploadBodyBytes     = 8 << 20
	maxDocuments           = 20
	maxFileNameRunes       = 200
	organizationClosed     = "closed"
	missingPeople          = "people"
	actionUpdated          = "business_check.updated"
	actionSubmitted        = "business_check.submitted"
	actionDocumentAdded    = "business_check.document_added"
	actionDocumentRemoved  = "business_check.document_removed"
	targetCheck            = "business_check"
	targetDocument         = "business_check_document"
	CodeDocumentsNotSet    = "documents_not_configured"
	codePayloadTooLarge    = "payload_too_large"
	codeUnsupportedContent = "unsupported_document_type"
)

// allowedContentTypes lists the file types a document may be, as detected from its bytes.
var allowedContentTypes = []string{"application/pdf", "image/png", "image/jpeg"}

var ErrDocumentsNotConfigured = httperror.Unavailable(CodeDocumentsNotSet, "document storage is not set up, so documents cannot be uploaded or opened")

var errNoDocument = httperror.NotFound("document not found")

var errLocked = httperror.Conflict("the business check is in review or already decided and cannot be changed")

// Service holds the rules a business follows when it fills in and sends its business check.
type Service struct {
	db    *bun.DB
	files filestore.PrivateStore
	log   *zap.Logger
}

// Caller is the signed-in member acting on the organization named in the URL.
type Caller struct {
	UserID       uuid.UUID
	Organization model.Organization
	Actor        audit.Actor
}

// detailsSnapshot is the part of the business details written to the audit trail; people are counted, never named.
type detailsSnapshot struct {
	Status                string `json:"status"`
	LegalName             string `json:"legal_name"`
	CountryOfRegistration string `json:"country_of_registration"`
	People                int    `json:"people"`
}

// documentSnapshot is the part of a document written to the audit trail.
type documentSnapshot struct {
	Kind        string `json:"kind"`
	FileName    string `json:"file_name"`
	ContentType string `json:"content_type"`
	SizeBytes   int    `json:"size_bytes"`
	SHA256      string `json:"sha256"`
}

// NewService returns a service that stores rows in db and files in files, which is nil when no bucket is set up.
func NewService(db *bun.DB, files filestore.PrivateStore, log *zap.Logger) *Service {
	return &Service{db: db, files: files, log: log}
}

// StatusOf returns where an organization's business check stands: its check's own status, or without one the outcome staff recorded on the organization.
func StatusOf(org model.Organization, check model.BusinessCheck, found bool) string {
	if found {
		return check.Status
	}
	switch org.KYBStatus {
	case kybInReview:
		return StatusSubmitted
	case kybApproved:
		return StatusApproved
	case kybRejected:
		return StatusRejected
	}
	return StatusNotStarted
}

// Editable reports whether the business may change a check in the given status: before it is sent, when staff asked for more documents, and after a rejection.
func Editable(status string) bool {
	return slices.Contains([]string{StatusNotStarted, StatusInProgress, StatusDocumentsNeeded, StatusRejected}, status)
}

// snapshotOf returns the audited part of a business check.
func snapshotOf(check model.BusinessCheck) detailsSnapshot {
	return detailsSnapshot{Status: check.Status, LegalName: check.LegalName, CountryOfRegistration: check.CountryOfRegistration, People: len(check.People)}
}

// Get returns the organization's business check as the console shows it.
func (s *Service) Get(ctx context.Context, org model.Organization) (Response, error) {
	return s.read(ctx, s.db, org)
}

// read builds the reply for an organization's business check from the rows the given connection sees.
func (s *Service) read(ctx context.Context, db bun.IDB, org model.Organization) (Response, error) {
	check, found, err := Find(ctx, db, org.ID)
	if err != nil {
		return Response{}, err
	}
	documents, err := LiveDocuments(ctx, db, org.ID)
	if err != nil {
		return Response{}, err
	}
	return NewResponse(org, check, found, documents), nil
}

// open locks the organization and returns its check, started now when it has none, or a conflict when the business may not change it.
func (s *Service) open(ctx context.Context, tx bun.IDB, by Caller, now time.Time) (model.Organization, model.BusinessCheck, error) {
	org, err := lockOrganization(ctx, tx, by.Organization.ID)
	if err != nil {
		return org, model.BusinessCheck{}, err
	}
	check, found, err := Find(ctx, tx, org.ID)
	if err != nil {
		return org, check, err
	}
	if org.Status == organizationClosed || !Editable(StatusOf(org, check, found)) {
		return org, check, errLocked
	}
	if found {
		return org, check, nil
	}
	check = model.BusinessCheck{
		OrganizationID:        org.ID,
		Status:                StatusInProgress,
		LegalName:             org.LegalName,
		CountryOfRegistration: org.CountryOfRegistration,
		People:                []model.BusinessPerson{},
		UpdatedBy:             &by.UserID,
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	return org, check, insertCheck(ctx, tx, &check)
}

// Save stores the legal name, country and owners and directors; the same values again write nothing.
func (s *Service) Save(ctx context.Context, by Caller, req SaveRequest) (Response, error) {
	legalName := strings.TrimSpace(req.LegalName)
	if legalName == "" {
		return Response{}, httperror.BadRequest("legal_name must not be blank")
	}
	people := make([]model.BusinessPerson, 0, len(req.People))
	for _, p := range req.People {
		name := strings.TrimSpace(p.FullName)
		if name == "" {
			return Response{}, httperror.BadRequest("full_name must not be blank")
		}
		people = append(people, model.BusinessPerson{FullName: name, Role: p.Role})
	}
	var out Response
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		now := store.Now()
		org, check, err := s.open(ctx, tx, by, now)
		if err != nil {
			return err
		}
		next := check
		next.LegalName, next.CountryOfRegistration, next.People = legalName, req.CountryOfRegistration, people
		unchanged := next.LegalName == check.LegalName && next.CountryOfRegistration == check.CountryOfRegistration && slices.Equal(next.People, check.People)
		if !unchanged {
			next.UpdatedBy, next.UpdatedAt = &by.UserID, now
			if err := saveCheck(ctx, tx, &next, "legal_name", "country_of_registration", "people", "updated_by", "updated_at"); err != nil {
				return err
			}
			event := audit.Org(org.ID, by.Actor, actionUpdated, targetCheck, org.PublicID.String()).With(snapshotOf(check), snapshotOf(next))
			if err := audit.Record(ctx, tx, event); err != nil {
				return err
			}
		}
		out, err = s.read(ctx, tx, org)
		return err
	})
	return out, err
}

// AddDocument checks an uploaded file, stores it in the private bucket and lists it on the check; the same file of the same kind again adds nothing and reports false.
func (s *Service) AddDocument(ctx context.Context, by Caller, req UploadRequest) (Response, bool, error) {
	if s.files == nil {
		return Response{}, false, ErrDocumentsNotConfigured
	}
	data, err := base64.StdEncoding.DecodeString(req.ContentBase64)
	if err != nil {
		return Response{}, false, httperror.BadRequest("content_base64 must be standard base64")
	}
	if len(data) == 0 {
		return Response{}, false, httperror.BadRequest("the document is empty")
	}
	if len(data) > MaxDocumentBytes {
		return Response{}, false, httperror.New(http.StatusRequestEntityTooLarge, codePayloadTooLarge, "a document may be at most 5 MB")
	}
	contentType := http.DetectContentType(data)
	if !slices.Contains(allowedContentTypes, contentType) {
		return Response{}, false, httperror.New(http.StatusUnsupportedMediaType, codeUnsupportedContent, "a document must be a PDF, PNG or JPEG file")
	}
	fileName := cleanFileName(req.FileName)
	if fileName == "" {
		return Response{}, false, httperror.BadRequest("file_name must not be blank")
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	var out Response
	var added bool
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		now := store.Now()
		org, _, err := s.open(ctx, tx, by, now)
		if err != nil {
			return err
		}
		documents, err := LiveDocuments(ctx, tx, org.ID)
		if err != nil {
			return err
		}
		same := func(d model.BusinessCheckDocument) bool { return d.Kind == req.Kind && d.SHA256 == digest }
		if !slices.ContainsFunc(documents, same) {
			if len(documents) >= maxDocuments {
				return httperror.Unprocessable("a business check holds at most 20 documents; remove one first")
			}
			row := model.BusinessCheckDocument{
				ID:             store.NewID(),
				OrganizationID: org.ID,
				Kind:           req.Kind,
				FileName:       fileName,
				ContentType:    contentType,
				SizeBytes:      len(data),
				SHA256:         digest,
				ObjectKey:      path.Join(org.PublicID.String(), req.Kind, digest),
				UploadedBy:     by.UserID,
				CreatedAt:      now,
			}
			if err := s.files.Put(ctx, row.ObjectKey, data, contentType); err != nil {
				return fmt.Errorf("businesscheck: storing a document: %w", err)
			}
			if err := insertDocument(ctx, tx, &row); err != nil {
				return err
			}
			after := documentSnapshot{Kind: row.Kind, FileName: row.FileName, ContentType: row.ContentType, SizeBytes: row.SizeBytes, SHA256: row.SHA256}
			if err := audit.Record(ctx, tx, audit.Org(org.ID, by.Actor, actionDocumentAdded, targetDocument, row.ID.String()).With(nil, after)); err != nil {
				return err
			}
			added = true
		}
		out, err = s.read(ctx, tx, org)
		return err
	})
	return out, added, err
}

// RemoveDocument takes a document off the check and deletes its file; a document already removed is left alone.
func (s *Service) RemoveDocument(ctx context.Context, by Caller, id uuid.UUID) (Response, error) {
	var out Response
	var removedKey string
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		now := store.Now()
		org, _, err := s.open(ctx, tx, by, now)
		if err != nil {
			return err
		}
		row, err := DocumentOf(ctx, tx, org.ID, id)
		if err != nil {
			return err
		}
		if row.RemovedAt == nil {
			if err := removeDocument(ctx, tx, row.ID, now); err != nil {
				return err
			}
			before := documentSnapshot{Kind: row.Kind, FileName: row.FileName, ContentType: row.ContentType, SizeBytes: row.SizeBytes, SHA256: row.SHA256}
			if err := audit.Record(ctx, tx, audit.Org(org.ID, by.Actor, actionDocumentRemoved, targetDocument, row.ID.String()).With(before, nil)); err != nil {
				return err
			}
			removedKey = row.ObjectKey
		}
		out, err = s.read(ctx, tx, org)
		return err
	})
	if err == nil && removedKey != "" && s.files != nil {
		if delErr := s.files.Delete(ctx, removedKey); delErr != nil {
			s.log.Warn("businesscheck: a removed document's file was not deleted", zap.String("document_id", id.String()), zap.Error(delErr))
		}
	}
	return out, err
}

// Submit sends a complete check to staff, marks the organization as in review and emails its owners; a check already sent or approved is left alone.
func (s *Service) Submit(ctx context.Context, by Caller) (Response, error) {
	var out Response
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		org, err := lockOrganization(ctx, tx, by.Organization.ID)
		if err != nil {
			return err
		}
		if out, err = s.read(ctx, tx, org); err != nil {
			return err
		}
		if out.Status == StatusSubmitted || out.Status == StatusApproved {
			return nil
		}
		if out.Status == StatusNotStarted || org.Status == organizationClosed {
			return httperror.Unprocessable("save your business details and upload your documents before sending them")
		}
		if len(out.Missing) > 0 {
			return httperror.Unprocessable("still needed before sending: " + strings.Join(out.Missing, ", "))
		}
		check, _, err := Find(ctx, tx, org.ID)
		if err != nil {
			return err
		}
		now := store.Now()
		next := check
		next.Status, next.SubmittedAt, next.UpdatedBy, next.UpdatedAt = StatusSubmitted, &now, &by.UserID, now
		next.DocumentsNeeded, next.UploadBy, next.RejectionReason, next.DecidedAt, next.DecidedBy = nil, nil, nil, nil, nil
		if err := saveCheck(ctx, tx, &next, "status", "submitted_at", "updated_by", "updated_at", "documents_needed", "upload_by", "rejection_reason", "decided_at", "decided_by"); err != nil {
			return err
		}
		if err := setOrganizationKYB(ctx, tx, org.ID, kybInReview, now); err != nil {
			return err
		}
		event := audit.Org(org.ID, by.Actor, actionSubmitted, targetCheck, org.PublicID.String()).With(snapshotOf(check), snapshotOf(next))
		if err := audit.Record(ctx, tx, event); err != nil {
			return err
		}
		data := map[string]any{"Org": org.DisplayName, "LegalName": next.LegalName, "Country": next.CountryOfRegistration, "At": email.FormatTime(now)}
		if err := notice.ToOwners(ctx, tx, org.ID, email.BusinessSubmitted, fmt.Sprintf("%s:%d", org.PublicID, now.UnixMicro()), data); err != nil {
			return err
		}
		previous := org.KYBStatus
		org.KYBStatus, org.UpdatedAt = kybInReview, now
		if err := credential.QueueBusinessCheckEvent(ctx, tx, org, previous); err != nil {
			return err
		}
		out, err = s.read(ctx, tx, org)
		return err
	})
	return out, err
}

// RecordOutcome brings an organization's check in line with the outcome staff recorded on the organization; an organization without a check is left alone.
func RecordOutcome(ctx context.Context, tx bun.IDB, organizationID int, kybStatus, reason string, staffID uuid.UUID, now time.Time) error {
	check, found, err := Find(ctx, tx, organizationID)
	if err != nil || !found {
		return err
	}
	check.UpdatedAt = now
	check.DocumentsNeeded, check.UploadBy, check.RejectionReason, check.DecidedAt, check.DecidedBy = nil, nil, nil, nil, nil
	switch kybStatus {
	case kybApproved:
		check.Status, check.DecidedAt, check.DecidedBy = StatusApproved, &now, &staffID
	case kybRejected:
		check.Status, check.DecidedAt, check.DecidedBy, check.RejectionReason = StatusRejected, &now, &staffID, &reason
	case kybInReview:
		check.Status = StatusSubmitted
	default:
		check.Status = StatusInProgress
	}
	return saveCheck(ctx, tx, &check, "status", "updated_at", "documents_needed", "upload_by", "rejection_reason", "decided_at", "decided_by")
}

// AskForDocuments moves a sent check to documents_needed with what staff asked for and by when, and reports whether anything changed; asking for the same again changes nothing.
func AskForDocuments(ctx context.Context, tx bun.IDB, check model.BusinessCheck, needed string, uploadBy *time.Time, now time.Time) (model.BusinessCheck, bool, error) {
	sameDay := (uploadBy == nil) == (check.UploadBy == nil) && (uploadBy == nil || uploadBy.Equal(*check.UploadBy))
	if check.Status == StatusDocumentsNeeded && check.DocumentsNeeded != nil && *check.DocumentsNeeded == needed && sameDay {
		return check, false, nil
	}
	if check.Status != StatusSubmitted && check.Status != StatusDocumentsNeeded {
		return check, false, httperror.Conflict("more documents can only be asked for while a business check is in review")
	}
	check.Status, check.DocumentsNeeded, check.UploadBy, check.UpdatedAt = StatusDocumentsNeeded, &needed, uploadBy, now
	return check, true, saveCheck(ctx, tx, &check, "status", "documents_needed", "upload_by", "updated_at")
}

// cleanFileName keeps the last path part of an uploaded file's name without control characters, cut to a sane length.
func cleanFileName(name string) string {
	name = path.Base(strings.ReplaceAll(name, `\`, "/"))
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '"' {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if name == "." || name == "/" {
		return ""
	}
	if runes := []rune(name); len(runes) > maxFileNameRunes {
		name = string(runes[:maxFileNameRunes])
	}
	return name
}
