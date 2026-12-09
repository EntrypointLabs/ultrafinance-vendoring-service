// The request and reply shapes of the business check routes, shared by the console and the staff routes, and the
// functions that build a reply from the stored rows.

package businesscheck

import (
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// dateLayout is how a day without a time is written in requests and replies.
const dateLayout = "2006-01-02"

// Person is one owner or director of the business.
type Person struct {
	FullName string `json:"full_name" binding:"required,max=200"`
	Role     string `json:"role" binding:"required,oneof=owner director"`
}

// SaveRequest is the body sent to save the business details: the legal name, the country of registration as a two-letter code, and the owners and directors.
type SaveRequest struct {
	LegalName             string   `json:"legal_name" binding:"required,max=200"`
	CountryOfRegistration string   `json:"country_of_registration" binding:"required,iso3166_1_alpha2"`
	People                []Person `json:"people" binding:"max=20,dive"`
}

// UploadRequest is the body sent to add one document: what it is, its file name and its bytes in standard base64.
type UploadRequest struct {
	Kind          string `json:"kind" binding:"required,oneof=certificate_of_incorporation proof_of_address other"`
	FileName      string `json:"file_name" binding:"required,max=255"`
	ContentBase64 string `json:"content_base64" binding:"required"`
}

// DocumentResponse is one uploaded document as shown to the business and to staff; the file itself is never linked here.
type DocumentResponse struct {
	ID          uuid.UUID `json:"id"`
	Kind        string    `json:"kind"`
	FileName    string    `json:"file_name"`
	ContentType string    `json:"content_type"`
	SizeBytes   int       `json:"size_bytes"`
	UploadedAt  time.Time `json:"uploaded_at"`
}

// Response is an organization's business check: where it stands, what was entered, what is still missing before it can be sent, and what staff asked for or decided.
type Response struct {
	Status                string             `json:"status" enums:"not_started,in_progress,submitted,documents_needed,approved,rejected"`
	Editable              bool               `json:"editable"`
	LegalName             string             `json:"legal_name"`
	CountryOfRegistration string             `json:"country_of_registration"`
	People                []Person           `json:"people"`
	Documents             []DocumentResponse `json:"documents"`
	Missing               []string           `json:"missing"`
	DocumentsNeeded       *string            `json:"documents_needed,omitempty"`
	UploadBy              *string            `json:"upload_by,omitempty"`
	RejectionReason       *string            `json:"rejection_reason,omitempty"`
	SubmittedAt           *time.Time         `json:"submitted_at,omitempty"`
	DecidedAt             *time.Time         `json:"decided_at,omitempty"`
	UpdatedAt             time.Time          `json:"updated_at"`
}

// NewResponse builds the reply for an organization's business check; without a stored check it shows the organization's own details and the outcome staff recorded on it.
func NewResponse(org model.Organization, check model.BusinessCheck, found bool, documents []model.BusinessCheckDocument) Response {
	status := StatusOf(org, check, found)
	out := Response{
		Status:                status,
		Editable:              Editable(status),
		LegalName:             org.LegalName,
		CountryOfRegistration: org.CountryOfRegistration,
		People:                []Person{},
		Documents:             make([]DocumentResponse, 0, len(documents)),
		Missing:               []string{},
		UpdatedAt:             org.UpdatedAt,
	}
	for _, d := range documents {
		out.Documents = append(out.Documents, DocumentResponse{ID: d.ID, Kind: d.Kind, FileName: d.FileName, ContentType: d.ContentType, SizeBytes: d.SizeBytes, UploadedAt: d.CreatedAt})
	}
	if found {
		out.LegalName, out.CountryOfRegistration, out.UpdatedAt = check.LegalName, check.CountryOfRegistration, check.UpdatedAt
		out.DocumentsNeeded, out.RejectionReason = check.DocumentsNeeded, check.RejectionReason
		out.SubmittedAt, out.DecidedAt = check.SubmittedAt, check.DecidedAt
		if check.UploadBy != nil {
			day := check.UploadBy.Format(dateLayout)
			out.UploadBy = &day
		}
		for _, p := range check.People {
			out.People = append(out.People, Person{FullName: p.FullName, Role: p.Role})
		}
	}
	if out.Editable {
		out.Missing = missing(out.People, documents)
	}
	return out
}

// missing lists what a business check still needs before it can be sent: at least one owner or director and one of each required document.
func missing(people []Person, documents []model.BusinessCheckDocument) []string {
	out := []string{}
	if len(people) == 0 {
		out = append(out, missingPeople)
	}
	for _, kind := range []string{KindCertificate, KindProofOfAddress} {
		if !slices.ContainsFunc(documents, func(d model.BusinessCheckDocument) bool { return d.Kind == kind }) {
			out = append(out, kind)
		}
	}
	return out
}
