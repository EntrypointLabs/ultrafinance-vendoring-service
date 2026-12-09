// Tests the console routes of the business check on the real router and a real Postgres with an in-memory document
// store: the whole path from not started to sent, the upload checks, repeats that change nothing, who may write,
// the lock while in review, and what staff outcomes do to the check.

package businesscheck

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/email"
	"github.com/EntrypointLabs/ultrafinance-kit/filestore"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/EntrypointLabs/ultrafinance-kit/postgres"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/config"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/testdb"
)

// These are small files whose first bytes mark them as a PDF, a PNG, a JPEG and a program.
var (
	pdfFile  = []byte("%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n")
	pngFile  = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01")
	jpegFile = []byte("\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01")
	exeFile  = []byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff")
)

// console is the real router on a fresh database with one pending organization, an in-memory document store, an admin's session and a viewer's session.
type console struct {
	engine *gin.Engine
	db     *postgres.DB
	files  *filestore.MemoryPrivateStore
	org    model.Organization
	admin  string
	viewer string
	path   string
}

// newConsole builds the router with the business check routes and seeds the organization and its two members.
func newConsole(t *testing.T, files filestore.PrivateStore) console {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db := testdb.New(t)
	fetcher, err := auth.NewJWKSFetcher(auth.Issuer{Name: "test-staff", JWKSURL: "https://issuer.invalid/jwks.json", Kind: auth.User})
	require.NoError(t, err)
	guards := authn.NewGuards(db.DB, auth.NewVerifier(fetcher), authn.Config{
		Audience: "test", StaffIssuer: "test-staff", MFAWindow: time.Minute, RateLimitRPS: 10000, RateLimitBurst: 10000,
		IdempotencyTTL: time.Hour, KeyStore: middleware.NewMemoryIdempotencyStore(100),
	})
	cfg := config.Config{Server: config.Server{RequestTimeout: 30 * time.Second, MaxBodyBytes: 1 << 20}}
	engine := gin.New()
	httpapi.Register(engine, httpapi.Deps{DB: db, Log: zap.NewNop(), Cfg: cfg, Errors: httpapi.NewErrorMapper(), Documents: files}, guards, "{}", Register)
	org := testdb.Organization(t, db)
	_, err = db.NewUpdate().Model((*model.Organization)(nil)).Set("status = 'pending'").Where("id = ?", org.ID).Exec(context.Background())
	require.NoError(t, err)
	out := console{engine: engine, db: db, org: org, path: "/console/v1/organizations/" + org.PublicID.String() + "/business-check"}
	if memory, ok := files.(*filestore.MemoryPrivateStore); ok {
		out.files = memory
	}
	out.admin = out.session(t, authn.RoleOwner)
	out.viewer = out.session(t, authn.RoleViewer)
	return out
}

// session adds a member with the given role and returns a session token of theirs.
func (c console) session(t *testing.T, role string) string {
	t.Helper()
	user := testdb.ConsoleUser(t, c.db)
	testdb.Member(t, c.db, c.org, user, role)
	token := authn.SessionTokenPrefix + secret.Token(32)
	row := model.ConsoleSession{ID: store.NewID(), ConsoleUserID: user.ID, TokenHash: secret.Hash(token), ExpiresAt: time.Now().Add(time.Hour)}
	_, err := c.db.NewInsert().Model(&row).Exec(context.Background())
	require.NoError(t, err)
	return token
}

// call sends one request with a session token and returns the status and the decoded business check.
func (c console) call(t *testing.T, token, method, path string, body any) (int, Response, string) {
	t.Helper()
	var payload bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&payload).Encode(body))
	}
	req := httptest.NewRequest(method, c.path+path, &payload)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	c.engine.ServeHTTP(rec, req)
	var out Response
	if rec.Code < http.StatusBadRequest {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	}
	return rec.Code, out, rec.Body.String()
}

// upload sends one document and returns the status and the business check.
func (c console) upload(t *testing.T, kind, name string, data []byte) (int, Response, string) {
	t.Helper()
	return c.call(t, c.admin, http.MethodPost, "/documents", UploadRequest{Kind: kind, FileName: name, ContentBase64: base64.StdEncoding.EncodeToString(data)})
}

// count returns how many rows a query counts.
func (c console) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	require.NoError(t, c.db.NewRaw(query, args...).Scan(context.Background(), &n))
	return n
}

// kyb returns the organization's business check outcome as stored.
func (c console) kyb(t *testing.T) string {
	t.Helper()
	var status string
	require.NoError(t, c.db.NewRaw("select kyb_status from organization where id = ?", c.org.ID).Scan(context.Background(), &status))
	return status
}

// TestBusinessCheckFlow walks a business from not started through saving details, uploading documents and sending, and checks the lock, the repeats, the stored files, the audit trail and the email.
func TestBusinessCheckFlow(t *testing.T) {
	c := newConsole(t, filestore.NewMemoryPrivateStore())

	status, got, _ := c.call(t, c.viewer, http.MethodGet, "", nil)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, StatusNotStarted, got.Status)
	require.True(t, got.Editable)
	require.Equal(t, "Test Org Ltd", got.LegalName)
	require.Equal(t, []string{missingPeople, KindCertificate, KindProofOfAddress}, got.Missing)

	status, _, body := c.call(t, c.admin, http.MethodPost, "/submit", nil)
	require.Equal(t, http.StatusUnprocessableEntity, status, body)

	details := SaveRequest{LegalName: " Kora Markets Ltd ", CountryOfRegistration: "PT", People: []Person{{FullName: "Ada Obi", Role: "owner"}, {FullName: "Sam Reis", Role: "director"}}}
	status, got, body = c.call(t, c.admin, http.MethodPut, "", details)
	require.Equal(t, http.StatusOK, status, body)
	require.Equal(t, StatusInProgress, got.Status)
	require.Equal(t, "Kora Markets Ltd", got.LegalName)
	require.Len(t, got.People, 2)
	require.Equal(t, []string{KindCertificate, KindProofOfAddress}, got.Missing)
	status, _, _ = c.call(t, c.admin, http.MethodPut, "", details)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, 1, c.count(t, "select count(*) from audit_event where action = ?", actionUpdated))

	for name, bad := range map[string]SaveRequest{
		"blank name":  {LegalName: "  ", CountryOfRegistration: "PT"},
		"bad country": {LegalName: "Kora", CountryOfRegistration: "Portugal"},
		"bad role":    {LegalName: "Kora", CountryOfRegistration: "PT", People: []Person{{FullName: "Ada", Role: "chef"}}},
	} {
		status, _, body = c.call(t, c.admin, http.MethodPut, "", bad)
		require.Equal(t, http.StatusBadRequest, status, name+" "+body)
	}

	status, got, body = c.upload(t, KindCertificate, `C:\docs\certificate.pdf`, pdfFile)
	require.Equal(t, http.StatusCreated, status, body)
	require.Len(t, got.Documents, 1)
	require.Equal(t, "certificate.pdf", got.Documents[0].FileName)
	require.Equal(t, "application/pdf", got.Documents[0].ContentType)
	status, got, _ = c.upload(t, KindCertificate, "again.pdf", pdfFile)
	require.Equal(t, http.StatusOK, status)
	require.Len(t, got.Documents, 1)
	status, _, body = c.upload(t, KindProofOfAddress, "bill.pdf", exeFile)
	require.Equal(t, http.StatusUnsupportedMediaType, status, body)
	status, _, body = c.upload(t, KindProofOfAddress, "bill.pdf", nil)
	require.Equal(t, http.StatusBadRequest, status, body)
	status, _, body = c.upload(t, "passport", "bill.pdf", pdfFile)
	require.Equal(t, http.StatusBadRequest, status, body)
	status, _, body = c.upload(t, KindProofOfAddress, "big.pdf", append(bytes.Clone(pdfFile), make([]byte, MaxDocumentBytes)...))
	require.Equal(t, http.StatusRequestEntityTooLarge, status, body)
	status, got, body = c.upload(t, KindProofOfAddress, "bill.png", pngFile)
	require.Equal(t, http.StatusCreated, status, body)
	require.Equal(t, "image/png", got.Documents[1].ContentType)
	status, got, body = c.upload(t, KindOther, "licence.jpg", jpegFile)
	require.Equal(t, http.StatusCreated, status, body)
	require.Empty(t, got.Missing)
	require.Len(t, c.files.Keys(), 3)
	for _, key := range c.files.Keys() {
		require.True(t, strings.HasPrefix(key, c.org.PublicID.String()+"/"), key)
	}

	extra := got.Documents[2].ID.String()
	status, got, body = c.call(t, c.admin, http.MethodPost, "/documents/"+extra+"/remove", nil)
	require.Equal(t, http.StatusOK, status, body)
	require.Len(t, got.Documents, 2)
	require.Len(t, c.files.Keys(), 2)
	status, _, _ = c.call(t, c.admin, http.MethodPost, "/documents/"+extra+"/remove", nil)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, 1, c.count(t, "select count(*) from audit_event where action = ?", actionDocumentRemoved))
	status, _, _ = c.call(t, c.admin, http.MethodPost, "/documents/"+store.NewID().String()+"/remove", nil)
	require.Equal(t, http.StatusNotFound, status)

	for _, write := range []struct{ method, path string }{{http.MethodPut, ""}, {http.MethodPost, "/documents"}, {http.MethodPost, "/documents/" + extra + "/remove"}, {http.MethodPost, "/submit"}} {
		status, _, _ = c.call(t, c.viewer, write.method, write.path, details)
		require.Equal(t, http.StatusForbidden, status, write.path)
	}
	require.Equal(t, kybNotStarted, c.kyb(t))

	status, got, body = c.call(t, c.admin, http.MethodPost, "/submit", nil)
	require.Equal(t, http.StatusOK, status, body)
	require.Equal(t, StatusSubmitted, got.Status)
	require.False(t, got.Editable)
	require.NotNil(t, got.SubmittedAt)
	require.Equal(t, kybInReview, c.kyb(t))
	status, _, _ = c.call(t, c.admin, http.MethodPost, "/submit", nil)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, 1, c.count(t, "select count(*) from audit_event where action = ?", actionSubmitted))
	require.Equal(t, 1, c.count(t, "select count(*) from console_email where name = ? and organization_id = ?", email.BusinessSubmitted, c.org.ID))

	status, _, _ = c.call(t, c.admin, http.MethodPut, "", details)
	require.Equal(t, http.StatusConflict, status)
	status, _, _ = c.upload(t, KindOther, "late.pdf", pdfFile)
	require.Equal(t, http.StatusConflict, status)
	status, _, _ = c.call(t, c.admin, http.MethodPost, "/documents/"+got.Documents[0].ID.String()+"/remove", nil)
	require.Equal(t, http.StatusConflict, status)
}

// TestStaffOutcomes checks that asking for documents and a rejection unlock the check and show what staff said, that sending again clears it, and that an approval locks the check for good.
func TestStaffOutcomes(t *testing.T) {
	c := newConsole(t, filestore.NewMemoryPrivateStore())
	ctx := context.Background()
	staff := testdb.PlatformUser(t, c.db, authn.StaffCompliance)
	_, _, body := c.call(t, c.admin, http.MethodPut, "", SaveRequest{LegalName: "Kora Markets Ltd", CountryOfRegistration: "PT", People: []Person{{FullName: "Ada Obi", Role: "owner"}}})
	_, _, _ = c.upload(t, KindCertificate, "certificate.pdf", pdfFile)
	_, _, _ = c.upload(t, KindProofOfAddress, "bill.png", pngFile)
	status, _, _ := c.call(t, c.admin, http.MethodPost, "/submit", nil)
	require.Equal(t, http.StatusOK, status, body)

	day := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	ask := func(needed string) bool {
		var changed bool
		require.NoError(t, store.InTx(ctx, c.db.DB, func(ctx context.Context, tx bun.Tx) error {
			check, _, err := Find(ctx, tx, c.org.ID)
			if err != nil {
				return err
			}
			_, changed, err = AskForDocuments(ctx, tx, check, needed, &day, store.Now())
			return err
		}))
		return changed
	}
	require.True(t, ask("A bank statement from the last three months"))
	require.False(t, ask("A bank statement from the last three months"))
	_, got, _ := c.call(t, c.viewer, http.MethodGet, "", nil)
	require.Equal(t, StatusDocumentsNeeded, got.Status)
	require.True(t, got.Editable)
	require.Equal(t, "A bank statement from the last three months", *got.DocumentsNeeded)
	require.Equal(t, "2026-12-31", *got.UploadBy)

	status, _, body = c.upload(t, KindOther, "statement.pdf", append(bytes.Clone(pdfFile), 'x'))
	require.Equal(t, http.StatusCreated, status, body)
	_, got, _ = c.call(t, c.admin, http.MethodPost, "/submit", nil)
	require.Equal(t, StatusSubmitted, got.Status)
	require.Nil(t, got.DocumentsNeeded)

	require.NoError(t, RecordOutcome(ctx, c.db.DB, c.org.ID, kybRejected, "the certificate is unreadable", staff.ID, store.Now()))
	_, got, _ = c.call(t, c.viewer, http.MethodGet, "", nil)
	require.Equal(t, StatusRejected, got.Status)
	require.True(t, got.Editable)
	require.Equal(t, "the certificate is unreadable", *got.RejectionReason)
	require.NotNil(t, got.DecidedAt)

	_, got, _ = c.call(t, c.admin, http.MethodPost, "/submit", nil)
	require.Equal(t, StatusSubmitted, got.Status)
	require.Nil(t, got.RejectionReason)
	require.NoError(t, RecordOutcome(ctx, c.db.DB, c.org.ID, kybApproved, "", staff.ID, store.Now()))
	_, got, _ = c.call(t, c.viewer, http.MethodGet, "", nil)
	require.Equal(t, StatusApproved, got.Status)
	require.False(t, got.Editable)
	status, _, _ = c.call(t, c.admin, http.MethodPut, "", SaveRequest{LegalName: "Other Ltd", CountryOfRegistration: "PT"})
	require.Equal(t, http.StatusConflict, status)
	status, got, _ = c.call(t, c.admin, http.MethodPost, "/submit", nil)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, StatusApproved, got.Status)
}

// TestWithoutDocumentStore checks that uploads answer 503 when no bucket is set up while the rest still works, and that an organization staff approved without a check shows as approved and locked.
func TestWithoutDocumentStore(t *testing.T) {
	c := newConsole(t, nil)
	status, _, body := c.upload(t, KindCertificate, "certificate.pdf", pdfFile)
	require.Equal(t, http.StatusServiceUnavailable, status, body)
	require.Contains(t, body, CodeDocumentsNotSet)
	status, got, _ := c.call(t, c.admin, http.MethodPut, "", SaveRequest{LegalName: "Kora Markets Ltd", CountryOfRegistration: "PT"})
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, StatusInProgress, got.Status)

	other := newConsole(t, nil)
	_, err := other.db.NewUpdate().Model((*model.Organization)(nil)).Set("kyb_status = ?", kybApproved).Where("id = ?", other.org.ID).Exec(context.Background())
	require.NoError(t, err)
	_, got, _ = other.call(t, other.viewer, http.MethodGet, "", nil)
	require.Equal(t, StatusApproved, got.Status)
	require.False(t, got.Editable)
	status, _, _ = other.call(t, other.admin, http.MethodPut, "", SaveRequest{LegalName: "Kora Markets Ltd", CountryOfRegistration: "PT"})
	require.Equal(t, http.StatusConflict, status)
}
