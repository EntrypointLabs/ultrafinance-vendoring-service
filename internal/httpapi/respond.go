// Helpers every handler shares. NewErrorMapper maps known errors, the identity provider's included, to HTTP statuses.
// Bind reads a JSON body; ParamID, QueryID, PageOf and BeforeVersion read ids and paging; CheckDecimals and
// CheckReasonCode check values. NewList and NewVersionList build a page from one extra row, whose last kept row names
// the next page.

package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/middleware"
	"github.com/gin-gonic/gin"
	"github.com/go-playground/validator/v10"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the query parameter names and limits used when paging through a list.
const (
	limitParam         = "limit"
	afterParam         = "after"
	beforeVersionParam = "before_version"
	DefaultLimit       = 50
	MaxLimit           = 200
	reasonMinLen       = 2
	reasonMaxLen       = 64
	maxLeverage        = 100
)

// CodeSignInUnavailable is the error code sent when the identity provider is switched off or cannot be reached.
const CodeSignInUnavailable = "sign_in_unavailable"

// List is the reply shape for every paged list: the items and the cursor for the next page, if any.
type List[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next,omitempty"`
}

// NewErrorMapper sets up which HTTP status and error code each known error turns into.
func NewErrorMapper() *httperror.Mapper {
	m := httperror.NewMapper()
	m.Register(auth.ErrUnauthenticated, http.StatusUnauthorized, httperror.CodeUnauthorized)
	m.Register(auth.ErrForbidden, http.StatusForbidden, httperror.CodeForbidden)
	m.Register(store.ErrNotFound, http.StatusNotFound, httperror.CodeNotFound)
	m.Register(store.ErrConflict, http.StatusConflict, httperror.CodeConflict)
	m.Register(store.ErrInvalid, http.StatusUnprocessableEntity, httperror.CodeUnprocessable)
	m.Register(idp.ErrInvalidCredential, http.StatusUnauthorized, httperror.CodeUnauthorized)
	m.Register(idp.ErrRejected, http.StatusUnprocessableEntity, httperror.CodeUnprocessable)
	m.Register(idp.ErrRateLimited, http.StatusTooManyRequests, middleware.CodeRateLimited)
	m.Register(idp.ErrNotConfigured, http.StatusServiceUnavailable, CodeSignInUnavailable)
	m.Register(idp.ErrUnavailable, http.StatusServiceUnavailable, CodeSignInUnavailable)
	return m
}

// Bind reads the JSON body into v and checks its binding rules, returning a bad request error if either fails.
func Bind(c *gin.Context, v any) error {
	if err := c.ShouldBindJSON(v); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return httperror.New(http.StatusRequestEntityTooLarge, "payload_too_large", "request body too large")
		}
		var broken validator.ValidationErrors
		if errors.As(err, &broken) && len(broken) > 0 {
			return httperror.BadRequest(fieldProblem(broken[0]))
		}
		return httperror.BadRequest("invalid request body: " + err.Error())
	}
	return nil
}

// fieldProblem describes the first broken binding rule in plain words, without the validator's internal names.
func fieldProblem(fe validator.FieldError) string {
	if fe.Tag() == "required" {
		return fe.Field() + " is required"
	}
	return fe.Field() + " is not valid"
}

// ParamID reads a UUID from the URL and returns a not found error when it is not one.
func ParamID(c *gin.Context, name string) (uuid.UUID, error) {
	id, err := uuid.Parse(c.Param(name))
	if err != nil {
		return uuid.Nil, httperror.NotFound("not found")
	}
	return id, nil
}

// Query is anything that hands out named string values, such as a request's query string or a tool's arguments.
type Query interface {
	Query(name string) string
}

// QueryID reads an optional id from the query and returns a bad request error when it is not one.
func QueryID(c Query, name string) (uuid.UUID, error) {
	raw := c.Query(name)
	if raw == "" {
		return uuid.Nil, nil
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return uuid.Nil, httperror.BadRequest(name + " must be an id")
	}
	return id, nil
}

// PageOf reads the limit and after query parameters into a page request.
func PageOf(c Query) (store.Page, error) {
	page := store.Page{Limit: DefaultLimit}
	if raw := c.Query(limitParam); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > MaxLimit {
			return page, httperror.BadRequest("limit must be between 1 and " + strconv.Itoa(MaxLimit))
		}
		page.Limit = n
	}
	if raw := c.Query(afterParam); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			return page, httperror.BadRequest("after must be an id returned as next")
		}
		page.After = id
	}
	return page, nil
}

// BeforeVersion reads the optional before_version cursor of a list of numbered versions; zero means from the newest.
func BeforeVersion(c *gin.Context) (int, error) {
	raw := c.Query(beforeVersionParam)
	if raw == "" {
		return 0, nil
	}
	version, err := strconv.Atoi(raw)
	if err != nil || version < 1 {
		return 0, httperror.BadRequest(beforeVersionParam + " must be a version returned as next")
	}
	return version, nil
}

// NewVersionList builds a list reply of numbered versions from rows fetched with one extra row; next is the last version shown.
func NewVersionList[R, T any](rows []R, limit int, version func(R) int, convert func(R) T) List[T] {
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		next = strconv.Itoa(version(rows[len(rows)-1]))
	}
	items := make([]T, 0, len(rows))
	for _, row := range rows {
		items = append(items, convert(row))
	}
	return List[T]{Items: items, Next: next}
}

// NewList builds a list reply from rows fetched with one extra row, using id to name the cursor row.
func NewList[R, T any](rows []R, page store.Page, id func(R) uuid.UUID, convert func(R) T) List[T] {
	next := ""
	if len(rows) > page.Limit {
		rows = rows[:page.Limit]
		next = id(rows[len(rows)-1]).String()
	}
	items := make([]T, 0, len(rows))
	for _, row := range rows {
		items = append(items, convert(row))
	}
	return List[T]{Items: items, Next: next}
}

// CreatedStatus returns 201 when a write made something new and 200 when it found it already there.
func CreatedStatus(created bool) int {
	if created {
		return http.StatusCreated
	}
	return http.StatusOK
}

// Nullable tells a body field that was left out apart from one that was sent as null.
type Nullable[T any] struct {
	Set   bool
	Value *T
}

// UnmarshalJSON remembers that the field was sent and reads its value unless it is null.
func (n *Nullable[T]) UnmarshalJSON(raw []byte) error {
	n.Set = true
	n.Value = nil
	if string(raw) == "null" {
		return nil
	}
	var value T
	if err := json.Unmarshal(raw, &value); err != nil {
		return fmt.Errorf("httpapi: reading optional field: %w", err)
	}
	n.Value = &value
	return nil
}

// SameText reports whether two optional texts are both missing or hold the same text.
func SameText(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// SameAmount reports whether two optional amounts are both missing or hold the same number.
func SameAmount(a, b *decimal.Decimal) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

// DecimalRule names one number and the range and decimal places its column allows; a nil value is skipped.
type DecimalRule struct {
	Name   string
	Value  *decimal.Decimal
	Min    decimal.Decimal
	Max    decimal.Decimal
	Places int32
}

// PctRule builds the check for a percentage between zero and the given maximum with two decimal places.
func PctRule(name string, value *decimal.Decimal, maxPct int64) DecimalRule {
	return DecimalRule{Name: name, Value: value, Min: decimal.Zero, Max: decimal.NewFromInt(maxPct), Places: 2}
}

// LeverageRule builds the check for a leverage cap between 1 and 100 with one decimal place.
func LeverageRule(name string, value *decimal.Decimal) DecimalRule {
	return DecimalRule{Name: name, Value: value, Min: decimal.NewFromInt(1), Max: decimal.NewFromInt(maxLeverage), Places: 1}
}

// CheckDecimals makes sure every given number is inside its range and rounds it to the form its column stores.
func CheckDecimals(rules ...DecimalRule) error {
	for _, r := range rules {
		if r.Value == nil {
			continue
		}
		if r.Value.LessThan(r.Min) || r.Value.GreaterThan(r.Max) {
			return httperror.Unprocessable(r.Name + " must be between " + r.Min.String() + " and " + r.Max.String())
		}
		rounded := r.Value.Round(r.Places)
		if !rounded.Equal(*r.Value) {
			return httperror.Unprocessable(r.Name + " allows at most " + strconv.Itoa(int(r.Places)) + " decimal places")
		}
		*r.Value = rounded
	}
	return nil
}

// CheckReasonCode makes sure a reason code is a short lowercase code such as "risk_review".
func CheckReasonCode(code string) error {
	bad := strings.ContainsFunc(code, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_'
	})
	if bad || len(code) < reasonMinLen || len(code) > reasonMaxLen {
		return httperror.Unprocessable("reason_code must be 2 to 64 lowercase letters, digits or underscores")
	}
	return nil
}

// appClosed is the status of an app that has been closed.
const appClosed = "closed"

// RequireOpen refuses a change to an app that has been closed.
func RequireOpen(app model.App) error {
	if app.Status == appClosed {
		return httperror.Conflict("this app is closed and cannot be changed")
	}
	return nil
}
