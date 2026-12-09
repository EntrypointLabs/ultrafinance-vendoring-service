// Package customer holds the customer rules shared by every kind of caller. Only a keyed fingerprint of the business's
// reference is stored; create looks it up under every key version and returns the open customer that already
// has it. Update, freeze, unfreeze, close, erase and risk state go through apply, which locks the row, writes nothing when nothing would change, and saves,
// audits and queues a message in one transaction.
package customer

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/outbox"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/config"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the customer statuses, the risk states and the limits on what callers may send.
const (
	statusActive  = "active"
	statusFrozen  = "frozen"
	statusClosed  = "closed"
	riskClear     = "clear"
	riskReview    = "review"
	riskBlocked   = "blocked"
	maxTier       = 9
	maxRefLen     = 255
	maxReasonCode = 64
	maxReasonLen  = 500
)

// These are the audit target names, the audit actions and the queue topics for customers.
const (
	targetCustomer     = "customer"
	actionCreated      = "customer.created"
	actionUpdated      = "customer.updated"
	actionFrozen       = "customer.frozen"
	actionUnfrozen     = "customer.unfrozen"
	actionClosed       = "customer.closed"
	actionErased       = "customer.erased"
	actionRiskStateSet = "customer.risk_state_set"
)

// CodeRegionBlocked is the error code sent when a customer's country is blocked by the app's trading policy.
const CodeRegionBlocked = "region_blocked"

// countryPattern is the shape of an ISO 3166-1 alpha-2 country code, the same as the database rule.
var countryPattern = regexp.MustCompile(`^[A-Z]{2}$`)

var errClosed = httperror.Conflict("customer is closed")

var errRegionBlocked = httperror.New(http.StatusForbidden, CodeRegionBlocked, "the app's trading policy blocks customers from this country")

// Service holds the rules for customers, shared by every kind of caller.
type Service struct {
	db      *bun.DB
	secrets config.Secrets
}

// change describes one accepted change to a customer: what to record, what to announce and which columns to write.
type change struct {
	action  string
	reason  string
	topic   string
	columns []string
	also    func(ctx context.Context, tx bun.Tx) error
}

// NewService returns the customer rules working on the given database with the given reference keys.
func NewService(db *bun.DB, secrets config.Secrets) *Service {
	return &Service{db: db, secrets: secrets}
}

// AppByPublicID loads the app a backend service named by its public id.
func (s *Service) AppByPublicID(ctx context.Context, publicID uuid.UUID) (model.App, error) {
	return appByPublicID(ctx, s.db, publicID)
}

// Create registers a customer under the business's reference, or returns the open customer that already has it.
func (s *Service) Create(ctx context.Context, app model.App, actor audit.Actor, req CreateRequest) (model.Customer, bool, error) {
	if req.Ref == "" || len(req.Ref) > maxRefLen {
		return model.Customer{}, false, httperror.BadRequest("ref must be between 1 and 255 bytes")
	}
	if err := validateTier(req.Tier); err != nil {
		return model.Customer{}, false, err
	}
	country, err := s.allowedCountry(ctx, app.AppID, req.Country)
	if err != nil {
		return model.Customer{}, false, err
	}
	req.Country = country
	macs, err := s.refMACs(req.Ref)
	if err != nil {
		return model.Customer{}, false, err
	}
	row, err := s.newCustomer(app.AppID, req)
	if err != nil {
		return model.Customer{}, false, err
	}
	created := false
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		existing, err := openCustomerByRef(ctx, tx, app.AppID, macs)
		if err == nil {
			row = existing
			return nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if created, err = insertCustomer(ctx, tx, &row); err != nil {
			return err
		}
		if !created {
			if row, err = openCustomerByRef(ctx, tx, app.AppID, macs); errors.Is(err, store.ErrNotFound) {
				return httperror.Conflict("this customer changed while it was being created, try again")
			}
			return err
		}
		event := audit.App(app.AppID, actor, actionCreated, targetCustomer, row.ID.String()).With(nil, toView(row))
		if err := audit.Record(ctx, tx, event); err != nil {
			return err
		}
		return outbox.Enqueue(ctx, tx, app.AppID, actionCreated, row.ID.String(), toView(row))
	})
	if err != nil {
		return model.Customer{}, false, err
	}
	return row, created, nil
}

// newCustomer builds a new active customer row holding the fingerprint of the reference under the current key.
func (s *Service) newCustomer(appID int, req CreateRequest) (model.Customer, error) {
	version := s.secrets.CustomerRefVersion
	key, err := s.secrets.CustomerRefKey(version)
	if err != nil {
		return model.Customer{}, fmt.Errorf("customer: reference key: %w", err)
	}
	now := store.Now()
	row := model.Customer{
		AppID:          appID,
		ID:             store.NewID(),
		RefHMAC:        secret.MAC(key, req.Ref),
		HMACKeyVersion: version,
		Status:         statusActive,
		RiskState:      riskClear,
		Country:        req.Country,
		FirstSeenAt:    now,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if req.Tier != nil {
		row.Tier = *req.Tier
	}
	return row, nil
}

// refMACs returns the fingerprint of a reference under every configured key version, oldest first.
func (s *Service) refMACs(ref string) ([][]byte, error) {
	versions := slices.Sorted(maps.Keys(s.secrets.CustomerRefKeys))
	macs := make([][]byte, 0, len(versions))
	for _, version := range versions {
		key, err := s.secrets.CustomerRefKey(version)
		if err != nil {
			return nil, fmt.Errorf("customer: reference key: %w", err)
		}
		macs = append(macs, secret.MAC(key, ref))
	}
	return macs, nil
}

// Get returns one customer of the app.
func (s *Service) Get(ctx context.Context, app model.App, id uuid.UUID) (model.Customer, error) {
	return findCustomer(ctx, s.db, app.AppID, id, false)
}

// List returns one page of the app's customers, with one row more than the page size when there is a next page.
func (s *Service) List(ctx context.Context, app model.App, f Filter, page store.Page) ([]model.Customer, error) {
	if f.Status != "" && !slices.Contains([]string{statusActive, statusFrozen, statusClosed}, f.Status) {
		return nil, httperror.BadRequest("status must be active, frozen or closed")
	}
	if f.RiskState != "" && !validRiskState(f.RiskState) {
		return nil, httperror.BadRequest("risk_state must be clear, review or blocked")
	}
	var macs [][]byte
	if f.Ref != "" {
		if len(f.Ref) > maxRefLen {
			return nil, httperror.BadRequest("ref must be between 1 and 255 bytes")
		}
		var err error
		if macs, err = s.refMACs(f.Ref); err != nil {
			return nil, err
		}
	}
	return listCustomers(ctx, s.db, app.AppID, f, macs, page)
}

// Update changes the tier, the country or both of a customer that is not closed, records the reason when one is given and queues customer.updated; sending what it already has changes nothing.
func (s *Service) Update(ctx context.Context, app model.App, actor audit.Actor, id uuid.UUID, req UpdateRequest) (model.Customer, error) {
	if req.Tier == nil && !req.Country.Set {
		return model.Customer{}, httperror.BadRequest("tier or country is required")
	}
	if err := validateTier(req.Tier); err != nil {
		return model.Customer{}, err
	}
	country, err := s.allowedCountry(ctx, app.AppID, req.Country.Value)
	if err != nil {
		return model.Customer{}, err
	}
	return s.apply(ctx, app, actor, id, func(c *model.Customer) (*change, error) {
		if c.Status == statusClosed {
			return nil, errClosed
		}
		columns := []string{}
		if req.Tier != nil && *req.Tier != c.Tier {
			c.Tier = *req.Tier
			columns = append(columns, "tier")
		}
		if req.Country.Set && !httpapi.SameText(country, c.Country) {
			c.Country = country
			columns = append(columns, "country")
		}
		if len(columns) == 0 {
			return nil, nil
		}
		return &change{action: actionUpdated, reason: req.Reason, topic: actionUpdated, columns: columns}, nil
	})
}

// allowedCountry returns a country code in upper case, refusing one that is not two letters or that the app's trading policy in force blocks.
func (s *Service) allowedCountry(ctx context.Context, appID int, country *string) (*string, error) {
	if country == nil {
		return nil, nil
	}
	code := strings.ToUpper(strings.TrimSpace(*country))
	if !countryPattern.MatchString(code) {
		return nil, httperror.BadRequest("country must be a two-letter country code such as US")
	}
	blocked, err := blockedCountries(ctx, s.db, appID)
	if err != nil {
		return nil, err
	}
	if slices.Contains(blocked, code) {
		return nil, errRegionBlocked
	}
	return &code, nil
}

// Freeze stops an active customer; freezing a frozen customer again changes nothing.
func (s *Service) Freeze(ctx context.Context, app model.App, actor audit.Actor, id uuid.UUID, reasonCode string) (model.Customer, error) {
	if reasonCode == "" || len(reasonCode) > maxReasonCode {
		return model.Customer{}, httperror.BadRequest("reason_code must be between 1 and 64 bytes")
	}
	return s.apply(ctx, app, actor, id, func(c *model.Customer) (*change, error) {
		switch c.Status {
		case statusClosed:
			return nil, errClosed
		case statusFrozen:
			return nil, nil
		}
		now := store.Now()
		c.Status, c.FrozenAt, c.FrozenReasonCode = statusFrozen, &now, &reasonCode
		columns := []string{"status", "frozen_at", "frozen_reason_code"}
		return &change{action: actionFrozen, reason: reasonCode, topic: actionFrozen, columns: columns}, nil
	})
}

// Unfreeze makes a frozen customer active again; unfreezing an active customer changes nothing.
func (s *Service) Unfreeze(ctx context.Context, app model.App, actor audit.Actor, id uuid.UUID) (model.Customer, error) {
	return s.apply(ctx, app, actor, id, func(c *model.Customer) (*change, error) {
		switch c.Status {
		case statusClosed:
			return nil, errClosed
		case statusActive:
			return nil, nil
		}
		c.Status, c.FrozenAt, c.FrozenReasonCode = statusActive, nil, nil
		columns := []string{"status", "frozen_at", "frozen_reason_code"}
		return &change{action: actionUnfrozen, topic: actionUnfrozen, columns: columns}, nil
	})
}

// Close closes a customer for good; closing a closed customer again changes nothing.
func (s *Service) Close(ctx context.Context, app model.App, actor audit.Actor, id uuid.UUID) (model.Customer, error) {
	return s.apply(ctx, app, actor, id, func(c *model.Customer) (*change, error) {
		if c.Status == statusClosed {
			return nil, nil
		}
		now := store.Now()
		c.Status, c.ClosedAt, c.FrozenAt, c.FrozenReasonCode = statusClosed, &now, nil, nil
		columns := []string{"status", "closed_at", "frozen_at", "frozen_reason_code"}
		return &change{action: actionClosed, topic: actionClosed, columns: columns}, nil
	})
}

// Erase forgets who a customer is: it drops the reference fingerprint, the country, the public name they chose as a copy trader and the sign-up fingerprints of their referral.
func (s *Service) Erase(ctx context.Context, app model.App, actor audit.Actor, id uuid.UUID) (model.Customer, error) {
	return s.apply(ctx, app, actor, id, func(c *model.Customer) (*change, error) {
		if c.ShreddedAt != nil {
			return nil, nil
		}
		now := store.Now()
		c.RefHMAC, c.Country, c.ShreddedAt = nil, nil, &now
		also := func(ctx context.Context, tx bun.Tx) error {
			if err := clearTraderName(ctx, tx, app.AppID, id); err != nil {
				return err
			}
			return clearReferralSignals(ctx, tx, app.AppID, id)
		}
		return &change{action: actionErased, columns: []string{"ref_hmac", "country", "shredded_at"}, also: also}, nil
	})
}

// SetRiskState moves a customer that is not closed to the given risk state and records why.
func (s *Service) SetRiskState(ctx context.Context, app model.App, actor audit.Actor, id uuid.UUID, req RiskStateRequest) (model.Customer, error) {
	if !validRiskState(req.RiskState) {
		return model.Customer{}, httperror.BadRequest("risk_state must be clear, review or blocked")
	}
	if req.Reason == "" || len(req.Reason) > maxReasonLen {
		return model.Customer{}, httperror.BadRequest("reason must be between 1 and 500 bytes")
	}
	return s.apply(ctx, app, actor, id, func(c *model.Customer) (*change, error) {
		if c.Status == statusClosed {
			return nil, errClosed
		}
		if c.RiskState == req.RiskState {
			return nil, nil
		}
		c.RiskState = req.RiskState
		return &change{action: actionRiskStateSet, reason: req.Reason, columns: []string{"risk_state"}}, nil
	})
}

// apply holds the customer's row, lets decide change it, then saves, records and announces the change in one transaction.
func (s *Service) apply(ctx context.Context, app model.App, actor audit.Actor, id uuid.UUID, decide func(c *model.Customer) (*change, error)) (model.Customer, error) {
	var row model.Customer
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		if row, err = findCustomer(ctx, tx, app.AppID, id, true); err != nil {
			return err
		}
		before := row
		ch, err := decide(&row)
		if err != nil || ch == nil {
			return err
		}
		if err := saveCustomer(ctx, tx, &row, before.Status, ch.columns...); err != nil {
			return err
		}
		if ch.also != nil {
			if err := ch.also(ctx, tx); err != nil {
				return err
			}
		}
		event := audit.App(app.AppID, actor, ch.action, targetCustomer, row.ID.String()).With(toView(before), toView(row)).Because(ch.reason)
		if err := audit.Record(ctx, tx, event); err != nil {
			return err
		}
		if ch.topic == "" {
			return nil
		}
		dedupe := fmt.Sprintf("%s:%d", row.ID, row.UpdatedAt.UnixMicro())
		return outbox.Enqueue(ctx, tx, app.AppID, ch.topic, dedupe, toView(row))
	})
	if err != nil {
		return model.Customer{}, err
	}
	return row, nil
}

// validateTier checks a tier against what the customer table allows.
func validateTier(tier *int16) error {
	if tier != nil && (*tier < 0 || *tier > maxTier) {
		return httperror.BadRequest("tier must be between 0 and 9")
	}
	return nil
}

// validRiskState reports whether a risk state is one the customer table allows.
func validRiskState(state string) bool {
	return slices.Contains([]string{riskClear, riskReview, riskBlocked}, state)
}
