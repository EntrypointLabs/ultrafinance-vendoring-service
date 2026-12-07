// Codes: what a customer shares to refer others. Asking for a customer's auto code returns the one they have or
// makes one of 8 characters from an alphabet without look-alike letters, trying again on the rare clash. Custom
// codes carry their own rates and use limit; the same code sent again for the same customer returns it, while a
// code another customer holds, or held, answers 409. Disable and enable lock the code and change its status once.

package referral

import (
	"context"
	"crypto/rand"
	"errors"
	"math/big"
	"regexp"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the alphabet and length of auto codes and how many clashes are tried past before giving up.
const (
	autoAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	autoLength   = 8
	autoAttempts = 5
)

// codePattern is the shape every code must have, matching the table's check.
var codePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{4,32}$`)

var errCodeTaken = httperror.Conflict("this code is already taken")

// code returns one of the app's codes.
func (s *service) code(ctx context.Context, appID int, id uuid.UUID) (model.ReferralCode, error) {
	row, err := findCode(ctx, s.db, appID, id, false)
	return row, notFoundAs(err, "referral code not found")
}

// codes returns one page of the app's codes.
func (s *service) codes(ctx context.Context, appID int, f codeFilter, page store.Page) ([]model.ReferralCode, error) {
	return listCodes(ctx, s.db, appID, f, page)
}

// autoCode returns the customer's auto code, making one when they have none, and reports whether it was made now.
func (s *service) autoCode(ctx context.Context, who caller, customerID uuid.UUID) (model.ReferralCode, bool, error) {
	if existing, err := findAutoCode(ctx, s.db, who.appID, customerID); !errors.Is(err, store.ErrNotFound) {
		return existing, false, err
	}
	if err := s.readyToRefer(ctx, who.appID, customerID); err != nil {
		return model.ReferralCode{}, false, err
	}
	for range autoAttempts {
		row := model.ReferralCode{AppID: who.appID, ID: store.NewID(), Code: randomCode(), CustomerID: customerID, Kind: codeAuto, Status: codeActive}
		created, err := s.addCode(ctx, who, &row)
		if err != nil || created {
			return row, created, err
		}
		if existing, err := findAutoCode(ctx, s.db, who.appID, customerID); !errors.Is(err, store.ErrNotFound) {
			return existing, false, err
		}
	}
	return model.ReferralCode{}, false, errors.New("referral: no free auto code found")
}

// customCode adds a custom code for a customer and reports whether it was added; the same code for the same customer is returned as it is.
func (s *service) customCode(ctx context.Context, who caller, req customCodeRequest) (model.ReferralCode, bool, error) {
	if !codePattern.MatchString(req.Code) {
		return model.ReferralCode{}, false, httperror.Unprocessable("code must be 4 to 32 letters, digits, underscores or hyphens")
	}
	if err := checkRates(&req.Rates); err != nil {
		return model.ReferralCode{}, false, err
	}
	if existing, err := findCodeByText(ctx, s.db, who.appID, req.Code, false); !errors.Is(err, store.ErrNotFound) {
		return sameCustomCode(existing, req, err)
	}
	if err := s.readyToRefer(ctx, who.appID, req.CustomerID); err != nil {
		return model.ReferralCode{}, false, err
	}
	row := model.ReferralCode{
		AppID: who.appID, ID: store.NewID(), Code: req.Code, CustomerID: req.CustomerID, Kind: codeCustom, Status: codeActive,
		FeeSharePct: req.Rates.FeeSharePct, RefereeDiscountPct: req.Rates.RefereeDiscountPct, SignupBonusUSD: req.Rates.SignupBonusUSD,
		DepositBonusUSD: req.Rates.DepositBonusUSD, TradeBonusUSD: req.Rates.TradeBonusUSD, MaxUses: req.MaxUses,
	}
	created, err := s.addCode(ctx, who, &row)
	if err != nil || created {
		return row, created, err
	}
	existing, err := findCodeByText(ctx, s.db, who.appID, req.Code, false)
	return sameCustomCode(existing, req, err)
}

// sameCustomCode returns a code that already has the asked text when it is the same customer's custom code, and 409 otherwise.
func sameCustomCode(existing model.ReferralCode, req customCodeRequest, err error) (model.ReferralCode, bool, error) {
	if err != nil {
		return existing, false, err
	}
	if existing.Kind != codeCustom || existing.CustomerID != req.CustomerID || existing.Code != req.Code {
		return existing, false, errCodeTaken
	}
	return existing, false, nil
}

// readyToRefer returns an error unless referrals are on and the customer may refer others.
func (s *service) readyToRefer(ctx context.Context, appID int, customerID uuid.UUID) error {
	if _, err := enabledSettings(ctx, s.db, appID); err != nil {
		return err
	}
	customer, err := findCustomer(ctx, s.db, appID, customerID)
	if err != nil {
		return notFoundAs(err, "customer not found")
	}
	return mayRefer(customer, "customer")
}

// addCode inserts a code with its audit event in one transaction and reports whether it was added.
func (s *service) addCode(ctx context.Context, who caller, row *model.ReferralCode) (bool, error) {
	created := false
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		if created, err = insertCode(ctx, tx, row); err != nil || !created {
			return err
		}
		event := audit.App(who.appID, who.actor, "referral_code.created", targetCode, row.ID.String())
		return audit.Record(ctx, tx, event.With(nil, toCodeResponse(*row)))
	})
	return created, err
}

// disableCode stops a code from being used for new referrals; referrals already made keep earning.
func (s *service) disableCode(ctx context.Context, who caller, id uuid.UUID) (model.ReferralCode, error) {
	return s.setCodeStatus(ctx, who, id, codeDisabled, "referral_code.disabled")
}

// enableCode lets a disabled code be used again.
func (s *service) enableCode(ctx context.Context, who caller, id uuid.UUID) (model.ReferralCode, error) {
	return s.setCodeStatus(ctx, who, id, codeActive, "referral_code.enabled")
}

// setCodeStatus locks a code, moves it to the given status unless it is there already, and records the change.
func (s *service) setCodeStatus(ctx context.Context, who caller, id uuid.UUID, status, action string) (model.ReferralCode, error) {
	var row model.ReferralCode
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		if row, err = findCode(ctx, tx, who.appID, id, true); err != nil {
			return notFoundAs(err, "referral code not found")
		}
		if row.Status == status {
			return nil
		}
		before, from := toCodeResponse(row), row.Status
		row.Status, row.DisabledAt = status, nil
		if status == codeDisabled {
			now := store.Now()
			row.DisabledAt = &now
		}
		if err := saveCodeStatus(ctx, tx, row, from); err != nil {
			return changedMeanwhile(err, targetCode)
		}
		event := audit.App(who.appID, who.actor, action, targetCode, row.ID.String())
		return audit.Record(ctx, tx, event.With(before, toCodeResponse(row)))
	})
	return row, err
}

// randomCode returns a new auto code from the unambiguous alphabet.
func randomCode() string {
	out := make([]byte, autoLength)
	limit := big.NewInt(int64(len(autoAlphabet)))
	for i := range out {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			panic("referral: no randomness: " + err.Error())
		}
		out[i] = autoAlphabet[n.Int64()]
	}
	return string(out)
}
