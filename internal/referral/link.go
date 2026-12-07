// Referrals: who referred whom. Attaching a referee locks the code, checks the settings in force and both
// customers, refuses self-referral and two customers referring each other, and puts the link in review when
// the sign-up address or device was already seen with the same referrer. A referee is linked once: the same
// code again returns the link, another code answers 409. Approve and void lock the link and change it once.

package referral

import (
	"context"
	"errors"
	"net"
	"strings"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/outbox"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

var errAlreadyReferred = httperror.Conflict("this customer was already referred with another code")

// referral returns one of the app's referrals.
func (s *service) referral(ctx context.Context, appID int, id uuid.UUID) (model.Referral, error) {
	row, err := findReferral(ctx, s.db, appID, id, false)
	return row, notFoundAs(err, "referral not found")
}

// referrals returns one page of the app's referrals.
func (s *service) referrals(ctx context.Context, appID int, f referralFilter, page store.Page) ([]model.Referral, error) {
	return listReferrals(ctx, s.db, appID, f, page)
}

// link attaches a referee to the owner of the code and reports whether a link was made now.
func (s *service) link(ctx context.Context, who caller, req linkRequest) (model.Referral, bool, error) {
	ipHash, deviceHash, err := signals(req)
	if err != nil {
		return model.Referral{}, false, err
	}
	var row model.Referral
	created := false
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		code, err := findCodeByText(ctx, tx, who.appID, req.Code, true)
		if err != nil {
			return notFoundAs(err, "referral code not found")
		}
		if existing, err := findReferralOf(ctx, tx, who.appID, req.RefereeCustomerID); !errors.Is(err, store.ErrNotFound) {
			row = existing
			return sameLink(existing, code, err)
		}
		settings, err := enabledSettings(ctx, tx, who.appID)
		if err != nil {
			return err
		}
		if err := s.checkLink(ctx, tx, who.appID, code, req.RefereeCustomerID); err != nil {
			return err
		}
		row = model.Referral{
			AppID: who.appID, ID: store.NewID(), ReferrerCustomerID: code.CustomerID, RefereeCustomerID: req.RefereeCustomerID,
			CodeID: code.ID, SettingsVersion: settings.Version, Status: referralActive, SignupIPHash: ipHash, DeviceIDHash: deviceHash,
		}
		shared, err := signalSeen(ctx, tx, who.appID, code.CustomerID, ipHash, deviceHash)
		if err != nil {
			return err
		}
		if shared {
			reason := reasonShared
			row.Status, row.ReviewReason = referralReview, &reason
		}
		if created, err = insertReferral(ctx, tx, &row); err != nil || !created {
			if err == nil {
				err = errAlreadyReferred
			}
			return err
		}
		if err := countUse(ctx, tx, code); err != nil {
			return err
		}
		return recordLink(ctx, tx, who, row)
	})
	return row, created, err
}

// sameLink accepts an existing link made with the same code as a repeat and refuses one made with another code.
func sameLink(existing model.Referral, code model.ReferralCode, err error) error {
	if err != nil {
		return err
	}
	if existing.CodeID != code.ID {
		return errAlreadyReferred
	}
	return nil
}

// checkLink refuses a disabled or used up code, an inactive referrer or referee, self-referral and a reverse link.
func (s *service) checkLink(ctx context.Context, tx bun.IDB, appID int, code model.ReferralCode, refereeID uuid.UUID) error {
	if code.Status != codeActive {
		return httperror.Unprocessable("this referral code is disabled")
	}
	if code.MaxUses != nil && code.Uses >= *code.MaxUses {
		return httperror.Unprocessable("this referral code has been used as many times as it allows")
	}
	if code.CustomerID == refereeID {
		return httperror.Unprocessable("a customer cannot use their own referral code")
	}
	referee, err := findCustomer(ctx, tx, appID, refereeID)
	if err != nil {
		return notFoundAs(err, "referee customer not found")
	}
	if err := mayRefer(referee, "referee"); err != nil {
		return err
	}
	referrer, err := findCustomer(ctx, tx, appID, code.CustomerID)
	if err != nil {
		return err
	}
	if err := mayRefer(referrer, "referrer"); err != nil {
		return err
	}
	reverse, err := linkedBetween(ctx, tx, appID, refereeID, code.CustomerID)
	if err != nil {
		return err
	}
	if reverse {
		return httperror.Unprocessable("two customers cannot refer each other")
	}
	return nil
}

// recordLink writes the audit event and the referral.linked or referral.flagged webhook of a new link.
func recordLink(ctx context.Context, tx bun.IDB, who caller, row model.Referral) error {
	action, topic := "referral.linked", credential.EventReferralLinked
	if row.Status == referralReview {
		action, topic = "referral.flagged", credential.EventReferralFlagged
	}
	after := toReferralResponse(row)
	if err := audit.Record(ctx, tx, audit.App(who.appID, who.actor, action, targetReferral, row.ID.String()).With(nil, after)); err != nil {
		return err
	}
	return outbox.Enqueue(ctx, tx, who.appID, topic, row.ID.String(), after)
}

// signals checks the sign-up address and device id the business passed and returns their fingerprints, nil when not given.
func signals(req linkRequest) ([]byte, []byte, error) {
	var ipHash, deviceHash []byte
	if raw := strings.TrimSpace(req.SignupIP); raw != "" {
		ip := net.ParseIP(raw)
		if ip == nil {
			return nil, nil, httperror.Unprocessable("signup_ip must be an IPv4 or IPv6 address")
		}
		ipHash = secret.Hash(ip.String())
	}
	if raw := strings.TrimSpace(req.DeviceID); raw != "" {
		deviceHash = secret.Hash(raw)
	}
	return ipHash, deviceHash, nil
}

// approve makes a referral that waited in review count, and sends referral.linked.
func (s *service) approve(ctx context.Context, who caller, id uuid.UUID) (model.Referral, error) {
	return s.changeReferral(ctx, who, id, "referral.approved", credential.EventReferralLinked, func(r *model.Referral) (bool, error) {
		switch r.Status {
		case referralActive:
			return false, nil
		case referralReview:
			r.Status = referralActive
			return true, nil
		}
		return false, wrongState(targetReferral, r.Status)
	})
}

// void ends a referral for good so it earns nothing more, and sends referral.voided.
func (s *service) void(ctx context.Context, who caller, id uuid.UUID, reason string) (model.Referral, error) {
	if err := httpapi.CheckReasonCode(reason); err != nil {
		return model.Referral{}, err
	}
	return s.changeReferral(ctx, who, id, "referral.voided", credential.EventReferralVoided, func(r *model.Referral) (bool, error) {
		if r.Status == referralVoid {
			return false, nil
		}
		now := store.Now()
		r.Status, r.VoidedAt, r.VoidReason = referralVoid, &now, &reason
		return true, nil
	})
}

// changeReferral locks a referral, lets decide change it, and saves, audits and announces a change in one transaction.
func (s *service) changeReferral(ctx context.Context, who caller, id uuid.UUID, action, topic string, decide func(*model.Referral) (bool, error)) (model.Referral, error) {
	var row model.Referral
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		if row, err = findReferral(ctx, tx, who.appID, id, true); err != nil {
			return notFoundAs(err, "referral not found")
		}
		before, from := toReferralResponse(row), row.Status
		changed, err := decide(&row)
		if err != nil || !changed {
			return err
		}
		if err := saveReferralStatus(ctx, tx, row, from); err != nil {
			return changedMeanwhile(err, targetReferral)
		}
		after := toReferralResponse(row)
		if err := audit.Record(ctx, tx, audit.App(who.appID, who.actor, action, targetReferral, row.ID.String()).With(before, after)); err != nil {
			return err
		}
		return outbox.Enqueue(ctx, tx, who.appID, topic, row.ID.String()+":"+row.Status, after)
	})
	return row, err
}
