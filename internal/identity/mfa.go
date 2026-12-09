// Second factors: an authenticator app (TOTP) and one-time recovery codes, each in an encrypted console_mfa row. Every
// change locks the user's row first. A code works once, five wrong codes pause checks for five minutes, and Verify and a
// first factor stamp the session. Revoking the app revokes the recovery codes too; changes are logged and audited for
// each of the user's organizations.

package identity

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/hotp"
	"github.com/pquerna/otp/totp"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the second factor kinds, the authenticator app settings and the audit names for second factor changes.
const (
	kindTOTP                  = authn.FactorTOTP
	kindRecoveryCodes         = "recovery_codes"
	totpPeriodSeconds         = 30
	totpSkewSteps             = 1
	totpMaxFailures           = 5
	totpLockout               = 5 * time.Minute
	recoveryCodeLength        = 20
	codeTooManyAttempts       = "too_many_attempts"
	targetMFA                 = "console_mfa"
	actionTOTPEnrolled        = "console_mfa.totp_enrolled"
	actionTOTPConfirmed       = "console_mfa.totp_confirmed"
	actionTOTPRevoked         = "console_mfa.totp_revoked"
	actionRecoveryRegenerated = "console_mfa.recovery_codes_regenerated"
	actionRecoveryUsed        = "console_mfa.recovery_code_used"
	actionRecoveryRevoked     = "console_mfa.recovery_codes_revoked"
)

// revokeActions names the audit action for revoking each kind of second factor.
var revokeActions = map[string]string{kindTOTP: actionTOTPRevoked, kindRecoveryCodes: actionRecoveryRevoked}

var errCode = httperror.Unprocessable("the code is wrong, expired or already used")

var errTOTPExists = httperror.Conflict("an authenticator app is already set up; revoke it first")

var errTOTPMissing = httperror.Unprocessable("no authenticator app is set up")

var errTooManyCodes = httperror.New(http.StatusTooManyRequests, codeTooManyAttempts, "too many wrong codes; try again in a few minutes")

// totpState is the encrypted content of an authenticator app row: the secret plus what guards against reuse and guessing.
type totpState struct {
	Secret   string    `json:"secret"`
	LastStep int64     `json:"last_step"`
	Failures int       `json:"failures"`
	FailedAt time.Time `json:"failed_at"`
}

// recoveryState is the encrypted content of a recovery codes row: the fingerprints of the codes not yet used.
type recoveryState struct {
	Hashes [][]byte `json:"hashes"`
}

// mfaAudit is what the audit trail keeps about a second factor change: its kind only, never secrets.
type mfaAudit struct {
	Kind string `json:"kind"`
}

// StartTOTP begins authenticator app enrolment and returns the new secret once, replacing any unconfirmed attempt.
func (s *Service) StartTOTP(ctx context.Context, caller authn.ConsoleCaller, actor audit.Actor) (TOTPEnrolment, error) {
	key, err := totp.Generate(totp.GenerateOpts{Issuer: s.cfg.TOTPIssuer, AccountName: caller.User.Email})
	if err != nil {
		return TOTPEnrolment{}, fmt.Errorf("identity: generate authenticator secret: %w", err)
	}
	var row model.ConsoleMFA
	err = s.lockedTx(ctx, caller, func(ctx context.Context, repo repository) error {
		if err := stillFirstFactor(ctx, repo, caller); err != nil {
			return err
		}
		existing, err := repo.liveMFAOfKind(ctx, caller.User.ID, kindTOTP)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("identity: load authenticator app: %w", err)
		}
		if existing.ConfirmedAt != nil {
			return errTOTPExists
		}
		if row, err = s.replaceMFA(ctx, repo, caller.User.ID, kindTOTP, totpState{Secret: key.Secret()}, nil); err != nil {
			return err
		}
		return s.recordForOrgs(ctx, repo, actor, caller.User.ID, actionTOTPEnrolled, targetMFA, row.ID, mfaAudit{Kind: kindTOTP})
	})
	if err != nil {
		return TOTPEnrolment{}, err
	}
	s.logChange(ctx, "console authenticator app enrolment started", actionTOTPEnrolled, caller.User.ID, row.ID)
	return TOTPEnrolment{Secret: key.Secret(), URL: key.URL()}, nil
}

// ConfirmTOTP finishes enrolment with a code from the app; it counts as a second factor check only when it is the user's first factor.
func (s *Service) ConfirmTOTP(ctx context.Context, caller authn.ConsoleCaller, actor audit.Actor, code string) error {
	var row model.ConsoleMFA
	var ok, confirmed bool
	err := s.lockedTx(ctx, caller, func(ctx context.Context, repo repository) error {
		err := stillFirstFactor(ctx, repo, caller)
		if err != nil {
			return err
		}
		if row, err = repo.liveMFAOfKind(ctx, caller.User.ID, kindTOTP); err != nil {
			return translate(err, store.ErrNotFound, errTOTPMissing, "identity: load authenticator app")
		}
		if row.ConfirmedAt != nil {
			ok = true
			return nil
		}
		now := store.Now()
		if ok, err = s.checkTOTP(ctx, repo, row, code, now); err != nil || !ok {
			return err
		}
		if err := repo.confirmMFA(ctx, caller.User.ID, row.ID, now); err != nil {
			return fmt.Errorf("identity: confirm authenticator app: %w", err)
		}
		confirmed = true
		if err := passFirstFactor(ctx, repo, caller); err != nil {
			return err
		}
		if err := s.recordForOrgs(ctx, repo, actor, caller.User.ID, actionTOTPConfirmed, targetMFA, row.ID, mfaAudit{Kind: kindTOTP}); err != nil {
			return err
		}
		return queueMethodEmail(ctx, repo, caller.User, methodAdded, row.ID, methodAuthenticator, "")
	})
	if err != nil {
		return err
	}
	if !ok {
		return errCode
	}
	if confirmed {
		s.logChange(ctx, "console authenticator app confirmed", actionTOTPConfirmed, caller.User.ID, row.ID)
	}
	return nil
}

// Verify checks an authenticator app code or a recovery code and marks the session as having passed a second factor.
func (s *Service) Verify(ctx context.Context, caller authn.ConsoleCaller, actor audit.Actor, req VerifyRequest) (MFAResult, error) {
	if (req.Code == "") == (req.RecoveryCode == "") {
		return MFAResult{}, httperror.BadRequest("send exactly one of code or recovery_code")
	}
	now := store.Now()
	var ok bool
	err := s.lockedTx(ctx, caller, func(ctx context.Context, repo repository) error {
		var err error
		if req.Code != "" {
			ok, err = s.verifyTOTP(ctx, repo, caller, req.Code, now)
		} else {
			ok, err = s.useRecoveryCode(ctx, repo, caller, actor, req.RecoveryCode)
		}
		if err != nil || !ok {
			return err
		}
		if err := repo.satisfyMFA(ctx, caller.User.ID, caller.Session.ID, now); err != nil {
			return fmt.Errorf("identity: mark session verified: %w", err)
		}
		return nil
	})
	if errors.Is(err, errTooManyCodes) {
		s.limits.Shield.MFAFailed(ctx, caller.User.ID.String())
	}
	if err != nil {
		return MFAResult{}, err
	}
	if !ok {
		s.limits.Shield.MFAFailed(ctx, caller.User.ID.String())
		return MFAResult{}, errCode
	}
	s.logEvent(ctx, "console second factor passed", caller.User.ID,
		zap.Stringer("session_id", caller.Session.ID), zap.Bool("recovery_code_used", req.RecoveryCode != ""))
	return MFAResult{MFASatisfiedAt: now}, nil
}

// RevokeTOTP removes the caller's authenticator app and their recovery codes together; removing them twice is fine.
func (s *Service) RevokeTOTP(ctx context.Context, caller authn.ConsoleCaller, actor audit.Actor) error {
	var rows []model.ConsoleMFA
	err := s.lockedTx(ctx, caller, func(ctx context.Context, repo repository) error {
		var err error
		if rows, err = repo.liveMFA(ctx, caller.User.ID); err != nil {
			return fmt.Errorf("identity: list second factors: %w", err)
		}
		now := store.Now()
		for _, row := range rows {
			if _, err := repo.revokeMFA(ctx, caller.User.ID, row.Kind, now); err != nil {
				return fmt.Errorf("identity: revoke second factor: %w", err)
			}
			if err := s.recordForOrgs(ctx, repo, actor, caller.User.ID, revokeActions[row.Kind], targetMFA, row.ID, mfaAudit{Kind: row.Kind}); err != nil {
				return err
			}
			if row.Kind != kindTOTP || row.ConfirmedAt == nil {
				continue
			}
			if err := queueMethodEmail(ctx, repo, caller.User, methodRemoved, row.ID, methodAuthenticator, ""); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, row := range rows {
		s.logChange(ctx, "console second factor revoked", revokeActions[row.Kind], caller.User.ID, row.ID)
	}
	return nil
}

// RegenerateRecoveryCodes replaces the caller's recovery codes with a fresh set and returns them once.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, caller authn.ConsoleCaller, actor audit.Actor) (RecoveryCodes, error) {
	codes := make([]string, 0, s.cfg.RecoveryCodes)
	state := recoveryState{Hashes: make([][]byte, 0, s.cfg.RecoveryCodes)}
	for range s.cfg.RecoveryCodes {
		code := secret.Token(recoveryCodeLength)
		codes = append(codes, code)
		state.Hashes = append(state.Hashes, secret.Hash(code))
	}
	var row model.ConsoleMFA
	err := s.lockedTx(ctx, caller, func(ctx context.Context, repo repository) error {
		now := store.Now()
		var err error
		if row, err = s.replaceMFA(ctx, repo, caller.User.ID, kindRecoveryCodes, state, &now); err != nil {
			return err
		}
		return s.recordForOrgs(ctx, repo, actor, caller.User.ID, actionRecoveryRegenerated, targetMFA, row.ID, mfaAudit{Kind: kindRecoveryCodes})
	})
	if err != nil {
		return RecoveryCodes{}, err
	}
	s.logChange(ctx, "console recovery codes regenerated", actionRecoveryRegenerated, caller.User.ID, row.ID)
	return RecoveryCodes{Codes: codes}, nil
}

// stillFirstFactor refuses a first factor enrolment when the user gained a factor after the guard looked; call it while holding the user's row.
func stillFirstFactor(ctx context.Context, repo repository, caller authn.ConsoleCaller) error {
	if !caller.FirstFactor {
		return nil
	}
	has, err := authn.HasSecondFactor(ctx, repo.db, caller.User.ID)
	if err != nil {
		return fmt.Errorf("identity: check for a second factor: %w", err)
	}
	if has {
		return authn.ErrMFARequired
	}
	return nil
}

// passFirstFactor marks the session's second factor check as passed once the user's first factor is in place, since they have just proven it.
func passFirstFactor(ctx context.Context, repo repository, caller authn.ConsoleCaller) error {
	if !caller.FirstFactor {
		return nil
	}
	if err := repo.satisfyMFA(ctx, caller.User.ID, caller.Session.ID, store.Now()); err != nil {
		return fmt.Errorf("identity: mark session verified: %w", err)
	}
	return nil
}

// replaceMFA retires the user's live row of a kind, if any, and stores a new one holding the encrypted state.
func (s *Service) replaceMFA(ctx context.Context, repo repository, userID uuid.UUID, kind string, state any, confirmedAt *time.Time) (model.ConsoleMFA, error) {
	row := model.ConsoleMFA{ID: store.NewID(), ConsoleUserID: userID, Kind: kind, ConfirmedAt: confirmedAt}
	var err error
	if row.SecretEnc, row.KMSKeyRef, err = sealJSON(s.sealer, state); err != nil {
		return row, err
	}
	if _, err := repo.revokeMFA(ctx, userID, kind, store.Now()); err != nil {
		return row, fmt.Errorf("identity: retire second factor: %w", err)
	}
	if err := repo.insertMFA(ctx, &row); err != nil {
		return row, fmt.Errorf("identity: store second factor: %w", err)
	}
	return row, nil
}

// verifyTOTP checks a code against the caller's confirmed authenticator app.
func (s *Service) verifyTOTP(ctx context.Context, repo repository, caller authn.ConsoleCaller, code string, now time.Time) (bool, error) {
	row, err := repo.liveMFAOfKind(ctx, caller.User.ID, kindTOTP)
	if err != nil {
		return false, translate(err, store.ErrNotFound, errTOTPMissing, "identity: load authenticator app")
	}
	if row.ConfirmedAt == nil {
		return false, errTOTPMissing
	}
	return s.checkTOTP(ctx, repo, row, code, now)
}

// checkTOTP reports whether the code is right and not yet used, and saves the time step or the failed attempt.
func (s *Service) checkTOTP(ctx context.Context, repo repository, row model.ConsoleMFA, code string, now time.Time) (bool, error) {
	var state totpState
	if err := openJSON(s.sealer, row.SecretEnc, row.KMSKeyRef, &state); err != nil {
		return false, err
	}
	recent := now.Sub(state.FailedAt) < totpLockout
	if recent && state.Failures >= totpMaxFailures {
		return false, errTooManyCodes
	}
	step, matched, err := matchStep(state.Secret, code, now)
	if err != nil {
		return false, err
	}
	ok := matched && step > state.LastStep
	switch {
	case ok:
		state.LastStep, state.Failures = step, 0
	case recent:
		state.Failures, state.FailedAt = state.Failures+1, now
	default:
		state.Failures, state.FailedAt = 1, now
	}
	sealed, keyRef, err := sealJSON(s.sealer, state)
	if err != nil {
		return false, err
	}
	if err := repo.resealMFA(ctx, row.ConsoleUserID, row.ID, sealed, keyRef); err != nil {
		return false, fmt.Errorf("identity: save authenticator app state: %w", err)
	}
	return ok, nil
}

// useRecoveryCode reports whether the code is one of the caller's unused recovery codes and removes it if so.
func (s *Service) useRecoveryCode(ctx context.Context, repo repository, caller authn.ConsoleCaller, actor audit.Actor, code string) (bool, error) {
	row, err := repo.liveMFAOfKind(ctx, caller.User.ID, kindRecoveryCodes)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("identity: load recovery codes: %w", err)
	}
	var state recoveryState
	if err := openJSON(s.sealer, row.SecretEnc, row.KMSKeyRef, &state); err != nil {
		return false, err
	}
	want := secret.Hash(code)
	at := slices.IndexFunc(state.Hashes, func(h []byte) bool { return secret.Equal(h, want) })
	if at < 0 {
		return false, nil
	}
	state.Hashes = slices.Delete(state.Hashes, at, at+1)
	sealed, keyRef, err := sealJSON(s.sealer, state)
	if err != nil {
		return false, err
	}
	if err := repo.resealMFA(ctx, caller.User.ID, row.ID, sealed, keyRef); err != nil {
		return false, fmt.Errorf("identity: save recovery codes: %w", err)
	}
	return true, s.recordForOrgs(ctx, repo, actor, caller.User.ID, actionRecoveryUsed, targetMFA, row.ID, mfaAudit{Kind: kindRecoveryCodes})
}

// matchStep finds which nearby 30 second time step, if any, the code belongs to.
func matchStep(key, code string, now time.Time) (int64, bool, error) {
	current := now.Unix() / totpPeriodSeconds
	opts := hotp.ValidateOpts{Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}
	var step int64
	var matched bool
	for candidate := current - totpSkewSteps; candidate <= current+totpSkewSteps; candidate++ {
		want, err := hotp.GenerateCodeCustom(key, uint64(candidate), opts)
		if err != nil {
			return 0, false, fmt.Errorf("identity: compute authenticator code: %w", err)
		}
		if secret.Equal([]byte(want), []byte(code)) {
			step, matched = candidate, true
		}
	}
	return step, matched, nil
}
