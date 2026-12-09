// Listing, adding and revoking a signed-in user's passkeys. Adding is a two step ceremony whose sealed state must
// belong to the caller, and the same answer twice returns the same passkey. Adding and revoking lock the user's row, so
// a first factor is added only once; the last live passkey cannot be revoked and revoking is safe to repeat. Both are
// audited to each of the user's organizations.

package identity

import (
	"context"
	"fmt"
	"strings"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the audit names used for passkey changes.
const (
	targetPasskey        = "console_passkey"
	actionPasskeyAdded   = "console_passkey.added"
	actionPasskeyRevoked = "console_passkey.revoked"
	actionPasskeyRenamed = "console_passkey.renamed"
)

var errPasskeyRevoked = httperror.Conflict("a revoked passkey cannot be renamed")

var errLastPasskey = httperror.Conflict("the last passkey cannot be revoked; add another one first")

// passkeyAudit is what the audit trail keeps about a passkey: its name only, never key material.
type passkeyAudit struct {
	Label string `json:"label"`
}

// Passkeys returns one page of the caller's live passkeys.
func (s *Service) Passkeys(ctx context.Context, caller authn.ConsoleCaller, page store.Page) ([]model.ConsolePasskey, error) {
	passkeys, err := repository{db: s.db}.pagePasskeys(ctx, caller.User.ID, page)
	if err != nil {
		return nil, fmt.Errorf("identity: list passkeys: %w", err)
	}
	return passkeys, nil
}

// BeginPasskey starts adding another passkey for the caller, telling the browser which ones already exist.
func (s *Service) BeginPasskey(ctx context.Context, caller authn.ConsoleCaller) (CeremonyResponse, error) {
	existing, err := repository{db: s.db}.livePasskeys(ctx, caller.User.ID)
	if err != nil {
		return CeremonyResponse{}, fmt.Errorf("identity: list passkeys: %w", err)
	}
	user := passkeyUser{id: caller.User.ID, email: caller.User.Email, fullName: caller.User.FullName}
	options, session, err := s.wa.BeginRegistration(user, webauthn.WithExclusions(descriptors(existing)))
	if err != nil {
		return CeremonyResponse{}, fmt.Errorf("identity: begin passkey: %w", err)
	}
	return s.ceremonyResponse(options.Response, ceremony{Kind: ceremonyPasskey, Session: *session, UserID: user.id})
}

// FinishPasskey verifies and stores the caller's new passkey while holding the user's row; sending the same answer again returns the same passkey.
func (s *Service) FinishPasskey(ctx context.Context, caller authn.ConsoleCaller, actor audit.Actor, req RegisterFinishRequest) (PasskeyView, error) {
	state, err := s.openCeremony(req.Ceremony, ceremonyPasskey)
	if err != nil {
		return PasskeyView{}, err
	}
	if state.UserID != caller.User.ID {
		return PasskeyView{}, errCeremony
	}
	user := passkeyUser{id: caller.User.ID, email: caller.User.Email, fullName: caller.User.FullName}
	credential, err := s.register(user, state, req.Credential)
	if err != nil {
		return PasskeyView{}, err
	}
	passkey := newPasskey(caller.User.ID, credential, req.Label)
	var added bool
	err = s.lockedTx(ctx, caller, func(ctx context.Context, repo repository) error {
		if err := stillFirstFactor(ctx, repo, caller); err != nil {
			return err
		}
		if added, err = repo.insertPasskey(ctx, &passkey); err != nil {
			return fmt.Errorf("identity: create passkey: %w", err)
		}
		if added {
			if err := passFirstFactor(ctx, repo, caller); err != nil {
				return err
			}
			if err := s.recordForOrgs(ctx, repo, actor, caller.User.ID, actionPasskeyAdded, targetPasskey, passkey.ID, passkeyAudit{Label: passkey.Label}); err != nil {
				return err
			}
			return queueMethodEmail(ctx, repo, caller.User, methodAdded, passkey.ID, methodPasskey+": "+passkey.Label, "")
		}
		if passkey, err = repo.passkeyByCredential(ctx, credential.ID); err != nil {
			return fmt.Errorf("identity: load passkey: %w", err)
		}
		if passkey.ConsoleUserID != caller.User.ID || passkey.RevokedAt != nil {
			return errPasskeyTaken
		}
		return nil
	})
	if err != nil {
		return PasskeyView{}, err
	}
	if added {
		s.logChange(ctx, "console passkey added", actionPasskeyAdded, caller.User.ID, passkey.ID)
	}
	return newPasskeyView(passkey), nil
}

// RevokePasskey retires one of the caller's passkeys, unless it is their last; revoking it twice is fine.
func (s *Service) RevokePasskey(ctx context.Context, caller authn.ConsoleCaller, actor audit.Actor, id uuid.UUID) (PasskeyView, error) {
	var passkey model.ConsolePasskey
	var revoked bool
	err := s.lockedTx(ctx, caller, func(ctx context.Context, repo repository) error {
		var err error
		if passkey, err = repo.passkeyOfUser(ctx, caller.User.ID, id); err != nil {
			return fmt.Errorf("identity: load passkey: %w", err)
		}
		if passkey.RevokedAt != nil {
			return nil
		}
		live, err := repo.livePasskeys(ctx, caller.User.ID)
		if err != nil {
			return fmt.Errorf("identity: list passkeys: %w", err)
		}
		if len(live) <= 1 {
			return errLastPasskey
		}
		now := store.Now()
		if err := repo.revokePasskey(ctx, caller.User.ID, id, now); err != nil {
			return fmt.Errorf("identity: revoke passkey: %w", err)
		}
		passkey.RevokedAt, revoked = &now, true
		if err := s.recordForOrgs(ctx, repo, actor, caller.User.ID, actionPasskeyRevoked, targetPasskey, passkey.ID, passkeyAudit{Label: passkey.Label}); err != nil {
			return err
		}
		return queueMethodEmail(ctx, repo, caller.User, methodRemoved, passkey.ID, methodPasskey+": "+passkey.Label, passkeysLeft(len(live)-1))
	})
	if err != nil {
		return PasskeyView{}, err
	}
	if revoked {
		s.logChange(ctx, "console passkey revoked", actionPasskeyRevoked, caller.User.ID, passkey.ID)
	}
	return newPasskeyView(passkey), nil
}

// RenamePasskey gives one of the caller's live passkeys a new name; the same name again changes nothing.
func (s *Service) RenamePasskey(ctx context.Context, caller authn.ConsoleCaller, actor audit.Actor, id uuid.UUID, req RenamePasskeyRequest) (PasskeyView, error) {
	label := strings.TrimSpace(req.Label)
	if label == "" {
		return PasskeyView{}, httperror.BadRequest("label must not be blank")
	}
	var passkey model.ConsolePasskey
	err := s.lockedTx(ctx, caller, func(ctx context.Context, repo repository) error {
		var err error
		if passkey, err = repo.passkeyOfUser(ctx, caller.User.ID, id); err != nil {
			return fmt.Errorf("identity: load passkey: %w", err)
		}
		if passkey.RevokedAt != nil {
			return errPasskeyRevoked
		}
		if passkey.Label == label {
			return nil
		}
		if err := repo.renamePasskey(ctx, caller.User.ID, id, label); err != nil {
			return fmt.Errorf("identity: rename passkey: %w", err)
		}
		passkey.Label = label
		return s.recordForOrgs(ctx, repo, actor, caller.User.ID, actionPasskeyRenamed, targetPasskey, passkey.ID, passkeyAudit{Label: label})
	})
	if err != nil {
		return PasskeyView{}, err
	}
	return newPasskeyView(passkey), nil
}
