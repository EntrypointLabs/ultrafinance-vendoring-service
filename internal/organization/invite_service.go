// Holds the invite rules. A new invite gets a random token and only the token's hash is stored; an open
// invite for the same email is refused and an expired one is closed first. Resending swaps in a new token and
// expiry at most once a minute and five times a day. Creating and each resend queue one email with the new
// token, sealed, in the same transaction, numbered per invite so a retry never queues a second one. A person sees, accepts and declines invites only once their own email is
// verified and equals the invite's. Accepting locks the invite, gives a seat unless they already hold one,
// and answers the same when repeated; declining closes it as revoked. An unknown, expired, revoked or used
// invite always gives the same "not found".

package organization

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// inviteTokenLength is the number of random characters in an invite token.
const inviteTokenLength = 43

// reasonExpired is the reason recorded when an expired invite is closed to make room for a new one.
const reasonExpired = "expired"

// reasonDeclined is the reason recorded when the invited person turns an invite down.
const reasonDeclined = "declined"

// inviteResendWait is the shortest time between two sends of the same invite.
const inviteResendWait = time.Minute

// msgInviteNotFound is the single reply for an invite that is unknown, expired, revoked or already used.
const msgInviteNotFound = "invite not found"

// CodeEmailNotVerified is the error code sent when a person who has not proven their email reaches for invites.
const CodeEmailNotVerified = "email_not_verified"

var errEmailNotVerified = httperror.New(http.StatusForbidden, CodeEmailNotVerified, "verify your email address by signing in with an emailed code or Google before using invites")

var errOtherEmail = httperror.Forbidden("this invite was sent to a different email address")

var errAdminInvite = httperror.Forbidden("only an owner may invite an admin")

var errResentRecently = httperror.New(http.StatusTooManyRequests, "invite_resent_recently", "this invite was sent less than a minute ago")

var errSendLimit = httperror.New(http.StatusTooManyRequests, "invite_send_limit", "this invite was already emailed 5 times in the last 24 hours")

// inviteSendsPerDay is the most emails one invite may send in any 24 hours, the first one included.
const inviteSendsPerDay = 5

// InviteLookup is what a holder of an invite token may see before signing in.
type InviteLookup struct {
	OrganizationDisplayName string
	Invite                  model.OrgInvite
}

// inviteSnapshot is the part of an invite written to the audit trail; it never holds the token or its fingerprint.
type inviteSnapshot struct {
	Email     string    `json:"email"`
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
	Status    string    `json:"status"`
}

// acceptanceSnapshot is what the audit trail keeps about an accepted invite.
type acceptanceSnapshot struct {
	MemberID uuid.UUID `json:"member_id"`
	Role     string    `json:"role"`
	Joined   bool      `json:"joined"`
}

// inviteSnapshotOf returns the audited part of an invite as it stands at the given time.
func inviteSnapshotOf(invite model.OrgInvite, now time.Time) inviteSnapshot {
	return inviteSnapshot{Email: invite.Email, Role: invite.Role, ExpiresAt: invite.ExpiresAt, Status: inviteStatus(invite, now)}
}

// open reports whether an invite can still be accepted at the given time.
func open(invite model.OrgInvite, now time.Time) bool {
	return inviteStatus(invite, now) == inviteStatusPending
}

// revokeInvite stamps an unsettled invite as revoked and writes the audit event.
func revokeInvite(ctx context.Context, tx bun.IDB, actor audit.Actor, invite *model.OrgInvite, reason string) error {
	now := store.Now()
	before := inviteSnapshotOf(*invite, now)
	if err := markInviteRevoked(ctx, tx, invite.OrganizationID, invite.ID, now); err != nil {
		return fmt.Errorf("organization: revoking an invite: %w", err)
	}
	invite.RevokedAt = &now
	event := audit.Org(invite.OrganizationID, actor, actionInviteRevoked, targetInvite, invite.ID.String())
	return audit.Record(ctx, tx, event.With(before, inviteSnapshotOf(*invite, now)).Because(reason))
}

// emailHoldsSeat reports whether the console user with this email already holds a live seat in the organization.
func emailHoldsSeat(ctx context.Context, tx bun.IDB, orgID int, email string) (bool, error) {
	user, err := consoleUserByEmail(ctx, tx, email)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("organization: reading a user by email: %w", err)
	}
	_, err = liveSeatOfUser(ctx, tx, orgID, user.ID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("organization: reading a seat: %w", err)
	}
	return true, nil
}

// clearTheWay refuses when an open invite for the email exists and closes an expired one so a new invite can be stored.
func clearTheWay(ctx context.Context, tx bun.IDB, caller Caller, email string) error {
	old, err := unsettledInvite(ctx, tx, caller.Organization.ID, email)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("organization: reading an earlier invite: %w", err)
	}
	if open(old, time.Now()) {
		return httperror.Conflict("an open invite for this email already exists")
	}
	return revokeInvite(ctx, tx, caller.Actor, &old, reasonExpired)
}

// CreateInvite stores an invite for an email, queues its email and returns it with its token, which is never stored unsealed or shown again.
func (s *Service) CreateInvite(ctx context.Context, caller Caller, req CreateInviteRequest) (model.OrgInvite, string, error) {
	email := idp.NormalizeEmail(req.Email)
	if req.Role == authn.RoleAdmin && caller.Seat.Role != authn.RoleOwner {
		return model.OrgInvite{}, "", errAdminInvite
	}
	token := secret.Token(inviteTokenLength)
	now := store.Now()
	invite := model.OrgInvite{
		OrganizationID: caller.Organization.ID,
		ID:             store.NewID(),
		Email:          email,
		Role:           req.Role,
		TokenHash:      secret.Hash(token),
		InvitedBy:      caller.User.ID,
		ExpiresAt:      now.Add(s.inviteTTL),
		CreatedAt:      now,
	}
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		seated, err := emailHoldsSeat(ctx, tx, invite.OrganizationID, email)
		if err != nil {
			return err
		}
		if seated {
			return httperror.Conflict("this email already belongs to a member of the organization")
		}
		if err := clearTheWay(ctx, tx, caller, email); err != nil {
			return err
		}
		if err := insertRow(ctx, tx, &invite); err != nil {
			return taken(err, "an open invite for this email already exists")
		}
		if err := s.queueInviteEmail(ctx, tx, invite, caller.User.ID, token); err != nil {
			return err
		}
		event := audit.Org(invite.OrganizationID, caller.Actor, actionInviteCreated, targetInvite, invite.ID.String())
		return audit.Record(ctx, tx, event.With(nil, inviteSnapshotOf(invite, now)))
	})
	if err != nil {
		return model.OrgInvite{}, "", err
	}
	return invite, token, nil
}

// queueInviteEmail queues one email carrying the invite's new token, sealed, numbered after the invite's earlier emails.
func (s *Service) queueInviteEmail(ctx context.Context, tx bun.IDB, invite model.OrgInvite, sentBy uuid.UUID, token string) error {
	sealed, keyRef, err := s.sealer.Seal([]byte(token))
	if err != nil {
		return fmt.Errorf("organization: sealing an invite token: %w", err)
	}
	earlier, err := countInviteEmails(ctx, tx, invite.ID, time.Time{})
	if err != nil {
		return fmt.Errorf("organization: counting an invite's emails: %w", err)
	}
	row := model.OrgInviteEmail{
		OrganizationID: invite.OrganizationID,
		ID:             store.NewID(),
		InviteID:       invite.ID,
		SendNo:         earlier + 1,
		SentBy:         sentBy,
		TokenSealed:    sealed,
		TokenKey:       &keyRef,
	}
	if err := insertInviteEmail(ctx, tx, &row); err != nil {
		return fmt.Errorf("organization: queueing an invite email: %w", err)
	}
	return nil
}

// ListInvites returns one page, plus one extra row, of the invites of an organization.
func (s *Service) ListInvites(ctx context.Context, orgID int, page store.Page) ([]model.OrgInvite, error) {
	rows, err := invites(ctx, s.db, orgID, page)
	if err != nil {
		return nil, fmt.Errorf("organization: listing invites: %w", err)
	}
	return rows, nil
}

// RevokeInvite closes an invite that was not accepted yet; revoking it twice changes nothing.
func (s *Service) RevokeInvite(ctx context.Context, caller Caller, inviteID uuid.UUID) (model.OrgInvite, error) {
	var invite model.OrgInvite
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		invite, err = lockInvite(ctx, tx, caller.Organization.ID, inviteID)
		if err != nil {
			return missing(err, msgInviteNotFound)
		}
		if invite.RevokedAt != nil {
			return nil
		}
		if invite.AcceptedAt != nil {
			return httperror.Conflict("an accepted invite cannot be revoked")
		}
		return revokeInvite(ctx, tx, caller.Actor, &invite, "")
	})
	return invite, err
}

// ResendInvite gives an invite that is neither accepted nor revoked a new token and a full new lifetime, so the old link stops working, and queues its email; it refuses a second send within a minute or a sixth within a day.
func (s *Service) ResendInvite(ctx context.Context, caller Caller, inviteID uuid.UUID) (model.OrgInvite, string, error) {
	token := secret.Token(inviteTokenLength)
	var invite model.OrgInvite
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		invite, err = lockInvite(ctx, tx, caller.Organization.ID, inviteID)
		if err != nil {
			return missing(err, msgInviteNotFound)
		}
		if invite.AcceptedAt != nil || invite.RevokedAt != nil {
			return httperror.Conflict("an accepted or revoked invite cannot be resent")
		}
		if invite.Role == authn.RoleAdmin && caller.Seat.Role != authn.RoleOwner {
			return errAdminInvite
		}
		now := store.Now()
		if now.Before(invite.ExpiresAt.Add(inviteResendWait - s.inviteTTL)) {
			return errResentRecently
		}
		recent, err := countInviteEmails(ctx, tx, invite.ID, now.Add(-24*time.Hour))
		if err != nil {
			return fmt.Errorf("organization: counting an invite's emails: %w", err)
		}
		if recent >= inviteSendsPerDay {
			return errSendLimit
		}
		seated, err := emailHoldsSeat(ctx, tx, invite.OrganizationID, invite.Email)
		if err != nil {
			return err
		}
		if seated {
			return httperror.Conflict("this email already belongs to a member of the organization")
		}
		before := inviteSnapshotOf(invite, now)
		invite.TokenHash, invite.ExpiresAt = secret.Hash(token), now.Add(s.inviteTTL)
		if err := saveInviteToken(ctx, tx, &invite); err != nil {
			return fmt.Errorf("organization: storing a resent invite: %w", err)
		}
		if err := s.queueInviteEmail(ctx, tx, invite, caller.User.ID, token); err != nil {
			return err
		}
		event := audit.Org(invite.OrganizationID, caller.Actor, actionInviteResent, targetInvite, invite.ID.String())
		return audit.Record(ctx, tx, event.With(before, inviteSnapshotOf(invite, now)))
	})
	if err != nil {
		return model.OrgInvite{}, "", err
	}
	return invite, token, nil
}

// LookupInvite returns what the accept screen shows for a token, answering the same for unknown, expired, revoked and used invites.
func (s *Service) LookupInvite(ctx context.Context, token string) (InviteLookup, error) {
	invite, err := inviteByTokenHash(ctx, s.db, secret.Hash(token))
	if err != nil {
		return InviteLookup{}, missing(err, msgInviteNotFound)
	}
	if !open(invite, time.Now()) {
		return InviteLookup{}, httperror.NotFound(msgInviteNotFound)
	}
	org, err := organizationByID(ctx, s.db, invite.OrganizationID)
	if err != nil {
		return InviteLookup{}, missing(err, msgInviteNotFound)
	}
	return InviteLookup{OrganizationDisplayName: org.DisplayName, Invite: invite}, nil
}

// seatFor returns the user's live seat in the invite's organization, creating it with the invite's role when they have none.
func seatFor(ctx context.Context, tx bun.IDB, invite model.OrgInvite, user model.ConsoleUser, now time.Time) (model.OrgMember, bool, error) {
	seat := model.OrgMember{
		OrganizationID: invite.OrganizationID,
		ID:             store.NewID(),
		ConsoleUserID:  user.ID,
		Role:           invite.Role,
		Status:         memberStatusActive,
		InvitedBy:      &invite.InvitedBy,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := insertSeatIfNone(ctx, tx, &seat); err != nil {
		return seat, false, fmt.Errorf("organization: creating a seat: %w", err)
	}
	live, err := liveSeatOfUser(ctx, tx, invite.OrganizationID, user.ID)
	if err != nil {
		return seat, false, fmt.Errorf("organization: reading the new seat: %w", err)
	}
	return live, live.ID == seat.ID, nil
}

// acceptLocked applies the accept rules to an invite that is held by the current transaction.
func acceptLocked(ctx context.Context, tx bun.IDB, actor audit.Actor, invite *model.OrgInvite, user model.ConsoleUser) (model.OrgMember, error) {
	now := store.Now()
	if invite.AcceptedAt != nil {
		seat, err := liveSeatOfUser(ctx, tx, invite.OrganizationID, user.ID)
		if errors.Is(err, store.ErrNotFound) {
			return seat, httperror.Conflict("this invite has already been used")
		}
		if err != nil {
			return seat, fmt.Errorf("organization: reading the caller's seat: %w", err)
		}
		return seat, nil
	}
	if !open(*invite, now) {
		return model.OrgMember{}, httperror.NotFound(msgInviteNotFound)
	}
	seat, joined, err := seatFor(ctx, tx, *invite, user, now)
	if err != nil {
		return seat, err
	}
	if err := markInviteAccepted(ctx, tx, invite.OrganizationID, invite.ID, now); err != nil {
		return seat, fmt.Errorf("organization: accepting an invite: %w", err)
	}
	invite.AcceptedAt = &now
	event := audit.Org(invite.OrganizationID, actor, actionInviteAccepted, targetInvite, invite.ID.String())
	after := acceptanceSnapshot{MemberID: seat.ID, Role: seat.Role, Joined: joined}
	return seat, audit.Record(ctx, tx, event.With(nil, after))
}

// verifiedEmail returns the user's email in its stored form, refusing a user who never proved they control it.
func verifiedEmail(user model.ConsoleUser) (string, error) {
	if user.EmailVerifiedAt == nil {
		return "", errEmailNotVerified
	}
	return idp.NormalizeEmail(user.Email), nil
}

// ListMyInvites returns one page, plus one extra row, of the open invites sent to the user's verified email, with each organization's name.
func (s *Service) ListMyInvites(ctx context.Context, user model.ConsoleUser, page store.Page) ([]InviteLookup, error) {
	email, err := verifiedEmail(user)
	if err != nil {
		return nil, err
	}
	rows, err := openInvitesForEmail(ctx, s.db, email, store.Now(), page)
	if err != nil {
		return nil, fmt.Errorf("organization: listing a person's invites: %w", err)
	}
	ids := make([]int, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.OrganizationID)
	}
	orgs, err := organizationsByIDs(ctx, s.db, ids)
	if err != nil {
		return nil, fmt.Errorf("organization: listing inviting organizations: %w", err)
	}
	names := make(map[int]string, len(orgs))
	for _, org := range orgs {
		names[org.ID] = org.DisplayName
	}
	out := make([]InviteLookup, 0, len(rows))
	for _, row := range rows {
		out = append(out, InviteLookup{OrganizationDisplayName: names[row.OrganizationID], Invite: row})
	}
	return out, nil
}

// accept gives the user the seat a found invite offers, in one transaction, when their verified email is the invite's; otherwise it answers mismatch.
func (s *Service) accept(ctx context.Context, user model.ConsoleUser, actor audit.Actor, found model.OrgInvite, mismatch error) (Membership, error) {
	email, err := verifiedEmail(user)
	if err != nil {
		return Membership{}, err
	}
	if found.Email != email {
		return Membership{}, mismatch
	}
	var out Membership
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		invite, err := lockInvite(ctx, tx, found.OrganizationID, found.ID)
		if err != nil {
			return missing(err, msgInviteNotFound)
		}
		out.Seat, err = acceptLocked(ctx, tx, actor, &invite, user)
		if err != nil {
			return err
		}
		out.Organization, err = organizationByID(ctx, tx, invite.OrganizationID)
		if err != nil {
			return missing(err, msgInviteNotFound)
		}
		return nil
	})
	return out, err
}

// AcceptInvite gives the signed-in user the seat an invite offers; their verified email must be the invite's and a repeat answers the same.
func (s *Service) AcceptInvite(ctx context.Context, user model.ConsoleUser, actor audit.Actor, token string) (Membership, error) {
	if _, err := verifiedEmail(user); err != nil {
		return Membership{}, err
	}
	found, err := inviteByTokenHash(ctx, s.db, secret.Hash(token))
	if err != nil {
		return Membership{}, missing(err, msgInviteNotFound)
	}
	return s.accept(ctx, user, actor, found, errOtherEmail)
}

// AcceptInviteByID gives the signed-in user the seat of an invite named by its id; an invite sent to anyone else answers "not found".
func (s *Service) AcceptInviteByID(ctx context.Context, user model.ConsoleUser, actor audit.Actor, id uuid.UUID) (Membership, error) {
	if _, err := verifiedEmail(user); err != nil {
		return Membership{}, err
	}
	found, err := inviteByID(ctx, s.db, id)
	if err != nil {
		return Membership{}, missing(err, msgInviteNotFound)
	}
	return s.accept(ctx, user, actor, found, httperror.NotFound(msgInviteNotFound))
}

// DeclineInvite lets the invited person turn down an invite sent to their verified email, closing it as revoked; declining twice changes nothing.
func (s *Service) DeclineInvite(ctx context.Context, user model.ConsoleUser, actor audit.Actor, id uuid.UUID) (model.OrgInvite, error) {
	email, err := verifiedEmail(user)
	if err != nil {
		return model.OrgInvite{}, err
	}
	found, err := inviteByID(ctx, s.db, id)
	if err != nil {
		return model.OrgInvite{}, missing(err, msgInviteNotFound)
	}
	if found.Email != email {
		return model.OrgInvite{}, httperror.NotFound(msgInviteNotFound)
	}
	var invite model.OrgInvite
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		invite, err = lockInvite(ctx, tx, found.OrganizationID, found.ID)
		if err != nil {
			return missing(err, msgInviteNotFound)
		}
		if invite.RevokedAt != nil {
			return nil
		}
		if invite.AcceptedAt != nil {
			return httperror.Conflict("an accepted invite cannot be declined")
		}
		return revokeInvite(ctx, tx, actor, &invite, reasonDeclined)
	})
	return invite, err
}
