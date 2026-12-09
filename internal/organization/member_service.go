// Holds the seat rules. Role changes, removals and leaving lock the organization row first so they run one
// at a time, then read the seats again and count the owners, so the last owner can never be demoted, removed
// or leave. Only an owner may grant or take away the owner and admin roles, and nobody may change their own
// seat. Taking a seat away also ends that user's sessions tied to the organization.

package organization

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the reasons stamped on sessions that end because their user lost a seat.
const (
	reasonRemoved = "removed from organization"
	reasonLeft    = "left organization"
)

// msgMemberNotFound is the reply for a seat that does not exist in the caller's organization.
const msgMemberNotFound = "member not found"

// Member is a seat together with the console user who holds it, whether that person has a second factor and when any of their sessions was last used.
type Member struct {
	Seat         model.OrgMember
	User         model.ConsoleUser
	TwoFactor    bool
	LastActiveAt *time.Time
}

// roleSnapshot is the role of a seat as written to the audit trail.
type roleSnapshot struct {
	Role string `json:"role"`
}

// removalSnapshot is what the audit trail keeps about a seat that was removed.
type removalSnapshot struct {
	Status          string `json:"status"`
	Role            string `json:"role"`
	SessionsRevoked int64  `json:"sessions_revoked"`
}

// privileged reports whether a role is one that only an owner may hand out or take away.
func privileged(role string) bool {
	return role == authn.RoleOwner || role == authn.RoleAdmin
}

// mayManage checks that the acting seat is allowed to change the target seat, optionally to a new role.
func mayManage(acting, target model.OrgMember, newRole string) error {
	switch {
	case !authn.RoleAtLeast(acting.Role, authn.RoleAdmin):
		return httperror.Forbidden("forbidden")
	case acting.ID == target.ID:
		return httperror.Forbidden("you cannot change or remove your own seat; use leave to leave the organization")
	case acting.Role != authn.RoleOwner && (privileged(target.Role) || privileged(newRole)):
		return httperror.Forbidden("only an owner may grant or remove the owner and admin roles")
	}
	return nil
}

// withUsers pairs each seat with the console user who holds it, their second factor state and when they were last active, using one query of each kind for all of them.
func withUsers(ctx context.Context, db bun.IDB, seats []model.OrgMember) ([]Member, error) {
	ids := make([]uuid.UUID, 0, len(seats))
	for _, seat := range seats {
		ids = append(ids, seat.ConsoleUserID)
	}
	users, err := consoleUsersByIDs(ctx, db, ids)
	if err != nil {
		return nil, fmt.Errorf("organization: reading members' users: %w", err)
	}
	byID := make(map[uuid.UUID]model.ConsoleUser, len(users))
	for _, user := range users {
		byID[user.ID] = user
	}
	twoFactor, err := authn.UsersWithSecondFactor(ctx, db, ids)
	if err != nil {
		return nil, fmt.Errorf("organization: reading members' second factors: %w", err)
	}
	lastActive, err := lastSeenByUser(ctx, db, ids)
	if err != nil {
		return nil, fmt.Errorf("organization: reading members' last sessions: %w", err)
	}
	out := make([]Member, 0, len(seats))
	for _, seat := range seats {
		id := seat.ConsoleUserID
		out = append(out, Member{Seat: seat, User: byID[id], TwoFactor: twoFactor[id], LastActiveAt: lastActive[id]})
	}
	return out, nil
}

// withUser pairs one seat with the console user who holds it.
func withUser(ctx context.Context, db bun.IDB, seat model.OrgMember) (Member, error) {
	members, err := withUsers(ctx, db, []model.OrgMember{seat})
	if err != nil {
		return Member{}, err
	}
	return members[0], nil
}

// MemberOf pairs a seat with its holder, their second factor state and when they were last active.
func (s *Service) MemberOf(ctx context.Context, seat model.OrgMember) (Member, error) {
	return withUser(ctx, s.db, seat)
}

// lockSeats holds the organization so seat changes run one at a time, then reads the caller's current seat and the target seat.
func lockSeats(ctx context.Context, tx bun.IDB, caller Caller, memberID uuid.UUID) (acting, target model.OrgMember, err error) {
	orgID := caller.Organization.ID
	if _, err = lockOrganization(ctx, tx, orgID); err != nil {
		return acting, target, missing(err, "organization not found")
	}
	acting, err = seatByID(ctx, tx, orgID, caller.Seat.ID)
	if err != nil {
		return acting, target, missing(err, msgMemberNotFound)
	}
	if acting.RemovedAt != nil {
		return acting, target, httperror.Forbidden("forbidden")
	}
	target, err = seatByID(ctx, tx, orgID, memberID)
	if err != nil {
		return acting, target, missing(err, msgMemberNotFound)
	}
	return acting, target, nil
}

// keepAnOwner refuses to take the owner role away from the only live owner of an organization.
func keepAnOwner(ctx context.Context, tx bun.IDB, seat model.OrgMember) error {
	if seat.Role != authn.RoleOwner {
		return nil
	}
	owners, err := countLiveOwners(ctx, tx, seat.OrganizationID)
	if err != nil {
		return fmt.Errorf("organization: counting owners: %w", err)
	}
	if owners <= 1 {
		return httperror.Conflict("an organization must keep at least one owner")
	}
	return nil
}

// removeSeat marks a live seat as removed, ends the user's sessions tied to the organization and writes the audit event.
func removeSeat(ctx context.Context, tx bun.IDB, actor audit.Actor, seat *model.OrgMember, action, reason string) error {
	if err := keepAnOwner(ctx, tx, *seat); err != nil {
		return err
	}
	now := store.Now()
	if err := markSeatRemoved(ctx, tx, seat.OrganizationID, seat.ID, now); err != nil {
		return fmt.Errorf("organization: removing a seat: %w", err)
	}
	revoked, err := revokePinnedSessions(ctx, tx, seat.OrganizationID, seat.ConsoleUserID, reason, now)
	if err != nil {
		return fmt.Errorf("organization: ending sessions: %w", err)
	}
	before := removalSnapshot{Status: seat.Status, Role: seat.Role}
	seat.Status, seat.RemovedAt, seat.UpdatedAt = memberStatusRemoved, &now, now
	after := removalSnapshot{Status: seat.Status, Role: seat.Role, SessionsRevoked: revoked}
	event := audit.Org(seat.OrganizationID, actor, action, targetMember, seat.ID.String())
	return audit.Record(ctx, tx, event.With(before, after).Because(reason))
}

// ListMembers returns one page, plus one extra row, of the live seats in an organization with their holders.
func (s *Service) ListMembers(ctx context.Context, orgID int, page store.Page) ([]Member, error) {
	seats, err := liveSeats(ctx, s.db, orgID, page)
	if err != nil {
		return nil, fmt.Errorf("organization: listing members: %w", err)
	}
	return withUsers(ctx, s.db, seats)
}

// ChangeMemberRole gives another member a different role; repeating the same role changes nothing.
func (s *Service) ChangeMemberRole(ctx context.Context, caller Caller, memberID uuid.UUID, role string) (Member, error) {
	var seat model.OrgMember
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		acting, target, err := lockSeats(ctx, tx, caller, memberID)
		if err != nil {
			return err
		}
		if target.RemovedAt != nil {
			return httperror.NotFound(msgMemberNotFound)
		}
		if err := mayManage(acting, target, role); err != nil {
			return err
		}
		seat = target
		if target.Role == role {
			return nil
		}
		if err := keepAnOwner(ctx, tx, target); err != nil {
			return err
		}
		seat.Role, seat.UpdatedAt = role, store.Now()
		if err := setSeatRole(ctx, tx, seat.OrganizationID, seat.ID, role, seat.UpdatedAt); err != nil {
			return fmt.Errorf("organization: changing a role: %w", err)
		}
		event := audit.Org(seat.OrganizationID, caller.Actor, actionMemberRoleChanged, targetMember, seat.ID.String())
		return audit.Record(ctx, tx, event.With(roleSnapshot{Role: target.Role}, roleSnapshot{Role: role}))
	})
	if err != nil {
		return Member{}, err
	}
	return withUser(ctx, s.db, seat)
}

// RemoveMember takes another member's seat away and ends their sessions tied to the organization; repeating it changes nothing.
func (s *Service) RemoveMember(ctx context.Context, caller Caller, memberID uuid.UUID) (Member, error) {
	var seat model.OrgMember
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		acting, target, err := lockSeats(ctx, tx, caller, memberID)
		if err != nil {
			return err
		}
		if err := mayManage(acting, target, ""); err != nil {
			return err
		}
		seat = target
		if target.RemovedAt != nil {
			return nil
		}
		return removeSeat(ctx, tx, caller.Actor, &seat, actionMemberRemoved, reasonRemoved)
	})
	if err != nil {
		return Member{}, err
	}
	return withUser(ctx, s.db, seat)
}

// Leave gives up the caller's own seat; the last owner cannot leave, and leaving twice changes nothing.
func (s *Service) Leave(ctx context.Context, caller Caller) error {
	orgID := caller.Organization.ID
	return store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		if _, err := lockOrganization(ctx, tx, orgID); err != nil {
			return missing(err, "organization not found")
		}
		seat, err := liveSeatOfUser(ctx, tx, orgID, caller.User.ID)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("organization: reading the caller's seat: %w", err)
		}
		return removeSeat(ctx, tx, caller.Actor, &seat, actionMemberLeft, reasonLeft)
	})
}
