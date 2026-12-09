// Holds the limits on how long a console session may use an organization: how long it may sit unused and how long it
// may live. Package authn enforces them on every organization route and ends a session that passed them; saving the
// same limits again writes nothing.

package organization

import (
	"context"
	"fmt"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the audit action and target of a change to the session limits, and the bounds a caller may set.
const (
	actionSessionLimitsUpdated = "organization.session_limits_updated"
	targetSessionLimits        = "org_session_limit"
	maxIdleMinutes             = 1440
	minSessionHours            = 1
	maxSessionHours            = 168
)

// snapshotOfLimit returns the audited part of the session limits.
func snapshotOfLimit(limit model.OrgSessionLimit) sessionLimitsSnapshot {
	return sessionLimitsSnapshot{IdleMinutes: limit.IdleMinutes, MaxHours: limit.MaxHours}
}

// GetSessionLimits returns the organization's session limits, or the defaults when it never saved any.
func (s *Service) GetSessionLimits(ctx context.Context, orgID int) (model.OrgSessionLimit, error) {
	return authn.SessionLimitOf(ctx, s.db, orgID, s.sessionTTL)
}

// SaveSessionLimits stores how long a session may sit unused (0 for no idle limit) and how long it may live; the same limits again change nothing.
func (s *Service) SaveSessionLimits(ctx context.Context, caller Caller, req SessionLimitsRequest) (model.OrgSessionLimit, error) {
	next := model.OrgSessionLimit{
		OrganizationID: caller.Organization.ID,
		IdleMinutes:    *req.IdleMinutes,
		MaxHours:       *req.MaxHours,
		UpdatedBy:      caller.User.ID,
	}
	hasIdleLimit := next.IdleMinutes != 0
	if hasIdleLimit && (next.IdleMinutes < authn.MinIdleMinutes || next.IdleMinutes > maxIdleMinutes) {
		return model.OrgSessionLimit{}, httperror.Unprocessable("idle_minutes must be 0 for no idle limit, or between 5 and 1440")
	}
	if next.MaxHours < minSessionHours || next.MaxHours > maxSessionHours {
		return model.OrgSessionLimit{}, httperror.Unprocessable("max_hours must be between 1 and 168")
	}
	var out model.OrgSessionLimit
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		org, err := lockOrganization(ctx, tx, caller.Organization.ID)
		if err != nil {
			return missing(err, "organization not found")
		}
		cur, err := authn.SessionLimitOf(ctx, tx, org.ID, s.sessionTTL)
		if err != nil {
			return err
		}
		out = cur
		if !cur.UpdatedAt.IsZero() && snapshotOfLimit(cur) == snapshotOfLimit(next) {
			return nil
		}
		next.UpdatedAt = store.Now()
		if err := saveSessionLimit(ctx, tx, &next); err != nil {
			return fmt.Errorf("organization: saving session limits: %w", err)
		}
		out = next
		event := audit.Org(org.ID, caller.Actor, actionSessionLimitsUpdated, targetSessionLimits, org.PublicID.String())
		return audit.Record(ctx, tx, event.With(snapshotOfLimit(cur), snapshotOfLimit(next)))
	})
	return out, err
}
