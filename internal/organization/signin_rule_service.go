// Holds the rules for how an organization's members may sign in: which of emailed code, Google and passkey may open a
// session that uses the organization, and whether every session must have passed a second factor check. Package
// authn enforces them on every organization route; saving the same rules again writes nothing.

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

// These are the audit action and target of a change to the sign-in rules.
const (
	actionSignInRulesUpdated = "organization.signin_rules_updated"
	targetSignInRules        = "org_signin_rule"
)

// snapshotOfRule returns the audited part of the sign-in rules.
func snapshotOfRule(rule model.OrgSignInRule) signInRulesSnapshot {
	return signInRulesSnapshot{AllowEmailCode: rule.AllowEmailCode, AllowGoogle: rule.AllowGoogle, AllowPasskey: rule.AllowPasskey, RequireMFA: rule.RequireMFA}
}

// GetSignInRules returns the organization's sign-in rules, or the defaults when it never saved any.
func (s *Service) GetSignInRules(ctx context.Context, orgID int) (model.OrgSignInRule, error) {
	return authn.SignInRuleOf(ctx, s.db, orgID)
}

// SaveSignInRules stores how the organization's members may sign in; at least one way in must stay allowed, and the same rules again change nothing.
func (s *Service) SaveSignInRules(ctx context.Context, caller Caller, req SignInRulesRequest) (model.OrgSignInRule, error) {
	next := model.OrgSignInRule{
		OrganizationID: caller.Organization.ID,
		AllowEmailCode: *req.AllowEmailCode,
		AllowGoogle:    *req.AllowGoogle,
		AllowPasskey:   *req.AllowPasskey,
		RequireMFA:     *req.RequireMFA,
		UpdatedBy:      caller.User.ID,
	}
	if !next.AllowEmailCode && !next.AllowGoogle && !next.AllowPasskey {
		return model.OrgSignInRule{}, httperror.Unprocessable("at least one of email code, Google or passkey must stay allowed")
	}
	var out model.OrgSignInRule
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		org, err := lockOrganization(ctx, tx, caller.Organization.ID)
		if err != nil {
			return missing(err, "organization not found")
		}
		cur, err := authn.SignInRuleOf(ctx, tx, org.ID)
		if err != nil {
			return err
		}
		out = cur
		if !cur.UpdatedAt.IsZero() && snapshotOfRule(cur) == snapshotOfRule(next) {
			return nil
		}
		next.UpdatedAt = store.Now()
		if err := saveSignInRule(ctx, tx, &next); err != nil {
			return fmt.Errorf("organization: saving sign-in rules: %w", err)
		}
		out = next
		event := audit.Org(org.ID, caller.Actor, actionSignInRulesUpdated, targetSignInRules, org.PublicID.String())
		return audit.Record(ctx, tx, event.With(snapshotOfRule(cur), snapshotOfRule(next)))
	})
	return out, err
}
