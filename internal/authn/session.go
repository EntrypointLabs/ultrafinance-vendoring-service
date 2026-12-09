// Rules that depend on how a console session started (passkey, emailed code, Google or single sign-on) and how old it
// is. NoSSO keeps SSO sessions away from a person's own credentials; MFAOrFirstFactor lets someone add their first
// factor on a fresh session. Session ends one left idle past its organizations' limits, and Member holds a session to
// an organization's single sign-on, sign-in rules and session limits, ending one that outlived them.

package authn

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the ways a console session can be started, as stored in console_session.auth_method.
const (
	MethodPasskey   = "passkey"
	MethodEmailCode = "email_code"
	MethodGoogle    = "google"
	MethodSSO       = "sso"
)

// These are the second factor kind that counts as a factor, the error codes of this file and the first factor window.
const (
	FactorTOTP         = "totp"
	CodeSSORequired    = "sso_required"
	CodeSSOSession     = "sso_session"
	CodeSignInMethod   = "signin_method_not_allowed"
	CodeSessionExpired = "session_expired"
	FirstFactorWindow  = 10 * time.Minute
)

var ErrMFARequired = httperror.New(http.StatusForbidden, CodeMFARequired, "a recent second factor check is required")

var errSSORequired = httperror.New(http.StatusForbidden, CodeSSORequired, "this organization requires single sign-on")

var errSSOSession = httperror.New(http.StatusForbidden, CodeSSOSession, "a single sign-on session cannot manage the account's own credentials or sessions")

var errSignInMethod = httperror.New(http.StatusForbidden, CodeSignInMethod, "this organization does not allow this way of signing in; sign in another way")

var errSessionExpired = httperror.New(http.StatusUnauthorized, CodeSessionExpired, "this session passed the organization's session limits; sign in again")

// These are the audit action, target and reasons written when a session is ended for passing an organization's limits.
const (
	actionSessionEnded = "console_session.ended"
	targetSession      = "console_session"
	ReasonIdleLimit    = "idle_limit"
	ReasonMaxLimit     = "max_limit"
)

// NoSSO lets a console request through only if the session was not started through an organization's single sign-on.
func (g *Guards) NoSSO() gin.HandlerFunc {
	return func(c *gin.Context) {
		caller, ok := Console(c)
		if !ok {
			deny(c, errDenied)
			return
		}
		if ViaSSO(caller.Session) {
			deny(c, errSSOSession)
			return
		}
		c.Next()
	}
}

// MFAOrFirstFactor lets a request through after a recent second factor check, or when a person with no factor yet is adding their first on a fresh email or Google session.
func (g *Guards) MFAOrFirstFactor() gin.HandlerFunc {
	return func(c *gin.Context) {
		caller, ok := Console(c)
		if ok && g.mfaFresh(caller.Session) {
			c.Next()
			return
		}
		if !ok || !freshVerifiedSignIn(caller.Session) {
			deny(c, ErrMFARequired)
			return
		}
		has, err := HasSecondFactor(c.Request.Context(), g.db, caller.User.ID)
		if failed(c, err, ErrMFARequired) {
			return
		}
		if has {
			deny(c, ErrMFARequired)
			return
		}
		caller.FirstFactor = true
		c.Set(consoleKey{}, caller)
		c.Next()
	}
}

// HasSecondFactor reports whether a console user has a live passkey or a confirmed authenticator app.
func HasSecondFactor(ctx context.Context, db bun.IDB, userID uuid.UUID) (bool, error) {
	with, err := UsersWithSecondFactor(ctx, db, []uuid.UUID{userID})
	return with[userID], err
}

// UsersWithSecondFactor returns which of the given console users have a live passkey or a confirmed authenticator app.
func UsersWithSecondFactor(ctx context.Context, db bun.IDB, userIDs []uuid.UUID) (map[uuid.UUID]bool, error) {
	with := make(map[uuid.UUID]bool, len(userIDs))
	if len(userIDs) == 0 {
		return with, nil
	}
	var passkeyUsers []uuid.UUID
	err := db.NewSelect().Model((*model.ConsolePasskey)(nil)).
		ColumnExpr("distinct console_user_id").
		Where("console_user_id in (?)", bun.List(userIDs)).
		Where("revoked_at is null").
		Scan(ctx, &passkeyUsers)
	if err != nil {
		return nil, fmt.Errorf("authn: look for passkeys: %w", err)
	}
	var appUsers []uuid.UUID
	err = db.NewSelect().Model((*model.ConsoleMFA)(nil)).
		ColumnExpr("distinct console_user_id").
		Where("console_user_id in (?)", bun.List(userIDs)).
		Where("kind = ?", FactorTOTP).
		Where("confirmed_at is not null").
		Where("revoked_at is null").
		Scan(ctx, &appUsers)
	if err != nil {
		return nil, fmt.Errorf("authn: look for authenticator apps: %w", err)
	}
	for _, id := range slices.Concat(passkeyUsers, appUsers) {
		with[id] = true
	}
	return with, nil
}

// mfaFresh reports whether the session passed a second factor check within the configured window.
func (g *Guards) mfaFresh(session model.ConsoleSession) bool {
	at := session.MFASatisfiedAt
	return at != nil && time.Since(*at) <= g.cfg.MFAWindow
}

// ssoAllowed reports whether a seat may be used with this session: a single sign-on session only while its own configuration is live, any other session unless the organization requires single sign-on; owners are never held to that requirement.
func (g *Guards) ssoAllowed(ctx context.Context, org model.Organization, member model.OrgMember, session model.ConsoleSession) (bool, error) {
	if member.Role == RoleOwner && !ViaSSO(session) {
		return true, nil
	}
	var live []model.SSOConnection
	err := g.db.NewSelect().Model(&live).
		Column("id", "enforced").
		Where("organization_id = ?", org.ID).
		Where("disabled_at is null").
		Where("stytch_connection_id is not null").
		Scan(ctx)
	if err != nil {
		return false, fmt.Errorf("authn: list live sso connections: %w", err)
	}
	cameThroughLive := slices.ContainsFunc(live, func(conn model.SSOConnection) bool {
		return session.SSOConnectionID != nil && conn.ID == *session.SSOConnectionID
	})
	if ViaSSO(session) {
		return cameThroughLive, nil
	}
	isEnforced := slices.ContainsFunc(live, func(conn model.SSOConnection) bool { return conn.Enforced })
	return !isEnforced, nil
}

// SignInRuleOf returns an organization's sign-in rules, or the defaults that allow every way in when it never saved any.
func SignInRuleOf(ctx context.Context, db bun.IDB, orgID int) (model.OrgSignInRule, error) {
	rule := model.OrgSignInRule{OrganizationID: orgID, AllowEmailCode: true, AllowGoogle: true, AllowPasskey: true}
	err := db.NewSelect().Model(&rule).Where("organization_id = ?", orgID).Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return rule, nil
	}
	if err != nil {
		return rule, fmt.Errorf("authn: read sign-in rules: %w", err)
	}
	return rule, nil
}

// MethodAllowed reports whether the rules let a session started this way use the organization; single sign-on sessions follow the single sign-on settings instead.
func MethodAllowed(rule model.OrgSignInRule, method string) bool {
	switch method {
	case MethodEmailCode:
		return rule.AllowEmailCode
	case MethodGoogle:
		return rule.AllowGoogle
	case MethodPasskey:
		return rule.AllowPasskey
	}
	return true
}

// signInAllowed returns the refusal for a session the organization's sign-in rules keep out, or nil; owners are never held to the allowed ways in.
func (g *Guards) signInAllowed(ctx context.Context, org model.Organization, member model.OrgMember, session model.ConsoleSession) (*httperror.Error, error) {
	rule, err := SignInRuleOf(ctx, g.db, org.ID)
	if err != nil {
		return nil, err
	}
	if !ViaSSO(session) && member.Role != RoleOwner && !MethodAllowed(rule, session.AuthMethod) {
		return errSignInMethod, nil
	}
	if rule.RequireMFA && session.MFASatisfiedAt == nil {
		return ErrMFARequired, nil
	}
	return nil, nil
}

// ViaSSO reports whether a session was started through an organization's single sign-on.
func ViaSSO(session model.ConsoleSession) bool {
	return session.AuthMethod == MethodSSO || session.SSOConnectionID != nil
}

// freshVerifiedSignIn reports whether a session was started by an emailed code or Google within the first factor window.
func freshVerifiedSignIn(session model.ConsoleSession) bool {
	byVerifiedEmail := session.AuthMethod == MethodEmailCode || session.AuthMethod == MethodGoogle
	return byVerifiedEmail && time.Since(session.CreatedAt) < FirstFactorWindow
}

// SessionLimitOf returns an organization's session limits, or the defaults when it never saved any: no idle limit and the platform's lifetime in whole hours.
func SessionLimitOf(ctx context.Context, db bun.IDB, orgID int, lifetime time.Duration) (model.OrgSessionLimit, error) {
	limit := model.OrgSessionLimit{OrganizationID: orgID, MaxHours: int(lifetime / time.Hour)}
	err := db.NewSelect().Model(&limit).Where("organization_id = ?", orgID).Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return limit, nil
	}
	if err != nil {
		return limit, fmt.Errorf("authn: read session limits: %w", err)
	}
	return limit, nil
}

// SessionLifetime returns how long a new session of this person may live: the longest maximum among the organizations they hold a seat in, where one that saved no limits counts as the platform's lifetime.
func SessionLifetime(ctx context.Context, db bun.IDB, userID uuid.UUID, lifetime time.Duration) (time.Duration, error) {
	var seats []int
	err := db.NewSelect().Model((*model.OrgMember)(nil)).
		Column("organization_id").
		Where("console_user_id = ?", userID).
		Where("removed_at is null").
		Scan(ctx, &seats)
	if err != nil {
		return 0, fmt.Errorf("authn: list seats: %w", err)
	}
	if len(seats) == 0 {
		return lifetime, nil
	}
	var hours []int
	err = db.NewSelect().Model((*model.OrgSessionLimit)(nil)).
		Column("max_hours").
		Where("organization_id in (?)", bun.In(seats)).
		Scan(ctx, &hours)
	if err != nil {
		return 0, fmt.Errorf("authn: list session limits: %w", err)
	}
	longest := time.Duration(0)
	if len(hours) < len(seats) {
		longest = lifetime
	}
	for _, h := range hours {
		longest = max(longest, time.Duration(h)*time.Hour)
	}
	return longest, nil
}

// MinIdleMinutes is the shortest idle limit an organization may set, so a session used more recently than this is never idle.
const MinIdleMinutes = 5

// lastUsed returns when a session was last used, or when it was opened if it never was.
func lastUsed(session model.ConsoleSession) time.Time {
	if session.LastSeenAt != nil {
		return *session.LastSeenAt
	}
	return session.CreatedAt
}

// sessionOver returns why a session has passed the limits, or an empty string while it is within them.
func sessionOver(limit model.OrgSessionLimit, session model.ConsoleSession, now time.Time) string {
	switch {
	case limit.MaxHours > 0 && now.Sub(session.CreatedAt) > time.Duration(limit.MaxHours)*time.Hour:
		return ReasonMaxLimit
	case limit.IdleMinutes > 0 && now.Sub(lastUsed(session)) > time.Duration(limit.IdleMinutes)*time.Minute:
		return ReasonIdleLimit
	}
	return ""
}

// sessionWithinLimits reports whether the session is within the organization's session limits; one that is not is ended for good and written to the organization's trail.
func (g *Guards) sessionWithinLimits(ctx context.Context, org model.Organization, session model.ConsoleSession) (bool, error) {
	limit, err := SessionLimitOf(ctx, g.db, org.ID, g.cfg.SessionTTL)
	if err != nil {
		return false, err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	reason := sessionOver(limit, session, now)
	if reason == "" {
		return true, nil
	}
	return false, g.endSession(ctx, org.ID, session, reason, now)
}

// sessionIdle reports whether the session sat unused past the shortest idle limit among the organizations its person holds a seat in, ending it when so; it runs before the session is marked as used, so the first request after the wait is the one refused.
func (g *Guards) sessionIdle(ctx context.Context, session model.ConsoleSession) (bool, error) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	if now.Sub(lastUsed(session)) <= MinIdleMinutes*time.Minute {
		return false, nil
	}
	var strictest model.OrgSessionLimit
	err := g.db.NewSelect().Model(&strictest).
		Join("join org_member as m on m.organization_id = org_session_limit.organization_id").
		Where("m.console_user_id = ?", session.ConsoleUserID).
		Where("m.removed_at is null").
		Where("org_session_limit.idle_minutes > 0").
		Order("org_session_limit.idle_minutes").
		Limit(1).
		Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("authn: read idle limit: %w", err)
	}
	if sessionOver(model.OrgSessionLimit{IdleMinutes: strictest.IdleMinutes}, session, now) == "" {
		return false, nil
	}
	return true, g.endSession(ctx, strictest.OrganizationID, session, ReasonIdleLimit, now)
}

// endSession revokes a session that passed an organization's limits and writes why to that organization's trail; a session already ended is left alone.
func (g *Guards) endSession(ctx context.Context, orgID int, session model.ConsoleSession, reason string, now time.Time) error {
	res, err := g.db.NewUpdate().Model((*model.ConsoleSession)(nil)).
		Set("revoked_at = ?", now).
		Set("revoked_reason = ?", reason).
		Where("id = ?", session.ID).
		Where("revoked_at is null").
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("authn: end session: %w", err)
	}
	if ended, _ := res.RowsAffected(); ended == 0 {
		return nil
	}
	actor := audit.Actor{Type: audit.ActorConsoleUser, ID: session.ConsoleUserID.String()}
	event := audit.Org(orgID, actor, actionSessionEnded, targetSession, session.ID.String())
	return audit.Record(ctx, g.db, event.With(nil, map[string]string{"reason": reason}))
}
