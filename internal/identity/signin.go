// Sign-in with a proven email (emailed code or Google) and the one place every session is created. The user is found
// or created in one transaction with the session, the verified stamp and the audit events; an older login proven for
// the first time loses its credentials there too. Email codes are limited per email. MintSSOSession is the door
// package organization uses for single sign-on, so tokens and audit stay here.

package identity

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/abuse"
	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/logger"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the audit names for sign-ups, sign-ins and credential resets and the longest name kept for a new user.
const (
	targetUser             = "console_user"
	targetSession          = "console_session"
	actionSignedUp         = "console_user.signed_up"
	actionSignedIn         = "console_session.signed_in"
	actionSessionEnded     = "console_session.ended"
	actionOthersEnded      = "console_session.others_ended"
	actionCredentialsReset = "console_user.credentials_reset"
	maxFullNameLength      = 200
)

// These are the per-email limits on the open email sign-in routes and the names they are counted under.
const (
	emailSendLimit    = 5
	emailAttemptLimit = 10
	emailLimitWindow  = 15 * time.Minute
	limitEmailSends   = "email-code-send"
	limitEmailFailed  = "email-code-failed"
)

var ErrChallenge = httperror.BadRequest("code_challenge must be the base64url SHA-256 of the code verifier")

var errEmailCodeLimit = errors.New("identity: too many wrong email codes for this email")

// Limits holds the per-email sign-in limits and the shield that records refused second factor codes as security events.
type Limits struct {
	Sends  authn.AttemptLimit
	Failed authn.AttemptLimit
	Shield *abuse.Shield
}

// NewLimits returns the sign-in and second factor limits, counted in the guards' attempt store.
func NewLimits(g *authn.Guards) Limits {
	return Limits{
		Sends:  g.AttemptLimit(limitEmailSends, emailSendLimit, emailLimitWindow),
		Failed: g.AttemptLimit(limitEmailFailed, emailAttemptLimit, emailLimitWindow),
		Shield: g.Shield(),
	}
}

// resetAudit is what the audit trail keeps when a login's credentials are reset: why and how many of each were revoked.
type resetAudit struct {
	Reason        string `json:"reason"`
	Passkeys      int    `json:"passkeys_revoked"`
	SecondFactors int    `json:"second_factors_revoked"`
	Sessions      int64  `json:"sessions_revoked"`
}

// SSOSignIn names who signed in through single sign-on, into which organization, through which connection and from which browser.
type SSOSignIn struct {
	User         model.ConsoleUser
	Organization model.Organization
	ConnectionID uuid.UUID
	Client       Client
}

// sessionGrant says whose session to create, how it was started and what it is tied to.
type sessionGrant struct {
	userID               uuid.UUID
	client               Client
	method               string
	organization         *model.Organization
	connectionID         *uuid.UUID
	isSecondFactorPassed bool
	isEmailProven        bool
}

// sessionAudit is what the audit trail keeps about a sign-in or sign-up: how it was done, never the token.
type sessionAudit struct {
	AuthMethod      string     `json:"auth_method"`
	SSOConnectionID *uuid.UUID `json:"sso_connection_id,omitempty"`
}

// actor names the person signing in for the audit trail.
func (g sessionGrant) actor() audit.Actor {
	return audit.Actor{Type: audit.ActorConsoleUser, ID: g.userID.String()}
}

// MintSSOSession opens a session for a user who signed in through an organization's single sign-on: tied to that organization and connection, second factor passed, audited in that organization's trail.
func MintSSOSession(ctx context.Context, db *bun.DB, log *zap.Logger, ttl time.Duration, signIn SSOSignIn) (SignedIn, error) {
	grant := sessionGrant{
		userID:               signIn.User.ID,
		client:               signIn.Client,
		method:               authn.MethodSSO,
		organization:         &signIn.Organization,
		connectionID:         &signIn.ConnectionID,
		isSecondFactorPassed: true,
	}
	var out SignedIn
	err := store.InTx(ctx, db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		if out, err = startSession(ctx, repository{db: tx}, ttl, store.Now(), grant); err != nil {
			return err
		}
		after := sessionAudit{AuthMethod: grant.method, SSOConnectionID: grant.connectionID}
		event := audit.Org(signIn.Organization.ID, grant.actor(), actionSignedIn, targetSession, out.Session.ID.String())
		return audit.Record(ctx, tx, event.With(nil, after))
	})
	if errors.Is(err, store.ErrInvalid) {
		return SignedIn{}, ErrSignIn.Wrap(err)
	}
	if err != nil {
		return SignedIn{}, err
	}
	logSignIn(ctx, log, "console sign-in", out, grant, zap.Stringer("sso_connection_id", signIn.ConnectionID))
	return out, nil
}

// BeginEmail asks the identity provider to email a sign-in code; it never looks the email up, and an email over its send limit gets the same answer without a code being sent.
func (s *Service) BeginEmail(ctx context.Context, email string) error {
	address := idp.NormalizeEmail(email)
	ticket, ok, err := s.limits.Sends.Take(ctx, address)
	if err != nil {
		return fmt.Errorf("identity: count email codes: %w", err)
	}
	if !ok {
		s.log.Info("console email code not sent: send limit reached for this email", logger.RequestIDField(logger.RequestIDFromContext(ctx)))
		return nil
	}
	if err := s.idp.SendEmailCode(ctx, address); err != nil {
		s.giveBack(ctx, s.limits.Sends, ticket)
		return fmt.Errorf("identity: send email code: %w", err)
	}
	return nil
}

// FinishEmail checks the emailed code and signs its owner in, creating their login the first time; it reports whether it was created. An email over its limit of wrong codes fails like any sign-in, unchecked.
func (s *Service) FinishEmail(ctx context.Context, req EmailFinishRequest, client Client) (SignedIn, bool, error) {
	address := idp.NormalizeEmail(req.Email)
	ticket, ok, err := s.limits.Failed.Take(ctx, address)
	if err != nil {
		return SignedIn{}, false, fmt.Errorf("identity: count email code tries: %w", err)
	}
	if !ok {
		return SignedIn{}, false, ErrSignIn.Wrap(errEmailCodeLimit)
	}
	proven, err := s.idp.VerifyEmailCode(ctx, address, req.Code)
	if !errors.Is(err, idp.ErrInvalidCredential) {
		s.giveBack(ctx, s.limits.Failed, ticket)
	}
	if err != nil {
		return SignedIn{}, false, translate(err, idp.ErrInvalidCredential, ErrSignIn, "identity: check email code")
	}
	proven.FullName = req.FullName
	return s.signInProven(ctx, proven, authn.MethodEmailCode, client)
}

// giveBack returns a counted try that turned out not to count, and only logs a failure because the request's own answer is already decided.
func (s *Service) giveBack(ctx context.Context, limit authn.AttemptLimit, ticket string) {
	if err := limit.GiveBack(ctx, ticket); err != nil {
		s.log.Warn("console sign-in try not given back", zap.Error(err), logger.RequestIDField(logger.RequestIDFromContext(ctx)))
	}
}

// BeginGoogle returns the address that starts a Google sign-in tied to the caller's code challenge.
func (s *Service) BeginGoogle(codeChallenge string) (GoogleBeginResponse, error) {
	if !idp.ValidChallenge(codeChallenge) {
		return GoogleBeginResponse{}, ErrChallenge
	}
	address, err := s.idp.GoogleStartURL(codeChallenge)
	if err != nil {
		return GoogleBeginResponse{}, fmt.Errorf("identity: start google sign-in: %w", err)
	}
	return GoogleBeginResponse{URL: address}, nil
}

// FinishGoogle checks the provider's token with the code verifier and signs its owner in, creating their login the first time; it reports whether it was created.
func (s *Service) FinishGoogle(ctx context.Context, req GoogleFinishRequest, client Client) (SignedIn, bool, error) {
	if !idp.ValidVerifier(req.CodeVerifier) {
		return SignedIn{}, false, ErrSignIn
	}
	proven, err := s.idp.VerifyGoogle(ctx, req.Token, req.CodeVerifier)
	if err != nil {
		return SignedIn{}, false, translate(err, idp.ErrInvalidCredential, ErrSignIn, "identity: check google token")
	}
	return s.signInProven(ctx, proven, authn.MethodGoogle, client)
}

// signInProven finds or creates the user who owns a proven email and opens a session with no second factor check passed; a login that existed before its email was ever proven first loses its old credentials.
func (s *Service) signInProven(ctx context.Context, proven idp.Identity, method string, client Client) (SignedIn, bool, error) {
	email := idp.NormalizeEmail(proven.Email)
	now := store.Now()
	var out SignedIn
	var created bool
	var grant sessionGrant
	var reset *resetAudit
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		repo := repository{db: tx}
		candidate := model.ConsoleUser{ID: store.NewID(), Email: email, FullName: displayName(proven.FullName, email)}
		var err error
		if created, err = repo.insertUserOnce(ctx, &candidate); err != nil {
			return fmt.Errorf("identity: create user: %w", err)
		}
		user, err := repo.userByEmail(ctx, email)
		if err != nil {
			return fmt.Errorf("identity: load user: %w", err)
		}
		grant = sessionGrant{userID: user.ID, client: client, method: method, isEmailProven: true}
		if !created && user.EmailVerifiedAt == nil {
			if reset, err = s.resetOnFirstProof(ctx, repo, grant.actor(), user.ID, now); err != nil {
				return err
			}
		}
		if out, err = s.signIn(ctx, repo, now, grant); err != nil || !created {
			return err
		}
		event := audit.Platform(grant.actor(), actionSignedUp, targetUser, user.ID.String())
		return audit.Record(ctx, tx, event.With(nil, sessionAudit{AuthMethod: method}))
	})
	if err != nil {
		return SignedIn{}, false, err
	}
	msg := "console sign-in"
	if created {
		msg = "console sign-up"
	}
	logSignIn(ctx, s.log, msg, out, grant)
	if reset != nil {
		s.logEvent(ctx, "console credentials reset on first email verification", grant.userID, zap.String("action", actionCredentialsReset),
			zap.Int("passkeys_revoked", reset.Passkeys), zap.Int("second_factors_revoked", reset.SecondFactors), zap.Int64("sessions_revoked", reset.Sessions))
	}
	return out, created, nil
}

// resetOnFirstProof holds a user whose email was never proven and revokes every passkey, second factor row and session they have, audited on the platform trail and in each of their organizations; it does nothing when the email was proven meanwhile.
func (s *Service) resetOnFirstProof(ctx context.Context, repo repository, actor audit.Actor, userID uuid.UUID, now time.Time) (*resetAudit, error) {
	if err := repo.lockUser(ctx, userID); err != nil {
		return nil, fmt.Errorf("identity: lock user: %w", err)
	}
	user, err := repo.userByID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("identity: load user: %w", err)
	}
	if user.EmailVerifiedAt != nil {
		return nil, nil
	}
	passkeys, err := repo.livePasskeys(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("identity: list passkeys: %w", err)
	}
	for _, passkey := range passkeys {
		if err := repo.revokePasskey(ctx, userID, passkey.ID, now); err != nil {
			return nil, fmt.Errorf("identity: revoke passkey: %w", err)
		}
	}
	factors, err := repo.liveMFA(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("identity: list second factors: %w", err)
	}
	for _, factor := range factors {
		if _, err := repo.revokeMFA(ctx, userID, factor.Kind, now); err != nil {
			return nil, fmt.Errorf("identity: revoke second factor: %w", err)
		}
	}
	sessions, err := repo.revokeSessions(ctx, userID, reasonFirstProof, now)
	if err != nil {
		return nil, fmt.Errorf("identity: revoke sessions: %w", err)
	}
	reset := &resetAudit{Reason: reasonFirstProof, Passkeys: len(passkeys), SecondFactors: len(factors), Sessions: sessions}
	if err := s.recordForOrgs(ctx, repo, actor, userID, actionCredentialsReset, targetUser, userID, reset); err != nil {
		return nil, err
	}
	event := audit.Platform(actor, actionCredentialsReset, targetUser, userID.String())
	return reset, audit.Record(ctx, repo.db, event.With(nil, reset))
}

// signIn opens a session for an active user and writes the sign-in to the audit trail of every organization they hold a seat in.
func (s *Service) signIn(ctx context.Context, repo repository, now time.Time, grant sessionGrant) (SignedIn, error) {
	out, err := startSession(ctx, repo, s.cfg.SessionTTL, now, grant)
	if err != nil {
		return SignedIn{}, err
	}
	after := sessionAudit{AuthMethod: grant.method}
	return out, s.recordForOrgs(ctx, repo, grant.actor(), grant.userID, actionSignedIn, targetSession, out.Session.ID, after)
}

// startSession records the sign-in on an active user, stores a new session that lives as long as their organizations' session limits allow, whose token is returned once and kept only as a hash, and queues the new sign-in email when the person has not signed in from this device before.
func startSession(ctx context.Context, repo repository, ttl time.Duration, now time.Time, grant sessionGrant) (SignedIn, error) {
	user, err := repo.touchLogin(ctx, grant.userID, now, grant.isEmailProven)
	if err != nil {
		return SignedIn{}, translate(err, store.ErrNotFound, ErrSignIn, "identity: record sign-in")
	}
	if ttl, err = authn.SessionLifetime(ctx, repo.db, user.ID, ttl); err != nil {
		return SignedIn{}, err
	}
	token := authn.SessionTokenPrefix + secret.Token(sessionTokenLength)
	session := model.ConsoleSession{
		ID:              store.NewID(),
		ConsoleUserID:   user.ID,
		TokenHash:       secret.Hash(token),
		AuthMethod:      grant.method,
		SSOConnectionID: grant.connectionID,
		IP:              clientIP(grant.client.IP),
		UserAgent:       optionalText(grant.client.UserAgent),
		DeviceID:        optionalText(grant.client.DeviceID),
		ExpiresAt:       now.Add(ttl),
		CreatedAt:       now,
	}
	var pinned *uuid.UUID
	if grant.organization != nil {
		session.OrganizationID, pinned = &grant.organization.ID, &grant.organization.PublicID
	}
	if grant.isSecondFactorPassed {
		session.MFASatisfiedAt = &now
	}
	earlier, err := repo.earlierSessions(ctx, user.ID)
	if err != nil {
		return SignedIn{}, fmt.Errorf("identity: list earlier sessions: %w", err)
	}
	if err := repo.insertSession(ctx, &session); err != nil {
		return SignedIn{}, fmt.Errorf("identity: create session: %w", err)
	}
	if isNewDevice(earlier, grant.client) {
		if err := queueNewSignIn(ctx, repo, session, grant.client, now); err != nil {
			return SignedIn{}, err
		}
	}
	return SignedIn{Token: token, User: newUserView(user), Session: newSessionView(session, pinned, session.ID)}, nil
}

// logSignIn writes the info log line for a new session, naming how it was started and never the token.
func logSignIn(ctx context.Context, log *zap.Logger, msg string, out SignedIn, grant sessionGrant, fields ...zap.Field) {
	base := []zap.Field{zap.Stringer("session_id", out.Session.ID), zap.String("auth_method", grant.method), zap.String("ip", grant.client.IP)}
	logUserEvent(ctx, log, msg, grant.userID, append(base, fields...)...)
}

// displayName returns the name to give a new user: the one supplied, cut to a safe length, or else the part of the email before the @.
func displayName(fullName, email string) string {
	name := strings.TrimSpace(fullName)
	if name == "" {
		name, _, _ = strings.Cut(email, "@")
	}
	if runes := []rune(name); len(runes) > maxFullNameLength {
		name = string(runes[:maxFullNameLength])
	}
	return name
}
