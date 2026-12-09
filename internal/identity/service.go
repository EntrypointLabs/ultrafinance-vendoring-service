// Package identity signs people in to the console. Passkey begin returns browser options and sealed state; finish
// verifies the answer with the WebAuthn library and, in one transaction, records the passkey's use and opens a session
// that starts second-factor checked. Answers cannot be replayed. Also: profile, listing and ending sessions, pinning,
// and the shared audit and logging helpers.
package identity

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/auth"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/EntrypointLabs/ultrafinance-kit/logger"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/config"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/idp"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are fixed values used when creating sessions and passkeys.
const (
	statusActive       = "active"
	sessionTokenLength = 43
	maxUserAgentLength = 512
	defaultLabel       = "Passkey"
	reasonLogout       = "logout"
	reasonRevoked      = "revoked_by_user"
	reasonOthers       = "revoked_others_by_user"
	reasonFirstProof   = "email_first_verified"
)

var ErrSignIn = httperror.Unauthorized("sign-in failed")

var errPasskey = httperror.BadRequest("passkey verification failed")

var errPasskeyTaken = httperror.Conflict("this passkey is already registered")

var errSignCount = errors.New("identity: passkey sign count went backwards")

var errUnverified = errors.New("identity: passkey did not verify its user")

// Client describes the browser a request came from, saved on the session it creates.
type Client = audit.Client

// Service holds the rules for console sign-in, sessions, passkeys and second factors.
type Service struct {
	db     *bun.DB
	log    *zap.Logger
	sealer secret.Sealer
	cfg    config.Console
	idp    idp.Provider
	limits Limits
	wa     *webauthn.WebAuthn
}

// NewService builds the identity service on the given identity provider and per-email limits and checks the passkey settings.
func NewService(db *bun.DB, log *zap.Logger, sealer secret.Sealer, cfg config.Console, provider idp.Provider, limits Limits) (*Service, error) {
	wa, err := webauthn.New(&webauthn.Config{
		RPID:                  cfg.WebAuthnRPID,
		RPDisplayName:         cfg.WebAuthnRPName,
		RPOrigins:             cfg.WebAuthnOrigins,
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("identity: passkey settings: %w", err)
	}
	return &Service{db: db, log: log, sealer: sealer, cfg: cfg, idp: provider, limits: limits, wa: wa}, nil
}

// BeginLogin starts a sign-in and answers the same way whether or not the email belongs to anyone.
func (s *Service) BeginLogin(email string) (CeremonyResponse, error) {
	options, session, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return CeremonyResponse{}, fmt.Errorf("identity: begin sign-in: %w", err)
	}
	state := ceremony{Kind: ceremonyLogin, Session: *session, Email: idp.NormalizeEmail(email)}
	return s.ceremonyResponse(options.Response, state)
}

// FinishLogin verifies the passkey answer, records the use of the passkey and opens a session for its owner with the second factor check passed.
func (s *Service) FinishLogin(ctx context.Context, req LoginFinishRequest, client Client) (SignedIn, error) {
	state, err := s.openCeremony(req.Ceremony, ceremonyLogin)
	if err != nil {
		return SignedIn{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(req.Credential)
	if err != nil {
		return SignedIn{}, ErrSignIn.Wrap(detailed(err))
	}
	passkey, user, err := s.loginSubject(ctx, parsed.RawID, state.Email)
	if err != nil {
		return SignedIn{}, err
	}
	signCount, err := s.verifyAssertion(passkey, user, state, parsed)
	if err != nil {
		return SignedIn{}, err
	}
	now := store.Now()
	var out SignedIn
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		repo := repository{db: tx}
		if err := repo.usePasskey(ctx, passkey.ID, signCount, state.IssuedAt, now); err != nil {
			return translate(err, store.ErrNotFound, ErrSignIn, "identity: record passkey use")
		}
		grant := sessionGrant{userID: user.ID, client: client, method: authn.MethodPasskey, isSecondFactorPassed: true}
		var err error
		out, err = s.signIn(ctx, repo, now, grant)
		return err
	})
	if err != nil {
		return SignedIn{}, err
	}
	s.logEvent(ctx, "console sign-in", user.ID,
		zap.Stringer("session_id", out.Session.ID), zap.Stringer("passkey_id", passkey.ID), zap.String("ip", client.IP))
	return out, nil
}

// loginSubject finds the live passkey being used and its active owner, who must match the email if one was given.
func (s *Service) loginSubject(ctx context.Context, credentialID []byte, email string) (model.ConsolePasskey, model.ConsoleUser, error) {
	repo := repository{db: s.db}
	passkey, err := repo.passkeyByCredential(ctx, credentialID)
	if err != nil {
		return passkey, model.ConsoleUser{}, translate(err, store.ErrNotFound, ErrSignIn, "identity: load passkey")
	}
	user, err := repo.userByID(ctx, passkey.ConsoleUserID)
	if err != nil {
		return passkey, user, translate(err, store.ErrNotFound, ErrSignIn, "identity: load passkey owner")
	}
	if passkey.RevokedAt != nil || user.Status != statusActive || (email != "" && email != user.Email) {
		return passkey, user, ErrSignIn
	}
	return passkey, user, nil
}

// verifyAssertion checks the passkey answer against the stored key and returns the passkey's new use counter.
func (s *Service) verifyAssertion(passkey model.ConsolePasskey, user model.ConsoleUser, state ceremony, parsed *protocol.ParsedCredentialAssertionData) (int64, error) {
	stored := webauthn.Credential{
		ID:            passkey.CredentialID,
		PublicKey:     passkey.PublicKey,
		Authenticator: webauthn.Authenticator{SignCount: uint32(passkey.SignCount)},
		Flags:         webauthn.CredentialFlags{BackupEligible: parsed.Response.AuthenticatorData.Flags.HasBackupEligible()},
	}
	owner := passkeyUser{id: user.ID, email: user.Email, fullName: user.FullName, credentials: []webauthn.Credential{stored}}
	find := func(_, _ []byte) (webauthn.User, error) {
		return owner, nil
	}
	_, credential, err := s.wa.ValidatePasskeyLogin(find, state.Session, parsed)
	if err != nil {
		return 0, ErrSignIn.Wrap(detailed(err))
	}
	if !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		return 0, ErrSignIn.Wrap(errUnverified)
	}
	if credential.Authenticator.CloneWarning {
		return 0, ErrSignIn.Wrap(errSignCount)
	}
	return int64(credential.Authenticator.SignCount), nil
}

// register verifies a browser's new passkey answer against the sealed state and returns the new passkey.
func (s *Service) register(user passkeyUser, state ceremony, raw []byte) (*webauthn.Credential, error) {
	parsed, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil {
		return nil, errPasskey.Wrap(detailed(err))
	}
	credential, err := s.wa.CreateCredential(user, state.Session, parsed)
	if err != nil {
		return nil, errPasskey.Wrap(detailed(err))
	}
	if !credential.Flags.UserVerified {
		return nil, errPasskey.Wrap(errUnverified)
	}
	return credential, nil
}

// ceremonyResponse seals the state and pairs it with the passkey options for the browser.
func (s *Service) ceremonyResponse(options any, state ceremony) (CeremonyResponse, error) {
	sealed, err := s.sealCeremony(state)
	if err != nil {
		return CeremonyResponse{}, err
	}
	return CeremonyResponse{PublicKey: options, Ceremony: sealed}, nil
}

// Me returns the signed-in user with their organizations, second factors and current session; a single sign-on session is shown only its own organization.
func (s *Service) Me(ctx context.Context, caller authn.ConsoleCaller) (MeView, error) {
	repo := repository{db: s.db}
	members, err := repo.liveMemberships(ctx, caller.User.ID)
	if err != nil {
		return MeView{}, fmt.Errorf("identity: list memberships: %w", err)
	}
	if pinned := caller.Session.OrganizationID; authn.ViaSSO(caller.Session) {
		members = slices.DeleteFunc(members, func(m model.OrgMember) bool { return pinned == nil || m.OrganizationID != *pinned })
	}
	ids := make([]int, 0, len(members)+1)
	for _, m := range members {
		ids = append(ids, m.OrganizationID)
	}
	if pinned := caller.Session.OrganizationID; pinned != nil {
		ids = append(ids, *pinned)
	}
	orgs, err := s.organizations(ctx, ids)
	if err != nil {
		return MeView{}, err
	}
	factors, err := repo.liveMFA(ctx, caller.User.ID)
	if err != nil {
		return MeView{}, fmt.Errorf("identity: list second factors: %w", err)
	}
	mfa, err := newMFAView(s.sealer, factors)
	if err != nil {
		return MeView{}, err
	}
	out := MeView{
		User:        newUserView(caller.User),
		Memberships: make([]MembershipView, 0, len(members)),
		MFA:         mfa,
		Session:     sessionView(caller.Session, orgs, caller.Session.ID),
	}
	for _, m := range members {
		org := orgs[m.OrganizationID]
		out.Memberships = append(out.Memberships, MembershipView{OrganizationID: org.PublicID, Slug: org.Slug, DisplayName: org.DisplayName, Role: m.Role})
	}
	return out, nil
}

// Sessions returns one page of the caller's live sessions and the organizations they are pinned to.
func (s *Service) Sessions(ctx context.Context, caller authn.ConsoleCaller, page store.Page) ([]model.ConsoleSession, map[int]model.Organization, error) {
	sessions, err := repository{db: s.db}.pageSessions(ctx, caller.User.ID, store.Now(), page)
	if err != nil {
		return nil, nil, fmt.Errorf("identity: list sessions: %w", err)
	}
	ids := make([]int, 0, len(sessions))
	for _, session := range sessions {
		if session.OrganizationID != nil {
			ids = append(ids, *session.OrganizationID)
		}
	}
	orgs, err := s.organizations(ctx, ids)
	return sessions, orgs, err
}

// Logout ends the session the caller is using; ending it twice is fine.
func (s *Service) Logout(ctx context.Context, caller authn.ConsoleCaller) error {
	return s.endSession(ctx, caller.User.ID, caller.Session.ID, reasonLogout)
}

// RevokeSession ends one of the caller's own sessions; ending it twice is fine.
func (s *Service) RevokeSession(ctx context.Context, caller authn.ConsoleCaller, id uuid.UUID) error {
	if _, err := (repository{db: s.db}).sessionOfUser(ctx, caller.User.ID, id); err != nil {
		return fmt.Errorf("identity: load session: %w", err)
	}
	return s.endSession(ctx, caller.User.ID, id, reasonRevoked)
}

// RevokeOtherSessions ends every live session of the caller except the one they are using and returns how many it ended; repeating it ends none.
func (s *Service) RevokeOtherSessions(ctx context.Context, caller authn.ConsoleCaller) (int, error) {
	var ended []uuid.UUID
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		repo := repository{db: tx}
		var err error
		if ended, err = repo.revokeOtherSessions(ctx, caller.User.ID, caller.Session.ID, reasonOthers, store.Now()); err != nil {
			return fmt.Errorf("identity: revoke other sessions: %w", err)
		}
		if len(ended) == 0 {
			return nil
		}
		s.logEvent(ctx, "console sign-out of other sessions", caller.User.ID, zap.Int("sessions", len(ended)))
		actor := audit.Actor{Type: audit.ActorConsoleUser, ID: caller.User.ID.String()}
		after := othersEndedAudit{Reason: reasonOthers, SessionIDs: ended}
		return s.recordForOrgs(ctx, repo, actor, caller.User.ID, actionOthersEnded, targetUser, caller.User.ID, after)
	})
	return len(ended), err
}

// endSession ends a user's live session with a reason, logs it and audits it for each of their organizations; ending it again does nothing.
func (s *Service) endSession(ctx context.Context, userID, id uuid.UUID, reason string) error {
	return store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		repo := repository{db: tx}
		changed, err := repo.revokeSession(ctx, userID, id, reason, store.Now())
		if err != nil {
			return fmt.Errorf("identity: revoke session: %w", err)
		}
		if !changed {
			return nil
		}
		s.logEvent(ctx, "console sign-out", userID, zap.Stringer("session_id", id), zap.String("reason", reason))
		actor := audit.Actor{Type: audit.ActorConsoleUser, ID: userID.String()}
		return s.recordForOrgs(ctx, repo, actor, userID, actionSessionEnded, targetSession, id, map[string]string{"reason": reason})
	})
}

// Pin ties the caller's session to one organization they belong to, or removes the tie when none is given.
func (s *Service) Pin(ctx context.Context, caller authn.ConsoleCaller, publicID *uuid.UUID) (SessionView, error) {
	repo := repository{db: s.db}
	session := caller.Session
	session.OrganizationID = nil
	if publicID != nil {
		org, err := repo.organizationByPublicID(ctx, *publicID)
		if err != nil {
			return SessionView{}, translate(err, store.ErrNotFound, errOrganization, "identity: load organization")
		}
		member, err := repo.isLiveMember(ctx, org.ID, caller.User.ID)
		if err != nil {
			return SessionView{}, fmt.Errorf("identity: check membership: %w", err)
		}
		if !member {
			return SessionView{}, errOrganization
		}
		session.OrganizationID = &org.ID
	}
	if err := repo.pinSession(ctx, caller.User.ID, session.ID, session.OrganizationID); err != nil {
		return SessionView{}, fmt.Errorf("identity: pin session: %w", err)
	}
	s.logEvent(ctx, "console session pin changed", caller.User.ID, zap.Stringer("session_id", session.ID), zap.Bool("pinned", publicID != nil))
	return newSessionView(session, publicID, session.ID), nil
}

// organizations loads the organizations with the given internal ids, keyed by that id.
func (s *Service) organizations(ctx context.Context, ids []int) (map[int]model.Organization, error) {
	orgs, err := repository{db: s.db}.organizationsByID(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("identity: load organizations: %w", err)
	}
	byID := make(map[int]model.Organization, len(orgs))
	for _, org := range orgs {
		byID[org.ID] = org
	}
	return byID, nil
}

// recordForOrgs writes one audit event into the trail of every organization the user holds a live seat in.
func (s *Service) recordForOrgs(ctx context.Context, repo repository, actor audit.Actor, userID uuid.UUID, action, targetType string, targetID uuid.UUID, after any) error {
	members, err := repo.liveMemberships(ctx, userID)
	if err != nil {
		return fmt.Errorf("identity: list memberships for audit: %w", err)
	}
	for _, m := range members {
		event := audit.Org(m.OrganizationID, actor, action, targetType, targetID.String()).With(nil, after)
		if err := audit.Record(ctx, repo.db, event); err != nil {
			return err
		}
	}
	return nil
}

// lockedTx runs fn in one transaction while holding the caller's user row, so their security changes never overlap, and refuses a session that was ended while it waited.
func (s *Service) lockedTx(ctx context.Context, caller authn.ConsoleCaller, fn func(ctx context.Context, repo repository) error) error {
	return store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		repo := repository{db: tx}
		if err := repo.lockUser(ctx, caller.User.ID); err != nil {
			return fmt.Errorf("identity: lock user: %w", err)
		}
		session, err := repo.sessionOfUser(ctx, caller.User.ID, caller.Session.ID)
		if err != nil {
			return fmt.Errorf("identity: load session: %w", err)
		}
		if session.RevokedAt != nil {
			return auth.ErrUnauthenticated
		}
		return fn(ctx, repo)
	})
}

// logChange writes the log line for a passkey or second factor change, naming the audit action, so users without an organization still leave a trace.
func (s *Service) logChange(ctx context.Context, msg, action string, userID, targetID uuid.UUID) {
	s.logEvent(ctx, msg, userID, zap.String("action", action), zap.Stringer("target_id", targetID))
}

// logEvent writes one structured info log line about a user's sign-in or security change, never with secrets.
func (s *Service) logEvent(ctx context.Context, msg string, userID uuid.UUID, fields ...zap.Field) {
	logUserEvent(ctx, s.log, msg, userID, fields...)
}

// logUserEvent writes one info log line naming the user and the request, for callers that hold no service.
func logUserEvent(ctx context.Context, log *zap.Logger, msg string, userID uuid.UUID, fields ...zap.Field) {
	base := []zap.Field{zap.Stringer("console_user_id", userID), logger.RequestIDField(logger.RequestIDFromContext(ctx))}
	log.Info(msg, append(base, fields...)...)
}

var errOrganization = httperror.NotFound("organization not found")

// sessionView builds a session reply, looking up the public id of the organization it is pinned to.
func sessionView(session model.ConsoleSession, orgs map[int]model.Organization, current uuid.UUID) SessionView {
	var pinned *uuid.UUID
	if session.OrganizationID != nil {
		if org, ok := orgs[*session.OrganizationID]; ok {
			pinned = &org.PublicID
		}
	}
	return newSessionView(session, pinned, current)
}

// newMFAView summarises a user's live second factor rows, opening the recovery codes row to count the codes not yet used.
func newMFAView(sealer secret.Sealer, rows []model.ConsoleMFA) (MFAView, error) {
	view := MFAView{TOTP: totpNone}
	for _, row := range rows {
		switch {
		case row.Kind == kindRecoveryCodes:
			var state recoveryState
			if err := openJSON(sealer, row.SecretEnc, row.KMSKeyRef, &state); err != nil {
				return MFAView{}, err
			}
			view.RecoveryCodes = true
			view.RecoveryCodesLeft = len(state.Hashes)
		case row.ConfirmedAt != nil:
			view.TOTP = totpActive
		default:
			view.TOTP = totpPending
		}
	}
	return view, nil
}

// newPasskey builds the row for a freshly verified passkey with a trimmed label or the default one.
func newPasskey(userID uuid.UUID, credential *webauthn.Credential, label string) model.ConsolePasskey {
	label = strings.TrimSpace(label)
	if label == "" {
		label = defaultLabel
	}
	return model.ConsolePasskey{
		ID:            store.NewID(),
		ConsoleUserID: userID,
		CredentialID:  credential.ID,
		PublicKey:     credential.PublicKey,
		SignCount:     int64(credential.Authenticator.SignCount),
		Label:         label,
	}
}

// clientIP returns the address in the form the database stores, or nothing when it is not a valid address.
func clientIP(ip string) *string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return nil
	}
	text := addr.String()
	return &text
}

// optionalText returns text cut to a safe length, or nothing when it is empty.
func optionalText(ua string) *string {
	if ua == "" {
		return nil
	}
	if len(ua) > maxUserAgentLength {
		ua = strings.ToValidUTF8(ua[:maxUserAgentLength], "")
	}
	return &ua
}

// translate returns the caller-facing error when err is the given kind and wraps any other error with context.
func translate(err, kind error, public *httperror.Error, doing string) error {
	if errors.Is(err, kind) {
		return public.Wrap(err)
	}
	return fmt.Errorf("%s: %w", doing, err)
}

// detailed adds the passkey library's debugging note to its error so the logs say why verification failed.
func detailed(err error) error {
	var perr *protocol.Error
	if errors.As(err, &perr) && perr.DevInfo != "" {
		return fmt.Errorf("%w (%s)", err, perr.DevInfo)
	}
	return err
}
