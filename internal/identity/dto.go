// The request and reply shapes of the identity routes, with the binding rules gin checks on each request
// field, and the functions that turn stored users, sessions and passkeys into their reply shapes. A passkey
// reply never carries key material, and a session names its pinned organization by public id and says how
// it was started.

package identity

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the states the authenticator app can be in for one user.
const (
	totpNone    = "none"
	totpPending = "pending"
	totpActive  = "active"
)

// EmailBeginRequest is the email a person wants a sign-in code sent to.
type EmailBeginRequest struct {
	Email string `json:"email" binding:"required,email,max=254"`
}

// EmailFinishRequest carries the email, the code that was sent to it and, for a first sign-in, the name to give the new login.
type EmailFinishRequest struct {
	Email    string `json:"email" binding:"required,email,max=254"`
	Code     string `json:"code" binding:"required,max=32"`
	FullName string `json:"full_name" binding:"max=200"`
}

// GoogleBeginRequest carries the PKCE code challenge that ties a Google sign-in to the browser starting it.
type GoogleBeginRequest struct {
	CodeChallenge string `json:"code_challenge" binding:"required,max=128"`
}

// GoogleBeginResponse is the address to send the browser to for Google sign-in.
type GoogleBeginResponse struct {
	URL string `json:"url"`
}

// GoogleFinishRequest carries the token the provider handed the browser and the code verifier behind the challenge.
type GoogleFinishRequest struct {
	Token        string `json:"token" binding:"required,max=2048"`
	CodeVerifier string `json:"code_verifier" binding:"required,max=128"`
}

// LoginBeginRequest is the optional email a person sends to start signing in.
type LoginBeginRequest struct {
	Email string `json:"email" binding:"omitempty,email,max=254"`
}

// CeremonyResponse carries the passkey options for the browser and the sealed state to send back when finishing.
type CeremonyResponse struct {
	PublicKey any    `json:"public_key" swaggertype:"object"`
	Ceremony  string `json:"ceremony"`
}

// RegisterFinishRequest carries the sealed state, the browser's new passkey answer and a name for the passkey.
type RegisterFinishRequest struct {
	Ceremony   string          `json:"ceremony" binding:"required"`
	Credential json.RawMessage `json:"credential" binding:"required" swaggertype:"object"`
	Label      string          `json:"label" binding:"max=100"`
}

// RenamePasskeyRequest carries the new name of a passkey.
type RenamePasskeyRequest struct {
	Label string `json:"label" binding:"required,max=100"`
}

// LoginFinishRequest carries the sealed state and the browser's passkey answer that proves who is signing in.
type LoginFinishRequest struct {
	Ceremony   string          `json:"ceremony" binding:"required"`
	Credential json.RawMessage `json:"credential" binding:"required" swaggertype:"object"`
}

// PinRequest names the organization to pin the session to, or nothing to remove the pin.
type PinRequest struct {
	OrganizationID *uuid.UUID `json:"organization_id"`
}

// TOTPCodeRequest carries a six digit code from the authenticator app.
type TOTPCodeRequest struct {
	Code string `json:"code" binding:"required,len=6,numeric"`
}

// VerifyRequest carries either an authenticator app code or a recovery code, never both.
type VerifyRequest struct {
	Code         string `json:"code" binding:"omitempty,len=6,numeric"`
	RecoveryCode string `json:"recovery_code" binding:"max=64"`
}

// UserView is a console user as shown to themselves.
type UserView struct {
	ID          uuid.UUID  `json:"id"`
	Email       string     `json:"email"`
	FullName    string     `json:"full_name"`
	Status      string     `json:"status"`
	LastLoginAt *time.Time `json:"last_login_at"`
	CreatedAt   time.Time  `json:"created_at"`
}

// SessionView is one signed-in browser as shown to its owner.
type SessionView struct {
	ID             uuid.UUID  `json:"id"`
	OrganizationID *uuid.UUID `json:"organization_id"`
	AuthMethod     string     `json:"auth_method" enums:"passkey,email_code,google,sso"`
	IP             *string    `json:"ip"`
	UserAgent      *string    `json:"user_agent"`
	MFASatisfiedAt *time.Time `json:"mfa_satisfied_at"`
	LastSeenAt     *time.Time `json:"last_seen_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	CreatedAt      time.Time  `json:"created_at"`
	Current        bool       `json:"current"`
}

// SignedIn is the reply to a finished sign-in, whichever way it was done; the token is shown only this once.
type SignedIn struct {
	Token   string      `json:"token"`
	User    UserView    `json:"user"`
	Session SessionView `json:"session"`
}

// MembershipView is one organization the user holds a live seat in.
type MembershipView struct {
	OrganizationID uuid.UUID `json:"organization_id"`
	Slug           string    `json:"slug"`
	DisplayName    string    `json:"display_name"`
	Role           string    `json:"role"`
}

// MFAView says which second factors the user has set up and how many of their recovery codes are still unused.
type MFAView struct {
	TOTP              string `json:"totp" enums:"none,pending,active"`
	RecoveryCodes     bool   `json:"recovery_codes"`
	RecoveryCodesLeft int    `json:"recovery_codes_left"`
}

// MeView is the signed-in user, their organizations, their second factors and the session they are using.
type MeView struct {
	User        UserView         `json:"user"`
	Memberships []MembershipView `json:"memberships"`
	MFA         MFAView          `json:"mfa"`
	Session     SessionView      `json:"session"`
}

// PasskeyView is one passkey as shown to its owner.
type PasskeyView struct {
	ID         uuid.UUID  `json:"id"`
	Label      string     `json:"label"`
	LastUsedAt *time.Time `json:"last_used_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	CreatedAt  time.Time  `json:"created_at"`
}

// TOTPEnrolment is the new authenticator app secret and its setup link, shown only this once.
type TOTPEnrolment struct {
	Secret string `json:"secret"`
	URL    string `json:"otpauth_url"`
}

// RecoveryCodes is a fresh set of one-time recovery codes, shown only this once.
type RecoveryCodes struct {
	Codes []string `json:"codes"`
}

// RevokedSessions says how many of the caller's other sessions were ended.
type RevokedSessions struct {
	Revoked int `json:"revoked"`
}

// othersEndedAudit is what the audit trail keeps when a user ends all their other sessions.
type othersEndedAudit struct {
	Reason     string      `json:"reason"`
	SessionIDs []uuid.UUID `json:"session_ids"`
}

// MFAResult says when the session last passed a second factor check.
type MFAResult struct {
	MFASatisfiedAt time.Time `json:"mfa_satisfied_at"`
}

// newUserView turns a stored console user into its reply shape.
func newUserView(u model.ConsoleUser) UserView {
	return UserView{ID: u.ID, Email: u.Email, FullName: u.FullName, Status: u.Status, LastLoginAt: u.LastLoginAt, CreatedAt: u.CreatedAt}
}

// newSessionView turns a stored session into its reply shape, naming the pinned organization by its public id.
func newSessionView(s model.ConsoleSession, pinned *uuid.UUID, current uuid.UUID) SessionView {
	return SessionView{
		ID:             s.ID,
		OrganizationID: pinned,
		AuthMethod:     s.AuthMethod,
		IP:             s.IP,
		UserAgent:      s.UserAgent,
		MFASatisfiedAt: s.MFASatisfiedAt,
		LastSeenAt:     s.LastSeenAt,
		ExpiresAt:      s.ExpiresAt,
		CreatedAt:      s.CreatedAt,
		Current:        s.ID == current,
	}
}

// newPasskeyView turns a stored passkey into its reply shape.
func newPasskeyView(p model.ConsolePasskey) PasskeyView {
	return PasskeyView{ID: p.ID, Label: p.Label, LastUsedAt: p.LastUsedAt, RevokedAt: p.RevokedAt, CreatedAt: p.CreatedAt}
}
