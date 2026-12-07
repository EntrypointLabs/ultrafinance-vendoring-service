// Package identity lets people sign in to the console with an emailed code,
// Google or a passkey, and manage their own sessions, passkeys and second
// factors.
//
// # How it works
//
// There are no passwords. A console login is created only by proving an
// email: the first sign-in with an emailed code or with Google creates the
// user, and every such sign-in stamps the email as verified. The outside
// identity provider (package idp) sends and checks the code and the Google
// token; this package never sees a Google password. Starting an email
// sign-in looks nothing up, so it answers the same for every email. Email
// sign-in is limited per email address, counted with authn.AttemptLimit
// under a hash of the address: at most 5 codes are sent in any 15 minutes,
// and past that begin still answers 204 but asks the provider for nothing;
// at most 10 wrong codes are tried in any 15 minutes, and past that finish
// answers the usual 401 without asking the provider. A right code and a
// provider outage do not count. The limits cover only these two routes, so
// they never stop a Google or passkey sign-in. Each wrong or refused second
// factor code is written to the platform trail as a security.mfa_failed event. Google
// sign-in is tied to the browser that started it by a PKCE code challenge
// at the start and the matching verifier at the end. A new user is named by
// full_name in the email finish request or by Google, and failing both by
// the part of the email before the @. Creating the user is an insert that
// does nothing when the email exists, so a retry or a race never makes two.
//
// A login may be older than this rule, made when nobody had proven its
// email. The first time such a login's email is proven, the same
// transaction that stamps it verified revokes every live passkey,
// authenticator app and recovery code row and every other session it has,
// and writes "console_user.credentials_reset" to the platform trail and to
// each of its organizations. Whoever made the login without owning the
// mailbox is out; the owner adds a first factor as any new user does. It
// happens once, while holding the user's row.
//
// Passkey sign-in is a two step ceremony. The begin step returns options
// for the browser and a "ceremony" text: the state of the ceremony,
// encrypted with the sealer and valid for a few minutes. The server keeps
// nothing between the steps. The finish step opens that text, refuses it if
// it was altered, has expired or was made for another kind of ceremony, and
// verifies the browser's answer. An answer cannot be used twice and a
// passkey whose use counter goes backwards is refused. Every failed sign-in
// of any kind, a locked user included, gets the same 401.
//
// A session token starts with "ufs_", is shown once and is stored only as
// a hash; package authn's Session guard checks it on later requests. Each
// session records how it was started. All sessions are created by one
// function here. MintSSOSession is its exported form for package
// organization: a single sign-on session is tied to its organization and
// connection for good and, by authn's NoSSO guard, reaches only the profile
// and sign-out here; its profile lists that one organization and no other
// seat the person holds. Every other session can list and end its user's
// sessions, one at a time or all but itself, and be pinned to one
// organization the user holds a seat in.
//
// Second factors are passkeys, an authenticator app and one-time recovery
// codes. A passkey must verify its user (biometric or PIN), so a passkey
// session starts with its second factor check passed; an email or Google
// session does not. That stamp is what the MFA guard looks at and it goes
// stale after the MFA window; a code check stamps the session again.
// Adding or revoking a passkey, setting up, confirming or removing the app
// and making new recovery codes all need a recent check. The one exception
// is the first factor: a user with no live passkey and no confirmed app may
// add one on a session started by email or Google within
// authn.FirstFactorWindow. The guard decides that and the write checks it
// again while holding the user's row, so it happens once; it then stamps
// the session, because the person has just proven the new factor. Whoever
// only controls the mailbox of a user who already has a factor gets a
// session without the stamp and cannot add or change any factor.
// App secrets are stored sealed, and recovery codes are hashed inside the
// sealed row. A code works once, five wrong app codes pause checks for
// five minutes, removing the app revokes the recovery codes with it, and
// the last passkey cannot be revoked.
//
// Whatever a signed-in user reads or changes is looked up by their own user
// id, taken from the session and never from the request body, so one user
// cannot reach another's rows. Changes to a user's passkeys and second
// factors lock the user's row, so they happen one at a time, and repeating
// one changes nothing more. Once the row is held the session is read again,
// and a session ended meanwhile (by a credential reset, say) changes
// nothing and gets 401. Each such change, and each sign-in, is written
// to the audit trail of every organization the user holds a seat in (a
// single sign-on sign-in only to its own organization), without any secret.
// Creating a login is written to the platform trail. All of them are also
// logged at info level with the user id, so a user with no seat still
// leaves a trace.
//
// Register adds the routes: the sign-in steps on the open console router,
// which is rate limited by address, and everything else on the signed-in
// one.
package identity
