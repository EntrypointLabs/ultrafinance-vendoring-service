// Package authn decides who is calling and what they may reach, as a set of
// checks ("guards") that run before a request gets to its handler.
//
// # How it works
//
// There are four kinds of caller, each with its own guards. A guard either
// stops the request with an error or saves what it learned on the request
// and lets it continue. Guards build on each other, so their order matters.
//
// Console users (people in a business):
//
//   - Session accepts a "ufs_" token. Only its hash is stored. The session
//     must not be expired or revoked and the user must be active. Each
//     session records how it was started: passkey, emailed code, Google or
//     an organization's single sign-on (the Method names).
//   - Member loads the organization named in the URL and requires a live
//     seat in it. A session tied to one organization cannot reach another.
//     When the organization has a live single sign-on connection marked
//     enforced (not disabled, and stored at the provider), only sessions
//     started through one of that organization's live connections are let
//     in; anyone else gets 403 "sso_required". Owners are let in on any
//     session of their own, so nobody is locked out by a broken connection.
//     A single sign-on session, an owner's included, is let in only while
//     the connection it came through is still live.
//     Once the organization is closed its members may still read, but
//     every other request is refused with a conflict.
//   - Role requires a seat at least as powerful as the given role.
//   - OrgApp loads the app named in the URL and requires it to belong to
//     that organization.
//   - MFA requires a second factor check within the configured window. A
//     passkey or single sign-on session starts with one; an email or Google
//     session does not.
//   - MFAOrFirstFactor is MFA with one extra door, for routes that add a
//     passkey or an authenticator app: a user who has no live passkey and
//     no confirmed app may pass on a session started by an emailed code or
//     Google less than FirstFactorWindow ago. It marks the caller as
//     FirstFactor so the write can check again under a lock. A user who
//     already has a factor, an older session and a single sign-on session
//     never pass this way.
//   - NoSSO refuses single sign-on sessions with 403 "sso_session". It sits
//     on the routes for a person's own passkeys, authenticator app,
//     recovery codes, session list and organization pin, because a
//     customer's identity provider is only trusted inside that customer's
//     organization.
//
// API keys (a business's servers, apps and agents):
//
//   - APIKey accepts "key_id.secret", or the bare key id for a publishable
//     key. The key must not be revoked or expired. A secret is checked
//     against its stored hash and against the key's allowed addresses. A
//     publishable key has no secret and is accepted only from a listed
//     browser origin, or from a mobile app that sends one of the key's
//     allowed bundle ids in the X-UF-Bundle-Id header. A live app takes any
//     key, a draft app takes test keys only, and a suspended or closed app
//     takes none. An agent's key is refused unless the agent is active.
//   - Scope requires a permission on the key; SecretKey refuses publishable
//     keys.
//
// Platform staff:
//
//   - Staff accepts a token from the staff issuer whose subject is an active
//     platform user. StaffRole requires one of the given roles; admin always
//     passes.
//   - StaffApp loads the app in the URL for managing the app itself. Grant
//     is needed to reach an app's data and requires a live break-glass grant
//     for that staff member and app; a write grant also allows reading.
//
// Other backend services: Service accepts a service token with a scope. The
// service is then known by the token's subject, as "service:<subject>".
//
// The app a request is about always comes from a guard (OrgApp, APIKey,
// StaffApp or Grant), never from the request body. Handlers read it with
// App and must use its AppID in every query. That is the tenant boundary.
//
// Every failed sign-in gets the same 401 so the caller learns nothing from
// it. Things in another organization answer 404, as if they did not exist.
//
// Handlers read the caller with Staff, Console, Org, App and Key. Actor
// describes the caller for the audit trail, and Principal names them as
// "<kind>:<id>".
//
// RateLimit limits how fast one caller may send requests. It counts per
// Principal, and per address when nobody is signed in yet, so it can run
// both before and after the sign-in guard.
//
// AttemptLimit is a second kind of limit, for routes that must answer for
// themselves instead of sending 429: it counts tries per subject, such as an
// email address, inside a time window. A limit of N is N slots in the
// attempt store, each held for the window once taken, so a try can also be
// given back. The store is Redis when it is configured and otherwise this
// process's memory, kept apart from the retry keys, and only a hash of the
// subject is stored. Package identity uses it for email sign-in.
//
// Every write must be safe to retry. Routes that create something carry a
// retry guard: both guards require an Idempotency-Key header and replay the
// first answer when the same request is sent again. Routes that only move a
// row from one state to another check the current state instead, so a repeat
// changes nothing. Idempotency keeps answers in Redis when it is configured
// and otherwise in this process's memory, and is for console, admin and
// internal routes. KeyIdempotency keeps them in the app's own database rows
// and must come after APIKey. Retry keys are kept
// apart per caller in the same way as rate limits: by Principal, or by
// address on a route with no sign-in, so two callers who pick the same key
// never see each other's answers.
package authn
