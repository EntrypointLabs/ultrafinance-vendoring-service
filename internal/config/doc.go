// Package config reads every setting the service needs from environment
// variables and refuses to start with settings that are missing or make no
// sense.
//
// # How it works
//
// Settings are grouped into sections: Server (address, logging, limits and
// timeouts), Postgres, Auth (who may issue staff and service tokens),
// Console (sessions, second factor, invites and the page invite emails link
// to, passkeys), Stytch (the identity provider behind email, Google and
// single sign-on), Secrets (encryption and fingerprint keys), Bootstrap (an
// optional first platform admin) and APILog (how long API request logs are
// kept and how many old rows one delete removes).
// Each field names its environment variable and, where it has one, its
// default.
//
// Load fills every section from the environment and then asks each section
// to check itself. It returns the first section's problems as one error, so
// the program stops at startup and never part way through a request.
// LoadDatabase does the same for the Server and Postgres sections only. The
// "migrate" command uses it, so applying migrations needs no keys or issuers.
//
// These have no default and must be set: POSTGRES_HOST, POSTGRES_USER,
// POSTGRES_DB, AUTH_STAFF_ISSUER, AUTH_STAFF_JWKS_URL, SECRET_SEAL_KEY and
// CUSTOMER_REF_HMAC_KEYS.
//
// Rules that involve more than one setting:
//
//   - The write timeout must be longer than the request timeout, and the
//     shutdown timeout at least as long, so a slow request can still be
//     answered.
//   - A service issuer must not reuse the staff issuer's name, so a service
//     token can never pass as a staff token.
//   - AUTH_STAFF_ALGORITHMS lists the signing methods staff tokens may use,
//     EdDSA,ES256 by default for the local dev issuer. RS256 is accepted
//     only when listed here, and only for the staff issuer, because the
//     Stytch staff project signs its session JWTs with RS256. Symmetric
//     methods and none are refused.
//   - BOOTSTRAP_PLATFORM_ADMIN_SUBJECT, the first admin's id at the staff
//     sign-in provider (a Stytch member id), defaults to the admin's id and
//     needs the other three admin settings.
//   - The seal key must be 32 bytes of base64, checked here so a bad key
//     stops startup instead of the first request that needs it.
//   - Customer reference keys are numbered. Every key must be 32 bytes and
//     the current number must exist. Old numbers stay in the list so
//     references stored under them can still be matched.
//   - The first platform admin is given in full or not at all.
//   - The Stytch keys and the two console pages Stytch sends the browser back
//     to are given in full or not at all. Without them the service still
//     starts and email, Google and single sign-on answer 503. With them, the
//     project id must belong to the environment named by STYTCH_ENV and the
//     pages must be https, or http://localhost for local work. The invite
//     page, CONSOLE_INVITE_URL, follows the same rule and has no query.
//   - SSO_CONNECTION_LIMIT caps how many single sign-on connections may exist
//     at Stytch across all organizations, so a plan limit is never passed by
//     surprise. It defaults to 5 and may be 0.
//
// Only this package reads the environment. cmd/vendoring calls Load or
// LoadDatabase once and passes the result on; other packages receive the
// sections they need.
package config
