// Package credential manages what an app uses to connect to the platform:
// agents, API keys and webhook endpoints.
//
// # How it works
//
// Register adds the routes under
// /console/v1/organizations/:org_id/apps/:app_id, where package authn has
// already checked the console user and that the app belongs to their
// organization. Every query filters by that app's id, so one app can never
// reach another's rows. Reading is open to any member, operators may pause
// and resume agents (one or all), switch webhook endpoints off and on, send
// a test ping and resend a delivery, and everything else needs the admin
// role.
//
// The rules:
//
//   - An agent is active, paused or retired. Retired is final, and retiring
//     revokes all of the agent's keys in the same transaction.
//   - An API key is secret, publishable or agent, and live or test. Its key
//     id looks like uf_sk_live_<random>. The full token, "key_id.secret", is
//     shown once when the key is made; only a hash of the secret is stored.
//     A publishable key has no secret and must list allowed website origins
//     or app identifiers. Package authn checks keys against these rows.
//   - Rotating a key makes a new one with the same settings. The old key is
//     revoked at once, or keeps working for a grace time that can never
//     make it live longer than it would have. A key is rotated only once.
//   - A webhook endpoint must be a public https address. Its signing secret
//     is shown once and stored only sealed, with the name of the sealing
//     key. Rotating keeps the previous secret valid for a grace time.
//     Deleting is final: the endpoint keeps its delivery history but every
//     other route answers 404 for it. A test ping or a resend is queued in
//     the outbox and package webhook sends it once to that endpoint only.
//
// What is hashed, what is sealed: key secrets are hashed, because they only
// need to be compared; webhook secrets are sealed with secret.Sealer,
// because the service must read them back to sign deliveries. Neither, nor
// a key id, is ever written to the audit trail, and replies that carry a
// secret are marked "Cache-Control: no-store".
//
// Every change is written in one transaction together with its audit event
// from package audit. Creating anything and rotating a key or secret need an
// Idempotency-Key header; making or rotating a key and rotating a webhook
// secret also need a recent second factor. The other writes look at the
// current state first, so sending them again changes nothing.
package credential
