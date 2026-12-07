// Package main is the vendoring service program: it serves the HTTP API for
// businesses, their apps, keys, customers, copy trading, trading fees and
// referrals, and it can also
// bring the database up to date.
//
// # How it works
//
// The program always starts the same way: it reads its settings from the
// environment (package config), sets up logging and connects to Postgres. A
// missing or invalid setting stops it before anything else happens.
//
// Run with the single argument "migrate", it reads only the server and
// database settings, so migrations can run without the keys and issuers the
// API needs. It applies every migration that has not been applied yet and
// exits. It holds the migration lock while it works, so two runs cannot
// overlap.
//
// Run with no argument, it reads every setting and serves requests:
//
//   - It fetches the public keys used to check staff and service tokens, and
//     stops if they cannot be fetched.
//   - It builds the sealer that encrypts stored secrets and creates the first
//     platform admin when one is configured.
//   - It builds the identity provider used for email, Google and single
//     sign-on: Stytch when its keys are set, otherwise a stand-in that
//     refuses every call, so those three sign-in methods answer 503 and
//     everything else works.
//   - It builds the store that remembers API key retries, with a key derived
//     from the seal key so stored request fingerprints are keyed.
//   - It builds the stores for console retry keys and for the per-email
//     sign-in limits, both in the shared idempotency_key table in Postgres
//     under separate key prefixes, and the store for rate limits and lockouts:
//     the business Redis when REDIS_BUSINESS_ADDRS is set, with Postgres answering
//     whenever Redis is down, otherwise Postgres alone.
//   - It builds the web server and the guards, then hands each domain package
//     (identity, organization, application, credential, customer, copytrading,
//     referral, platform, marketsync) the routers it may add routes to.
//   - It builds this service's token signer when AUTH_SIGNING_KEY is set,
//     serving its public keys at /.well-known/jwks.json, and the market
//     catalog sync, which reads routing's market lists with those tokens when
//     ROUTING_URL is set and is off otherwise.
//   - It starts the outbox dispatcher, the API log writer, the API log
//     retention worker, the invite email worker, the market catalog sync and
//     the new market policy worker in the background.
//   - It listens until it receives an interrupt or terminate signal, then
//     stops taking new requests, gives running ones the shutdown timeout
//     to finish and waits for the background workers to stop.
//
// Any failure is logged and the program exits with code 1.
//
// The "// @..." lines above the package clause in main.go are read by swag to
// build the API reference. They must stay exactly where they are.
package main
