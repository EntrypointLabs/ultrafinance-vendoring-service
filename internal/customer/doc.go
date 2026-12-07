// Package customer keeps the record of each app's end customers. Their
// wallets and venue accounts belong to the wallet service, which reads the
// customer table of the shared database directly.
//
// # How it works
//
// One Service holds the rules and four kinds of caller reach it, each
// through routes that package authn has already guarded:
//
//   - /v1, a business's API key: create, read, update, freeze, unfreeze,
//     close and erase customers. Reads need the customers:read scope;
//     writes need a secret key with the customers:write scope.
//   - /console/v1, console users of the app's organization: read, and with
//     the operator role freeze, unfreeze and set the risk state.
//   - /admin/v1, platform staff holding a live access grant on the app:
//     read, and with a write grant and the risk or compliance role freeze,
//     unfreeze and set the risk state.
//   - /internal/v1, other backend services: read a customer.
//
// The app always comes from the guards (or, for a backend service, from the
// app id in the URL) and every query filters by it, so one app can never
// reach another's customers.
//
// A business names a customer by its own reference. The reference is never
// stored: only a keyed fingerprint (HMAC) and the key's version are kept,
// and lookups try every configured key version. An app has at most one open
// customer per reference, so creating the same reference again returns the
// same customer. Erasing drops the fingerprint and the customer's public
// copy trader name.
//
// A customer is active, frozen or closed, and closed is final. Each change
// locks the row and looks at its state first, so a repeat changes nothing.
// API key writes also need an Idempotency-Key and replay the first answer
// from the app's own rows.
//
// Every change is written in one transaction with its audit event, and
// creating, freezing, unfreezing or closing a customer also puts a message
// on the outbox.
package customer
