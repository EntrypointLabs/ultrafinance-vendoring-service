// Package application manages the apps of an organization and what each app
// is allowed to offer: capabilities, products, markets, tier limits, the
// signing kill switch, its trusted networks and websites, and its trading fee.
//
// # How it works
//
// Register adds the routes under /console/v1. Apps are created and listed
// under an organization; everything else sits under
// /organizations/:org_id/apps/:app_id, where package authn has already
// checked that the app belongs to the caller's organization. Every query
// filters by that app's id, so one app can never reach another's rows.
// Reading is open to any member, changes need the admin role, and an
// operator may pause signing. Any signed-in user may read the global market
// catalog.
//
// The rules:
//
//   - A new app starts as a draft. Sending the same slug and name again
//     returns the same app; the same slug with another name is refused. A
//     suspended or closed organization cannot create apps, and a closed app
//     refuses every change.
//   - A capability (perps, spot, predictions, copy_trading) is requested
//     here and decided by platform staff elsewhere. A rejected request can
//     be sent again.
//   - A product is switched on only while its capability is active.
//   - A market comes from the global catalog. An app may list it once the
//     product is set up, with its own leverage cap no higher than the
//     venue's limit and the ceiling staff approved.
//   - Tier limits are kept as versions. Each save adds a new version and
//     old ones are never changed; the newest version whose start time has
//     passed is the one in force.
//   - Pausing signing is the kill switch. Pause and resume also put a
//     message on the outbox for other services. A pause set by platform
//     staff cannot be lifted from the console, and resuming needs a recent
//     second factor.
//   - Trusted networks and websites (access) limit where the app's API keys
//     work. Changing them needs the admin role and a recent second factor;
//     each change sends the app.access_changed webhook and emails every owner.
//   - The trading fee is the builder fee the wallet service puts on each
//     customer order, kept as versions like tier limits. Saving needs the
//     admin role, a recent second factor and an Idempotency-Key; each save
//     sends the app.trading_fee_changed webhook and emails every owner.
//     Business servers read it at GET /v1/trading-fee.
//
// Every change is written in one transaction together with its audit event
// from package audit. Creating an app and saving a tier limit need an
// Idempotency-Key header. The other writes look at the current state first,
// so sending them again changes nothing and writes no second audit event.
//
// The package also shows an app's metered usage per month and the list of
// break-glass access grants platform staff held on it.
package application
