// Package copytrading lets a business run copy trading in its app: it keeps
// the app's rules, the traders that can be copied and who is copying whom.
//
// # How it works
//
// There are three things, each stored per app:
//
//   - Settings are the business's rules: fees, who may become a trader, which
//     products and sizing modes are allowed and the limits a copier runs
//     under. Each save adds a new numbered version and old versions are never
//     edited. The version in force is the highest one whose start time has
//     passed. Saving the same rules again adds nothing.
//   - A trader is a customer others may copy. Registering checks the customer
//     against the settings in force and lists them at once or leaves them in
//     review. A trader can be approved, paused, resumed, renamed, repriced
//     and delisted. Delisting is final and stops every follow of the trader
//     in the same transaction. Rejecting a trader still in review delists
//     them, so it is final too.
//   - A follow is one copier copying one trader. It records the settings
//     version it started under and takes the app's limits wherever the copier
//     gave none; a copier may tighten a limit but not loosen it. A follow can
//     be paused, resumed and stopped, and stopped is final.
//
// The console sets the rules and reviews traders: saving settings needs an
// admin with a second factor, trader decisions need an operator. The
// business's servers register traders and run follows with an API key that
// holds the copy read or copy write scope. Follows and every write need a
// secret key; a publishable key only sees listed traders. Platform staff can
// list an app's traders and follows with a live access grant.
//
// The app always comes from the sign-in checks and every query filters by
// its id, so a row of another app answers 404.
//
// Writes are safe to repeat. Saving settings and every API key write carry a
// retry key. On top of that a customer has at most one trader row and one
// live follow per trader, inserts skip a row that already exists and return
// it, and each change locks its row and saves only while the status is the
// one it read. A repeat changes nothing and writes no second audit event.
//
// Registering, starting, approving, resuming, editing and saving settings
// need copy trading to be switched on for the app. Pausing, stopping and
// delisting keep working after it is switched off, so an app can always wind
// down.
//
// Every real change writes an audit event in the same transaction; the
// trader's public name is left out of the trail because it is personal data.
// Starting and stopping a follow also queue an outbox message.
//
// Package httpapi calls Register to add the routes.
package copytrading
