// Package platform is what the platform's own staff use to run the service:
// they manage staff, organizations, apps, capabilities, markets, access to
// tenant data and the audit trails.
//
// # How it works
//
// Every route is under /admin/v1 and needs a signed-in, active staff member.
// What a staff member may do comes from the role stored for them, never from
// the token. Reads are open to all staff; each write names the roles that
// may use it, and an admin may use all of them:
//
//   - Staff members: admins add and change them. Nobody can change their own
//     role or disable themselves, and the last active admin cannot be demoted
//     or disabled. Bootstrap creates the first admin at startup.
//   - Organizations: compliance records the business check and moves the
//     status along a fixed list of allowed moves. Closed is final.
//   - Apps: compliance or risk take an app live (its organization must be
//     active with an approved business check), suspend, unsuspend or close
//     it. Risk or engineers switch the signing kill switch on and off.
//   - Capabilities: risk or compliance decide what an app may offer. When a
//     capability stops being active its product is switched off as well.
//   - Markets: engineers add them; engineers or risk change them. A spot
//     market (crypto or tokenized stock, on any venue such as jupiter)
//     always has a venue leverage limit of 1. Any staff add or change marks
//     the market staff owned, so the catalog sync (package marketsync) no
//     longer changes its status or leverage; a change can hand it back.
//   - Access grants: staff cannot read an app's data by default. A colleague
//     must approve a grant for one app, for at most eight hours, with a
//     reason and a ticket. Nobody approves their own, and write access needs
//     risk, compliance or an admin. The approver, the holder or an admin can
//     end a grant early.
//   - Audit: staff can read the platform trail; an organization's or app's
//     trail needs compliance or risk and comes without the erasable detail.
//     An app's detail needs a live grant on that app. Verify recomputes a
//     trail's hashes and reports the first event that is missing or altered.
//
// Each change runs in one transaction that locks the row, does nothing if
// the row is already as wanted, and otherwise writes the change with its
// audit event. Changes to an organization or app are written to that
// tenant's trail and copied to the platform trail. Changes to an app also
// queue an outbox message. A repeat therefore writes nothing twice. Creating
// routes also carry a retry key, and a repeated create returns the row that
// is already there.
//
// Replies name organizations and apps by their public ids only; internal
// ids never leave the service.
//
// Package httpapi calls Register to add the routes, and the program calls
// Bootstrap once at startup.
package platform
