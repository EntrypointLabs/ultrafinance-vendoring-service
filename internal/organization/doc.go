// Package organization manages a business's account in the console: the
// organization itself, the people in it, invites, single sign-on settings,
// accepted legal documents and the audit trail.
//
// # How it works
//
// Register adds the routes under /console/v1. A signed-in user may create an
// organization, list their own, list the invites sent to their email and
// accept or decline one; looking an invite up by its token and the two single sign-on
// sign-in routes need no sign-in. Everything else sits
// under /organizations/:org_id, where package authn has already checked that
// the caller holds a live seat. Every query filters by that organization's
// id, so one organization can never reach another's rows.
//
// The rules:
//
//   - Creating an organization stores it as pending and gives the creator
//     the first owner seat in the same transaction.
//   - Seats have the roles owner, admin, operator and viewer. Admins manage
//     members and invites; only an owner may grant or take away the owner
//     and admin roles or change sign-on settings. Nobody changes their own
//     seat; they leave instead.
//   - Role changes, removals and leaving lock the organization row and then
//     count the owners, so an organization always keeps at least one owner.
//     Taking a seat away also ends that user's sessions tied to the
//     organization.
//   - An invite carries a random token that is shown once. Only its hash is
//     stored, and neither reaches the audit trail. Creating and each resend
//     also queue one email to the invited address with a link carrying the
//     token, in the same transaction, in org_invite_email (the outbox holds
//     only app rows). Each email of an invite has a number, unique per
//     invite, so a retried request never queues a second one. The token is
//     kept sealed with the service's seal key until the email is sent or
//     given up, then erased. An InviteMailer runs on every replica: it
//     claims due rows with a lease, sends the kit's Invitation email with
//     the row id as the idempotency key, so a retried row never emails twice,
//     retries a failure after a doubling wait and parks it after ten tries.
//     An email whose invite was accepted, revoked, expired or resent before
//     it went out is closed without sending. The invited person can also
//     find the invite in the list of invites for their own email. Resending
//     gives an open or expired invite a new token and lifetime, at most once
//     a minute and five times in any 24 hours counting the first email, and
//     the old link stops working. Seeing, accepting or
//     declining an invite needs a signed-in user whose email is verified and
//     equals the invite's, so an unproven email never takes a seat. A
//     declined invite is closed as revoked with the reason "declined".
//   - The audit routes read an organization's or an app's trail, newest
//     first, hiding erased detail and the addresses of platform staff.
//
// Single sign-on. An organization's sign-on configuration is stored here and
// at the identity provider (package idp), and the two are kept in step:
//
//   - Only SAML is available. An organization has one configuration that is
//     not disabled. It is "live" when it is not disabled and the provider's
//     id for it is stored; only a live one can be signed in through.
//   - Only a verified business may use it: the organization's status must
//     be active and its business check (kyb_status) approved. Otherwise
//     create, update and sync answer 422 and nothing is stored or sent to
//     the provider. Disabling always works.
//   - Turning on (create, update, sync): the row is stored first, without a
//     provider id. Then, holding the row, the configuration is saved at the
//     provider under our row id, and the provider's id is stored in the same
//     transaction. If anything fails in between, the row simply is not live
//     yet, and sending the request again, or calling sync, finishes the job
//     without making a second connection. An update goes to the provider
//     before our row changes, so our row never claims more than the provider
//     has.
//   - Reading one configuration is a plain database read: it calls no
//     provider, takes no lock and writes no audit event. The values the
//     customer's IT team needs (ACS URL, audience URI, attribute names) are
//     the provider's own and are not stored here, so only create, update and
//     sync return them, in "setup". Sync saves the stored configuration at
//     the provider again and changes nothing when repeated.
//   - Turning off (disable): our row is disabled first, which also stops
//     enforcing it and ends the sessions started through it; then the
//     connection is deleted at the provider and its id forgotten. A disabled
//     row that still has a provider id is finished by disabling it again.
//   - Saving at the provider happens one at a time for the whole service.
//     Under that lock the service-wide connection limit is checked by
//     counting rows that hold a provider id, and a domain already listed by
//     another organization's live configuration is refused.
//   - A domain may be listed only if an active member of the organization
//     has a verified email on it, so nobody claims a domain they have no
//     mailbox on. Together with the rule above, an email's domain leads to
//     at most one organization. Public mailbox providers such as gmail.com
//     and outlook.com (the list is in sso_service.go) can never be listed,
//     on create or update.
//   - Enforcing can be switched on only for a live configuration that
//     somebody has already signed in through, so a broken one cannot lock
//     the members out. Owners are never locked out (package authn).
//   - Begin takes an organization slug or an email (only its domain is
//     used) and a PKCE code challenge, and returns the provider's start
//     address. Whenever there is no single live configuration it answers the
//     same 404. That an organization or domain uses single sign-on cannot be
//     hidden, because the browser is sent to its identity provider; nothing
//     is said about people or emails.
//   - Finish has the provider check the token and code verifier, then
//     requires all of: the connection and organization ids the provider
//     names belong to the same organization here, the configuration is live,
//     the email is on one of its domains, the email belongs to an active
//     user, and that user holds an active seat. No user or seat is created.
//     Every refusal is the same 401. Package identity then opens the
//     session, tied to the organization and connection, and audits it.
//   - A single sign-on session is only trusted inside its organization: it
//     may not create organizations or see, accept or decline invites, and its list
//     of organizations holds only its own.
//
// Every change is written in one transaction together with its audit event
// from package audit. Creating an organization, an invite or a sign-on
// configuration, and resending an invite, need an Idempotency-Key header. The other writes look at
// the current state first, so sending them again changes nothing and writes
// no second audit event. Changing or removing a member and changing or
// syncing sign-on settings also need a recent second factor.
package organization
