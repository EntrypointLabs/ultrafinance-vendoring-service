// Package idp is the one place the service talks to an outside identity
// provider, which today is Stytch's B2B product.
//
// # How it works
//
// The provider only proves who somebody is. It answers three questions: does
// this person control this email (a code sent by email, or a Google sign-in),
// and does this customer's own identity provider vouch for this email (single
// sign-on). Console users, organizations, seats, roles, sessions and second
// factors stay in this service's own database. The rest of the service uses
// the Provider interface and the plain types next to it, never a Stytch type,
// so the provider can be replaced without touching the callers.
//
// Stytch implements Provider with Stytch's Go client:
//
//   - Email codes and Google use Stytch's "discovery" flows. They return the
//     proven email and create no member or organization at Stytch. A token
//     from any OAuth provider other than Google is refused.
//   - Google and single sign-on start in the browser. GoogleStartURL and
//     SSOStartURL build the address to send the browser to. Stytch sends the
//     browser back to a console page with a one-time "token" in the query
//     string, and the console posts that token to this service.
//   - Both browser flows are tied to the browser that started them: the
//     caller supplies a PKCE code challenge at the start and the matching
//     code verifier at the end. A verifier is always required, so a token
//     from a flow somebody else started cannot be used to sign a victim in.
//   - EnsureOrganization finds or creates the Stytch organization that holds
//     one of our organization's single sign-on connections. It is looked up
//     by our own public id, so calling it again changes nothing.
//   - SaveSSOConnection creates or updates a SAML or OIDC connection. A
//     connection created by an earlier attempt is found again by the caller's
//     reference, so a retry never creates a second one. Stytch has no "off"
//     switch for a connection, so switching one off is DeleteSSOConnection.
//   - VerifySSO has to let Stytch start a session of its own. It asks for the
//     shortest one and revokes it straight away; this service mints its own.
//
// Every failure is one of five errors. ErrInvalidCredential is a wrong or
// expired code or token and must be answered like any failed sign-in.
// ErrRateLimited and ErrUnavailable mean try again later. ErrRejected means
// the provider refused the values it was given. ErrNotConfigured is what
// Disabled returns for every call: the service uses it when no Stytch keys
// are set, so it still starts and the three sign-in methods answer 503.
// Package httpapi maps all five to HTTP replies.
//
// Tests use the in-memory provider in the idptest package. Secrets given to
// this package are never logged or put in an error.
package idp
