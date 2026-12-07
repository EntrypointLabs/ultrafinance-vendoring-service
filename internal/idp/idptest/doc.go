// Package idptest is an identity provider that lives in memory, for tests of
// the packages that sign people in.
//
// # How it works
//
// New returns a Fake, which implements idp.Provider with no network calls.
// A test passes it to the router as httpapi.Deps.IDP and then plays the parts
// that normally happen outside the service:
//
//   - Email codes. SendEmailCode records the email and makes up a code. The
//     test reads it with Code, as if it opened the mailbox, or picks one with
//     SetCode. Like the real provider, only the newest code for an email
//     works, and it works once.
//   - Google and single sign-on. The test calls GoogleToken or SSOToken with
//     the person to sign in and the code challenge it sent to the begin
//     route. The token works once, and only together with the code verifier
//     that belongs to that challenge.
//   - Organizations and connections are kept in maps. Saving with the same
//     reference twice returns the same connection, like the real provider.
//     Organizations and Connections show what the service stored.
//
// FailWith makes every later call return the given error, for example
// idp.ErrUnavailable, until it is cleared with nil.
//
// The package is for tests only and must not be imported by service code.
package idptest
