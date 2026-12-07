// Package secret holds the few tools the service uses to create secret
// values and to store them safely.
//
// # How it works
//
// A secret value is stored in one of three ways, depending on what the
// service has to do with it later:
//
//   - Hashed, when the service only has to recognise the value when it is
//     shown again: console session tokens, invite tokens and API key
//     secrets. Hash is a plain SHA-256 fingerprint, so it is only safe for
//     long random values such as those made by Token, never for anything a
//     person chose. Compare fingerprints with Equal, which takes the same
//     time whether or not they match.
//   - Sealed, when the service has to read the value back to use it: webhook
//     signing secrets, second factor secrets and the passkey ceremony state
//     handed to the browser. Seal encrypts with AES-256
//     and returns the name of the key it used; store both, and pass both to
//     Open. Open fails if the stored value was changed or names a key this
//     service does not hold.
//   - Keyed hash, when the value is short or guessable but must still be
//     matched: the business's own customer ids and the request fingerprints
//     kept for API key retries. MAC mixes in a key from the settings, so the
//     stored bytes cannot be traced back without that key.
//
// Token returns a random string of letters and digits in which every
// character is equally likely. The raw token is shown to its owner once and
// is never stored.
//
// Code depends on the Sealer interface, not on LocalSealer, so the single
// key held in the settings can later be replaced by a key service without
// touching callers.
package secret
