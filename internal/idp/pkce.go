// The PKCE rules shared by every provider. A browser flow starts with a code challenge, which is the SHA-256
// of a secret the browser keeps (the code verifier), and ends by showing that secret. ChallengeFor computes
// the challenge; the two Valid functions check the shape of each value before it is sent anywhere.

package idp

import (
	"crypto/sha256"
	"encoding/base64"
	"regexp"
)

// challengePattern matches a code challenge: the 43 URL-safe base64 characters of a SHA-256.
var challengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// verifierPattern matches a code verifier: 43 to 128 of the characters RFC 7636 allows.
var verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// ChallengeFor returns the code challenge that belongs to a code verifier.
func ChallengeFor(codeVerifier string) string {
	sum := sha256.Sum256([]byte(codeVerifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ValidChallenge reports whether the text has the shape of a code challenge.
func ValidChallenge(codeChallenge string) bool {
	return challengePattern.MatchString(codeChallenge)
}

// ValidVerifier reports whether the text has the shape of a code verifier.
func ValidVerifier(codeVerifier string) bool {
	return verifierPattern.MatchString(codeVerifier)
}
