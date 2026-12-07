// Tools for secret values. LocalSealer encrypts with one AES-256-GCM key from the settings, puts a fresh random
// nonce in front of the result and names the key it used, so Open can refuse a value sealed with another key.
// Token draws random letters and digits, throwing away bytes that would make some characters more likely.
// Hash is a plain SHA-256 fingerprint for long random tokens, MAC is a keyed one (HMAC-SHA-256) for guessable
// values, and Equal compares fingerprints in constant time.

package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
)

// localKeyRef names the key used by the built-in sealer in stored rows.
const localKeyRef = "local:v1"

// alphabet is the set of letters and digits used for random tokens.
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

var ErrUnknownKey = errors.New("secret: unknown key reference")

// Sealer encrypts small secrets before they are stored and decrypts them when they are needed.
type Sealer interface {
	Seal(plaintext []byte) (ciphertext []byte, keyRef string, err error)
	Open(ciphertext []byte, keyRef string) ([]byte, error)
}

// LocalSealer encrypts with one AES-256 key held in the service's own settings.
type LocalSealer struct {
	aead cipher.AEAD
}

// NewLocalSealer builds a sealer from a base64 encoded 32 byte key.
func NewLocalSealer(keyBase64 string) (*LocalSealer, error) {
	key, err := base64.StdEncoding.DecodeString(keyBase64)
	if err != nil {
		return nil, fmt.Errorf("secret: key is not base64: %w", err)
	}
	if len(key) != 32 {
		return nil, errors.New("secret: key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("secret: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("secret: %w", err)
	}
	return &LocalSealer{aead: aead}, nil
}

// Seal encrypts the plaintext with a fresh random nonce and returns it with the key name.
func (s *LocalSealer) Seal(plaintext []byte) ([]byte, string, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, "", fmt.Errorf("secret: %w", err)
	}
	return s.aead.Seal(nonce, nonce, plaintext, nil), localKeyRef, nil
}

// Open decrypts a value made by Seal and fails if it was changed or uses another key.
func (s *LocalSealer) Open(ciphertext []byte, keyRef string) ([]byte, error) {
	if keyRef != localKeyRef {
		return nil, ErrUnknownKey
	}
	size := s.aead.NonceSize()
	if len(ciphertext) < size {
		return nil, errors.New("secret: ciphertext too short")
	}
	plaintext, err := s.aead.Open(nil, ciphertext[:size], ciphertext[size:], nil)
	if err != nil {
		return nil, fmt.Errorf("secret: %w", err)
	}
	return plaintext, nil
}

// Token returns a random string of n letters and digits that is safe to use as a credential.
func Token(n int) string {
	out := make([]byte, n)
	for i := range out {
		out[i] = alphabet[randomIndex(len(alphabet))]
	}
	return string(out)
}

// randomIndex returns an evenly spread random number from 0 up to but not including n.
func randomIndex(n int) int {
	limit := 256 - 256%n
	var b [1]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			panic(fmt.Errorf("secret: %w", err))
		}
		if int(b[0]) < limit {
			return int(b[0]) % n
		}
	}
}

// Hash returns the SHA-256 fingerprint stored in place of a high-entropy token.
func Hash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// Equal compares two fingerprints without leaking where they differ.
func Equal(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// MAC returns the keyed SHA-256 fingerprint of a value, used to store references without the value itself.
func MAC(key []byte, value string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(value))
	return h.Sum(nil)
}
