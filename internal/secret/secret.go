// Package secret holds tools for secret values. LocalSealer encrypts with one AES-256-GCM key, a fresh nonce in front,
// and names the key so Open refuses another key's value. Token draws unbiased random letters and digits. Hash is
// SHA-256 for long random tokens, MAC is HMAC-SHA-256 for guessable values, and Equal compares in constant time.
// SealToken and OpenToken turn a small value into text a client can hold and hand back: "key name.sealed bytes" in base64.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// localKeyRef names the key used by the built-in sealer in stored rows.
const localKeyRef = "local:v1"

// alphabet is the set of letters and digits used for random tokens.
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

var ErrUnknownKey = errors.New("secret: unknown key reference")

var ErrBadToken = errors.New("secret: token is not one this service sealed")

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

// SealToken encodes a value as JSON, encrypts it and returns it as text safe to put in a reply or a link.
func SealToken(sealer Sealer, v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("secret: encode token: %w", err)
	}
	sealed, keyRef, err := sealer.Seal(raw)
	if err != nil {
		return "", fmt.Errorf("secret: seal token: %w", err)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(keyRef)) + "." + enc.EncodeToString(sealed), nil
}

// OpenToken decrypts text made by SealToken into v and returns ErrBadToken when it was altered or is not such text.
func OpenToken(sealer Sealer, token string, v any) error {
	refPart, sealedPart, ok := strings.Cut(token, ".")
	if !ok {
		return ErrBadToken
	}
	enc := base64.RawURLEncoding
	keyRef, err := enc.DecodeString(refPart)
	if err != nil {
		return errors.Join(ErrBadToken, err)
	}
	sealed, err := enc.DecodeString(sealedPart)
	if err != nil {
		return errors.Join(ErrBadToken, err)
	}
	raw, err := sealer.Open(sealed, string(keyRef))
	if err != nil {
		return errors.Join(ErrBadToken, err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return errors.Join(ErrBadToken, err)
	}
	return nil
}
