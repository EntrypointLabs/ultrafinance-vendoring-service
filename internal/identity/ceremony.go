// The state kept between the begin and finish steps of a passkey ceremony. The server stores nothing: the
// state (kind, challenge data, user and expiry) is encrypted with the sealer and handed to the client as
// "key name.sealed bytes" in base64, and openCeremony refuses it when it was altered, has expired or was made
// for another kind of ceremony. Also holds the adapter that shows a user to the passkey library and the
// helpers that seal and open JSON.

package identity

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the kinds of passkey ceremony; sealed state made for one kind is refused by the others.
const (
	ceremonyLogin   = "login"
	ceremonyPasskey = "passkey"
)

var errCeremony = httperror.BadRequest("ceremony is invalid or has expired; start again")

// ceremony is the state kept between the begin and finish steps of a passkey ceremony, held sealed by the client.
type ceremony struct {
	Kind      string               `json:"kind"`
	Session   webauthn.SessionData `json:"session"`
	IssuedAt  time.Time            `json:"issued_at"`
	ExpiresAt time.Time            `json:"expires_at"`
	UserID    uuid.UUID            `json:"user_id"`
	Email     string               `json:"email,omitempty"`
}

// passkeyUser presents a console user and their passkeys in the shape the passkey library expects.
type passkeyUser struct {
	id          uuid.UUID
	email       string
	fullName    string
	credentials []webauthn.Credential
}

// WebAuthnID returns the user's id as the bytes stored inside their passkeys.
func (u passkeyUser) WebAuthnID() []byte {
	return u.id[:]
}

// WebAuthnName returns the email shown by the browser when picking a passkey.
func (u passkeyUser) WebAuthnName() string {
	return u.email
}

// WebAuthnDisplayName returns the full name shown by the browser when picking a passkey.
func (u passkeyUser) WebAuthnDisplayName() string {
	return u.fullName
}

// WebAuthnCredentials returns the passkeys the user may sign in with.
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential {
	return u.credentials
}

// sealCeremony stamps the state with its issue and expiry times and encrypts it into the text handed to the client.
func (s *Service) sealCeremony(state ceremony) (string, error) {
	state.IssuedAt = store.Now()
	state.ExpiresAt = state.IssuedAt.Add(s.cfg.CeremonyTTL)
	sealed, keyRef, err := sealJSON(s.sealer, state)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(keyRef)) + "." + enc.EncodeToString(sealed), nil
}

// openCeremony decrypts state handed back by the client and refuses it if altered, expired or of another kind.
func (s *Service) openCeremony(token, kind string) (ceremony, error) {
	var state ceremony
	refPart, sealedPart, ok := strings.Cut(token, ".")
	if !ok {
		return state, errCeremony
	}
	enc := base64.RawURLEncoding
	keyRef, err := enc.DecodeString(refPart)
	if err != nil {
		return state, errCeremony.Wrap(err)
	}
	sealed, err := enc.DecodeString(sealedPart)
	if err != nil {
		return state, errCeremony.Wrap(err)
	}
	if err := openJSON(s.sealer, sealed, string(keyRef), &state); err != nil {
		return state, errCeremony.Wrap(err)
	}
	if state.Kind != kind || !state.ExpiresAt.After(store.Now()) {
		return state, errCeremony
	}
	return state, nil
}

// descriptors lists the given passkeys in the shape used to tell a browser which ones already exist.
func descriptors(passkeys []model.ConsolePasskey) []protocol.CredentialDescriptor {
	out := make([]protocol.CredentialDescriptor, 0, len(passkeys))
	for _, p := range passkeys {
		out = append(out, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: p.CredentialID})
	}
	return out
}

// sealJSON encodes a value as JSON and encrypts it for storage.
func sealJSON(sealer secret.Sealer, v any) ([]byte, string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, "", fmt.Errorf("identity: encode secret: %w", err)
	}
	sealed, keyRef, err := sealer.Seal(raw)
	if err != nil {
		return nil, "", fmt.Errorf("identity: seal secret: %w", err)
	}
	return sealed, keyRef, nil
}

// openJSON decrypts a stored value and decodes its JSON into v.
func openJSON(sealer secret.Sealer, sealed []byte, keyRef string, v any) error {
	raw, err := sealer.Open(sealed, keyRef)
	if err != nil {
		return fmt.Errorf("identity: open secret: %w", err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("identity: decode secret: %w", err)
	}
	return nil
}
