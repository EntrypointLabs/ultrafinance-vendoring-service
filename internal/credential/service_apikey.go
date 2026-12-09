// Holds the API key rules. A key id looks like uf_sk_live_<random>; the token is the key id, a dot and a random
// secret, and only its hash is stored. A new key's networks and websites must sit inside the app's lists. Revoking keeps
// the first reason. Rotating locks the key, refuses one already rotated, revoked or expired, makes a new key
// with the same settings, and revokes the old one at once or shortens its life to the grace time.

package credential

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the fixed parts of a key id and the lengths of the random parts of a key.
const (
	keyIDStart      = "uf_"
	keySeparator    = "_"
	tokenSeparator  = "."
	prefixSecret    = "sk"
	prefixPublic    = "pk"
	prefixAgent     = "ak"
	keyIDLength     = 24
	keySecretLength = 48
)

// CreateAPIKey makes a new key for the caller's app and returns it with its full token, which is never stored.
func (s *Service) CreateAPIKey(ctx context.Context, by Caller, req CreateAPIKeyRequest) (model.APIKey, string, error) {
	var row model.APIKey
	var token string
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		row, token, err = CreateAPIKeyIn(ctx, tx, by, req)
		return err
	})
	if err != nil {
		return model.APIKey{}, "", err
	}
	return row, token, nil
}

var errAppNotLive = httperror.New(http.StatusConflict, CodeBusinessNotVerified, "live keys can be created once your business is verified and the app is live; use a test key until then")

// CreateAPIKeyIn makes a new key for the caller's app inside the given transaction and returns it with its full token, which is never stored.
func CreateAPIKeyIn(ctx context.Context, tx bun.IDB, by Caller, req CreateAPIKeyRequest) (model.APIKey, string, error) {
	spec, err := newKeySpec(req, store.Now())
	if err != nil {
		return model.APIKey{}, "", err
	}
	creator, err := by.consoleUser()
	if err != nil {
		return model.APIKey{}, "", err
	}
	row, token := mintKey(by.AppID, creator, spec)
	if err := checkWithinApp(ctx, tx, by.AppID, spec); err != nil {
		return model.APIKey{}, "", err
	}
	if spec.agentID != nil {
		if err := lockAgentForKeys(ctx, tx, by.AppID, *spec.agentID); err != nil {
			return model.APIKey{}, "", err
		}
	}
	if err := insertRow(ctx, tx, &row); err != nil {
		return model.APIKey{}, "", fmt.Errorf("credential: inserting api key: %w", err)
	}
	if err := audit.Record(ctx, tx, by.event(actionKeyCreated, targetAPIKey, row.ID).With(nil, snapshotKey(row))); err != nil {
		return model.APIKey{}, "", err
	}
	if err := queueKeyEmail(ctx, tx, by, KeyCreatedEmailTopic, row, "", store.Now()); err != nil {
		return model.APIKey{}, "", err
	}
	return row, token, nil
}

// checkWithinApp refuses a live key for an app that is not live yet, and a new key whose own networks or websites reach beyond the app's lists, reading the app under a share lock so a change to the app waits for the key, or the key for the change.
func checkWithinApp(ctx context.Context, tx bun.IDB, appID int, spec keySpec) error {
	var app model.App
	err := tx.NewSelect().Model(&app).Column("status", "allowed_ips", "allowed_origins").Where("app_id = ?", appID).For("SHARE").Scan(ctx)
	if err != nil {
		return fmt.Errorf("credential: reading app access lists: %w", err)
	}
	if spec.mode == ModeLive && app.Status == appStatusDraft {
		return errAppNotLive
	}
	for _, network := range spec.ips {
		if !apikey.NetworkWithin(network, app.AllowedIPs) {
			return invalid("allowed_ips", "has "+network+", which is outside the app's trusted networks; a key can only narrow them")
		}
	}
	for _, origin := range spec.origins {
		if !apikey.OriginAllowed(origin, app.AllowedOrigins) {
			return invalid("allowed_origins", "has "+origin+", which is not one of the app's websites; a key can only narrow them")
		}
	}
	return nil
}

// ListAPIKeys returns one page of the app's keys, newest first, optionally of one kind and with revoked keys.
func (s *Service) ListAPIKeys(ctx context.Context, appID int, page store.Page, kind string, includeRevoked bool) ([]model.APIKey, error) {
	var filters []filter
	if kind != "" {
		if keyPrefix(kind) == "" {
			return nil, invalid("kind", "must be secret, publishable or agent")
		}
		filters = append(filters, withKind(kind))
	}
	if !includeRevoked {
		filters = append(filters, notRevoked)
	}
	return listRows[model.APIKey](ctx, s.db, appID, page, filters...)
}

// GetAPIKey returns one key of the app.
func (s *Service) GetAPIKey(ctx context.Context, appID int, id uuid.UUID) (model.APIKey, error) {
	return findRow[model.APIKey](ctx, s.db, appID, id, false)
}

// RevokeAPIKey stops a key from working for good; revoking a revoked key changes nothing.
func (s *Service) RevokeAPIKey(ctx context.Context, by Caller, id uuid.UUID, req RevokeAPIKeyRequest) (model.APIKey, error) {
	reason, err := cleanText("reason", req.Reason)
	if err != nil {
		return model.APIKey{}, err
	}
	var row model.APIKey
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		if row, err = findRow[model.APIKey](ctx, tx, by.AppID, id, true); err != nil {
			return err
		}
		if row.RevokedAt != nil {
			return nil
		}
		before, now := snapshotKey(row), store.Now()
		row.RevokedAt, row.RevokedReason = &now, &reason
		if err := saveKeyRevoked(ctx, tx, &row); err != nil {
			return fmt.Errorf("credential: revoking api key: %w", err)
		}
		if err := audit.Record(ctx, tx, by.event(actionKeyRevoked, targetAPIKey, row.ID).With(before, snapshotKey(row)).Because(reason)); err != nil {
			return err
		}
		return queueKeyEmail(ctx, tx, by, KeyRevokedEmailTopic, row, reason, now)
	})
	return row, err
}

// RotateAPIKey replaces a live key with a new one that has the same settings and returns the new key with its token; a key holding a scope its kind may no longer have is refused, so a new key must be made instead.
func (s *Service) RotateAPIKey(ctx context.Context, by Caller, id uuid.UUID, req RotateAPIKeyRequest) (model.APIKey, string, error) {
	grace, err := parseGrace(req.ExpireOldIn)
	if err != nil {
		return model.APIKey{}, "", err
	}
	creator, err := by.consoleUser()
	if err != nil {
		return model.APIKey{}, "", err
	}
	var next model.APIKey
	var token string
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		old, err := lockKeyForRotation(ctx, tx, by.AppID, id)
		if err != nil {
			return err
		}
		if _, err := cleanList("scopes", old.Scopes, oneOf(scopesFor(old.Kind))); err != nil {
			return err
		}
		next, token = mintKey(by.AppID, creator, specOf(old))
		next.RotatedFrom = &old.ID
		if err := insertRow(ctx, tx, &next); err != nil {
			return fmt.Errorf("credential: inserting rotated api key: %w", err)
		}
		before := snapshotKey(old)
		if err := retireOldKey(ctx, tx, &old, grace); err != nil {
			return err
		}
		after := snapshotKey(old)
		after.RotatedTo = &next.ID
		if err := audit.Record(ctx, tx, by.event(actionKeyRotated, targetAPIKey, old.ID).With(before, after)); err != nil {
			return err
		}
		if err := audit.Record(ctx, tx, by.event(actionKeyCreated, targetAPIKey, next.ID).With(nil, snapshotKey(next))); err != nil {
			return err
		}
		if old.RevokedAt != nil {
			if err := queueKeyEmail(ctx, tx, by, KeyRevokedEmailTopic, old, reasonRotated, *old.RevokedAt); err != nil {
				return err
			}
		}
		return queueKeyEmail(ctx, tx, by, KeyCreatedEmailTopic, next, "", store.Now())
	})
	if err != nil {
		return model.APIKey{}, "", err
	}
	return next, token, nil
}

// lockKeyForRotation locks the key and its agent, and refuses a key that was rotated before, is revoked or has expired.
func lockKeyForRotation(ctx context.Context, tx bun.IDB, appID int, id uuid.UUID) (model.APIKey, error) {
	seen, err := findRow[model.APIKey](ctx, tx, appID, id, false)
	if err != nil {
		return model.APIKey{}, err
	}
	if seen.AgentID != nil {
		if err := lockAgentForKeys(ctx, tx, appID, *seen.AgentID); err != nil {
			return model.APIKey{}, err
		}
	}
	old, err := findRow[model.APIKey](ctx, tx, appID, id, true)
	if err != nil {
		return model.APIKey{}, err
	}
	successor, rotated, err := findSuccessor(ctx, tx, appID, id)
	if err != nil {
		return model.APIKey{}, fmt.Errorf("credential: looking for rotated key: %w", err)
	}
	switch {
	case rotated:
		return model.APIKey{}, conflict("this key was already rotated; its successor is " + successor.ID.String())
	case old.RevokedAt != nil:
		return model.APIKey{}, conflict("a revoked key cannot be rotated")
	case keyStatus(old, time.Now()) == KeyExpired:
		return model.APIKey{}, conflict("an expired key cannot be rotated")
	}
	return old, nil
}

// retireOldKey revokes a rotated key at once, or lets it run for the grace time without ever extending its life.
func retireOldKey(ctx context.Context, tx bun.IDB, old *model.APIKey, grace time.Duration) error {
	now := store.Now()
	if grace == 0 {
		reason := reasonRotated
		old.RevokedAt, old.RevokedReason = &now, &reason
		if err := saveKeyRevoked(ctx, tx, old); err != nil {
			return fmt.Errorf("credential: revoking rotated api key: %w", err)
		}
		return nil
	}
	until := now.Add(grace)
	if old.ExpiresAt != nil && !until.Before(*old.ExpiresAt) {
		return nil
	}
	old.ExpiresAt = &until
	if err := saveKeyExpiry(ctx, tx, old); err != nil {
		return fmt.Errorf("credential: expiring rotated api key: %w", err)
	}
	return nil
}

// mintKey builds a new key row and its full token; only the hash of the secret part is kept on the row.
func mintKey(appID int, creator uuid.UUID, spec keySpec) (model.APIKey, string) {
	keyID := keyIDStart + keyPrefix(spec.kind) + keySeparator + spec.mode + keySeparator + secret.Token(keyIDLength)
	row := model.APIKey{
		AppID:            appID,
		ID:               store.NewID(),
		Kind:             spec.kind,
		KeyID:            keyID,
		AgentID:          spec.agentID,
		Label:            spec.label,
		Scopes:           spec.scopes,
		AllowedIPs:       spec.ips,
		AllowedOrigins:   spec.origins,
		AllowedBundleIDs: spec.bundleIDs,
		CreatedBy:        creator,
		ExpiresAt:        spec.expiresAt,
	}
	if spec.kind == apikey.KindPublishable {
		return row, keyID
	}
	keySecret := secret.Token(keySecretLength)
	row.SecretHash = apikey.HashSecret(keySecret)
	return row, keyID + tokenSeparator + keySecret
}

// specOf reads the settings of an existing key so a rotated key can copy them.
func specOf(row model.APIKey) keySpec {
	return keySpec{
		kind:      row.Kind,
		mode:      authn.KeyMode(row.KeyID),
		label:     row.Label,
		scopes:    row.Scopes,
		ips:       row.AllowedIPs,
		origins:   row.AllowedOrigins,
		bundleIDs: row.AllowedBundleIDs,
		agentID:   row.AgentID,
		expiresAt: row.ExpiresAt,
	}
}

// keyPrefix returns the two letters that mark a kind of key in its id, or nothing for an unknown kind.
func keyPrefix(kind string) string {
	switch kind {
	case apikey.KindSecret:
		return prefixSecret
	case apikey.KindPublishable:
		return prefixPublic
	case apikey.KindAgent:
		return prefixAgent
	default:
		return ""
	}
}
