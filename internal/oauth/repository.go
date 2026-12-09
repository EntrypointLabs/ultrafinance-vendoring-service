// The SQL behind the OAuth sign-in: save a client once, add and lock a sign-in request, mark a code or a refresh token
// used only while it is unused, find a used one again to spot a replay, save tokens, find a token that still works,
// revoke an authorization and look up the authorization behind a live access token.

package oauth

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// wrap names the failed step and sorts database errors into not found, conflict and invalid.
func wrap(err error, doing string) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("oauth: %s: %w", doing, store.Wrap(err))
}

// saveClient adds a client the first time it registers and returns the stored row either way.
func saveClient(ctx context.Context, db bun.IDB, row model.OAuthClient) (model.OAuthClient, error) {
	if _, err := db.NewInsert().Model(&row).On("conflict (client_id) do nothing").Exec(ctx); err != nil {
		return model.OAuthClient{}, wrap(err, "saving a client")
	}
	return findClient(ctx, db, row.ClientID)
}

// findClient returns the client with the given id.
func findClient(ctx context.Context, db bun.IDB, clientID string) (model.OAuthClient, error) {
	var row model.OAuthClient
	err := db.NewSelect().Model(&row).Where("client_id = ?", clientID).Scan(ctx)
	return row, wrap(err, "reading a client")
}

// insertAuthorization adds a new sign-in request.
func insertAuthorization(ctx context.Context, db bun.IDB, row *model.OAuthAuthorization) error {
	_, err := db.NewInsert().Model(row).Returning("*").Exec(ctx)
	return wrap(err, "adding a sign-in request")
}

// findRequest returns the sign-in request with the given handle hash.
func findRequest(ctx context.Context, db bun.IDB, requestHash []byte) (model.OAuthAuthorization, error) {
	var row model.OAuthAuthorization
	err := db.NewSelect().Model(&row).Where("request_hash = ?", requestHash).Scan(ctx)
	return row, wrap(err, "reading a sign-in request")
}

// lockRequest returns the sign-in request with the given handle hash, locked until the transaction ends.
func lockRequest(ctx context.Context, tx bun.IDB, requestHash []byte) (model.OAuthAuthorization, error) {
	var row model.OAuthAuthorization
	err := tx.NewSelect().Model(&row).Where("request_hash = ?", requestHash).For("UPDATE").Scan(ctx)
	return row, wrap(err, "locking a sign-in request")
}

// saveDecision writes the decision on a sign-in request and, when approved, its key and its latest code.
func saveDecision(ctx context.Context, tx bun.IDB, row *model.OAuthAuthorization) error {
	return wrap(store.Affected(tx.NewUpdate().Model(row).
		Column("status", "decided_by", "decided_at", "app_id", "api_key_id", "key_token_enc", "key_token_ref", "code_hash", "code_expires_at").
		WherePK().
		Where("code_used_at is null").
		Exec(ctx)), "saving a decision")
}

// useCode marks an approved code used and returns its authorization, or not found when the code is unknown, used or revoked.
func useCode(ctx context.Context, tx bun.IDB, codeHash []byte, now time.Time) (model.OAuthAuthorization, error) {
	var row model.OAuthAuthorization
	err := tx.NewUpdate().Model(&row).
		Set("code_used_at = ?", now).
		Where("code_hash = ?", codeHash).
		Where("status = ?", statusApproved).
		Where("code_used_at is null").
		Where("revoked_at is null").
		Returning("*").
		Scan(ctx)
	return row, wrap(err, "using a code")
}

// usedCode returns the authorization whose code with the given hash was already used.
func usedCode(ctx context.Context, db bun.IDB, codeHash []byte) (model.OAuthAuthorization, error) {
	var row model.OAuthAuthorization
	err := db.NewSelect().Model(&row).Where("code_hash = ?", codeHash).Where("code_used_at is not null").Scan(ctx)
	return row, wrap(err, "reading a used code")
}

// useRefresh marks a live refresh token used and returns it, or not found when it is unknown, used or expired.
func useRefresh(ctx context.Context, tx bun.IDB, tokenHash []byte, now time.Time) (model.OAuthToken, error) {
	var row model.OAuthToken
	err := tx.NewUpdate().Model(&row).
		Set("used_at = ?", now).
		Where("token_hash = ?", tokenHash).
		Where("kind = ?", kindRefresh).
		Where("used_at is null").
		Where("expires_at > ?", now).
		Returning("*").
		Scan(ctx)
	return row, wrap(err, "using a refresh token")
}

// usedRefresh returns the refresh token with the given hash when it was already used.
func usedRefresh(ctx context.Context, db bun.IDB, tokenHash []byte) (model.OAuthToken, error) {
	var row model.OAuthToken
	err := db.NewSelect().Model(&row).Where("token_hash = ?", tokenHash).Where("kind = ?", kindRefresh).Where("used_at is not null").Scan(ctx)
	return row, wrap(err, "reading a used refresh token")
}

// liveAuthorization returns the approved, unrevoked authorization with the given id whose API key is still live.
func liveAuthorization(ctx context.Context, db bun.IDB, id uuid.UUID, now time.Time) (model.OAuthAuthorization, error) {
	var row model.OAuthAuthorization
	err := db.NewSelect().Model(&row).
		Join("JOIN api_key AS k ON k.app_id = oauth_authorization.app_id AND k.id = oauth_authorization.api_key_id").
		Where("oauth_authorization.id = ?", id).
		Where("oauth_authorization.revoked_at is null").
		Where("k.revoked_at is null").
		Where("k.expires_at is null or k.expires_at > ?", now).
		Scan(ctx)
	return row, wrap(err, "reading an authorization")
}

// insertTokens saves the hashes of newly issued tokens.
func insertTokens(ctx context.Context, tx bun.IDB, rows []model.OAuthToken) error {
	_, err := tx.NewInsert().Model(&rows).Exec(ctx)
	return wrap(err, "saving tokens")
}

// liveToken returns the access or refresh token with the given hash while it has not run out or been swapped.
func liveToken(ctx context.Context, db bun.IDB, tokenHash []byte, now time.Time) (model.OAuthToken, error) {
	var row model.OAuthToken
	err := db.NewSelect().Model(&row).
		Where("token_hash = ?", tokenHash).
		Where("used_at is null").
		Where("expires_at > ?", now).
		Scan(ctx)
	return row, wrap(err, "reading a token")
}

// revokeAuthorization stops every token of an authorization from working; revoking it twice changes nothing.
func revokeAuthorization(ctx context.Context, db bun.IDB, id uuid.UUID, now time.Time) error {
	_, err := db.NewUpdate().Model((*model.OAuthAuthorization)(nil)).
		Set("revoked_at = ?", now).
		Where("id = ?", id).
		Where("revoked_at is null").
		Exec(ctx)
	return wrap(err, "revoking an authorization")
}

// accessAuthorization returns the unrevoked authorization behind a live access token.
func accessAuthorization(ctx context.Context, db bun.IDB, tokenHash []byte, now time.Time) (model.OAuthAuthorization, error) {
	var row model.OAuthAuthorization
	err := db.NewSelect().Model(&row).
		Join("JOIN oauth_token AS t ON t.authorization_id = oauth_authorization.id").
		Where("t.token_hash = ?", tokenHash).
		Where("t.kind = ?", kindAccess).
		Where("t.expires_at > ?", now).
		Where("oauth_authorization.revoked_at is null").
		Scan(ctx)
	return row, wrap(err, "reading an access token")
}
