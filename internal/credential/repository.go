// Holds every database query of this package. findRow and listRows work for any of the package's tables and
// always filter by app id, which keeps one app's rows out of another's reach. Updates name the columns they
// write and only touch a row still in the expected state, such as a key that is not revoked or an agent in
// the status it was read in. The small filter functions narrow a list by status, kind or endpoint.

package credential

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// filter narrows a list query, for example to one status.
type filter func(*bun.SelectQuery) *bun.SelectQuery

// findRow loads one row of an app by id, locking it for the rest of the transaction when asked.
func findRow[T any](ctx context.Context, db bun.IDB, appID int, id uuid.UUID, lock bool) (T, error) {
	var row T
	q := db.NewSelect().Model(&row).Where("app_id = ?", appID).Where("id = ?", id)
	if lock {
		q = q.For("update")
	}
	if err := q.Scan(ctx); err != nil {
		return row, store.Wrap(err)
	}
	return row, nil
}

// listRows loads one page of an app's rows, newest first, with one extra row to tell whether more follow.
func listRows[T any](ctx context.Context, db bun.IDB, appID int, page store.Page, filters ...filter) ([]T, error) {
	var rows []T
	q := db.NewSelect().Model(&rows).Where("app_id = ?", appID)
	for _, apply := range filters {
		q = apply(q)
	}
	if page.After != uuid.Nil {
		q = q.Where("id < ?", page.After)
	}
	if err := q.Order("id desc").Limit(int64(page.Limit) + 1).Scan(ctx); err != nil {
		return nil, store.Wrap(err)
	}
	return rows, nil
}

// insertRow writes one new row and reads back the values the database filled in.
func insertRow(ctx context.Context, db bun.IDB, row any) error {
	_, err := db.NewInsert().Model(row).Returning("*").Exec(ctx)
	return store.Wrap(err)
}

// saveAgentDetails writes an agent's name, purpose, tools, limits, markets, channel and expiry unless the agent is retired.
func saveAgentDetails(ctx context.Context, db bun.IDB, row *model.Agent) error {
	return store.Affected(db.NewUpdate().Model(row).
		Column("name", "purpose", "spend_limit_usd_day", "order_limit_usd", "max_leverage", "allowed_markets", "access", "expires_at", "updated_at").
		Set("allowed_tools = ?", pgdialect.Array(row.AllowedTools)).
		Where("app_id = ?", row.AppID).
		Where("id = ?", row.ID).
		Where("status <> ?", AgentRetired).
		Exec(ctx))
}

// saveAgentStatus moves an agent from one status to another and keeps its pause time in step.
func saveAgentStatus(ctx context.Context, db bun.IDB, row *model.Agent, from string) error {
	return store.Affected(db.NewUpdate().Model(row).
		Column("status", "paused_at", "updated_at").
		Where("app_id = ?", row.AppID).
		Where("id = ?", row.ID).
		Where("status = ?", from).
		Exec(ctx))
}

// saveAllAgentsStatus moves every agent of an app that is in one status to another and returns the agents it moved.
func saveAllAgentsStatus(ctx context.Context, db bun.IDB, appID int, from, to string, pausedAt *time.Time, now time.Time) ([]model.Agent, error) {
	rows := []model.Agent{}
	err := db.NewUpdate().Model((*model.Agent)(nil)).
		Set("status = ?", to).
		Set("paused_at = ?", pausedAt).
		Set("updated_at = ?", now).
		Where("app_id = ?", appID).
		Where("status = ?", from).
		Returning("*").
		Scan(ctx, &rows)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, store.Wrap(err)
	}
	return rows, nil
}

// revokeAgentKeys revokes every key of an agent that is not revoked yet and returns the ids it revoked.
func revokeAgentKeys(ctx context.Context, db bun.IDB, appID int, agentID uuid.UUID, at time.Time, reason string) ([]uuid.UUID, error) {
	ids := []uuid.UUID{}
	err := db.NewUpdate().Model((*model.APIKey)(nil)).
		Set("revoked_at = ?", at).
		Set("revoked_reason = ?", reason).
		Where("app_id = ?", appID).
		Where("agent_id = ?", agentID).
		Where("revoked_at is null").
		Returning("id").
		Scan(ctx, &ids)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, store.Wrap(err)
	}
	return ids, nil
}

// saveKeyRevoked marks one key as revoked unless it already is.
func saveKeyRevoked(ctx context.Context, db bun.IDB, row *model.APIKey) error {
	return store.Affected(db.NewUpdate().Model(row).
		Column("revoked_at", "revoked_reason").
		Where("app_id = ?", row.AppID).
		Where("id = ?", row.ID).
		Where("revoked_at is null").
		Exec(ctx))
}

// saveKeyExpiry sets when a key that is not revoked stops working.
func saveKeyExpiry(ctx context.Context, db bun.IDB, row *model.APIKey) error {
	return store.Affected(db.NewUpdate().Model(row).
		Column("expires_at").
		Where("app_id = ?", row.AppID).
		Where("id = ?", row.ID).
		Where("revoked_at is null").
		Exec(ctx))
}

// findSuccessor loads the key that replaced the given key, if it was ever rotated.
func findSuccessor(ctx context.Context, db bun.IDB, appID int, keyID uuid.UUID) (model.APIKey, bool, error) {
	var row model.APIKey
	err := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("rotated_from = ?", keyID).
		Order("id desc").
		Limit(1).
		Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return row, false, nil
	}
	if err != nil {
		return row, false, store.Wrap(err)
	}
	return row, true, nil
}

// liveWebhook loads one webhook endpoint of an app that is not deleted, locking it when asked; a deleted one is not found.
func liveWebhook(ctx context.Context, db bun.IDB, appID int, id uuid.UUID, lock bool) (model.WebhookEndpoint, error) {
	row, err := findRow[model.WebhookEndpoint](ctx, db, appID, id, lock)
	if err == nil && row.Status == WebhookDeleted {
		return row, store.ErrNotFound
	}
	return row, err
}

// findQueued loads the outbox row an app queued under one topic and dedupe key.
func findQueued(ctx context.Context, db bun.IDB, appID int, topic, dedupe string) (model.Outbox, error) {
	var row model.Outbox
	err := db.NewSelect().Model(&row).
		Where("app_id = ?", appID).
		Where("topic = ?", topic).
		Where("dedupe_key = ?", dedupe).
		Scan(ctx)
	return row, store.Wrap(err)
}

// saveWebhookDetails writes a webhook endpoint's address and event list.
func saveWebhookDetails(ctx context.Context, db bun.IDB, row *model.WebhookEndpoint) error {
	return store.Affected(db.NewUpdate().Model(row).
		Column("url", "updated_at").
		Set("events = ?", pgdialect.Array(row.Events)).
		Where("app_id = ?", row.AppID).
		Where("id = ?", row.ID).
		Exec(ctx))
}

// saveWebhookStatus moves a webhook endpoint from one status to another along with its failure count.
func saveWebhookStatus(ctx context.Context, db bun.IDB, row *model.WebhookEndpoint, from string) error {
	return store.Affected(db.NewUpdate().Model(row).
		Column("status", "disabled_at", "failure_streak", "updated_at").
		Where("app_id = ?", row.AppID).
		Where("id = ?", row.ID).
		Where("status = ?", from).
		Exec(ctx))
}

// saveWebhookSecrets writes a webhook endpoint's current and previous sealed secrets.
func saveWebhookSecrets(ctx context.Context, db bun.IDB, row *model.WebhookEndpoint) error {
	return store.Affected(db.NewUpdate().Model(row).
		Column("secret_enc", "secret_prev_enc", "secret_prev_expires_at", "kms_key_ref", "updated_at").
		Where("app_id = ?", row.AppID).
		Where("id = ?", row.ID).
		Exec(ctx))
}

// withStatus narrows a list to rows in one status.
func withStatus(status string) filter {
	return func(q *bun.SelectQuery) *bun.SelectQuery {
		return q.Where("status = ?", status)
	}
}

// notDeleted narrows a webhook endpoint list to endpoints that were not deleted.
func notDeleted(q *bun.SelectQuery) *bun.SelectQuery {
	return q.Where("status <> ?", WebhookDeleted)
}

// withKind narrows a key list to one kind of key.
func withKind(kind string) filter {
	return func(q *bun.SelectQuery) *bun.SelectQuery {
		return q.Where("kind = ?", kind)
	}
}

// notRevoked narrows a key list to keys that have not been revoked.
func notRevoked(q *bun.SelectQuery) *bun.SelectQuery {
	return q.Where("revoked_at is null")
}

// forEndpoint narrows a delivery list to one webhook endpoint.
func forEndpoint(id uuid.UUID) filter {
	return func(q *bun.SelectQuery) *bun.SelectQuery {
		return q.Where("webhook_endpoint_id = ?", id)
	}
}
