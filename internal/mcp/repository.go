// The SQL behind the MCP tool switches and the MCP client list: read and save an app's switches under a lock, record
// a client once per key and name, and read the app's MCP calls per key from the request logs with the keys behind them.

package mcp

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/lock"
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
	return fmt.Errorf("mcp: %s: %w", doing, store.Wrap(err))
}

// toolSwitches returns every saved tool switch of the app, keyed by tool.
func toolSwitches(ctx context.Context, db bun.IDB, appID int) (map[string]model.AppMCPTool, error) {
	var rows []model.AppMCPTool
	if err := db.NewSelect().Model(&rows).Where("app_id = ?", appID).Scan(ctx); err != nil {
		return nil, wrap(err, "reading tool switches")
	}
	out := make(map[string]model.AppMCPTool, len(rows))
	for _, r := range rows {
		out[r.Tool] = r
	}
	return out, nil
}

// lockToolSwitches holds the app's tool switches until the transaction ends, so two changes never interleave.
func lockToolSwitches(ctx context.Context, tx bun.IDB, appID int) error {
	return lock.AdvisoryXact(ctx, tx, "vendoring:mcp-tool:app:"+strconv.Itoa(appID))
}

// saveToolSwitch writes one tool switch, adding it the first time.
func saveToolSwitch(ctx context.Context, db bun.IDB, row *model.AppMCPTool) error {
	_, err := db.NewInsert().Model(row).
		On("conflict (app_id, tool) do update").
		Set("enabled = excluded.enabled").
		Set("updated_by = excluded.updated_by").
		Set("updated_by_actor = excluded.updated_by_actor").
		Set("updated_at = excluded.updated_at").
		Returning("*").
		Exec(ctx)
	return wrap(err, "saving a tool switch")
}

// recordClient saves an MCP client the first time it initializes with a key, and its version and time on every later initialize.
func recordClient(ctx context.Context, db bun.IDB, row model.MCPClient) error {
	_, err := db.NewInsert().Model(&row).
		On("conflict (app_id, api_key_id, client_name) do update").
		Set("client_version = excluded.client_version").
		Set("last_seen_at = excluded.last_seen_at").
		Exec(ctx)
	return wrap(err, "recording an MCP client")
}

// clientsSince returns the app's MCP clients that initialized since the given time, latest first.
func clientsSince(ctx context.Context, db bun.IDB, appID int, since time.Time) ([]model.MCPClient, error) {
	var rows []model.MCPClient
	err := db.NewSelect().Model(&rows).Where("app_id = ?", appID).Where("last_seen_at >= ?", since).Order("last_seen_at DESC").Scan(ctx)
	return rows, wrap(err, "reading MCP clients")
}

// callsSince returns, per key, how many MCP requests the app's keys sent since the given time and when the first and last were.
func callsSince(ctx context.Context, db bun.IDB, appID int, since time.Time) ([]callRow, error) {
	var rows []callRow
	err := db.NewRaw(`
		SELECT l.api_key_id, count(*) AS calls, min(l.created_at) AS first_call_at, max(l.created_at) AS last_call_at
		FROM api_request_logs AS l
		WHERE l.app_id = ? AND l.route = ? AND l.created_at >= ?
		GROUP BY l.api_key_id`, appID, "/v1"+Path, since).Scan(ctx, &rows)
	return rows, wrap(err, "reading MCP calls")
}

// keysByID returns the app's keys with the given ids and the name of the agent holding each agent key.
func keysByID(ctx context.Context, db bun.IDB, appID int, ids []uuid.UUID) ([]keyRow, error) {
	var rows []keyRow
	err := db.NewRaw(`
		SELECT k.id, k.key_id, k.label, k.kind, k.agent_id, a.name AS agent_name
		FROM api_key AS k
		LEFT JOIN agent AS a ON a.app_id = k.app_id AND a.id = k.agent_id
		WHERE k.app_id = ? AND k.id IN (?)`, appID, bun.In(ids)).Scan(ctx, &rows)
	return rows, wrap(err, "reading keys")
}
