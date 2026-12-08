// The console's MCP routes: the tool switches, which an admin changes with a second factor and a retry key, and the
// keys that used the MCP endpoint in the last 30 days with the clients that connected with them. Also the checks the
// endpoint makes against the switches, and the record of each client that initializes.

package mcp

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These name the tool switch audit event and its target, the error a switched-off tool answers and how far back the session list looks.
const (
	actionToolsChanged = "app.mcp_tools_changed"
	targetTools        = "mcp_tools"
	codeToolDisabled   = "tool_disabled"
	sessionWindow      = 30 * 24 * time.Hour
)

// ToolView is one MCP tool, the access it needs and whether the app has it on; updated_at is null for a tool never switched.
type ToolView struct {
	Name         string     `json:"name"`
	Description  string     `json:"description"`
	Scope        string     `json:"scope"`
	SecretKey    bool       `json:"secret_key"`
	ServerSecret bool       `json:"server_secret_key"`
	Writes       bool       `json:"writes"`
	Enabled      bool       `json:"enabled"`
	UpdatedAt    *time.Time `json:"updated_at" extensions:"x-nullable"`
}

// toolSwitch sets one tool on or off.
type toolSwitch struct {
	Name    string `json:"name" binding:"required,max=64"`
	Enabled *bool  `json:"enabled" binding:"required"`
}

// toolsRequest sets one or more tools on or off.
type toolsRequest struct {
	Tools []toolSwitch `json:"tools" binding:"required,min=1,max=100,dive"`
}

// ClientView is one MCP client that initialized with a key, by the name and last version it sent.
type ClientView struct {
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

// SessionView is one key that used the MCP endpoint in the last 30 days: the key, the agent holding it, the clients that connected with it and its MCP requests.
type SessionView struct {
	APIKeyID    uuid.UUID    `json:"api_key_id"`
	KeyID       string       `json:"key_id"`
	KeyLabel    string       `json:"key_label"`
	KeyKind     string       `json:"key_kind"`
	AgentID     *uuid.UUID   `json:"agent_id" extensions:"x-nullable"`
	AgentName   *string      `json:"agent_name" extensions:"x-nullable"`
	Clients     []ClientView `json:"clients"`
	Calls       int64        `json:"calls"`
	FirstCallAt *time.Time   `json:"first_call_at" extensions:"x-nullable"`
	LastCallAt  *time.Time   `json:"last_call_at" extensions:"x-nullable"`
}

// callRow is how many MCP requests one key sent and when the first and last were.
type callRow struct {
	APIKeyID    uuid.UUID `bun:"api_key_id"`
	Calls       int64     `bun:"calls"`
	FirstCallAt time.Time `bun:"first_call_at"`
	LastCallAt  time.Time `bun:"last_call_at"`
}

// keyRow is one key of the app and the name of the agent holding it, if any.
type keyRow struct {
	ID        uuid.UUID  `bun:"id"`
	KeyID     string     `bun:"key_id"`
	Label     string     `bun:"label"`
	Kind      string     `bun:"kind"`
	AgentID   *uuid.UUID `bun:"agent_id"`
	AgentName *string    `bun:"agent_name"`
}

// toolViews lists every tool in the order tools/list shows them, with the app's saved switch where there is one.
func toolViews(tools []Tool, saved map[string]model.AppMCPTool) []ToolView {
	out := make([]ToolView, 0, len(tools))
	for _, t := range tools {
		v := ToolView{Name: t.Name, Description: t.Description, Scope: t.Scope, SecretKey: t.Secret, ServerSecret: t.ServerSecret, Writes: t.Write, Enabled: true}
		if row, ok := saved[t.Name]; ok {
			at := row.UpdatedAt
			v.Enabled, v.UpdatedAt = row.Enabled, &at
		}
		out = append(out, v)
	}
	return out
}

// disabled returns the names of the tools the app switched off.
func disabled(ctx context.Context, db bun.IDB, appID int) (map[string]bool, error) {
	saved, err := toolSwitches(ctx, db, appID)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for name, row := range saved {
		if !row.Enabled {
			out[name] = true
		}
	}
	return out, nil
}

// toolDisabled is the error a call to a switched-off tool gets.
func toolDisabled() error {
	return httperror.New(http.StatusForbidden, codeToolDisabled, "the business switched this tool off")
}

// listTools replies with every MCP tool and whether the app has it on.
// @Summary List MCP tools
// @Description Lists every tool the MCP endpoint serves, in tools/list order, with the scope it needs, whether only a secret key or a live secret server key may call it, whether it changes anything, and whether the app has it on. A tool never switched is on with updated_at null. Any member may read.
// @Tags mcp
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} httpapi.List[mcp.ToolView]
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/mcp/tools [get]
func (h *handler) listTools(c *gin.Context) {
	app, ok := authn.App(c)
	if !ok {
		h.d.Fail(c, httperror.NotFound("app not found"))
		return
	}
	saved, err := toolSwitches(c.Request.Context(), h.d.DB.DB, app.AppID)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.List[ToolView]{Items: toolViews(h.tools, saved)})
}

// setTools switches MCP tools on or off for the app.
// @Summary Switch MCP tools on or off
// @Description Switches the named tools on or off for the app and replies with every tool. A tool that is off is left out of tools/list and a call to it answers tool_disabled; connected clients see the change on their next request. Sending the values the tools already have changes nothing. Needs the admin role, a recent second factor and an Idempotency-Key; a replay returns the first response. Audited once per change as app.mcp_tools_changed.
// @Tags mcp
// @Accept json
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Param request body toolsRequest true "The tools to switch and whether each is on"
// @Success 200 {object} httpapi.List[mcp.ToolView]
// @Failure 400 {object} httperror.Response "Invalid body, an unknown tool, or missing Idempotency-Key"
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 403 {object} httperror.Response "Not an admin, or a recent second factor check is required"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 409 {object} httperror.Response "The app is closed, or the Idempotency-Key is still running"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/mcp/tools [put]
func (h *handler) setTools(c *gin.Context) {
	app, ok := authn.App(c)
	if !ok {
		h.d.Fail(c, httperror.NotFound("app not found"))
		return
	}
	var req toolsRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	for _, s := range req.Tools {
		if !slices.ContainsFunc(h.tools, func(t Tool) bool { return t.Name == s.Name }) {
			h.d.Fail(c, httperror.BadRequest("unknown tool: "+s.Name))
			return
		}
	}
	out, err := h.saveTools(c.Request.Context(), app, authn.Actor(c), authn.ConsoleUserID(c), req.Tools)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.List[ToolView]{Items: out})
}

// saveTools writes each switch whose value differs from the app's current one and audits the changes once; values already in force write nothing.
func (h *handler) saveTools(ctx context.Context, app model.App, actor audit.Actor, by *uuid.UUID, switches []toolSwitch) ([]ToolView, error) {
	if err := httpapi.RequireOpen(app); err != nil {
		return nil, err
	}
	var out []ToolView
	err := store.InTx(ctx, h.d.DB.DB, func(ctx context.Context, tx bun.Tx) error {
		if err := lockToolSwitches(ctx, tx, app.AppID); err != nil {
			return err
		}
		saved, err := toolSwitches(ctx, tx, app.AppID)
		if err != nil {
			return err
		}
		before := toolViews(h.tools, saved)
		changed := false
		now := store.Now()
		for _, s := range switches {
			cur, found := saved[s.Name]
			if (found && cur.Enabled == *s.Enabled) || (!found && *s.Enabled) {
				continue
			}
			row := model.AppMCPTool{AppID: app.AppID, Tool: s.Name, Enabled: *s.Enabled, UpdatedBy: by, UpdatedByActor: *authn.ActorText(actor), CreatedAt: now, UpdatedAt: now}
			if err := saveToolSwitch(ctx, tx, &row); err != nil {
				return err
			}
			saved[s.Name] = row
			changed = true
		}
		out = toolViews(h.tools, saved)
		if !changed {
			return nil
		}
		return audit.Record(ctx, tx, audit.App(app.AppID, actor, actionToolsChanged, targetTools, app.PublicID.String()).With(offTools(before), offTools(out)))
	})
	return out, err
}

// offTools names the tools that are off, for the audit trail.
func offTools(views []ToolView) []string {
	out := []string{}
	for _, v := range views {
		if !v.Enabled {
			out = append(out, v.Name)
		}
	}
	return out
}

// listSessions replies with the keys that used the MCP endpoint in the last 30 days.
// @Summary List MCP sessions
// @Description The endpoint keeps no session, so a session here is a key that sent MCP requests in the last 30 days, or whose client initialized in that time: the key, the agent holding it, the clients that connected with it (by the name and version they sent in initialize) and how many MCP requests it sent with the first and last. Request counts come from the request logs, which are kept for API_LOG_RETENTION (30 days by default). Latest activity first. To cut a session off, pause the agent or revoke the key. Any member may read.
// @Tags mcp
// @Produce json
// @Security SessionAuth
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} httpapi.List[mcp.SessionView]
// @Failure 401 {object} httperror.Response "Missing or invalid session"
// @Failure 404 {object} httperror.Response "Unknown app"
// @Failure 429 {object} httperror.Response "Rate limit exceeded"
// @Failure 500 {object} httperror.Response "Internal error"
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/mcp/sessions [get]
func (h *handler) listSessions(c *gin.Context) {
	app, ok := authn.App(c)
	if !ok {
		h.d.Fail(c, httperror.NotFound("app not found"))
		return
	}
	out, err := sessions(c.Request.Context(), h.d.DB.DB, app.AppID, store.Now().Add(-sessionWindow))
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpapi.List[SessionView]{Items: out})
}

// sessions joins the app's MCP calls and clients since the given time per key, latest activity first.
func sessions(ctx context.Context, db bun.IDB, appID int, since time.Time) ([]SessionView, error) {
	calls, err := callsSince(ctx, db, appID, since)
	if err != nil {
		return nil, err
	}
	clients, err := clientsSince(ctx, db, appID, since)
	if err != nil {
		return nil, err
	}
	byKey := map[uuid.UUID]*SessionView{}
	var ids []uuid.UUID
	view := func(id uuid.UUID) *SessionView {
		if byKey[id] == nil {
			byKey[id] = &SessionView{APIKeyID: id, Clients: []ClientView{}}
			ids = append(ids, id)
		}
		return byKey[id]
	}
	for _, r := range calls {
		v := view(r.APIKeyID)
		first, last := r.FirstCallAt, r.LastCallAt
		v.Calls, v.FirstCallAt, v.LastCallAt = r.Calls, &first, &last
	}
	for _, r := range clients {
		v := view(r.APIKeyID)
		v.Clients = append(v.Clients, ClientView{Name: r.ClientName, Version: r.ClientVersion, FirstSeenAt: r.FirstSeenAt, LastSeenAt: r.LastSeenAt})
	}
	if len(ids) == 0 {
		return []SessionView{}, nil
	}
	keys, err := keysByID(ctx, db, appID, ids)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		v := byKey[k.ID]
		v.KeyID, v.KeyLabel, v.KeyKind, v.AgentID, v.AgentName = k.KeyID, k.Label, k.Kind, k.AgentID, k.AgentName
	}
	out := make([]SessionView, 0, len(ids))
	for _, id := range ids {
		out = append(out, *byKey[id])
	}
	slices.SortFunc(out, func(a, b SessionView) int { return lastActive(b).Compare(lastActive(a)) })
	return out, nil
}

// lastActive is the latest of a session's last call and its clients' last initialize.
func lastActive(v SessionView) time.Time {
	var at time.Time
	if v.LastCallAt != nil {
		at = *v.LastCallAt
	}
	for _, c := range v.Clients {
		if c.LastSeenAt.After(at) {
			at = c.LastSeenAt
		}
	}
	return at
}

// remember records the client named in an initialize request against the calling key; a failure is logged and the initialize still answers.
func (h *handler) remember(c *gin.Context, info clientInfo) {
	k, ok := authn.KeyFromContext(c.Request.Context())
	if !ok || info.Name == "" {
		return
	}
	now := store.Now()
	row := model.MCPClient{
		AppID: k.App.AppID, APIKeyID: k.Key.ID, ClientName: truncate(info.Name, 200), ClientVersion: truncate(info.Version, 100),
		FirstSeenAt: now, LastSeenAt: now,
	}
	if err := recordClient(c.Request.Context(), h.d.DB.DB, row); err != nil {
		h.d.Log.Warn("mcp: client not recorded", zap.Error(err))
	}
}

// truncate cuts text to at most n runes.
func truncate(s string, n int) string {
	r := []rune(s)
	return string(r[:min(len(r), n)])
}
