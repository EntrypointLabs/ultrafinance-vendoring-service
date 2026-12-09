// Serves the agent routes: create, list, get, update, pause, resume and retire, and pause all and resume all.
// Each handler reads the caller and the agent id from the URL, calls the service and writes the agent back;
// pause, resume and retire share moveAgent, and the two bulk routes share moveAllAgents.

package credential

import (
	"context"
	"net/http"
	"net/url"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// createAgent adds an agent to the app.
// @Summary Create an agent
// @Description Adds an active agent to the app. Optional limits: spend_limit_usd_day, order_limit_usd (above 0, two decimals), max_leverage (1 to 100, one decimal), allowed_markets (1 to 200 market symbols of 1 to 64 characters, kept as given; null or left out means every market), access (api, mcp or both, default both: the channel its keys may be used on) and expires_at (a future time after which its keys answer 401 agent_expired). spent_usd_today is null on this reply. Needs the admin role. Retry safely with the same Idempotency-Key.
// @Tags agents
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param Idempotency-Key header string true "Unique key for safe retries"
// @Param body body CreateAgentRequest true "Agent details"
// @Success 201 {object} AgentResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 422 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/agents [post]
func (h handler) createAgent(c *gin.Context) {
	by, ok := h.caller(c)
	var req CreateAgentRequest
	if !ok || !h.body(c, &req, false) {
		return
	}
	row, err := h.svc.CreateAgent(c.Request.Context(), by, req)
	send(h, c, http.StatusCreated, row, err, newAgentResponse)
}

// listAgents lists the app's agents.
// @Summary List agents
// @Description Lists the app's agents, newest first. spent_usd_today is what each agent spent today (UTC) as routing counts it, "0.00" when nothing, and null when routing is not configured or did not answer. Any member of the organization may call it.
// @Tags agents
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param status query string false "Only agents in this status" Enums(active, paused, retired)
// @Param limit query int false "Page size, 1 to 200"
// @Param after query string false "Cursor returned as next"
// @Success 200 {object} httpapi.List[credential.AgentResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 422 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/agents [get]
func (h handler) listAgents(c *gin.Context) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	page, ok := h.page(c)
	if !ok {
		return
	}
	rows, err := h.svc.ListAgents(c.Request.Context(), by.AppID, page, c.Query(statusQuery))
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	list := httpapi.NewList(rows, page, func(r model.Agent) uuid.UUID { return r.ID }, newAgentResponse)
	h.addSpend(c.Request.Context(), list.Items)
	c.JSON(http.StatusOK, list)
}

// addSpend fills in what each agent spent today from routing, "0.00" for an agent with no spend; when routing is not configured or fails every value stays null.
func (h handler) addSpend(ctx context.Context, agents []AgentResponse) {
	if !h.routing.Configured() || len(agents) == 0 {
		return
	}
	query := url.Values{}
	for _, agent := range agents {
		query.Add("agent_id", agent.ID.String())
	}
	ctx, cancel := context.WithTimeout(ctx, spendTimeout)
	defer cancel()
	var reply agentSpendReply
	if err := h.routing.JSON(ctx, upstream.Request{Method: http.MethodGet, Path: agentSpendPath, Query: query}, &reply); err != nil {
		h.d.Log.Warn("reading agent spend from routing failed", zap.Error(err))
		return
	}
	spent := make(map[uuid.UUID]string, len(reply.Items))
	for _, item := range reply.Items {
		spent[item.AgentID] = item.SpentUSD
	}
	for i := range agents {
		amount := noSpend
		if found, ok := spent[agents[i].ID]; ok {
			amount = found
		}
		agents[i].SpentUSDToday = &amount
	}
}

// getAgent shows one agent.
// @Summary Get an agent
// @Description Shows one agent of the app. spent_usd_today is what the agent spent today (UTC) as routing counts it, "0.00" when nothing, and null when routing is not configured or did not answer. Any member of the organization may call it.
// @Tags agents
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param agent_id path string true "Agent id"
// @Success 200 {object} AgentResponse
// @Failure 401 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/agents/{agent_id} [get]
func (h handler) getAgent(c *gin.Context) {
	by, id, ok := h.target(c, agentParam)
	if !ok {
		return
	}
	row, err := h.svc.GetAgent(c.Request.Context(), by.AppID, id)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	out := []AgentResponse{newAgentResponse(row)}
	h.addSpend(c.Request.Context(), out)
	c.JSON(http.StatusOK, out[0])
}

// updateAgent changes an agent's details.
// @Summary Update an agent
// @Description Changes the name, purpose, allowed tools, daily spend limit, order_limit_usd, max_leverage, allowed_markets, access or expires_at of an agent that is not retired. Fields left out stay as they are; null removes a limit, the market list (every market again) or the expiry. A new expires_at must be in the future. spent_usd_today is null on this reply. Needs the admin role. Sending the same values again changes nothing.
// @Tags agents
// @Accept json
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param agent_id path string true "Agent id"
// @Param body body UpdateAgentRequest true "Fields to change"
// @Success 200 {object} AgentResponse
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response
// @Failure 422 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/agents/{agent_id} [patch]
func (h handler) updateAgent(c *gin.Context) {
	by, id, ok := h.target(c, agentParam)
	var req UpdateAgentRequest
	if !ok || !h.body(c, &req, false) {
		return
	}
	row, err := h.svc.UpdateAgent(c.Request.Context(), by, id, req)
	send(h, c, http.StatusOK, row, err, newAgentResponse)
}

// pauseAgent pauses an agent.
// @Summary Pause an agent
// @Description Pauses an active agent. Needs the operator role. Pausing a paused agent changes nothing; a retired agent answers 409.
// @Tags agents
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param agent_id path string true "Agent id"
// @Success 200 {object} AgentResponse
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/agents/{agent_id}/pause [post]
func (h handler) pauseAgent(c *gin.Context) {
	h.moveAgent(c, h.svc.PauseAgent)
}

// resumeAgent resumes an agent.
// @Summary Resume an agent
// @Description Makes a paused agent active again. Needs the operator role. Resuming an active agent changes nothing; a retired agent answers 409.
// @Tags agents
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param agent_id path string true "Agent id"
// @Success 200 {object} AgentResponse
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/agents/{agent_id}/resume [post]
func (h handler) resumeAgent(c *gin.Context) {
	h.moveAgent(c, h.svc.ResumeAgent)
}

// retireAgent retires an agent and revokes its keys.
// @Summary Retire an agent
// @Description Retires an agent for good and revokes every one of its API keys in the same step. Needs the admin role. Retiring a retired agent changes nothing.
// @Tags agents
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Param agent_id path string true "Agent id"
// @Success 200 {object} AgentResponse
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/agents/{agent_id}/retire [post]
func (h handler) retireAgent(c *gin.Context) {
	h.moveAgent(c, h.svc.RetireAgent)
}

// moveAgent runs one status change on the agent named in the URL and writes the agent back.
func (h handler) moveAgent(c *gin.Context, move func(context.Context, Caller, uuid.UUID) (model.Agent, error)) {
	by, id, ok := h.target(c, agentParam)
	if !ok {
		return
	}
	row, err := move(c.Request.Context(), by, id)
	send(h, c, http.StatusOK, row, err, newAgentResponse)
}

// pauseAllAgents pauses every active agent of the app.
// @Summary Pause all agents
// @Description Pauses every active agent of the app in one step and lists the agents it paused. Needs the operator role. Paused and retired agents are left as they are, so running it again pauses none.
// @Tags agents
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} AgentsMovedResponse
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/agents/pause-all [post]
func (h handler) pauseAllAgents(c *gin.Context) {
	h.moveAllAgents(c, h.svc.PauseAllAgents)
}

// resumeAllAgents makes every paused agent of the app active again.
// @Summary Resume all agents
// @Description Makes every paused agent of the app active again in one step and lists the agents it resumed. Needs the operator role. Active and retired agents are left as they are, so running it again resumes none.
// @Tags agents
// @Produce json
// @Param org_id path string true "Organization id"
// @Param app_id path string true "App id"
// @Success 200 {object} AgentsMovedResponse
// @Failure 401 {object} httperror.Response
// @Failure 403 {object} httperror.Response
// @Failure 404 {object} httperror.Response
// @Security SessionAuth
// @Router /console/v1/organizations/{org_id}/apps/{app_id}/agents/resume-all [post]
func (h handler) resumeAllAgents(c *gin.Context) {
	h.moveAllAgents(c, h.svc.ResumeAllAgents)
}

// moveAllAgents runs one bulk status change on the app's agents and writes back the agents it moved.
func (h handler) moveAllAgents(c *gin.Context, move func(context.Context, Caller) ([]model.Agent, error)) {
	by, ok := h.caller(c)
	if !ok {
		return
	}
	rows, err := move(c.Request.Context(), by)
	send(h, c, http.StatusOK, rows, err, newAgentsMovedResponse)
}

// keyListAgents answers GET /v1/agents for an API key with the same rules as the console route.
// @Summary List agents
// @Description Lists the app's agents, newest first, each with what it spent today in spent_usd_today (null when routing did not answer). With an API key it needs a secret key with the agents:read scope.
// @Tags agents
// @Produce json
// @Param status query string false "Only agents in this status" Enums(active, paused, retired)
// @Param limit query int false "Page size, 1 to 200"
// @Param after query string false "Cursor returned as next"
// @Success 200 {object} httpapi.List[credential.AgentResponse]
// @Failure 400 {object} httperror.Response
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the agents:read scope"
// @Failure 404 {object} httperror.Response
// @Failure 422 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/agents [get]
func (h handler) keyListAgents(c *gin.Context) {
	h.listAgents(c)
}

// keyGetAgent answers GET /v1/agents/{agent_id} for an API key with the same rules as the console route.
// @Summary Get an agent
// @Description Shows one agent of the app with what it spent today in spent_usd_today (null when routing did not answer). With an API key it needs a secret key with the agents:read scope.
// @Tags agents
// @Produce json
// @Param agent_id path string true "Agent id"
// @Success 200 {object} AgentResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a secret key, or the key lacks the agents:read scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/agents/{agent_id} [get]
func (h handler) keyGetAgent(c *gin.Context) {
	h.getAgent(c)
}

// keyPauseAgent answers POST /v1/agents/{agent_id}/pause for an API key with the same rules as the console route.
// @Summary Pause an agent
// @Description Pauses an active agent. Pausing a paused agent changes nothing; a retired agent answers 409. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the agents:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags agents
// @Produce json
// @Param agent_id path string true "Agent id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} AgentResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the agents:write scope"
// @Failure 404 {object} httperror.Response
// @Failure 409 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/agents/{agent_id}/pause [post]
func (h handler) keyPauseAgent(c *gin.Context) {
	h.pauseAgent(c)
}

// keyPauseAllAgents answers POST /v1/agents/pause-all for an API key with the same rules as the console route.
// @Summary Pause all agents
// @Description Pauses every active agent of the app in one step and lists the agents it paused. Paused and retired agents are left as they are, so running it again pauses none. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the agents:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags agents
// @Produce json
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} AgentsMovedResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the agents:write scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/agents/pause-all [post]
func (h handler) keyPauseAllAgents(c *gin.Context) {
	h.pauseAllAgents(c)
}

// keyRetireAgent answers POST /v1/agents/{agent_id}/retire for an API key with the same rules as the console route.
// @Summary Retire an agent
// @Description Retires an agent for good and revokes every one of its API keys in the same step. Retiring a retired agent changes nothing. With an API key it needs a live secret server key (agent, publishable and test keys are refused) with the agents:write scope, and an Idempotency-Key; a replay returns the first response.
// @Tags agents
// @Produce json
// @Param agent_id path string true "Agent id"
// @Param Idempotency-Key header string true "Replay key, at most 255 bytes"
// @Success 200 {object} AgentResponse
// @Failure 401 {object} httperror.Response "Missing or invalid API key"
// @Failure 403 {object} httperror.Response "Not a live secret server key, or the key lacks the agents:write scope"
// @Failure 404 {object} httperror.Response
// @Security APIKeyAuth
// @Router /v1/agents/{agent_id}/retire [post]
func (h handler) keyRetireAgent(c *gin.Context) {
	h.retireAgent(c)
}
