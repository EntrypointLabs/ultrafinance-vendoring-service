// Holds the agent rules. Create and update check the name, tools, limits, markets, channel and expiry; an unchanged
// update writes nothing. Pause, resume and retire share moveAgent, which locks the row, skips a status already held
// and never brings back a retired agent; retiring revokes the agent's keys in the same transaction. Pause all and
// resume all move every agent still in the old status in one guarded update and audit each one.

package credential

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// CreateAgent adds an active agent to the caller's app.
func (s *Service) CreateAgent(ctx context.Context, by Caller, req CreateAgentRequest) (model.Agent, error) {
	creator, err := by.consoleUser()
	if err != nil {
		return model.Agent{}, err
	}
	row := model.Agent{AppID: by.AppID, ID: store.NewID(), Status: AgentActive, Access: apikey.AgentAccessBoth, CreatedBy: creator}
	patch := UpdateAgentRequest{
		Name:             &req.Name,
		Purpose:          req.Purpose,
		AllowedTools:     &req.AllowedTools,
		SpendLimitUSDDay: httpapi.Nullable[decimal.Decimal]{Set: true, Value: req.SpendLimitUSDDay},
		OrderLimitUSD:    httpapi.Nullable[decimal.Decimal]{Set: true, Value: req.OrderLimitUSD},
		MaxLeverage:      httpapi.Nullable[decimal.Decimal]{Set: true, Value: req.MaxLeverage},
		AllowedMarkets:   httpapi.Nullable[[]string]{Set: true, Value: req.AllowedMarkets},
		ExpiresAt:        httpapi.Nullable[time.Time]{Set: true, Value: req.ExpiresAt},
	}
	if req.Access != "" {
		patch.Access = &req.Access
	}
	if err := applyAgentDetails(&row, patch); err != nil {
		return model.Agent{}, err
	}
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		if err := insertRow(ctx, tx, &row); err != nil {
			return fmt.Errorf("credential: inserting agent: %w", err)
		}
		return audit.Record(ctx, tx, by.event(actionAgentCreated, targetAgent, row.ID).With(nil, snapshotAgent(row)))
	})
	return row, err
}

// ListAgents returns one page of the app's agents, newest first, optionally only those in one status.
func (s *Service) ListAgents(ctx context.Context, appID int, page store.Page, status string) ([]model.Agent, error) {
	var filters []filter
	if status != "" {
		if !slices.Contains([]string{AgentActive, AgentPaused, AgentRetired}, status) {
			return nil, invalid("status", "must be active, paused or retired")
		}
		filters = append(filters, withStatus(status))
	}
	return listRows[model.Agent](ctx, s.db, appID, page, filters...)
}

// GetAgent returns one agent of the app.
func (s *Service) GetAgent(ctx context.Context, appID int, id uuid.UUID) (model.Agent, error) {
	return findRow[model.Agent](ctx, s.db, appID, id, false)
}

// UpdateAgent changes the details of an agent that is not retired; sending the same details again changes nothing.
func (s *Service) UpdateAgent(ctx context.Context, by Caller, id uuid.UUID, req UpdateAgentRequest) (model.Agent, error) {
	var row model.Agent
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		if row, err = findRow[model.Agent](ctx, tx, by.AppID, id, true); err != nil {
			return err
		}
		if row.Status == AgentRetired {
			return conflict("a retired agent cannot be changed")
		}
		old := row
		if err := applyAgentDetails(&row, req); err != nil {
			return err
		}
		if sameAgentDetails(old, row) {
			return nil
		}
		row.UpdatedAt = store.Now()
		if err := saveAgentDetails(ctx, tx, &row); err != nil {
			return fmt.Errorf("credential: updating agent: %w", err)
		}
		return audit.Record(ctx, tx, by.event(actionAgentUpdated, targetAgent, row.ID).With(snapshotAgent(old), snapshotAgent(row)))
	})
	return row, err
}

// PauseAgent stops an active agent for now; pausing a paused agent changes nothing.
func (s *Service) PauseAgent(ctx context.Context, by Caller, id uuid.UUID) (model.Agent, error) {
	return s.moveAgent(ctx, by, id, AgentPaused, actionAgentPaused)
}

// ResumeAgent makes a paused agent active again; resuming an active agent changes nothing.
func (s *Service) ResumeAgent(ctx context.Context, by Caller, id uuid.UUID) (model.Agent, error) {
	return s.moveAgent(ctx, by, id, AgentActive, actionAgentResumed)
}

// RetireAgent ends an agent for good and revokes all of its keys in the same step; retiring twice changes nothing.
func (s *Service) RetireAgent(ctx context.Context, by Caller, id uuid.UUID) (model.Agent, error) {
	return s.moveAgent(ctx, by, id, AgentRetired, actionAgentRetired)
}

// moveAgent takes an agent to a new status, keeps its pause time in step and revokes its keys when it is retired.
func (s *Service) moveAgent(ctx context.Context, by Caller, id uuid.UUID, to, action string) (model.Agent, error) {
	var row model.Agent
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		if row, err = findRow[model.Agent](ctx, tx, by.AppID, id, true); err != nil {
			return err
		}
		if row.Status == to {
			return nil
		}
		if row.Status == AgentRetired {
			return conflict("a retired agent cannot be paused or resumed")
		}
		before, from, now := snapshotAgent(row), row.Status, store.Now()
		row.Status, row.UpdatedAt, row.PausedAt = to, now, nil
		if to == AgentPaused {
			row.PausedAt = &now
		}
		if err := saveAgentStatus(ctx, tx, &row, from); err != nil {
			return fmt.Errorf("credential: moving agent to %s: %w", to, err)
		}
		after := snapshotAgent(row)
		if to == AgentRetired {
			if after.RevokedKeyIDs, err = revokeAgentKeys(ctx, tx, by.AppID, row.ID, now, reasonAgentRetired); err != nil {
				return fmt.Errorf("credential: revoking agent keys: %w", err)
			}
		}
		return audit.Record(ctx, tx, by.event(action, targetAgent, row.ID).With(before, after))
	})
	return row, err
}

// PauseAllAgents pauses every active agent of the app and returns the ones it paused; running it again pauses none.
func (s *Service) PauseAllAgents(ctx context.Context, by Caller) ([]model.Agent, error) {
	return s.moveAllAgents(ctx, by, AgentActive, AgentPaused, actionAgentPaused)
}

// ResumeAllAgents makes every paused agent of the app active again and returns the ones it resumed; running it again resumes none.
func (s *Service) ResumeAllAgents(ctx context.Context, by Caller) ([]model.Agent, error) {
	return s.moveAllAgents(ctx, by, AgentPaused, AgentActive, actionAgentResumed)
}

// moveAllAgents moves every agent of the app in one status to another in one step and writes an audit event for each agent moved.
func (s *Service) moveAllAgents(ctx context.Context, by Caller, from, to, action string) ([]model.Agent, error) {
	var rows []model.Agent
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		now := store.Now()
		var pausedAt *time.Time
		if to == AgentPaused {
			pausedAt = &now
		}
		var err error
		if rows, err = saveAllAgentsStatus(ctx, tx, by.AppID, from, to, pausedAt, now); err != nil {
			return fmt.Errorf("credential: moving all agents to %s: %w", to, err)
		}
		for _, row := range rows {
			before := snapshotAgent(row)
			before.Status = from
			event := by.event(action, targetAgent, row.ID).With(before, snapshotAgent(row)).Because(reasonAllAgents)
			if err := audit.Record(ctx, tx, event); err != nil {
				return err
			}
		}
		return nil
	})
	return rows, err
}

// applyAgentDetails checks the fields that were sent and copies them onto the agent.
func applyAgentDetails(row *model.Agent, req UpdateAgentRequest) error {
	if req.Name != nil {
		name, err := cleanText("name", *req.Name)
		if err != nil {
			return err
		}
		row.Name = name
	}
	if req.Purpose != nil {
		row.Purpose = cleanOptional(req.Purpose)
	}
	if req.AllowedTools != nil {
		tools, err := cleanList("allowed_tools", *req.AllowedTools, notBlank)
		if err != nil {
			return err
		}
		row.AllowedTools = tools
	}
	if req.SpendLimitUSDDay.Set {
		if err := checkSpendLimit(req.SpendLimitUSDDay.Value); err != nil {
			return err
		}
		row.SpendLimitUSDDay = req.SpendLimitUSDDay.Value
	}
	if req.Access != nil {
		row.Access = *req.Access
	}
	return applyAgentLimits(row, req)
}

// applyAgentLimits checks the order limit, leverage cap, market list and expiry that were sent and copies them onto the agent.
func applyAgentLimits(row *model.Agent, req UpdateAgentRequest) error {
	if req.OrderLimitUSD.Set {
		if err := checkOrderLimit(req.OrderLimitUSD.Value); err != nil {
			return err
		}
		row.OrderLimitUSD = req.OrderLimitUSD.Value
	}
	if req.MaxLeverage.Set {
		if err := httpapi.CheckDecimals(httpapi.LeverageRule("max_leverage", req.MaxLeverage.Value)); err != nil {
			return err
		}
		row.MaxLeverage = req.MaxLeverage.Value
	}
	if req.AllowedMarkets.Set {
		markets, err := checkMarkets(req.AllowedMarkets.Value)
		if err != nil {
			return err
		}
		row.AllowedMarkets = markets
	}
	if req.ExpiresAt.Set {
		expires, err := checkExpiry(req.ExpiresAt.Value, row.ExpiresAt)
		if err != nil {
			return err
		}
		row.ExpiresAt = expires
	}
	return nil
}
