// Package credential manages an app's agents, API keys and webhook endpoints. It names what it writes to the audit trail
// and shares helpers: starting an audit event for the caller's app, locking an agent so it cannot be retired while a
// key is made for it, trimming optional text and comparing optional values.
package credential

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the names written to the audit trail for each kind of row and each change to it.
const (
	targetAgent                = "agent"
	targetAPIKey               = "api_key"
	targetWebhook              = "webhook_endpoint"
	actionAgentCreated         = "agent.created"
	actionAgentUpdated         = "agent.updated"
	actionAgentPaused          = "agent.paused"
	actionAgentResumed         = "agent.resumed"
	actionAgentRetired         = "agent.retired"
	actionKeyCreated           = "api_key.created"
	actionKeyRevoked           = "api_key.revoked"
	actionKeyRotated           = "api_key.rotated"
	actionWebhookCreated       = "webhook_endpoint.created"
	actionWebhookUpdated       = "webhook_endpoint.updated"
	actionWebhookDisabled      = "webhook_endpoint.disabled"
	actionWebhookEnabled       = "webhook_endpoint.enabled"
	actionWebhookSecretRotated = "webhook_endpoint.secret_rotated"
	actionWebhookDeleted       = "webhook_endpoint.deleted"
	actionWebhookTested        = "webhook_endpoint.test_queued"
	actionDeliveryResent       = "webhook_endpoint.delivery_resent"
	reasonAgentRetired         = "agent retired"
	reasonRotated              = "rotated"
	reasonAllAgents            = "all agents"
	testPingMessage            = "This is a test event from UltraFinance."
)

// Service holds the rules for agents, API keys and webhook endpoints of one app.
type Service struct {
	db          *bun.DB
	sealer      secret.Sealer
	secretGrace time.Duration
}

// NewService returns a service that seals webhook secrets with the sealer and keeps a rotated one valid for secretGrace.
func NewService(db *bun.DB, sealer secret.Sealer, secretGrace time.Duration) *Service {
	return &Service{db: db, sealer: sealer, secretGrace: secretGrace}
}

// event starts an audit event in the caller's app for one changed row.
func (c Caller) event(action, target string, id uuid.UUID) audit.Event {
	return audit.App(c.AppID, c.Actor, action, target, id.String())
}

// consoleUser returns the console user behind a change only a person in the console may make, and refuses an API key.
func (c Caller) consoleUser() (uuid.UUID, error) {
	if c.UserID == nil {
		return uuid.Nil, httperror.Forbidden("only a signed-in console user can do this")
	}
	return *c.UserID, nil
}

// lockAgentForKeys locks an agent so it cannot be retired while a key is made for it, and refuses a missing or retired one.
func lockAgentForKeys(ctx context.Context, tx bun.IDB, appID int, agentID uuid.UUID) error {
	agent, err := findRow[model.Agent](ctx, tx, appID, agentID, true)
	if errors.Is(err, store.ErrNotFound) {
		return invalid("agent_id", "does not name an agent of this app")
	}
	if err != nil {
		return fmt.Errorf("credential: locking agent: %w", err)
	}
	if agent.Status == AgentRetired {
		return invalid("agent_id", "names a retired agent")
	}
	return nil
}

// cleanOptional trims an optional text and returns nil when nothing is left.
func cleanOptional(value *string) *string {
	if value == nil {
		return nil
	}
	trimmed := strings.TrimSpace(*value)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

// sameAgentDetails reports whether two versions of an agent have the same editable details.
func sameAgentDetails(a, b model.Agent) bool {
	sameText := a.Name == b.Name && httpapi.SameText(a.Purpose, b.Purpose) && a.Access == b.Access
	sameLists := slices.Equal(a.AllowedTools, b.AllowedTools) && slices.Equal(a.AllowedMarkets, b.AllowedMarkets)
	sameLimits := httpapi.SameAmount(a.SpendLimitUSDDay, b.SpendLimitUSDDay) && httpapi.SameAmount(a.OrderLimitUSD, b.OrderLimitUSD) && httpapi.SameAmount(a.MaxLeverage, b.MaxLeverage)
	sameExpiry := a.ExpiresAt == b.ExpiresAt || (a.ExpiresAt != nil && b.ExpiresAt != nil && a.ExpiresAt.Equal(*b.ExpiresAt))
	return sameText && sameLists && sameLimits && sameExpiry
}

// conflict builds the error sent when a row's current state does not allow the change.
func conflict(message string) error {
	return httperror.Conflict(message)
}
