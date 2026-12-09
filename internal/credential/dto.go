// Defines the states of agents, keys and webhook endpoints, the JSON bodies and replies of this package, and
// the snapshots written to the audit trail, which never hold a key id, token, hash or signing secret.
// A key's status is worked out from its revoked and expiry times, and its mode is read out of its key id.

package credential

import (
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the states an agent, an API key and a webhook endpoint can be in.
const (
	AgentActive     = "active"
	AgentPaused     = "paused"
	AgentRetired    = "retired"
	KeyActive       = "active"
	KeyExpired      = "expired"
	KeyRevoked      = "revoked"
	WebhookActive   = "active"
	WebhookDisabled = "disabled"
	WebhookDeleted  = "deleted"
)

// These are the two modes an API key can be made for, the app status that takes only test keys and the code answered when a live key is asked for too early.
const (
	ModeLive                = authn.ModeLive
	ModeTest                = authn.ModeTest
	appStatusDraft          = "draft"
	CodeBusinessNotVerified = "business_not_verified"
)

// Caller is whoever makes a change and the app the change is about; UserID is nil when an API key makes it.
type Caller struct {
	AppID  int
	UserID *uuid.UUID
	Actor  audit.Actor
}

// CreateAgentRequest is the body for creating an agent; limits, markets and expiry left out or null mean none, every market and never.
type CreateAgentRequest struct {
	Name             string           `json:"name" binding:"required,max=100"`
	Purpose          *string          `json:"purpose" binding:"omitempty,max=500"`
	AllowedTools     []string         `json:"allowed_tools" binding:"max=100,dive,min=1,max=100"`
	SpendLimitUSDDay *decimal.Decimal `json:"spend_limit_usd_day" swaggertype:"string" example:"250.00"`
	OrderLimitUSD    *decimal.Decimal `json:"order_limit_usd" swaggertype:"string" example:"500.00"`
	MaxLeverage      *decimal.Decimal `json:"max_leverage" swaggertype:"string" example:"10"`
	AllowedMarkets   *[]string        `json:"allowed_markets" example:"BTC-PERP,ETH-PERP"`
	Access           string           `json:"access" binding:"omitempty,oneof=api mcp both" enums:"api,mcp,both" default:"both"`
	ExpiresAt        *time.Time       `json:"expires_at"`
}

// UpdateAgentRequest is the body for changing an agent; fields left out stay as they are and a null limit, market list or expiry removes it.
type UpdateAgentRequest struct {
	Name             *string                           `json:"name" binding:"omitempty,max=100"`
	Purpose          *string                           `json:"purpose" binding:"omitempty,max=500"`
	AllowedTools     *[]string                         `json:"allowed_tools" binding:"omitempty,max=100,dive,min=1,max=100"`
	SpendLimitUSDDay httpapi.Nullable[decimal.Decimal] `json:"spend_limit_usd_day" swaggertype:"string" example:"250.00"`
	OrderLimitUSD    httpapi.Nullable[decimal.Decimal] `json:"order_limit_usd" swaggertype:"string" example:"500.00"`
	MaxLeverage      httpapi.Nullable[decimal.Decimal] `json:"max_leverage" swaggertype:"string" example:"10"`
	AllowedMarkets   httpapi.Nullable[[]string]        `json:"allowed_markets" swaggertype:"array,string" example:"BTC-PERP,ETH-PERP"`
	Access           *string                           `json:"access" binding:"omitempty,oneof=api mcp both" enums:"api,mcp,both"`
	ExpiresAt        httpapi.Nullable[time.Time]       `json:"expires_at" swaggertype:"string" format:"date-time"`
}

// AgentResponse is an agent as shown in the console; null limits, markets and expiry mean none, all and never, and spent_usd_today is only filled on reads when routing answers.
type AgentResponse struct {
	ID               uuid.UUID        `json:"id"`
	Name             string           `json:"name"`
	Purpose          *string          `json:"purpose"`
	Status           string           `json:"status"`
	AllowedTools     []string         `json:"allowed_tools"`
	SpendLimitUSDDay *decimal.Decimal `json:"spend_limit_usd_day" swaggertype:"string"`
	OrderLimitUSD    *decimal.Decimal `json:"order_limit_usd" swaggertype:"string" example:"500"`
	MaxLeverage      *decimal.Decimal `json:"max_leverage" swaggertype:"string" example:"10"`
	AllowedMarkets   []string         `json:"allowed_markets"`
	Access           string           `json:"access" enums:"api,mcp,both"`
	ExpiresAt        *time.Time       `json:"expires_at"`
	SpentUSDToday    *string          `json:"spent_usd_today" example:"12.50"`
	CreatedBy        uuid.UUID        `json:"created_by"`
	PausedAt         *time.Time       `json:"paused_at"`
	CreatedAt        time.Time        `json:"created_at"`
	UpdatedAt        time.Time        `json:"updated_at"`
}

// agentSpendReply is routing's answer about what agents spent today; agents with no spend are left out.
type agentSpendReply struct {
	Items []agentSpendItem `json:"items"`
}

// agentSpendItem is what one agent spent today in USD.
type agentSpendItem struct {
	AgentID  uuid.UUID `json:"agent_id"`
	SpentUSD string    `json:"spent_usd"`
}

// CreateAPIKeyRequest is the body for creating an API key.
type CreateAPIKeyRequest struct {
	Kind             string     `json:"kind" binding:"required,oneof=secret publishable agent"`
	Mode             string     `json:"mode" binding:"required,oneof=live test"`
	Label            string     `json:"label" binding:"required,max=100"`
	Scopes           []string   `json:"scopes" binding:"required,min=1,max=50"`
	AllowedIPs       []string   `json:"allowed_ips" binding:"max=50"`
	AllowedOrigins   []string   `json:"allowed_origins" binding:"max=50"`
	AllowedBundleIDs []string   `json:"allowed_bundle_ids" binding:"max=50"`
	AgentID          *uuid.UUID `json:"agent_id"`
	ExpiresAt        *time.Time `json:"expires_at"`
}

// RevokeAPIKeyRequest is the body for revoking an API key.
type RevokeAPIKeyRequest struct {
	Reason string `json:"reason" binding:"required,max=500"`
}

// RotateAPIKeyRequest is the optional body for rotating an API key; expire_old_in is a duration such as "24h".
type RotateAPIKeyRequest struct {
	ExpireOldIn *string `json:"expire_old_in" example:"24h"`
}

// APIKeyResponse is an API key as shown in the console, without any secret material.
type APIKeyResponse struct {
	ID               uuid.UUID  `json:"id"`
	Kind             string     `json:"kind"`
	Mode             string     `json:"mode"`
	KeyID            string     `json:"key_id"`
	Label            string     `json:"label"`
	Status           string     `json:"status"`
	Scopes           []string   `json:"scopes"`
	AllowedIPs       []string   `json:"allowed_ips"`
	AllowedOrigins   []string   `json:"allowed_origins"`
	AllowedBundleIDs []string   `json:"allowed_bundle_ids"`
	AgentID          *uuid.UUID `json:"agent_id"`
	CreatedBy        uuid.UUID  `json:"created_by"`
	RotatedFrom      *uuid.UUID `json:"rotated_from"`
	LastUsedAt       *time.Time `json:"last_used_at"`
	ExpiresAt        *time.Time `json:"expires_at"`
	RevokedAt        *time.Time `json:"revoked_at"`
	RevokedReason    *string    `json:"revoked_reason"`
	CreatedAt        time.Time  `json:"created_at"`
}

// CreatedAPIKeyResponse is a new API key together with its full token, which is shown only this once.
type CreatedAPIKeyResponse struct {
	APIKeyResponse
	Token string `json:"token"`
}

// VerifyAPIKeyRequest is the body another service sends to check an API key its own caller presented, with where that caller came from.
type VerifyAPIKeyRequest struct {
	Token    string `json:"token" binding:"required,max=512" example:"uf_sk_live_abc.secret"`
	IP       string `json:"ip" binding:"required,ip" example:"203.0.113.7"`
	Origin   string `json:"origin" binding:"max=2048" example:"https://app.example"`
	BundleID string `json:"bundle_id" binding:"max=155" example:""`
}

// VerifiedAPIKeyResponse is a key another service may accept: its id, its app, its kind, live or test mode, its permissions and, for an agent key, its agent, that agent's limits and allowed markets, each left out when the agent has none, and the channel its keys may be used on.
type VerifiedAPIKeyResponse struct {
	KeyID                 string     `json:"key_id" example:"uf_sk_live_abc"`
	AppID                 int        `json:"app_id" example:"12"`
	AppPublicID           uuid.UUID  `json:"app_public_id"`
	Kind                  string     `json:"kind" enums:"secret,publishable,agent"`
	Mode                  string     `json:"mode" enums:"live,test"`
	Scopes                []string   `json:"scopes"`
	AgentID               *uuid.UUID `json:"agent_id,omitempty"`
	AgentSpendLimitUSDDay *string    `json:"agent_spend_limit_usd_day,omitempty" example:"250.00"`
	AgentOrderLimitUSD    *string    `json:"agent_order_limit_usd,omitempty" example:"500.00"`
	AgentMaxLeverage      *string    `json:"agent_max_leverage,omitempty" example:"10.0"`
	AgentAllowedMarkets   []string   `json:"agent_allowed_markets,omitempty"`
	AgentAccess           string     `json:"agent_access,omitempty" enums:"api,mcp,both"`
}

// newVerifiedAPIKeyResponse shows a verified key and its app to the service that asked.
func newVerifiedAPIKeyResponse(app model.App, key model.APIKey) VerifiedAPIKeyResponse {
	return VerifiedAPIKeyResponse{
		KeyID:                 key.KeyID,
		AppID:                 app.AppID,
		AppPublicID:           app.PublicID,
		Kind:                  key.Kind,
		Mode:                  authn.KeyMode(key.KeyID),
		Scopes:                listOrEmpty(key.Scopes),
		AgentID:               key.AgentID,
		AgentSpendLimitUSDDay: key.AgentSpendLimitUSDDay,
		AgentOrderLimitUSD:    key.AgentOrderLimitUSD,
		AgentMaxLeverage:      key.AgentMaxLeverage,
		AgentAllowedMarkets:   key.AgentAllowedMarkets,
		AgentAccess:           key.AgentAccess,
	}
}

// CreateWebhookRequest is the body for registering a webhook endpoint.
type CreateWebhookRequest struct {
	URL    string   `json:"url" binding:"required,max=2048"`
	Events []string `json:"events" binding:"required,min=1,max=50"`
}

// UpdateWebhookRequest is the body for changing a webhook endpoint; fields left out stay as they are.
type UpdateWebhookRequest struct {
	URL    *string   `json:"url" binding:"omitempty,max=2048"`
	Events *[]string `json:"events" binding:"omitempty,min=1,max=50"`
}

// WebhookResponse is a webhook endpoint as shown in the console, without its signing secret.
type WebhookResponse struct {
	ID                      uuid.UUID  `json:"id"`
	URL                     string     `json:"url"`
	Events                  []string   `json:"events"`
	Status                  string     `json:"status"`
	FailureStreak           int        `json:"failure_streak"`
	LastSuccessAt           *time.Time `json:"last_success_at"`
	LastFailureAt           *time.Time `json:"last_failure_at"`
	LastFailureCode         *string    `json:"last_failure_code"`
	PreviousSecretExpiresAt *time.Time `json:"previous_secret_expires_at"`
	CreatedBy               uuid.UUID  `json:"created_by"`
	DisabledAt              *time.Time `json:"disabled_at"`
	CreatedAt               time.Time  `json:"created_at"`
	UpdatedAt               time.Time  `json:"updated_at"`
}

// WebhookSecretResponse is a webhook endpoint together with its new signing secret, which is shown only this once.
type WebhookSecretResponse struct {
	WebhookResponse
	Secret string `json:"secret"`
}

// EventTypesResponse lists the event names a webhook endpoint can subscribe to.
type EventTypesResponse struct {
	Items    []string `json:"items"`
	Testable []string `json:"testable"`
}

// DeliveryResponse is one attempt to send an event to a webhook endpoint.
type DeliveryResponse struct {
	ID           uuid.UUID `json:"id"`
	EventID      uuid.UUID `json:"event_id"`
	EventType    string    `json:"event_type"`
	Attempt      int       `json:"attempt"`
	ResponseCode *int      `json:"response_code"`
	Error        *string   `json:"error"`
	DurationMs   *int      `json:"duration_ms"`
	CreatedAt    time.Time `json:"created_at"`
}

// AgentsMovedResponse lists the agents a bulk pause or resume changed; agents already in that status are left out.
type AgentsMovedResponse struct {
	Changed int             `json:"changed"`
	Items   []AgentResponse `json:"items"`
}

// QueuedEventResponse says which event was queued for which webhook endpoint and when.
type QueuedEventResponse struct {
	EventID    uuid.UUID `json:"event_id"`
	EventType  string    `json:"event_type"`
	EndpointID uuid.UUID `json:"endpoint_id"`
	QueuedAt   time.Time `json:"queued_at"`
}

// agentSnapshot is the part of an agent written to the audit trail.
type agentSnapshot struct {
	Name             string           `json:"name"`
	Purpose          *string          `json:"purpose"`
	Status           string           `json:"status"`
	AllowedTools     []string         `json:"allowed_tools"`
	SpendLimitUSDDay *decimal.Decimal `json:"spend_limit_usd_day"`
	OrderLimitUSD    *decimal.Decimal `json:"order_limit_usd"`
	MaxLeverage      *decimal.Decimal `json:"max_leverage"`
	AllowedMarkets   []string         `json:"allowed_markets"`
	Access           string           `json:"access"`
	ExpiresAt        *time.Time       `json:"expires_at"`
	RevokedKeyIDs    []uuid.UUID      `json:"revoked_key_ids,omitempty"`
}

// keySnapshot is the part of an API key written to the audit trail; it never holds the key id, token or hash.
type keySnapshot struct {
	Kind             string     `json:"kind"`
	Mode             string     `json:"mode"`
	Label            string     `json:"label"`
	Scopes           []string   `json:"scopes"`
	AllowedIPs       []string   `json:"allowed_ips"`
	AllowedOrigins   []string   `json:"allowed_origins"`
	AllowedBundleIDs []string   `json:"allowed_bundle_ids"`
	AgentID          *uuid.UUID `json:"agent_id"`
	RotatedFrom      *uuid.UUID `json:"rotated_from"`
	RotatedTo        *uuid.UUID `json:"rotated_to,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at"`
	RevokedAt        *time.Time `json:"revoked_at"`
}

// webhookSnapshot is the part of a webhook endpoint written to the audit trail; it never holds a signing secret.
type webhookSnapshot struct {
	URL                     string     `json:"url"`
	Events                  []string   `json:"events"`
	Status                  string     `json:"status"`
	PreviousSecretExpiresAt *time.Time `json:"previous_secret_expires_at"`
}

// newAgentResponse turns an agent row into its console shape.
func newAgentResponse(row model.Agent) AgentResponse {
	return AgentResponse{
		ID:               row.ID,
		Name:             row.Name,
		Purpose:          row.Purpose,
		Status:           row.Status,
		AllowedTools:     listOrEmpty(row.AllowedTools),
		SpendLimitUSDDay: row.SpendLimitUSDDay,
		OrderLimitUSD:    row.OrderLimitUSD,
		MaxLeverage:      row.MaxLeverage,
		AllowedMarkets:   row.AllowedMarkets,
		Access:           row.Access,
		ExpiresAt:        row.ExpiresAt,
		CreatedBy:        row.CreatedBy,
		PausedAt:         row.PausedAt,
		CreatedAt:        row.CreatedAt,
		UpdatedAt:        row.UpdatedAt,
	}
}

// newAPIKeyResponse turns an API key row into its console shape.
func newAPIKeyResponse(row model.APIKey) APIKeyResponse {
	return APIKeyResponse{
		ID:               row.ID,
		Kind:             row.Kind,
		Mode:             authn.KeyMode(row.KeyID),
		KeyID:            row.KeyID,
		Label:            row.Label,
		Status:           keyStatus(row, time.Now()),
		Scopes:           listOrEmpty(row.Scopes),
		AllowedIPs:       row.AllowedIPs,
		AllowedOrigins:   row.AllowedOrigins,
		AllowedBundleIDs: row.AllowedBundleIDs,
		AgentID:          row.AgentID,
		CreatedBy:        row.CreatedBy,
		RotatedFrom:      row.RotatedFrom,
		LastUsedAt:       row.LastUsedAt,
		ExpiresAt:        row.ExpiresAt,
		RevokedAt:        row.RevokedAt,
		RevokedReason:    row.RevokedReason,
		CreatedAt:        row.CreatedAt,
	}
}

// newWebhookResponse turns a webhook endpoint row into its console shape.
func newWebhookResponse(row model.WebhookEndpoint) WebhookResponse {
	return WebhookResponse{
		ID:                      row.ID,
		URL:                     row.URL,
		Events:                  listOrEmpty(row.Events),
		Status:                  row.Status,
		FailureStreak:           row.FailureStreak,
		LastSuccessAt:           row.LastSuccessAt,
		LastFailureAt:           row.LastFailureAt,
		LastFailureCode:         row.LastFailureCode,
		PreviousSecretExpiresAt: row.SecretPrevExpiresAt,
		CreatedBy:               row.CreatedBy,
		DisabledAt:              row.DisabledAt,
		CreatedAt:               row.CreatedAt,
		UpdatedAt:               row.UpdatedAt,
	}
}

// newAgentsMovedResponse turns the agents a bulk change moved into their console shape.
func newAgentsMovedResponse(rows []model.Agent) AgentsMovedResponse {
	items := make([]AgentResponse, 0, len(rows))
	for _, row := range rows {
		items = append(items, newAgentResponse(row))
	}
	return AgentsMovedResponse{Changed: len(items), Items: items}
}

// newQueuedEventResponse turns a queued outbox row into its console shape.
func newQueuedEventResponse(row QueuedEvent) QueuedEventResponse {
	return QueuedEventResponse{EventID: row.EventID, EventType: row.EventType, EndpointID: row.EndpointID, QueuedAt: row.QueuedAt}
}

// newDeliveryResponse turns a delivery attempt row into its console shape.
func newDeliveryResponse(row model.WebhookDelivery) DeliveryResponse {
	return DeliveryResponse{
		ID:           row.ID,
		EventID:      row.EventID,
		EventType:    row.EventType,
		Attempt:      row.Attempt,
		ResponseCode: row.ResponseCode,
		Error:        row.Error,
		DurationMs:   row.DurationMs,
		CreatedAt:    row.CreatedAt,
	}
}

// snapshotAgent picks the audit fields of an agent.
func snapshotAgent(row model.Agent) agentSnapshot {
	return agentSnapshot{
		Name:             row.Name,
		Purpose:          row.Purpose,
		Status:           row.Status,
		AllowedTools:     listOrEmpty(row.AllowedTools),
		SpendLimitUSDDay: row.SpendLimitUSDDay,
		OrderLimitUSD:    row.OrderLimitUSD,
		MaxLeverage:      row.MaxLeverage,
		AllowedMarkets:   row.AllowedMarkets,
		Access:           row.Access,
		ExpiresAt:        row.ExpiresAt,
	}
}

// snapshotKey picks the audit fields of an API key.
func snapshotKey(row model.APIKey) keySnapshot {
	return keySnapshot{
		Kind:             row.Kind,
		Mode:             authn.KeyMode(row.KeyID),
		Label:            row.Label,
		Scopes:           listOrEmpty(row.Scopes),
		AllowedIPs:       row.AllowedIPs,
		AllowedOrigins:   row.AllowedOrigins,
		AllowedBundleIDs: row.AllowedBundleIDs,
		AgentID:          row.AgentID,
		RotatedFrom:      row.RotatedFrom,
		ExpiresAt:        row.ExpiresAt,
		RevokedAt:        row.RevokedAt,
	}
}

// snapshotWebhook picks the audit fields of a webhook endpoint.
func snapshotWebhook(row model.WebhookEndpoint) webhookSnapshot {
	return webhookSnapshot{
		URL:                     row.URL,
		Events:                  listOrEmpty(row.Events),
		Status:                  row.Status,
		PreviousSecretExpiresAt: row.SecretPrevExpiresAt,
	}
}

// keyStatus says whether a key is revoked, expired or still usable at the given time.
func keyStatus(row model.APIKey, now time.Time) string {
	switch {
	case row.RevokedAt != nil:
		return KeyRevoked
	case row.ExpiresAt != nil && !row.ExpiresAt.After(now):
		return KeyExpired
	default:
		return KeyActive
	}
}

// listOrEmpty returns the list, or an empty list when there is none, so JSON shows [] and not null.
func listOrEmpty(items []string) []string {
	if items == nil {
		return []string{}
	}
	return items
}
