// The outbox messages behind a console test ping, a test of one event type and a resend of one delivery. Each names
// a single endpoint, and package webhook sends it exactly one attempt. The dedupe key is made of the endpoint or
// delivery, the person and their Idempotency-Key, so a retried request never queues a second message. Also builds
// sample payloads of the app events for test sends.

package credential

import (
	"context"
	"encoding/json"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the outbox topics for a test ping, which is also its event name, for a test of one event type, and for sending an earlier event again.
const (
	TopicTestPing       = "test.ping"
	TopicTestEvent      = "webhook.test_event"
	TopicDeliveryResend = "webhook_delivery.resend"
)

// TestPingEvent is the payload of a test ping, which is sent as the event's data.
type TestPingEvent struct {
	EndpointID uuid.UUID  `json:"endpoint_id"`
	Message    string     `json:"message"`
	SentBy     *uuid.UUID `json:"sent_by"`
}

// TestEvent is the payload of a test of one event type: the endpoint, the event type it is sent as, who sent it and the sample data.
type TestEvent struct {
	EndpointID uuid.UUID       `json:"endpoint_id"`
	EventType  string          `json:"event_type"`
	SentBy     *uuid.UUID      `json:"sent_by"`
	Data       json.RawMessage `json:"data"`
}

// SampleSource gives the sample payload a test of one event type sends, and lists the event types it has samples for.
type SampleSource interface {
	Testable() []string
	Sample(ctx context.Context, app model.App, eventType string) (json.RawMessage, error)
}

// TestEventRequest is the optional body of a test send: the event type to send a sample of, test.ping when left out.
type TestEventRequest struct {
	EventType string `json:"event_type" binding:"max=64" example:"deposit.credited"`
}

// ResendEvent is the payload asking for one more attempt of an earlier event to one endpoint.
type ResendEvent struct {
	EndpointID uuid.UUID `json:"endpoint_id"`
	EventID    uuid.UUID `json:"event_id"`
	DeliveryID uuid.UUID `json:"delivery_id"`
}

// QueuedEvent is an event waiting to be sent to one endpoint.
type QueuedEvent struct {
	EventID    uuid.UUID
	EventType  string
	EndpointID uuid.UUID
	QueuedAt   time.Time
}

// SampleEvents returns a realistic payload for each app webhook, built from the same event types the real ones use, for console test sends.
func SampleEvents(appID uuid.UUID) map[string]any {
	now := time.Now().UTC()
	actor, actorID := audit.ActorConsoleUser, uuid.NewString()
	leverage := decimal.NewFromInt(5)
	return map[string]any{
		EventAppSigningPaused:  SigningEvent{AppID: appID, PausedAt: &now, ActorType: actor, ActorID: actorID, Reason: "Investigating unusual withdrawals"},
		EventAppSigningResumed: SigningEvent{AppID: appID, ActorType: actor, ActorID: actorID},
		EventAppAccessChanged: AccessEvent{
			AppID: appID, AllowedIPs: []string{"203.0.113.10/32"}, AllowedOrigins: []string{"https://app.example.com"},
			ActorType: actor, ActorID: actorID, ChangedAt: now,
		},
		EventAppTradingFeeChanged: TradingFeeEvent{
			AppID: appID, Version: 2, PerpFeeTenthBps: 250, SpotFeeTenthBps: 300, EffectiveAt: now, ActorType: actor, ActorID: actorID, ChangedAt: now,
		},
		EventAppProductRestricted: ProductEvent{
			AppID: appID, Product: "perps", Status: "restricted", Reason: "Leverage capped while we review the account",
			MaxLeverage: &leverage, Jurisdictions: []string{"US"}, ChangedAt: now,
		},
		EventAppProductRestored: ProductEvent{AppID: appID, Product: "perps", Status: productActive, ChangedAt: now},
		EventBusinessCheckChanged: BusinessCheckEvent{
			OrganizationID: uuid.New(), AppID: appID, Status: "approved", PreviousStatus: "in_review", ChangedAt: now,
		},
	}
}
