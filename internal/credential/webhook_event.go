// The outbox messages behind a console test ping and a resend of one delivery. Both name a single endpoint,
// and package webhook sends each exactly one attempt to it. The dedupe key is made of the endpoint or
// delivery, the person and their Idempotency-Key, so a retried request never queues a second message.

package credential

import (
	"time"

	"github.com/google/uuid"
)

// These are the outbox topics for a test ping, which is also its event name, and for sending an earlier event again.
const (
	TopicTestPing       = "test.ping"
	TopicDeliveryResend = "webhook_delivery.resend"
)

// TestPingEvent is the payload of a test ping, which is sent as the event's data.
type TestPingEvent struct {
	EndpointID uuid.UUID  `json:"endpoint_id"`
	Message    string     `json:"message"`
	SentBy     *uuid.UUID `json:"sent_by"`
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
