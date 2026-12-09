// Holds the webhook endpoint rules. A new endpoint's signing secret is returned once and stored only sealed; rotating
// keeps the old sealed secret valid for the grace time. Update, disable, enable and delete lock the row and write
// nothing when nothing changes; enabling clears the failure count and a deleted endpoint is gone for other routes. A
// test ping or resend is queued in the outbox once per Idempotency-Key.

package credential

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/outbox"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/secret"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// These are the start and the random length of a webhook signing secret.
const (
	webhookSecretStart  = "whsec_"
	webhookSecretLength = 40
)

var errSealerKeyChanged = errors.New("credential: sealer changed key while rotating a webhook secret")

// CreateWebhook registers a webhook endpoint and returns it with its signing secret, which is stored only sealed.
func (s *Service) CreateWebhook(ctx context.Context, by Caller, req CreateWebhookRequest) (model.WebhookEndpoint, string, error) {
	creator, err := by.consoleUser()
	if err != nil {
		return model.WebhookEndpoint{}, "", err
	}
	row := model.WebhookEndpoint{AppID: by.AppID, ID: store.NewID(), Status: WebhookActive, CreatedBy: creator}
	if err := applyWebhookDetails(&row, UpdateWebhookRequest{URL: &req.URL, Events: &req.Events}); err != nil {
		return model.WebhookEndpoint{}, "", err
	}
	plain, sealed, keyRef, err := s.newWebhookSecret()
	if err != nil {
		return model.WebhookEndpoint{}, "", err
	}
	row.SecretEnc, row.KMSKeyRef = sealed, keyRef
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		if err := insertRow(ctx, tx, &row); err != nil {
			return fmt.Errorf("credential: inserting webhook endpoint: %w", err)
		}
		return audit.Record(ctx, tx, by.event(actionWebhookCreated, targetWebhook, row.ID).With(nil, snapshotWebhook(row)))
	})
	if err != nil {
		return model.WebhookEndpoint{}, "", err
	}
	return row, plain, nil
}

// ListWebhooks returns one page of the app's webhook endpoints, newest first.
func (s *Service) ListWebhooks(ctx context.Context, appID int, page store.Page) ([]model.WebhookEndpoint, error) {
	return listRows[model.WebhookEndpoint](ctx, s.db, appID, page, notDeleted)
}

// GetWebhook returns one webhook endpoint of the app.
func (s *Service) GetWebhook(ctx context.Context, appID int, id uuid.UUID) (model.WebhookEndpoint, error) {
	return liveWebhook(ctx, s.db, appID, id, false)
}

// UpdateWebhook changes a webhook endpoint's address or events; sending the same values again changes nothing.
func (s *Service) UpdateWebhook(ctx context.Context, by Caller, id uuid.UUID, req UpdateWebhookRequest) (model.WebhookEndpoint, error) {
	var row model.WebhookEndpoint
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		if row, err = liveWebhook(ctx, tx, by.AppID, id, true); err != nil {
			return err
		}
		old := row
		if err := applyWebhookDetails(&row, req); err != nil {
			return err
		}
		if old.URL == row.URL && slices.Equal(old.Events, row.Events) {
			return nil
		}
		row.UpdatedAt = store.Now()
		if err := saveWebhookDetails(ctx, tx, &row); err != nil {
			return fmt.Errorf("credential: updating webhook endpoint: %w", err)
		}
		return audit.Record(ctx, tx, by.event(actionWebhookUpdated, targetWebhook, row.ID).With(snapshotWebhook(old), snapshotWebhook(row)))
	})
	return row, err
}

// DisableWebhook stops deliveries to an endpoint; disabling a disabled endpoint changes nothing.
func (s *Service) DisableWebhook(ctx context.Context, by Caller, id uuid.UUID) (model.WebhookEndpoint, error) {
	return s.moveWebhook(ctx, by, id, WebhookDisabled, actionWebhookDisabled)
}

// EnableWebhook turns a disabled endpoint back on and clears its failure count; enabling an active endpoint changes nothing.
func (s *Service) EnableWebhook(ctx context.Context, by Caller, id uuid.UUID) (model.WebhookEndpoint, error) {
	return s.moveWebhook(ctx, by, id, WebhookActive, actionWebhookEnabled)
}

// DeleteWebhook stops an endpoint for good and hides it while keeping its delivery history; deleting it twice changes nothing.
func (s *Service) DeleteWebhook(ctx context.Context, by Caller, id uuid.UUID) (model.WebhookEndpoint, error) {
	return s.moveWebhook(ctx, by, id, WebhookDeleted, actionWebhookDeleted)
}

// moveWebhook takes an endpoint to a new status and keeps its disabled time and failure count in step.
func (s *Service) moveWebhook(ctx context.Context, by Caller, id uuid.UUID, to, action string) (model.WebhookEndpoint, error) {
	var row model.WebhookEndpoint
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		if row, err = findRow[model.WebhookEndpoint](ctx, tx, by.AppID, id, true); err != nil {
			return err
		}
		if row.Status == to {
			return nil
		}
		if row.Status == WebhookDeleted {
			return store.ErrNotFound
		}
		before, from, now := snapshotWebhook(row), row.Status, store.Now()
		row.Status, row.UpdatedAt, row.DisabledAt = to, now, &now
		if to == WebhookActive {
			row.DisabledAt, row.FailureStreak = nil, 0
		}
		if err := saveWebhookStatus(ctx, tx, &row, from); err != nil {
			return fmt.Errorf("credential: moving webhook endpoint to %s: %w", to, err)
		}
		return audit.Record(ctx, tx, by.event(action, targetWebhook, row.ID).With(before, snapshotWebhook(row)))
	})
	return row, err
}

// RotateWebhookSecret gives an endpoint a new signing secret and keeps the old one valid for the grace time.
func (s *Service) RotateWebhookSecret(ctx context.Context, by Caller, id uuid.UUID) (model.WebhookEndpoint, string, error) {
	plain, sealed, keyRef, err := s.newWebhookSecret()
	if err != nil {
		return model.WebhookEndpoint{}, "", err
	}
	var row model.WebhookEndpoint
	err = store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		if row, err = liveWebhook(ctx, tx, by.AppID, id, true); err != nil {
			return err
		}
		before, now := snapshotWebhook(row), store.Now()
		previous, err := s.resealUnder(row.SecretEnc, row.KMSKeyRef, keyRef)
		if err != nil {
			return err
		}
		until := now.Add(s.secretGrace)
		row.SecretPrevEnc, row.SecretPrevExpiresAt = previous, &until
		row.SecretEnc, row.KMSKeyRef, row.UpdatedAt = sealed, keyRef, now
		if err := saveWebhookSecrets(ctx, tx, &row); err != nil {
			return fmt.Errorf("credential: storing rotated webhook secret: %w", err)
		}
		return audit.Record(ctx, tx, by.event(actionWebhookSecretRotated, targetWebhook, row.ID).With(before, snapshotWebhook(row)))
	})
	if err != nil {
		return model.WebhookEndpoint{}, "", err
	}
	return row, plain, nil
}

// ListDeliveries returns one page of the delivery attempts made to one endpoint, newest first.
func (s *Service) ListDeliveries(ctx context.Context, appID int, endpointID uuid.UUID, page store.Page) ([]model.WebhookDelivery, error) {
	if _, err := s.GetWebhook(ctx, appID, endpointID); err != nil {
		return nil, err
	}
	return listRows[model.WebhookDelivery](ctx, s.db, appID, page, forEndpoint(endpointID))
}

// TestWebhook queues one test.ping for an endpoint that is not deleted; the same retry key queues it only once.
func (s *Service) TestWebhook(ctx context.Context, by Caller, id uuid.UUID, retryKey string) (QueuedEvent, error) {
	payload := TestPingEvent{EndpointID: id, Message: testPingMessage, SentBy: by.UserID}
	return s.queueForWebhook(ctx, by, id, TopicTestPing, id, retryKey, payload, actionWebhookTested)
}

// TestEvent queues one test of an event type the endpoint subscribes to, carrying data as the event's payload; the same retry key queues it only once.
func (s *Service) TestEvent(ctx context.Context, by Caller, id uuid.UUID, retryKey, eventType string, data json.RawMessage) (QueuedEvent, error) {
	endpoint, err := s.GetWebhook(ctx, by.AppID, id)
	if err != nil {
		return QueuedEvent{}, err
	}
	if !slices.Contains(endpoint.Events, eventType) && !slices.Contains(endpoint.Events, EventAll) {
		return QueuedEvent{}, invalid("event_type", "must be an event this endpoint subscribes to")
	}
	payload := TestEvent{EndpointID: id, EventType: eventType, SentBy: by.UserID, Data: data}
	queued, err := s.queueForWebhook(ctx, by, id, TopicTestEvent, id, retryKey, payload, actionWebhookTested)
	queued.EventType = eventType
	return queued, err
}

// ResendDelivery queues one fresh attempt of an earlier delivery's event to its endpoint; the same retry key queues it only once.
func (s *Service) ResendDelivery(ctx context.Context, by Caller, endpointID, deliveryID uuid.UUID, retryKey string) (QueuedEvent, error) {
	delivery, err := findRow[model.WebhookDelivery](ctx, s.db, by.AppID, deliveryID, false)
	if err != nil {
		return QueuedEvent{}, err
	}
	if delivery.WebhookEndpointID != endpointID {
		return QueuedEvent{}, store.ErrNotFound
	}
	_, err = findRow[model.Outbox](ctx, s.db, by.AppID, delivery.EventID, false)
	if errors.Is(err, store.ErrNotFound) {
		return QueuedEvent{}, conflict("the event behind this delivery is no longer stored")
	}
	if err != nil {
		return QueuedEvent{}, err
	}
	payload := ResendEvent{EndpointID: endpointID, EventID: delivery.EventID, DeliveryID: delivery.ID}
	queued, err := s.queueForWebhook(ctx, by, endpointID, TopicDeliveryResend, deliveryID, retryKey, payload, actionDeliveryResent)
	queued.EventID, queued.EventType = delivery.EventID, delivery.EventType
	return queued, err
}

// queueForWebhook locks a live endpoint, queues one outbox message for it under a key made of subject, the person and their retry key, and audits it the first time.
func (s *Service) queueForWebhook(ctx context.Context, by Caller, endpointID uuid.UUID, topic string, subject uuid.UUID, retryKey string, payload any, action string) (QueuedEvent, error) {
	dedupe := subject.String() + ":" + by.Actor.Type + ":" + by.Actor.ID + ":" + retryKey
	var row model.Outbox
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		if _, err := liveWebhook(ctx, tx, by.AppID, endpointID, true); err != nil {
			return err
		}
		found, err := findQueued(ctx, tx, by.AppID, topic, dedupe)
		if err == nil || !errors.Is(err, store.ErrNotFound) {
			row = found
			return err
		}
		if err := outbox.Enqueue(ctx, tx, by.AppID, topic, dedupe, payload); err != nil {
			return fmt.Errorf("credential: queueing %s: %w", topic, err)
		}
		if row, err = findQueued(ctx, tx, by.AppID, topic, dedupe); err != nil {
			return err
		}
		return audit.Record(ctx, tx, by.event(action, targetWebhook, endpointID).With(nil, payload))
	})
	return QueuedEvent{EventID: row.ID, EventType: row.Topic, EndpointID: endpointID, QueuedAt: row.CreatedAt}, err
}

// newWebhookSecret makes a signing secret and returns it in plain and sealed form with the name of the sealing key.
func (s *Service) newWebhookSecret() (string, []byte, string, error) {
	plain := webhookSecretStart + secret.Token(webhookSecretLength)
	sealed, keyRef, err := s.sealer.Seal([]byte(plain))
	if err != nil {
		return "", nil, "", fmt.Errorf("credential: sealing webhook secret: %w", err)
	}
	return plain, sealed, keyRef, nil
}

// resealUnder returns a sealed secret as it is when it already uses the wanted key, and seals it again when it does not.
func (s *Service) resealUnder(sealed []byte, keyRef, wantedRef string) ([]byte, error) {
	if keyRef == wantedRef {
		return sealed, nil
	}
	plain, err := s.sealer.Open(sealed, keyRef)
	if err != nil {
		return nil, fmt.Errorf("credential: opening previous webhook secret: %w", err)
	}
	resealed, newRef, err := s.sealer.Seal(plain)
	if err != nil {
		return nil, fmt.Errorf("credential: resealing previous webhook secret: %w", err)
	}
	if newRef != wantedRef {
		return nil, errSealerKeyChanged
	}
	return resealed, nil
}

// applyWebhookDetails checks the fields that were sent and copies them onto the endpoint.
func applyWebhookDetails(row *model.WebhookEndpoint, req UpdateWebhookRequest) error {
	if req.URL != nil {
		address, err := checkWebhookURL(*req.URL)
		if err != nil {
			return err
		}
		row.URL = address
	}
	if req.Events != nil {
		events, err := checkEvents(*req.Events)
		if err != nil {
			return err
		}
		row.Events = events
	}
	return nil
}
