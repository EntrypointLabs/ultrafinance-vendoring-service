// Sends the console's test pings, tests of one event type and resends. Each row names one endpoint that is not
// deleted and gets exactly one signed attempt, whatever the endpoint answers; the answer is kept as a webhook_delivery
// row, and a test is marked "test": true in its body. An attempt already recorded since the row was queued means a
// replayed row, so nothing is sent twice.

package webhook

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// sendTestPing sends the test ping row itself, as a test.ping event, to the one endpoint it names.
func (d *Dispatcher) sendTestPing(ctx context.Context, row model.Outbox, lease *time.Time) error {
	var ping credential.TestPingEvent
	if err := json.Unmarshal(row.Payload, &ping); err != nil {
		return fmt.Errorf("webhook: reading test ping: %w", err)
	}
	return d.sendOnce(ctx, row, row, ping.EndpointID, true, lease)
}

// sendTestEvent sends the sample data a test row holds, as an event of the type it names, to the one endpoint it names.
func (d *Dispatcher) sendTestEvent(ctx context.Context, row model.Outbox, lease *time.Time) error {
	var test credential.TestEvent
	if err := json.Unmarshal(row.Payload, &test); err != nil {
		return fmt.Errorf("webhook: reading test event: %w", err)
	}
	event := row
	event.Topic, event.Payload = test.EventType, test.Data
	return d.sendOnce(ctx, row, event, test.EndpointID, true, lease)
}

// sendResend sends the earlier event a resend row names once more to its endpoint.
func (d *Dispatcher) sendResend(ctx context.Context, row model.Outbox, lease *time.Time) error {
	var resend credential.ResendEvent
	if err := json.Unmarshal(row.Payload, &resend); err != nil {
		return fmt.Errorf("webhook: reading resend: %w", err)
	}
	var event model.Outbox
	err := d.db.NewSelect().Model(&event).Where("app_id = ?", row.AppID).Where("id = ?", resend.EventID).Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		d.log.Warn("webhook resend skipped, event no longer stored")
		return nil
	}
	if err != nil {
		return fmt.Errorf("webhook: loading event to resend: %w", err)
	}
	return d.sendOnce(ctx, row, event, resend.EndpointID, false, lease)
}

// sendOnce makes one attempt of event to one endpoint that is not deleted, marked as a test when test is set, unless one was already recorded since row was queued.
func (d *Dispatcher) sendOnce(ctx context.Context, row, event model.Outbox, endpointID uuid.UUID, test bool, lease *time.Time) error {
	var endpoint model.WebhookEndpoint
	err := d.db.NewSelect().Model(&endpoint).
		Where("app_id = ?", row.AppID).
		Where("id = ?", endpointID).
		Where("status <> ?", credential.WebhookDeleted).
		Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("webhook: loading endpoint: %w", err)
	}
	sent, err := d.db.NewSelect().Model((*model.WebhookDelivery)(nil)).
		Where("app_id = ?", row.AppID).
		Where("webhook_endpoint_id = ?", endpoint.ID).
		Where("event_id = ?", event.ID).
		Where("created_at >= ?", row.CreatedAt).
		Exists(ctx)
	if err != nil {
		return fmt.Errorf("webhook: reading recent attempts: %w", err)
	}
	if sent {
		return nil
	}
	_, next, err := d.history(ctx, event, endpoint)
	if err != nil {
		return err
	}
	body, err := encode(event, test)
	if err != nil {
		return err
	}
	_, err = d.attempt(ctx, row, event, endpoint, body, next, lease)
	return err
}
