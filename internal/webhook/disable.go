// Turns off a webhook endpoint once it has failed Config.DisableAfter deliveries in a row. The status-guarded
// update lets exactly one replica turn it off, and that replica queues one outbox row in the same transaction,
// which the dispatcher later turns into one email to each owner and admin of the organization.

package webhook

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/email"
	"github.com/EntrypointLabs/ultrafinance-kit/outbox"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// endpointDisabled is the status a failing endpoint is moved to.
const endpointDisabled = "disabled"

// disabledEvent is the outbox payload recording which endpoint was turned off and why.
type disabledEvent struct {
	EndpointID uuid.UUID `json:"endpoint_id"`
	URL        string    `json:"url"`
	Failures   int       `json:"failures"`
	LastError  string    `json:"last_error"`
	DisabledAt time.Time `json:"disabled_at"`
}

// disableIfFailing turns the endpoint off when its failure streak has reached the limit and queues the email, both inside tx.
func (d *Dispatcher) disableIfFailing(ctx context.Context, tx bun.Tx, appID int, endpointID uuid.UUID, now time.Time) error {
	var hook model.WebhookEndpoint
	err := tx.NewUpdate().Model(&hook).
		Set("status = ?", endpointDisabled).
		Set("disabled_at = ?", now).
		Where("app_id = ?", appID).
		Where("id = ?", endpointID).
		Where("status = ?", endpointActive).
		Where("failure_streak >= ?", d.cfg.DisableAfter).
		Returning("*").
		Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("webhook: turning off failing endpoint: %w", err)
	}
	lastError := ""
	if hook.LastFailureCode != nil {
		lastError = *hook.LastFailureCode
	}
	event := disabledEvent{EndpointID: hook.ID, URL: hook.URL, Failures: hook.FailureStreak, LastError: lastError, DisabledAt: now}
	dedupe := hook.ID.String() + ":" + strconv.FormatInt(now.UnixMicro(), 10)
	if err := outbox.Enqueue(ctx, tx, appID, TopicEndpointDisabled, dedupe, event); err != nil {
		return fmt.Errorf("webhook: queueing endpoint turned off email: %w", err)
	}
	return nil
}

// emailDisabled tells every owner and admin of the app's organization that one of its endpoints was turned off.
func (d *Dispatcher) emailDisabled(ctx context.Context, row model.Outbox) error {
	var event disabledEvent
	if err := json.Unmarshal(row.Payload, &event); err != nil {
		return fmt.Errorf("webhook: reading endpoint turned off event: %w", err)
	}
	app, org, err := d.appAndOrg(ctx, row.AppID)
	if err != nil {
		return err
	}
	data := map[string]any{
		"App":       app.Name,
		"Org":       org.DisplayName,
		"URL":       event.URL,
		"Failures":  strconv.Itoa(event.Failures),
		"LastError": event.LastError,
		"At":        event.DisabledAt.UTC().Format(timeLayout),
	}
	return d.emailMembers(ctx, row, app.OrganizationID, email.WebhookEndpointDisabled, data, roleOwner, roleAdmin)
}
