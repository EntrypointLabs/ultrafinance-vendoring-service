// The payload of the organization.business_check_changed webhook event and the one helper that queues it. A business
// check belongs to the organization, and webhooks belong to apps, so every app of the organization that is not
// closed gets the event. The key is the organization, the new status and the change time, so a retry queues nothing twice.

package credential

import (
	"context"
	"fmt"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/outbox"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// appClosed is the status of an app that no longer receives events.
const appClosed = "closed"

// BusinessCheckEvent is the payload of organization.business_check_changed.
type BusinessCheckEvent struct {
	OrganizationID uuid.UUID `json:"organization_id"`
	AppID          uuid.UUID `json:"app_id"`
	Status         string    `json:"status"`
	PreviousStatus string    `json:"previous_status"`
	ChangedAt      time.Time `json:"changed_at"`
}

// QueueBusinessCheckEvent queues organization.business_check_changed for every open app of the organization when its business check status differs from previous; call it in the transaction that saved org, with org as it is now.
func QueueBusinessCheckEvent(ctx context.Context, tx bun.IDB, org model.Organization, previous string) error {
	if org.KYBStatus == previous {
		return nil
	}
	var apps []model.App
	err := tx.NewSelect().Model(&apps).Column("app_id", "public_id").
		Where("organization_id = ?", org.ID).
		Where("status <> ?", appClosed).
		Scan(ctx)
	if err != nil {
		return fmt.Errorf("credential: listing apps for the business check event: %w", err)
	}
	key := fmt.Sprintf("%s:%s:%d", org.PublicID, org.KYBStatus, org.UpdatedAt.UnixMicro())
	for _, app := range apps {
		payload := BusinessCheckEvent{
			OrganizationID: org.PublicID, AppID: app.PublicID, Status: org.KYBStatus, PreviousStatus: previous, ChangedAt: org.UpdatedAt,
		}
		if err := outbox.Enqueue(ctx, tx, app.AppID, EventBusinessCheckChanged, key, payload); err != nil {
			return err
		}
	}
	return nil
}
