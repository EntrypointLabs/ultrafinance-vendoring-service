// The payload of the app.product_restricted and app.product_restored webhook events, sent when UltraFinance staff
// restrict one of an app's products or lift the restriction: the app, the product, its status, the reason and the
// limits that now apply. The caller passes the dedupe key of the decision, so a retried decision queues nothing twice.

package credential

import (
	"context"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/outbox"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// productActive is the status of a product UltraFinance does not restrict.
const productActive = "active"

// ProductEvent is the payload of app.product_restricted and app.product_restored.
type ProductEvent struct {
	AppID         uuid.UUID        `json:"app_id"`
	Product       string           `json:"product"`
	Status        string           `json:"status"`
	Reason        string           `json:"reason,omitempty"`
	MaxLeverage   *decimal.Decimal `json:"max_leverage,omitempty"`
	Jurisdictions []string         `json:"jurisdictions,omitempty"`
	ChangedAt     time.Time        `json:"changed_at"`
}

// QueueProductEvent queues app.product_restored when staff made a product active again and app.product_restricted for any other status, once per key.
func QueueProductEvent(ctx context.Context, tx bun.IDB, app model.App, decided model.AppCapability, key string) error {
	payload := ProductEvent{
		AppID: app.PublicID, Product: decided.Capability, Status: decided.PlatformStatus,
		MaxLeverage: decided.MaxLeverageCeiling, Jurisdictions: decided.Jurisdictions, ChangedAt: decided.UpdatedAt,
	}
	if decided.Reason != nil {
		payload.Reason = *decided.Reason
	}
	topic := EventAppProductRestricted
	if decided.PlatformStatus == productActive {
		topic = EventAppProductRestored
	}
	return outbox.Enqueue(ctx, tx, app.AppID, topic, key, payload)
}
