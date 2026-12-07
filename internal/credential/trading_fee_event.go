// The payload of the app.trading_fee_changed webhook event and of the owner email sent with it: the app, the new
// perps and spot fees in tenths of a basis point, when they take effect, who saved them and when. The version
// is the dedupe key, so a retried save queues nothing twice.

package credential

import (
	"fmt"
	"time"

	"github.com/google/uuid"
)

// TradingFeeEmailTopic is the outbox topic that has every owner of the app's organization emailed about a new trading fee.
const TradingFeeEmailTopic = "app_trading_fee.changed"

// TradingFeeEvent is the payload of app.trading_fee_changed.
type TradingFeeEvent struct {
	AppID           uuid.UUID `json:"app_id"`
	Version         int       `json:"version"`
	PerpFeeTenthBps int       `json:"perp_fee_tenth_bps"`
	SpotFeeTenthBps int       `json:"spot_fee_tenth_bps"`
	EffectiveAt     time.Time `json:"effective_at"`
	ActorType       string    `json:"actor_type"`
	ActorID         string    `json:"actor_id"`
	ChangedAt       time.Time `json:"changed_at"`
}

// TradingFeeDedupeKey is the outbox dedupe key for one saved version of an app's trading fee.
func TradingFeeDedupeKey(appID uuid.UUID, version int) string {
	return fmt.Sprintf("%s:v%d", appID, version)
}
