// The one payload of the app.signing_paused and app.signing_resumed webhook events, whoever flipped the kill
// switch: the app, when signing was paused, who did it and why. The console and platform staff both queue this
// shape under the same dedupe key, the pause time, so a business sees one event per pause or resume.

package credential

import (
	"fmt"
	"time"

	"github.com/google/uuid"
)

// SigningEvent is the payload of app.signing_paused and app.signing_resumed.
type SigningEvent struct {
	AppID     uuid.UUID  `json:"app_id"`
	PausedAt  *time.Time `json:"paused_at"`
	ActorType string     `json:"actor_type"`
	ActorID   string     `json:"actor_id"`
	Reason    string     `json:"reason,omitempty"`
}

// SigningDedupeKey is the outbox dedupe key for a pause, or the resume of that pause, made at pausedAt.
func SigningDedupeKey(appID uuid.UUID, pausedAt time.Time) string {
	return fmt.Sprintf("%s:%d", appID, pausedAt.UnixMicro())
}
