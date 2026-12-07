// The payload of the app.access_changed webhook event and of the owner email sent with it: the app, the trusted
// networks and websites now in force (empty means no limit), who changed them and when. The change time is the
// dedupe key, so a retried change queues nothing twice.

package credential

import (
	"fmt"
	"time"

	"github.com/google/uuid"
)

// AccessEmailTopic is the outbox topic that has every owner of the app's organization emailed about the change.
const AccessEmailTopic = "app_access.changed"

// AccessEvent is the payload of app.access_changed.
type AccessEvent struct {
	AppID          uuid.UUID `json:"app_id"`
	AllowedIPs     []string  `json:"allowed_ips"`
	AllowedOrigins []string  `json:"allowed_origins"`
	ActorType      string    `json:"actor_type"`
	ActorID        string    `json:"actor_id"`
	ChangedAt      time.Time `json:"changed_at"`
}

// AccessDedupeKey is the outbox dedupe key for a change to an app's access lists made at changedAt.
func AccessDedupeKey(appID uuid.UUID, changedAt time.Time) string {
	return fmt.Sprintf("%s:%d", appID, changedAt.UnixMicro())
}
