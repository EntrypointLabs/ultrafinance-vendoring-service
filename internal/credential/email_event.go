// The outbox topics and payloads of the emails sent to the people of an app's organization that have no webhook of
// their own shape: a secret key created or revoked, signing paused or resumed, the app suspended, a product decision
// and staff opening access. Businesses never receive these topics; package webhook turns each row into one email
// per owner, or per owner and admin.

package credential

import (
	"context"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/outbox"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the outbox topics that have people of the app's organization emailed.
const (
	KeyCreatedEmailTopic     = "api_key.created"
	KeyRevokedEmailTopic     = "api_key.revoked"
	SigningPausedEmailTopic  = "app_signing.paused"
	SigningResumedEmailTopic = "app_signing.resumed"
	SuspendedEmailTopic      = "app_status.suspended"
	CapabilityEmailTopic     = "app_capability.decided"
	StaffAccessEmailTopic    = "staff_access.opened"
)

// KeyEmail is the payload of the emails about a secret key: the key, what it may do and from where, who acted, why and when.
type KeyEmail struct {
	KeyID      string    `json:"key_id"`
	Label      string    `json:"label"`
	Scopes     []string  `json:"scopes"`
	AllowedIPs []string  `json:"allowed_ips"`
	ActorType  string    `json:"actor_type"`
	ActorID    string    `json:"actor_id"`
	Reason     string    `json:"reason,omitempty"`
	At         time.Time `json:"at"`
}

// AppChangeEmail is the payload of the emails about an app being suspended or its signing paused or resumed: who did it, why, when, and for a resume when the pause began.
type AppChangeEmail struct {
	ActorType string     `json:"actor_type"`
	ActorID   string     `json:"actor_id"`
	Reason    string     `json:"reason,omitempty"`
	PausedAt  *time.Time `json:"paused_at,omitempty"`
	At        time.Time  `json:"at"`
}

// CapabilityEmail is the payload of the email about staff restricting a product for an app or lifting the restriction.
type CapabilityEmail struct {
	Capability    string           `json:"capability"`
	Status        string           `json:"status"`
	Reason        string           `json:"reason,omitempty"`
	MaxLeverage   *decimal.Decimal `json:"max_leverage,omitempty"`
	Jurisdictions []string         `json:"jurisdictions,omitempty"`
	At            time.Time        `json:"at"`
}

// StaffAccessEmail is the payload of the email about staff opening time-limited access to an app's data.
type StaffAccessEmail struct {
	StaffRole string    `json:"staff_role"`
	Scope     string    `json:"scope"`
	Reason    string    `json:"reason"`
	TicketRef string    `json:"ticket_ref"`
	ExpiresAt time.Time `json:"expires_at"`
}

// queueKeyEmail queues the email about a secret key being created or revoked, once per key and topic; other kinds of key queue nothing.
func queueKeyEmail(ctx context.Context, tx bun.IDB, by Caller, topic string, row model.APIKey, reason string, at time.Time) error {
	if row.Kind != apikey.KindSecret {
		return nil
	}
	return outbox.Enqueue(ctx, tx, by.AppID, topic, row.ID.String(), KeyEmail{
		KeyID: row.KeyID, Label: row.Label, Scopes: row.Scopes, AllowedIPs: row.AllowedIPs,
		ActorType: by.Actor.Type, ActorID: by.Actor.ID, Reason: reason, At: at,
	})
}
