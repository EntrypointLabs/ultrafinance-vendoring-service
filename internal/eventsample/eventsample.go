// Package eventsample gives a console test send a realistic payload for any webhook event type. Events this service
// sends are built by their own package's SampleEvents, the same code the real events use; events the wallet sends
// come from the wallet's sample route. A new event type is testable once its package's SampleEvents covers it.
package eventsample

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/copytrading"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/customer"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/marketpolicy"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/platform"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/referral"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/walletapi"
)

// local lists the sample builders of every package of this service that sends webhooks.
var local = []func(appID uuid.UUID) map[string]any{
	customer.SampleEvents,
	referral.SampleEvents,
	copytrading.SampleEvents,
	marketpolicy.SampleEvents,
	credential.SampleEvents,
	platform.SampleEvents,
}

// walletSent lists the event types the wallet service sends, whose samples it builds itself.
var walletSent = []string{
	credential.EventDepositCredited,
	credential.EventDepositUnattributed,
	credential.EventAllocationCompleted,
	credential.EventAllocationFailed,
	credential.EventDeallocationCompleted,
	credential.EventDeallocationFailed,
	credential.EventPayoutCompleted,
	credential.EventPayoutFailed,
	credential.EventPayoutApprovalAsked,
	credential.EventPayoutApproved,
	credential.EventPayoutRejected,
	credential.EventReferralRewardDue,
	credential.EventReferralRewardPaid,
	credential.EventReferralRewardCancel,
	credential.EventReferralRewardUnfunded,
}

// Source builds sample payloads, asking the wallet through wallet for the events it sends.
type Source struct {
	wallet *upstream.Client
}

// New returns a Source that reads the wallet's samples through wallet.
func New(wallet *upstream.Client) *Source {
	return &Source{wallet: wallet}
}

// localSamples returns every sample this service builds for the app.
func localSamples(appID uuid.UUID) map[string]any {
	out := map[string]any{}
	for _, build := range local {
		maps.Copy(out, build(appID))
	}
	return out
}

// Testable lists, in catalogue order, the event types a test send can send a sample of; the wallet's only when the wallet is configured.
func (s *Source) Testable() []string {
	built := localSamples(uuid.Nil)
	out := []string{}
	for _, eventType := range credential.EventTypes() {
		_, isLocal := built[eventType]
		fromWallet := s.wallet.Configured() && slices.Contains(walletSent, eventType)
		if isLocal || fromWallet {
			out = append(out, eventType)
		}
	}
	return out
}

// Sample returns the payload a test of eventType sends for app.
func (s *Source) Sample(ctx context.Context, app model.App, eventType string) (json.RawMessage, error) {
	if data, ok := localSamples(app.PublicID)[eventType]; ok {
		body, err := json.Marshal(data)
		if err != nil {
			return nil, fmt.Errorf("eventsample: encoding %s: %w", eventType, err)
		}
		return body, nil
	}
	samples, err := walletapi.WebhookSamples(ctx, s.wallet, app.AppID)
	if err != nil {
		return nil, err
	}
	data, ok := samples[eventType]
	if !ok {
		return nil, httperror.Unprocessable("event_type has no sample to send")
	}
	return data, nil
}
