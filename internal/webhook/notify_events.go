// Emails the people of the organization behind an app about the rows that have no webhook of their own shape: a secret
// key created or revoked, signing paused or resumed, the app suspended, a product restricted or restored and staff
// opening access. Owners and admins get each one, except staff access, which goes to owners only. Every email carries the row and the person as its retry key, like the ones in notify.go.

package webhook

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/email"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the capability whose restored email is its own, the status of a product that is not restricted and the access that lets staff change data.
const (
	capabilityCopyTrading = "copy_trading"
	statusActive          = "active"
	grantWrite            = "write"
)

// productNames are the names emails give the products an app can offer.
var productNames = map[string]string{"perps": "Perps", "spot": "Spot", "predictions": "Predictions", capabilityCopyTrading: "Copy trading"}

// appEmails are the emails about a change to the app itself, by the topic that asks for them.
var appEmails = map[string]string{
	credential.SigningPausedEmailTopic:  email.SigningPaused,
	credential.SigningResumedEmailTopic: email.SigningResumed,
	credential.SuspendedEmailTopic:      email.AppSuspended,
}

// appEvent reads a row's payload into event and returns the app with the data every email starts from: the names of the app and its organization.
func (d *Dispatcher) appEvent(ctx context.Context, row model.Outbox, event any) (model.App, map[string]any, error) {
	if err := json.Unmarshal(row.Payload, event); err != nil {
		return model.App{}, nil, fmt.Errorf("webhook: reading %s event: %w", row.Topic, err)
	}
	app, org, err := d.appAndOrg(ctx, row.AppID)
	if err != nil {
		return model.App{}, nil, err
	}
	return app, map[string]any{"App": app.Name, "Org": org.DisplayName}, nil
}

// emailKey tells every owner and admin that a secret key of the app was created or revoked, and by whom.
func (d *Dispatcher) emailKey(ctx context.Context, row model.Outbox) error {
	var event credential.KeyEmail
	app, data, err := d.appEvent(ctx, row, &event)
	if err != nil {
		return err
	}
	by, err := d.actorName(ctx, event.ActorType, event.ActorID)
	if err != nil {
		return err
	}
	data["Key"], data["Label"], data["Actor"] = event.KeyID, event.Label, by
	data["Scopes"] = strings.Join(event.Scopes, ", ")
	data["AllowedFrom"] = listOrAny(event.AllowedIPs)
	data["Why"] = event.Reason
	data["At"] = email.FormatTime(event.At.UTC())
	name := email.APIKeyCreated
	if row.Topic == credential.KeyRevokedEmailTopic {
		name = email.APIKeyRevoked
	}
	return d.emailMembers(ctx, row, app.OrganizationID, name, data, roleOwner, roleAdmin)
}

// emailAppChange tells every owner and admin that the app was suspended or its signing paused or resumed, by whom and why.
func (d *Dispatcher) emailAppChange(ctx context.Context, row model.Outbox) error {
	var event credential.AppChangeEmail
	app, data, err := d.appEvent(ctx, row, &event)
	if err != nil {
		return err
	}
	by, err := d.actorName(ctx, event.ActorType, event.ActorID)
	if err != nil {
		return err
	}
	data["Actor"], data["Why"] = by, event.Reason
	data["At"] = email.FormatTime(event.At.UTC())
	if event.PausedAt != nil {
		data["PausedFor"] = event.At.Sub(*event.PausedAt).Round(time.Second).String()
	}
	return d.emailMembers(ctx, row, app.OrganizationID, appEmails[row.Topic], data, roleOwner, roleAdmin)
}

// emailCapability tells every owner and admin that staff restricted a product for the app or lifted the restriction; copy trading has its own restored email.
func (d *Dispatcher) emailCapability(ctx context.Context, row model.Outbox) error {
	var event credential.CapabilityEmail
	app, data, err := d.appEvent(ctx, row, &event)
	if err != nil {
		return err
	}
	data["Capability"] = productNames[event.Capability]
	data["Why"] = event.Reason
	data["Countries"] = strings.Join(event.Jurisdictions, ", ")
	data["At"] = email.FormatTime(event.At.UTC())
	if event.MaxLeverage != nil {
		data["LeverageLimit"] = event.MaxLeverage.String() + "x"
	}
	name := email.CapabilityRestricted
	switch {
	case event.Status == statusActive && event.Capability == capabilityCopyTrading:
		name = email.CapabilityRestoredCopyTrading
	case event.Status == statusActive:
		name = email.CapabilityRestored
	}
	return d.emailMembers(ctx, row, app.OrganizationID, name, data, roleOwner, roleAdmin)
}

// emailStaffAccess tells every owner that staff opened time-limited access to the app's data, why and until when.
func (d *Dispatcher) emailStaffAccess(ctx context.Context, row model.Outbox) error {
	var event credential.StaffAccessEmail
	app, data, err := d.appEvent(ctx, row, &event)
	if err != nil {
		return err
	}
	data["StaffRole"] = event.StaffRole + " staff"
	data["Access"] = "Read only"
	if event.Scope == grantWrite {
		data["Access"] = "Read and write"
	}
	data["Why"], data["Ticket"] = event.Reason, event.TicketRef
	data["EndsAt"] = email.FormatTime(event.ExpiresAt.UTC())
	return d.emailMembers(ctx, row, app.OrganizationID, email.StaffAccess, data, roleOwner)
}
