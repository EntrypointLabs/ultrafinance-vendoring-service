// Emails the people of the organization behind an app: owners when the wallet service adds a payout destination,
// someone changes the app's trusted networks or websites or saves a new trading fee, and the shared helpers
// every email row uses. Each
// email carries a retry key made of the row and the person, so a retried row never emails the same person twice.

package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/email"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the member role and statuses that decide who is emailed.
const (
	roleOwner    = "owner"
	roleAdmin    = "admin"
	statusActive = "active"
	timeLayout   = "2 Jan 2006 15:04 MST"
)

var errNoRecipients = errors.New("webhook: organization has no active member with the right role to email")

// destinationEvent is the part of the wallet service's payout destination event the email needs.
type destinationEvent struct {
	ID                 uuid.UUID `json:"id"`
	Kind               string    `json:"kind"`
	Label              string    `json:"label"`
	ChainID            *string   `json:"chain_id"`
	Address            *string   `json:"address"`
	Provider           *string   `json:"provider"`
	ProviderAccountRef *string   `json:"provider_account_ref"`
	ActiveFrom         time.Time `json:"active_from"`
	CreatedAt          time.Time `json:"created_at"`
}

// recipient is one person to email: their user id and address.
type recipient struct {
	ID    uuid.UUID `bun:"id"`
	Email string    `bun:"email"`
}

// emailOwners sends the new destination email to each active owner of the app's organization.
func (d *Dispatcher) emailOwners(ctx context.Context, row model.Outbox) error {
	var event destinationEvent
	if err := json.Unmarshal(row.Payload, &event); err != nil {
		return fmt.Errorf("webhook: reading payout destination event: %w", err)
	}
	app, org, err := d.appAndOrg(ctx, row.AppID)
	if err != nil {
		return err
	}
	data := map[string]any{
		"App":         app.Name,
		"Org":         org.DisplayName,
		"Destination": describe(event),
		"Kind":        event.Kind,
		"ActiveFrom":  event.ActiveFrom.UTC().Format(timeLayout),
		"At":          event.CreatedAt.UTC().Format(timeLayout),
	}
	return d.emailMembers(ctx, row, app.OrganizationID, email.PayoutDestinationAdded, data, roleOwner)
}

// emailAccessChanged tells each active owner that the app's trusted networks or websites changed, and who changed them.
func (d *Dispatcher) emailAccessChanged(ctx context.Context, row model.Outbox) error {
	var event credential.AccessEvent
	if err := json.Unmarshal(row.Payload, &event); err != nil {
		return fmt.Errorf("webhook: reading app access event: %w", err)
	}
	app, org, err := d.appAndOrg(ctx, row.AppID)
	if err != nil {
		return err
	}
	by, err := d.actorName(ctx, event.ActorType, event.ActorID)
	if err != nil {
		return err
	}
	data := map[string]any{
		"App":      app.Name,
		"Org":      org.DisplayName,
		"Networks": listOrAny(event.AllowedIPs),
		"Websites": listOrAny(event.AllowedOrigins),
		"By":       by,
		"At":       event.ChangedAt.UTC().Format(timeLayout),
	}
	return d.emailMembers(ctx, row, app.OrganizationID, email.AppAccessChanged, data, roleOwner)
}

// emailTradingFeeChanged tells each active owner that a new trading fee was saved for the app, when it applies and who saved it.
func (d *Dispatcher) emailTradingFeeChanged(ctx context.Context, row model.Outbox) error {
	var event credential.TradingFeeEvent
	if err := json.Unmarshal(row.Payload, &event); err != nil {
		return fmt.Errorf("webhook: reading trading fee event: %w", err)
	}
	app, org, err := d.appAndOrg(ctx, row.AppID)
	if err != nil {
		return err
	}
	by, err := d.actorName(ctx, event.ActorType, event.ActorID)
	if err != nil {
		return err
	}
	data := map[string]any{
		"App":   app.Name,
		"Org":   org.DisplayName,
		"Perps": tenthBpsAsPct(event.PerpFeeTenthBps),
		"Spot":  tenthBpsAsPct(event.SpotFeeTenthBps),
		"From":  event.EffectiveAt.UTC().Format(timeLayout),
		"By":    by,
		"At":    event.ChangedAt.UTC().Format(timeLayout),
	}
	return d.emailMembers(ctx, row, app.OrganizationID, email.AppTradingFeeChanged, data, roleOwner)
}

// tenthBpsAsPct writes a fee in tenths of a basis point as a percentage, such as 25 as "0.025%".
func tenthBpsAsPct(tenthBps int) string {
	return decimal.New(int64(tenthBps), -3).String() + "%"
}

// actorName names who made a change for an email: a console user's address, or UltraFinance for anyone else.
func (d *Dispatcher) actorName(ctx context.Context, actorType, actorID string) (string, error) {
	if actorType != audit.ActorConsoleUser {
		return "UltraFinance", nil
	}
	var address string
	err := d.db.NewSelect().Table("console_user").Column("email").Where("id = ?", actorID).Scan(ctx, &address)
	if err != nil {
		return "", fmt.Errorf("webhook: loading who made the change: %w", err)
	}
	return address, nil
}

// listOrAny joins a list for an email, or says that anything is allowed when it is empty.
func listOrAny(items []string) string {
	if len(items) == 0 {
		return "Any (no limit)"
	}
	return strings.Join(items, ", ")
}

// appAndOrg loads the app and the organization it belongs to.
func (d *Dispatcher) appAndOrg(ctx context.Context, appID int) (model.App, model.Organization, error) {
	var app model.App
	if err := d.db.NewSelect().Model(&app).Where("app_id = ?", appID).Scan(ctx); err != nil {
		return app, model.Organization{}, fmt.Errorf("webhook: loading app: %w", err)
	}
	var org model.Organization
	if err := d.db.NewSelect().Model(&org).Where("id = ?", app.OrganizationID).Scan(ctx); err != nil {
		return app, org, fmt.Errorf("webhook: loading organization: %w", err)
	}
	return app, org, nil
}

// emailMembers sends one named email to each active member holding one of roles, keyed by the row and the person so a retry never repeats one.
func (d *Dispatcher) emailMembers(ctx context.Context, row model.Outbox, organizationID int, name string, data map[string]any, roles ...string) error {
	people, err := d.members(ctx, organizationID, roles...)
	if err != nil {
		return err
	}
	var errs []error
	for _, p := range people {
		key := fmt.Sprintf("%s:%s:%s", row.Topic, row.ID, p.ID)
		if _, err := d.mail.Send(ctx, p.Email, key, name, data); err != nil {
			errs = append(errs, fmt.Errorf("member %s: %w", p.ID, err))
		}
	}
	return errors.Join(errs...)
}

// members returns the organization's active members holding one of roles who can still sign in.
func (d *Dispatcher) members(ctx context.Context, organizationID int, roles ...string) ([]recipient, error) {
	var out []recipient
	err := d.db.NewSelect().
		TableExpr("org_member AS m").
		Join("JOIN console_user AS u ON u.id = m.console_user_id").
		ColumnExpr("u.id, u.email").
		Where("m.organization_id = ?", organizationID).
		Where("m.role in (?)", bun.In(roles)).
		Where("m.status = ?", statusActive).
		Where("u.status = ?", statusActive).
		OrderExpr("u.id").
		Scan(ctx, &out)
	if err != nil {
		return nil, fmt.Errorf("webhook: listing members: %w", err)
	}
	if len(out) == 0 {
		return nil, errNoRecipients
	}
	return out, nil
}

// describe names a destination for people: its label and its address or bank provider.
func describe(e destinationEvent) string {
	switch {
	case e.Address != nil && e.ChainID != nil:
		return fmt.Sprintf("%s (%s on %s)", e.Label, *e.Address, *e.ChainID)
	case e.Provider != nil:
		return fmt.Sprintf("%s (bank account via %s)", e.Label, *e.Provider)
	default:
		return e.Label
	}
}
