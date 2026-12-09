// Defines the JSON bodies this package accepts and the reply it sends. A customer reply never carries the
// business's reference; an API key read also lists the customer's wallets, and a console read their money. The
// helper functions copy database rows into these shapes.

package customer

import (
	"time"

	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// CreateRequest is what a business sends to register one of its customers.
type CreateRequest struct {
	Ref     string  `json:"ref" binding:"required,max=255"`
	Tier    *int16  `json:"tier" binding:"omitempty,min=0,max=9"`
	Country *string `json:"country" example:"US"`
}

// UpdateRequest changes a customer's tier, country or both and may say why; the console must give the reason. A field left out stays as it is and a null country clears it.
type UpdateRequest struct {
	Tier    *int16                   `json:"tier" binding:"omitempty,min=0,max=9"`
	Country httpapi.Nullable[string] `json:"country" swaggertype:"string" example:"US"`
	Reason  string                   `json:"reason" binding:"max=500"`
}

// CountryRequest sets the country a customer is in, or clears it with null.
type CountryRequest struct {
	Country *string `json:"country" example:"US"`
}

// FreezeRequest says why a customer is being frozen.
type FreezeRequest struct {
	ReasonCode string `json:"reason_code" binding:"required,max=64"`
}

// RiskStateRequest sets a customer's risk state and says why.
type RiskStateRequest struct {
	RiskState string `json:"risk_state" binding:"required,oneof=clear review blocked"`
	Reason    string `json:"reason" binding:"required,max=500"`
}

// Filter narrows a list of customers by status, risk state or the business's own reference.
type Filter struct {
	Status    string
	RiskState string
	Ref       string
}

// CustomerView is a customer as shown to callers; it never carries the business's reference.
type CustomerView struct {
	ID               uuid.UUID     `json:"id"`
	Status           string        `json:"status"`
	RiskState        string        `json:"risk_state"`
	Tier             int16         `json:"tier"`
	Country          *string       `json:"country" example:"US"`
	FirstSeenAt      time.Time     `json:"first_seen_at"`
	FrozenAt         *time.Time    `json:"frozen_at"`
	FrozenReasonCode *string       `json:"frozen_reason_code"`
	ClosedAt         *time.Time    `json:"closed_at"`
	ErasedAt         *time.Time    `json:"erased_at"`
	CreatedAt        time.Time     `json:"created_at"`
	UpdatedAt        time.Time     `json:"updated_at"`
	Wallets          *[]WalletView `json:"wallets,omitempty"`
	Figures          *FiguresView  `json:"figures,omitempty"`
}

// FiguresView is a customer's money for console users, in USDC base units: what the business allocated, what sits in their venue accounts, and what they traded in the last 30 days, null when a fill did not record it.
type FiguresView struct {
	Allocated string  `json:"allocated" example:"250000000"`
	Venue     string  `json:"venue" example:"248500000"`
	Volume30d *string `json:"volume_30d" example:"1250000000"`
}

// WalletView is one of a customer's active wallets: its chain family (evm or solana) and the address to send to trading as account.
type WalletView struct {
	ChainFamily string `json:"chain_family" example:"evm"`
	Address     string `json:"address" example:"0x52908400098527886e0f7030069857d2e4169ee7"`
}

// toView turns a customer row into the shape shown to callers.
func toView(c model.Customer) CustomerView {
	return CustomerView{
		ID:               c.ID,
		Status:           c.Status,
		RiskState:        c.RiskState,
		Tier:             c.Tier,
		Country:          c.Country,
		FirstSeenAt:      c.FirstSeenAt,
		FrozenAt:         c.FrozenAt,
		FrozenReasonCode: c.FrozenReasonCode,
		ClosedAt:         c.ClosedAt,
		ErasedAt:         c.ShreddedAt,
		CreatedAt:        c.CreatedAt,
		UpdatedAt:        c.UpdatedAt,
	}
}

// customerID returns the id of a customer row, used as the paging cursor.
func customerID(c model.Customer) uuid.UUID {
	return c.ID
}

// SampleEvents returns a realistic payload for each customer webhook, built the way the real ones are, for console test sends.
func SampleEvents(uuid.UUID) map[string]any {
	now := time.Now().UTC()
	joined := now.Add(-72 * time.Hour)
	active := model.Customer{ID: uuid.New(), Status: statusActive, RiskState: "clear", Tier: 1, FirstSeenAt: joined, CreatedAt: joined, UpdatedAt: joined}
	frozen, closed, updated := active, active, active
	code, country := "console_freeze", "US"
	frozen.Status, frozen.FrozenAt, frozen.FrozenReasonCode, frozen.UpdatedAt = statusFrozen, &now, &code, now
	closed.Status, closed.ClosedAt, closed.UpdatedAt = statusClosed, &now, now
	updated.Tier, updated.Country, updated.UpdatedAt = 2, &country, now
	return map[string]any{
		actionCreated: toView(active),
		actionUpdated: toView(updated),
		actionFrozen:  toView(frozen),
		actionClosed:  toView(closed),
	}
}
