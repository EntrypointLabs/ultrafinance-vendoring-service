// Defines the JSON bodies this package accepts and the reply it sends. A customer reply never carries the
// business's reference; an API key read also lists the customer's wallets. The helper functions copy database rows
// into these shapes.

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
