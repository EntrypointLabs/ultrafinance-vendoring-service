// The reply shapes of the wallet-backed routes, with the same fields as the wallet's /v1 replies, and the request
// bodies of marking a reward paid and adding a payout destination.

package walletapi

import "github.com/google/uuid"

// These are the referral reward statuses the list may be narrowed to.
var rewardStatuses = []string{"pending", "payable", "paid", "released", "cancelled"}

// PayoutView is one payment to a payout destination from the treasury or from fee revenue; amount is in base units.
type PayoutView struct {
	ID             string `json:"id"`
	DestinationID  string `json:"destination_id"`
	Source         string `json:"source"`
	AssetID        int    `json:"asset_id"`
	Amount         string `json:"amount"`
	Status         string `json:"status"`
	FiatTransferID string `json:"fiat_transfer_id,omitempty"`
	FailureCode    string `json:"failure_code,omitempty"`
	CompletedAt    string `json:"completed_at,omitempty"`
	CreatedAt      string `json:"created_at"`
}

// DestinationView is one bank account or USDC address the business can be paid out to.
type DestinationView struct {
	ID                 string `json:"id"`
	Kind               string `json:"kind"`
	Label              string `json:"label"`
	ChainID            string `json:"chain_id,omitempty"`
	Address            string `json:"address,omitempty"`
	Provider           string `json:"provider,omitempty"`
	ProviderAccountRef string `json:"provider_account_ref,omitempty"`
	Status             string `json:"status"`
	ActiveFrom         string `json:"active_from"`
	RemovedAt          string `json:"removed_at,omitempty"`
	CreatedAt          string `json:"created_at"`
}

// RewardView is one referral reward; amount is in USDC base units.
type RewardView struct {
	ID                  string `json:"id"`
	ReferralID          string `json:"referral_id"`
	RecipientCustomerID string `json:"recipient_customer_id"`
	RecipientRole       string `json:"recipient_role"`
	Trigger             string `json:"trigger"`
	SourceRef           string `json:"source_ref,omitempty"`
	SettingsVersion     int    `json:"settings_version"`
	Amount              string `json:"amount"`
	CappedFrom          string `json:"capped_from,omitempty"`
	Status              string `json:"status"`
	HoldUntil           string `json:"hold_until,omitempty"`
	ReleasedAt          string `json:"released_at,omitempty"`
	PaidAt              string `json:"paid_at,omitempty"`
	PaidRef             string `json:"paid_ref,omitempty"`
	CancelledAt         string `json:"cancelled_at,omitempty"`
	CancelReason        string `json:"cancel_reason,omitempty"`
	MovementID          string `json:"movement_id,omitempty"`
	LedgerTransactionID string `json:"ledger_transaction_id,omitempty"`
	CreatedAt           string `json:"created_at"`
	UpdatedAt           string `json:"updated_at"`
}

// BalanceView is the app's money in one unit, each amount in base units.
type BalanceView struct {
	Unit           string `json:"unit"`
	Treasury       string `json:"treasury"`
	FeeRevenue     string `json:"fee_revenue"`
	HeldForPayouts string `json:"held_for_payouts"`
}

// TreasuryView lists the app's balances per unit.
type TreasuryView struct {
	Balances []BalanceView `json:"balances"`
}

// CustomerWalletView is one of a customer's wallets: its chain family (evm or solana) and the address trading takes as account.
type CustomerWalletView struct {
	CustomerID  uuid.UUID `json:"customer_id"`
	ChainFamily string    `json:"chain_family"`
	Address     string    `json:"address"`
}

// destinationRequest is the body of adding a payout destination: a bank account or a USDC address.
type destinationRequest struct {
	Kind               string `json:"kind" binding:"required,oneof=bank usdc"`
	Label              string `json:"label" binding:"required,min=1,max=100"`
	ChainID            string `json:"chain_id" binding:"omitempty,max=32"`
	Address            string `json:"address" binding:"omitempty,max=64"`
	Provider           string `json:"provider" binding:"omitempty,max=64"`
	ProviderAccountRef string `json:"provider_account_ref" binding:"omitempty,max=255"`
}

// walletDestinationRequest is the destination sent to the wallet with the console user who asked for it.
type walletDestinationRequest struct {
	destinationRequest
	RequestedBy uuid.UUID `json:"requested_by"`
}

// markPaidRequest is the business's own payment reference for a reward it paid itself.
type markPaidRequest struct {
	Reference string `json:"reference" binding:"max=200"`
}
