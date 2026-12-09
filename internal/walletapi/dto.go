// The reply shapes of the wallet-backed routes, with the same fields as the wallet's /v1 replies, and the request
// bodies of marking a reward paid and adding a payout destination.

package walletapi

import "github.com/google/uuid"

// These are the referral reward statuses the list may be narrowed to.
var rewardStatuses = []string{"pending", "payable", "paid", "released", "cancelled"}

// PayoutView is one payment to a payout destination from the treasury or from fee revenue; amount is in base units, approvals_required is how many members must approve before it is sent and approved_at when the last of them did.
type PayoutView struct {
	ID                string `json:"id"`
	DestinationID     string `json:"destination_id"`
	Source            string `json:"source"`
	AssetID           int    `json:"asset_id"`
	Amount            string `json:"amount"`
	Status            string `json:"status"`
	FiatTransferID    string `json:"fiat_transfer_id,omitempty"`
	FailureCode       string `json:"failure_code,omitempty"`
	CompletedAt       string `json:"completed_at,omitempty"`
	CreatedAt         string `json:"created_at"`
	ApprovalsRequired int    `json:"approvals_required,omitempty"`
	ApprovedAt        string `json:"approved_at,omitempty"`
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

// NetworkView is what the app's customer wallets, venue accounts and deposit addresses hold on one chain, in base units of the unit.
type NetworkView struct {
	ChainID  string `json:"chain_id"`
	Unit     string `json:"unit"`
	Decimals int    `json:"decimals"`
	Held     string `json:"held"`
}

// NetworksView lists the app's holdings per chain and unit.
type NetworksView struct {
	Networks []NetworkView `json:"networks"`
}

// DecisionView is one member's answer to a payout waiting for the team's approval.
type DecisionView struct {
	DecidedBy     string `json:"decided_by"`
	DecidedByName string `json:"decided_by_name"`
	Decision      string `json:"decision"`
	CreatedAt     string `json:"created_at"`
}

// ApprovalView is an open payout: who asked for it, how far it is through the team's own approval, and how far its reserve transaction is through signing by UltraFinance's reserve signers.
type ApprovalView struct {
	PayoutView
	RequestedBy      string         `json:"requested_by"`
	RequestedByName  string         `json:"requested_by_name"`
	AwaitingApproval bool           `json:"awaiting_approval"`
	Decisions        []DecisionView `json:"decisions"`
	ProposalStatus   *string        `json:"proposal_status" extensions:"x-nullable"`
	Signatures       int            `json:"signatures"`
	Threshold        *int           `json:"threshold" extensions:"x-nullable"`
}

// ApprovalPolicyView is the app's rule for which payouts wait for the team's approval; updated_by and updated_at are null while none was ever saved.
type ApprovalPolicyView struct {
	ThresholdUSD      string  `json:"threshold_usd"`
	ApprovalsRequired int     `json:"approvals_required"`
	AdminsMayApprove  bool    `json:"admins_may_approve"`
	UpdatedBy         *string `json:"updated_by" extensions:"x-nullable"`
	UpdatedAt         *string `json:"updated_at" extensions:"x-nullable"`
}

// approvalPolicyRequest is the body for saving the approval rule; every field is required.
type approvalPolicyRequest struct {
	ThresholdUSD      string `json:"threshold_usd" binding:"required,max=40"`
	ApprovalsRequired *int   `json:"approvals_required" binding:"required,min=0,max=3"`
	AdminsMayApprove  *bool  `json:"admins_may_approve" binding:"required"`
}

// walletPolicyRequest is the approval rule sent to the wallet with the console user who saved it.
type walletPolicyRequest struct {
	approvalPolicyRequest
	RequestedBy uuid.UUID `json:"requested_by"`
}

// rejectRequest says why a payout is being rejected.
type rejectRequest struct {
	Reason string `json:"reason" binding:"max=500"`
}

// walletDecisionRequest is an approval or a rejection sent to the wallet with the console user who decided.
type walletDecisionRequest struct {
	DecidedBy uuid.UUID `json:"decided_by"`
	Reason    string    `json:"reason,omitempty"`
}

// ActivityFigures are the settled trades of one group: how many, by how many customers, the USDC traded (null when the group holds fills, which do not record it), the business's fees and the venue's fees, in USDC base units.
type ActivityFigures struct {
	Trades    int     `json:"trades"`
	Traders   int     `json:"traders"`
	Volume    *string `json:"volume" extensions:"x-nullable"`
	Fees      string  `json:"fees"`
	VenueFees string  `json:"venue_fees"`
}

// ProductActivity is the settled trades of one product: perps, spot, predictions or other.
type ProductActivity struct {
	Product string `json:"product"`
	ActivityFigures
}

// VenueActivity is the settled trades on one venue and the product they count as.
type VenueActivity struct {
	Venue   string `json:"venue"`
	Product string `json:"product"`
	ActivityFigures
}

// ActivityDay is one UTC day of settled trades: distinct traders that day and the figures per product that traded.
type ActivityDay struct {
	Date     string            `json:"date"`
	Traders  int               `json:"traders"`
	Products []ProductActivity `json:"products"`
}

// ActivityView is the app's settled trades in a window, as the wallet worked them out.
type ActivityView struct {
	From     string            `json:"from"`
	To       string            `json:"to"`
	Traders  int               `json:"traders"`
	Products []ProductActivity `json:"products"`
	Venues   []VenueActivity   `json:"venues"`
	Days     []ActivityDay     `json:"days"`
}
