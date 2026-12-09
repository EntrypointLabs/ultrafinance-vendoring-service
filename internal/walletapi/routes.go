// Wires the wallet-backed routes under an organization's app: reads (including holdings per network, treasury
// activity, deposit addresses, unattributed deposits and payouts waiting for the reserve signers) for any member,
// reward writes for operators, and making deposit addresses, requesting payouts or adding or removing payout
// destinations for admins, each write with a second factor and a retry key.

package walletapi

import (
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// These are the URL parameters naming a referral reward, a payout destination and a payout.
const (
	rewardParam      = "reward_id"
	destinationParam = "destination_id"
	payoutParam      = "payout_id"
)

// Register returns the module that adds the wallet-backed routes, reading through read and writing through write.
func Register(read, write *upstream.Client) httpapi.Module {
	return func(d httpapi.Deps, r httpapi.Routes) {
		h := &handler{d: d, svc: &service{db: d.DB.DB, read: read, write: write}}
		g := r.Guards
		r.OrgApp.GET("/payouts", h.listPayouts)
		r.OrgApp.GET("/payout-destinations", h.listDestinations)
		r.OrgApp.GET("/referral-rewards", h.listRewards)
		r.OrgApp.GET("/treasury", h.treasury)
		r.OrgApp.GET("/treasury/networks", h.treasuryNetworks)
		r.OrgApp.GET("/treasury/activity", h.treasuryActivity)
		r.OrgApp.GET("/treasury/unattributed", h.listUnattributed)
		r.OrgApp.GET("/treasury/deposit-addresses", h.listDepositAddresses)
		r.OrgApp.POST("/treasury/deposit-addresses", g.Role(authn.RoleAdmin), g.MFA(), g.Idempotency(), h.createDepositAddresses)
		r.OrgApp.GET("/payout-approvals", h.payoutApprovals)
		reward := r.OrgApp.Group("/referral-rewards/:"+rewardParam, g.Role(authn.RoleOperator), g.MFA(), g.Idempotency())
		reward.POST("/paid", h.markPaid)
		reward.POST("/cancel", h.cancelReward)
		r.OrgApp.GET("/payout-approval-policy", h.getApprovalPolicy)
		r.OrgApp.PUT("/payout-approval-policy", g.Role(authn.RoleOwner), g.MFA(), g.Idempotency(), h.saveApprovalPolicy)
		r.OrgApp.POST("/payouts", g.Role(authn.RoleAdmin), g.MFA(), g.Idempotency(), h.requestPayout)
		decision := r.OrgApp.Group("/payouts/:"+payoutParam, g.Role(authn.RoleAdmin), g.MFA(), g.Idempotency())
		decision.POST("/approve", h.approvePayout)
		decision.POST("/reject", h.rejectPayout)
		destination := r.OrgApp.Group("/payout-destinations", g.Role(authn.RoleAdmin), g.MFA(), g.Idempotency())
		destination.POST("", h.addDestination)
		destination.DELETE("/:"+destinationParam, h.removeDestination)
	}
}
