// Wires the wallet-backed routes under an organization's app: reads (including holdings per network and payouts
// waiting for the reserve signers) for any member, reward writes for operators,
// and adding or removing payout destinations for admins, each write with a second factor and a retry key.

package walletapi

import (
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// These are the URL parameters naming a referral reward and a payout destination.
const (
	rewardParam      = "reward_id"
	destinationParam = "destination_id"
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
		r.OrgApp.GET("/payout-approvals", h.payoutApprovals)
		reward := r.OrgApp.Group("/referral-rewards/:"+rewardParam, g.Role(authn.RoleOperator), g.MFA(), g.Idempotency())
		reward.POST("/paid", h.markPaid)
		reward.POST("/cancel", h.cancelReward)
		destination := r.OrgApp.Group("/payout-destinations", g.Role(authn.RoleAdmin), g.MFA(), g.Idempotency())
		destination.POST("", h.addDestination)
		destination.DELETE("/:"+destinationParam, h.removeDestination)
	}
}
