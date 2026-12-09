// Package walletapi makes the calls to the wallet's internal routes for one app, including the customer wallet lookup other packages share.
package walletapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// These name the audit events of the reward and payout destination writes and their targets.
const (
	actionRewardPaid         = "referral_reward.marked_paid"
	actionRewardCancelled    = "referral_reward.cancelled"
	targetReward             = "referral_reward"
	actionDestinationAdded   = "payout_destination.created"
	actionDestinationRemoved = "payout_destination.removed"
	targetDestination        = "payout_destination"
	actionPolicyUpdated      = "payout_approval_policy.updated"
	targetPolicy             = "payout_approval_policy"
	actionPayoutApproved     = "payout_approval.approved"
	actionPayoutRejected     = "payout_approval.rejected"
	targetPayout             = "payout"
	actionDepositAddresses   = "deposit_addresses.created"
	actionPayoutRequested    = "payout.requested"
	targetDepositAddresses   = "deposit_addresses"
)

// service holds the database for the audit trail and the wallet clients for reads and for writes.
type service struct {
	db    *bun.DB
	read  *upstream.Client
	write *upstream.Client
}

// appPath is the wallet's internal path for one app's resource.
func appPath(appID int, rest string) string {
	return "/internal/v1/apps/" + strconv.Itoa(appID) + rest
}

// list reads one page of an app's resource from the wallet.
func list[T any](ctx context.Context, c *upstream.Client, appID int, rest string, query url.Values) (httpapi.List[T], error) {
	var out httpapi.List[T]
	err := c.JSON(ctx, upstream.Request{Method: http.MethodGet, Path: appPath(appID, rest), Query: query}, &out)
	if out.Items == nil {
		out.Items = []T{}
	}
	return out, err
}

// payouts reads one page of the app's payouts.
func (s *service) payouts(ctx context.Context, appID int, query url.Values) (httpapi.List[PayoutView], error) {
	return list[PayoutView](ctx, s.read, appID, "/payouts", query)
}

// destinations reads one page of the app's payout destinations.
func (s *service) destinations(ctx context.Context, appID int, query url.Values) (httpapi.List[DestinationView], error) {
	return list[DestinationView](ctx, s.read, appID, "/payout-destinations", query)
}

// rewards reads one page of the app's referral rewards.
func (s *service) rewards(ctx context.Context, appID int, query url.Values) (httpapi.List[RewardView], error) {
	return list[RewardView](ctx, s.read, appID, "/referral-rewards", query)
}

// CustomerWallets reads the active wallets of the given customers of an app, or none when the wallet service is not configured.
func CustomerWallets(ctx context.Context, c *upstream.Client, appID int, customerIDs []uuid.UUID) ([]CustomerWalletView, error) {
	if !c.Configured() || len(customerIDs) == 0 {
		return nil, nil
	}
	query := url.Values{}
	for _, id := range customerIDs {
		query.Add("customer_id", id.String())
	}
	out, err := list[CustomerWalletView](ctx, c, appID, "/customer-wallets", query)
	return out.Items, err
}

// CustomerFigures reads the balances and 30-day volume of the given customers of an app, or none when the wallet service is not configured.
func CustomerFigures(ctx context.Context, c *upstream.Client, appID int, customerIDs []uuid.UUID) ([]CustomerFiguresView, error) {
	if !c.Configured() || len(customerIDs) == 0 {
		return nil, nil
	}
	query := url.Values{}
	for _, id := range customerIDs {
		query.Add("customer_id", id.String())
	}
	out, err := list[CustomerFiguresView](ctx, c, appID, "/customer-figures", query)
	return out.Items, err
}

// WebhookSamples reads the wallet's sample payload for each webhook event it sends, or none when the wallet service is not configured.
func WebhookSamples(ctx context.Context, c *upstream.Client, appID int) (map[string]json.RawMessage, error) {
	if !c.Configured() {
		return map[string]json.RawMessage{}, nil
	}
	var out samplesView
	err := c.JSON(ctx, upstream.Request{Method: http.MethodGet, Path: appPath(appID, "/webhook-samples")}, &out)
	return out.Events, err
}

// Treasury reads the app's balances per unit from the wallet.
func Treasury(ctx context.Context, c *upstream.Client, appID int) (TreasuryView, error) {
	var out TreasuryView
	err := c.JSON(ctx, upstream.Request{Method: http.MethodGet, Path: appPath(appID, "/treasury")}, &out)
	if out.Balances == nil {
		out.Balances = []BalanceView{}
	}
	return out, err
}

// TradingActivity reads the app's settled trades from from up to to from the wallet.
func TradingActivity(ctx context.Context, c *upstream.Client, appID int, from, to time.Time) (ActivityView, error) {
	var out ActivityView
	err := c.JSON(ctx, upstream.Request{Method: http.MethodGet, Path: appPath(appID, "/trading-activity"), Query: window(from, to)}, &out)
	out.Products = orEmpty(out.Products)
	out.Venues = orEmpty(out.Venues)
	out.Days = orEmpty(out.Days)
	return out, err
}

// window is the from and to query of a wallet read over a window.
func window(from, to time.Time) url.Values {
	return url.Values{"from": {from.UTC().Format(time.RFC3339)}, "to": {to.UTC().Format(time.RFC3339)}}
}

// OpenInterest reads the app's customers' open perp positions, and the days from from up to to the wallet read them, from the wallet.
func OpenInterest(ctx context.Context, c *upstream.Client, appID int, from, to time.Time) (OpenInterestView, error) {
	var out OpenInterestView
	err := c.JSON(ctx, upstream.Request{Method: http.MethodGet, Path: appPath(appID, "/open-interest"), Query: window(from, to)}, &out)
	out.Venues = orEmpty(out.Venues)
	out.Markets = orEmpty(out.Markets)
	out.Days = orEmpty(out.Days)
	return out, err
}

// Liquidations reads the app's customers' liquidations from from up to to from the wallet.
func Liquidations(ctx context.Context, c *upstream.Client, appID int, from, to time.Time) (LiquidationsView, error) {
	var out LiquidationsView
	err := c.JSON(ctx, upstream.Request{Method: http.MethodGet, Path: appPath(appID, "/liquidations"), Query: window(from, to)}, &out)
	out.Venues = orEmpty(out.Venues)
	out.Markets = orEmpty(out.Markets)
	out.Days = orEmpty(out.Days)
	out.Recent = orEmpty(out.Recent)
	return out, err
}

// Cohorts reads the app's customers grouped by signup week or month, from the period holding from up to to, from the wallet.
func Cohorts(ctx context.Context, c *upstream.Client, appID int, from, to time.Time, period string) (CohortsView, error) {
	var out CohortsView
	query := window(from, to)
	query.Set("period", period)
	err := c.JSON(ctx, upstream.Request{Method: http.MethodGet, Path: appPath(appID, "/cohorts"), Query: query}, &out)
	out.Cohorts = orEmpty(out.Cohorts)
	return out, err
}

// orEmpty returns an empty list in place of a missing one, so the reply shows [] rather than null.
func orEmpty[T any](items []T) []T {
	if items == nil {
		return []T{}
	}
	return items
}

// treasury reads the app's balances per unit.
func (s *service) treasury(ctx context.Context, appID int) (TreasuryView, error) {
	return Treasury(ctx, s.read, appID)
}

// activity reads one page of the transactions that changed the app's money.
func (s *service) activity(ctx context.Context, appID int, query url.Values) (httpapi.List[TreasuryActivityView], error) {
	return list[TreasuryActivityView](ctx, s.read, appID, "/treasury/activity", query)
}

// unattributed reads one page of the transfers that reached the app's addresses but were not credited.
func (s *service) unattributed(ctx context.Context, appID int, query url.Values) (httpapi.List[UnattributedView], error) {
	return list[UnattributedView](ctx, s.read, appID, "/unattributed", query)
}

// depositAddresses reads the app's deposit addresses without making any.
func (s *service) depositAddresses(ctx context.Context, appID int) (DepositAddressesView, error) {
	out, err := list[DepositAddressView](ctx, s.read, appID, "/deposit-addresses", nil)
	return DepositAddressesView{Items: out.Items}, err
}

// createDepositAddresses asks the wallet to make the app's missing deposit addresses, then records who asked.
func (s *service) createDepositAddresses(ctx context.Context, appID int, actor audit.Actor, key string) (DepositAddressesView, error) {
	req := upstream.Request{Method: http.MethodPost, Path: appPath(appID, "/deposit-addresses"), IdempotencyKey: key}
	out, err := send[DepositAddressesView](ctx, s, appID, actor, req, actionDepositAddresses, targetDepositAddresses, func(DepositAddressesView) string { return strconv.Itoa(appID) })
	if out.Items == nil {
		out.Items = []DepositAddressView{}
	}
	return out, err
}

// networks reads what the app holds per chain.
func (s *service) networks(ctx context.Context, appID int) (NetworksView, error) {
	var out NetworksView
	err := s.read.JSON(ctx, upstream.Request{Method: http.MethodGet, Path: appPath(appID, "/networks")}, &out)
	if out.Networks == nil {
		out.Networks = []NetworkView{}
	}
	return out, err
}

// approvals reads the app's open payouts with their approvals and signing progress, naming the console users in them.
func (s *service) approvals(ctx context.Context, appID int) (httpapi.List[ApprovalView], error) {
	out, err := list[ApprovalView](ctx, s.read, appID, "/payout-approvals", nil)
	if err != nil {
		return out, err
	}
	for i := range out.Items {
		if err := s.named(ctx, &out.Items[i]); err != nil {
			return out, err
		}
	}
	return out, nil
}

// named fills in the names of the console user who asked for a payout and of those who approved or rejected it.
func (s *service) named(ctx context.Context, a *ApprovalView) error {
	if a.Decisions == nil {
		a.Decisions = []DecisionView{}
	}
	ids := []string{a.RequestedBy}
	for _, d := range a.Decisions {
		ids = append(ids, d.DecidedBy)
	}
	names, err := consoleUserNames(ctx, s.db, ids)
	if err != nil {
		return err
	}
	a.RequestedByName = names[a.RequestedBy]
	for i := range a.Decisions {
		a.Decisions[i].DecidedByName = names[a.Decisions[i].DecidedBy]
	}
	return nil
}

// approvalPolicy reads the app's rule for which payouts wait for the team's approval.
func (s *service) approvalPolicy(ctx context.Context, appID int) (ApprovalPolicyView, error) {
	var out ApprovalPolicyView
	err := s.read.JSON(ctx, upstream.Request{Method: http.MethodGet, Path: appPath(appID, policyPath)}, &out)
	return out, err
}

// saveApprovalPolicy asks the wallet to store the approval rule, once the organization has enough people who may approve, then records who saved it.
func (s *service) saveApprovalPolicy(ctx context.Context, org model.Organization, appID int, actor audit.Actor, body walletPolicyRequest, key string) (ApprovalPolicyView, error) {
	needed := *body.ApprovalsRequired
	if needed > 0 {
		approvers, err := countApprovers(ctx, s.db, org.ID, *body.AdminsMayApprove)
		if err != nil {
			return ApprovalPolicyView{}, err
		}
		if approvers <= needed {
			return ApprovalPolicyView{}, httperror.Unprocessable(fmt.Sprintf("%d approvals need at least %d people who may approve, since nobody approves a payout made with their own API key; this organization has %d", needed, needed+1, approvers))
		}
	}
	req := upstream.Request{Method: http.MethodPut, Path: appPath(appID, policyPath), Body: body, IdempotencyKey: key}
	return send[ApprovalPolicyView](ctx, s, appID, actor, req, actionPolicyUpdated, targetPolicy, func(ApprovalPolicyView) string { return strconv.Itoa(appID) })
}

// decide asks the wallet to record a member's approval or rejection of a payout, names the people in the reply and records who decided.
func (s *service) decide(ctx context.Context, appID int, actor audit.Actor, payoutID string, w decisionWrite, body walletDecisionRequest, key string) (ApprovalView, error) {
	req := upstream.Request{Method: http.MethodPost, Path: appPath(appID, "/payouts/"+url.PathEscape(payoutID)+"/"+w.path), Body: body, IdempotencyKey: key}
	out, err := send[ApprovalView](ctx, s, appID, actor, req, w.action, targetPayout, func(ApprovalView) string { return payoutID })
	if err != nil {
		return out, err
	}
	return out, s.named(ctx, &out)
}

// decisionWrite is one decision on a payout: the wallet path ending and the audit action it records.
type decisionWrite struct {
	path   string
	action string
}

// policyPath is the wallet's path ending for an app's approval rule.
const policyPath = "/payout-approval-policy"

// rewardWrite is one reward write: the wallet path ending and the audit action it records.
type rewardWrite struct {
	path   string
	action string
}

// rewardAction asks the wallet to mark a reward paid or cancel it with the derived retry key, then records which console user did it.
func (s *service) rewardAction(ctx context.Context, appID int, actor audit.Actor, rewardID string, w rewardWrite, body any, key string) (RewardView, error) {
	req := upstream.Request{
		Method:         http.MethodPost,
		Path:           appPath(appID, "/referral-rewards/"+url.PathEscape(rewardID)+"/"+w.path),
		Body:           body,
		IdempotencyKey: key,
	}
	return send[RewardView](ctx, s, appID, actor, req, w.action, targetReward, func(RewardView) string { return rewardID })
}

// requestPayout asks the wallet to make a payout for the console user, then records who asked for it.
func (s *service) requestPayout(ctx context.Context, appID int, actor audit.Actor, body walletPayoutRequest, key string) (PayoutView, error) {
	req := upstream.Request{Method: http.MethodPost, Path: appPath(appID, "/payouts"), Body: body, IdempotencyKey: key}
	return send[PayoutView](ctx, s, appID, actor, req, actionPayoutRequested, targetPayout, func(p PayoutView) string { return p.ID })
}

// addDestination asks the wallet to add a payout destination for the console user, then records who added it.
func (s *service) addDestination(ctx context.Context, appID int, actor audit.Actor, body walletDestinationRequest, key string) (DestinationView, error) {
	req := upstream.Request{Method: http.MethodPost, Path: appPath(appID, "/payout-destinations"), Body: body, IdempotencyKey: key}
	return send[DestinationView](ctx, s, appID, actor, req, actionDestinationAdded, targetDestination, func(d DestinationView) string { return d.ID })
}

// removeDestination asks the wallet to remove a payout destination, then records who removed it.
func (s *service) removeDestination(ctx context.Context, appID int, actor audit.Actor, destinationID, key string) (DestinationView, error) {
	req := upstream.Request{Method: http.MethodDelete, Path: appPath(appID, "/payout-destinations/"+url.PathEscape(destinationID)), IdempotencyKey: key}
	return send[DestinationView](ctx, s, appID, actor, req, actionDestinationRemoved, targetDestination, func(DestinationView) string { return destinationID })
}

// send makes one write to the wallet and records it in the app's audit trail under the id that idOf reads from the reply.
func send[T any](ctx context.Context, s *service, appID int, actor audit.Actor, req upstream.Request, action, target string, idOf func(T) string) (T, error) {
	var out T
	if err := s.write.JSON(ctx, req, &out); err != nil {
		var zero T
		return zero, err
	}
	err := audit.Record(ctx, s.db, audit.App(appID, actor, action, target, idOf(out)).With(nil, out))
	return out, err
}
