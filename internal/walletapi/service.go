// Package walletapi makes the calls to the wallet's internal routes for one app, including the customer wallet lookup other packages share.
package walletapi

import (
	"context"
	"net/http"
	"net/url"
	"strconv"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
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

// treasury reads the app's balances per unit.
func (s *service) treasury(ctx context.Context, appID int) (TreasuryView, error) {
	var out TreasuryView
	err := s.read.JSON(ctx, upstream.Request{Method: http.MethodGet, Path: appPath(appID, "/treasury")}, &out)
	if out.Balances == nil {
		out.Balances = []BalanceView{}
	}
	return out, err
}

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
