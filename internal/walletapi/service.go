// Package walletapi makes the calls to the wallet's internal routes for one app.
package walletapi

import (
	"context"
	"net/http"
	"net/url"
	"strconv"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// These name the audit events of the reward writes and their target.
const (
	actionRewardPaid      = "referral_reward.marked_paid"
	actionRewardCancelled = "referral_reward.cancelled"
	targetReward          = "referral_reward"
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
	var out RewardView
	req := upstream.Request{
		Method:         http.MethodPost,
		Path:           appPath(appID, "/referral-rewards/"+url.PathEscape(rewardID)+"/"+w.path),
		Body:           body,
		IdempotencyKey: key,
	}
	if err := s.write.JSON(ctx, req, &out); err != nil {
		return RewardView{}, err
	}
	err := audit.Record(ctx, s.db, audit.App(appID, actor, w.action, targetReward, rewardID).With(nil, out))
	return out, err
}
