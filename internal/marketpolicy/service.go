// Package marketpolicy tells businesses about new markets and lists them for their apps when asked. Saving a policy is
// one transaction with its audit event, and saving the policy already in place writes nothing. The new markets list
// joins each market the sync listed recently with the app's decisions and its own setting, ranks them in Go and offers the existing PUT on the app market to list one.
package marketpolicy

import (
	"context"
	"fmt"
	"time"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// policiesOf returns the app's policy for every product, the default where it saved none.
func (w *Worker) policiesOf(ctx context.Context, appID int) ([]PolicyView, error) {
	rows, err := appPolicies(ctx, w.db, appID)
	if err != nil {
		return nil, err
	}
	out := make([]PolicyView, 0, len(products))
	for _, product := range products {
		view := newPolicyView(defaultPolicy(appID, product), false)
		for _, r := range rows {
			if r.Product == product {
				view = newPolicyView(r, true)
			}
		}
		out = append(out, view)
	}
	return out, nil
}

// savePolicy saves an app's policy for one product and audits the change; the same policy again writes nothing.
func (w *Worker) savePolicy(ctx context.Context, app model.App, actor audit.Actor, by *uuid.UUID, req PolicyRequest) (PolicyView, error) {
	row, err := checkPolicy(app.AppID, req)
	if err != nil {
		return PolicyView{}, err
	}
	var out PolicyView
	err = store.InTx(ctx, w.db, func(ctx context.Context, tx bun.Tx) error {
		if err := lockApp(ctx, tx, app.AppID); err != nil {
			return err
		}
		cur, err := policyOf(ctx, tx, app.AppID, row.Product)
		if err != nil {
			return err
		}
		saved := !cur.CreatedAt.IsZero()
		if saved && samePolicy(cur, row) {
			out = newPolicyView(cur, true)
			return nil
		}
		now := store.Now()
		row.UpdatedBy, row.UpdatedByActor, row.CreatedAt, row.UpdatedAt = by, authn.ActorText(actor), now, now
		if saved {
			row.CreatedAt = cur.CreatedAt
		}
		if err := savePolicy(ctx, tx, &row); err != nil {
			return err
		}
		out = newPolicyView(row, true)
		event := audit.App(app.AppID, actor, actionPolicySaved, targetPolicy, row.Product)
		return audit.Record(ctx, tx, event.With(newPolicyView(cur, saved), out))
	})
	return out, err
}

// newList is what the new markets list is asked for.
type newList struct {
	Filter newFilter
	Limit  int
	Org    string
	App    string
}

// listNew returns the markets the sync listed recently, ranked, each with the app's decisions, its own setting and the request that lists it, and how many match in all.
func (w *Worker) listNew(ctx context.Context, app model.App, q newList) (NewMarketList, error) {
	items, err := w.newViews(ctx, app, q)
	if err != nil {
		return NewMarketList{}, err
	}
	list := NewMarketList{Items: items}
	if list.Total, err = countNewMarkets(ctx, w.db, q.Filter); err != nil {
		return NewMarketList{}, err
	}
	if list.Listed7d, err = w.countSince(ctx, q.Filter, weekDays); err != nil {
		return NewMarketList{}, err
	}
	if list.Listed24h, err = w.countSince(ctx, q.Filter, 1); err != nil {
		return NewMarketList{}, err
	}
	return list, nil
}

// weekDays is how many days back the new markets reply counts as this week.
const weekDays = 7

// countSince returns how many markets match the filter within the last days, never reaching back past the filter's own time.
func (w *Worker) countSince(ctx context.Context, f newFilter, days int) (int, error) {
	if since := w.since(days); since.After(f.Since) {
		f.Since = since
	}
	return countNewMarkets(ctx, w.db, f)
}

// newViews returns the top ranked markets the sync listed recently, each with the app's decisions, its own setting and the request that lists it.
func (w *Worker) newViews(ctx context.Context, app model.App, q newList) ([]NewMarketView, error) {
	rows, err := newMarkets(ctx, w.db, q.Filter)
	if err != nil {
		return nil, err
	}
	ids := make([]uuid.UUID, 0, len(rows))
	items := make([]ranked, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.ID)
		items = append(items, ranked{market: r.Market, firstSeen: r.ListedAt})
	}
	rank(items)
	decisions, err := marketDecisions(ctx, w.db, ids, app.AppID)
	if err != nil {
		return nil, err
	}
	own, err := appMarkets(ctx, w.db, app.AppID, ids)
	if err != nil {
		return nil, err
	}
	ceilings, err := w.appCandidates(ctx, app.AppID)
	if err != nil {
		return nil, err
	}
	out := make([]NewMarketView, 0, min(len(items), q.Limit))
	for _, it := range items[:min(len(items), q.Limit)] {
		m := it.market
		view := NewMarketView{Market: newMarketView(m), ListedAt: it.firstSeen, Decisions: []DecisionView{}}
		for _, d := range decisions {
			if d.MarketID == m.ID {
				view.Decisions = append(view.Decisions, newDecisionView(d))
			}
		}
		row, set := own[m.ID]
		if set {
			view.AppMarket = &AppMarketView{Enabled: row.Enabled, MaxLeverage: row.MaxLeverage}
		}
		if m.Status != model.MarketDelisted && (!set || !row.Enabled) {
			view.Enable = &EnableAction{
				Method: "PUT",
				Path:   fmt.Sprintf(marketPathTemplate, q.Org, q.App, m.ID),
				Body:   EnableBody{Enabled: true, MaxLeverage: defaultCap(ceilings[m.Product], m)},
			}
		}
		out = append(out, view)
	}
	return out, nil
}

// appCandidates returns, by product, what the app may do with each product it set up.
func (w *Worker) appCandidates(ctx context.Context, appID int) (map[string]candidate, error) {
	out := map[string]candidate{}
	for _, product := range products {
		rows, err := candidates(ctx, w.db, product, appID)
		if err != nil {
			return nil, err
		}
		for _, c := range rows {
			out[product] = c
		}
	}
	return out, nil
}

// events returns one page of listed events in one state.
func (w *Worker) events(ctx context.Context, status string, limit int) ([]EventView, error) {
	rows, err := listEvents(ctx, w.db, status, limit)
	if err != nil {
		return nil, err
	}
	out := make([]EventView, 0, len(rows))
	for _, r := range rows {
		out = append(out, newEventView(r))
	}
	return out, nil
}

// since returns the start of a window of the given number of days back from now.
func (w *Worker) since(days int) time.Time {
	return w.now().AddDate(0, 0, -days)
}
