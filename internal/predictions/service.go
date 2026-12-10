// Package predictions lists and switches an app's prediction venues and fetches their markets and tickers from routing.
package predictions

import (
	"context"
	"net/http"
	"net/url"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// service holds the database and the routing client.
type service struct {
	db      *bun.DB
	routing *upstream.Client
}

// listVenues returns every offered venue for the app, off with no update time where nothing was saved.
func (s *service) listVenues(ctx context.Context, appID int) ([]VenueView, error) {
	saved, err := venuesOf(ctx, s.db, appID)
	if err != nil {
		return nil, err
	}
	out := make([]VenueView, 0, len(Venues))
	for _, v := range Venues {
		row, ok := saved[v]
		if !ok {
			out = append(out, VenueView{Venue: v, ComingSoon: IsComingSoon(v)})
			continue
		}
		out = append(out, newVenueView(row))
	}
	return out, nil
}

// setVenue switches one venue on or off and audits the change; the value it already has writes nothing.
func (s *service) setVenue(ctx context.Context, app model.App, actor audit.Actor, by *uuid.UUID, venue string, enabled bool) (VenueView, error) {
	if err := httpapi.RequireOpen(app); err != nil {
		return VenueView{}, err
	}
	if enabled && IsComingSoon(venue) {
		return VenueView{}, errComingSoon
	}
	var out VenueView
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		if err := lockVenues(ctx, tx, app.AppID); err != nil {
			return err
		}
		saved, err := venuesOf(ctx, tx, app.AppID)
		if err != nil {
			return err
		}
		cur, found := saved[venue]
		if found && cur.Enabled == enabled {
			out = newVenueView(cur)
			return nil
		}
		now := store.Now()
		row := model.AppPredictionVenue{AppID: app.AppID, Venue: venue, Enabled: enabled, UpdatedBy: by, UpdatedByActor: authn.ActorText(actor), CreatedAt: now, UpdatedAt: now}
		if err := saveVenue(ctx, tx, &row); err != nil {
			return err
		}
		out = newVenueView(row)
		action := actionVenueDisabled
		if enabled {
			action = actionVenueEnabled
		}
		before := VenueView{Venue: venue}
		if found {
			before = newVenueView(cur)
		}
		return audit.Record(ctx, tx, audit.App(app.AppID, actor, action, targetVenue, venue).With(before, out))
	})
	return out, err
}

// markets fetches one venue's market list from routing, passing on the page size and cursor.
func (s *service) markets(ctx context.Context, venue string, query url.Values) (upstream.Reply, error) {
	return s.routing.Do(ctx, upstream.Request{Method: http.MethodGet, Path: "/v1/" + url.PathEscape(venue) + "/markets", Query: query})
}

// ticker fetches one market's ticker from routing.
func (s *service) ticker(ctx context.Context, venue, symbol string) (upstream.Reply, error) {
	path := "/v1/" + url.PathEscape(venue) + "/markets/" + url.PathEscape(symbol) + "/ticker"
	return s.routing.Do(ctx, upstream.Request{Method: http.MethodGet, Path: path})
}
