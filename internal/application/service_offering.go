// Holds the rules for what an app offers. A capability request is stored once and reopened only after a rejection; a
// product is on only while its capability is active; a market needs the catalog, its product set up and a cap within
// the venue limit and approved ceiling. Each change is one transaction with its audit event and a repeat writes nothing.
// MarketEnabler gives workers the same market rules in their own transaction.

package application

import (
	"context"
	"errors"
	"strings"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/uptrace/bun"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
)

// listCapabilities returns every capability an app has asked for.
func (s *service) listCapabilities(ctx context.Context, app model.App) ([]model.AppCapability, error) {
	return s.repo.capabilities(ctx, s.db, app.AppID)
}

// requestCapability asks platform staff for a capability; an existing row is returned as it is unless it was rejected, which reopens it.
func (s *service) requestCapability(ctx context.Context, app model.App, by caller, name string, evidence *string) (model.AppCapability, error) {
	if err := httpapi.RequireOpen(app); err != nil {
		return model.AppCapability{}, err
	}
	evidence = trimmed(evidence)
	now := store.Now()
	row := model.AppCapability{
		AppID:            app.AppID,
		Capability:       name,
		PlatformStatus:   statusPending,
		EvidenceRef:      evidence,
		RequestedBy:      by.userID,
		RequestedByActor: by.actorText(),
		RequestedAt:      now,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	var out model.AppCapability
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		added, err := s.repo.insertCapability(ctx, tx, &row)
		if err != nil {
			return err
		}
		event := audit.App(app.AppID, by.actor, actionCapabilityRequested, targetCapability, name)
		if added {
			out = row
			return audit.Record(ctx, tx, event.With(nil, newCapabilityResponse(row)))
		}
		cur, err := s.repo.capability(ctx, tx, app.AppID, name, true)
		if err != nil {
			return err
		}
		out = cur
		if cur.PlatformStatus != statusRejected {
			return nil
		}
		next := cur
		next.PlatformStatus = statusPending
		next.DecidedBy = nil
		next.DecidedAt = nil
		next.Reason = nil
		next.RequestedBy, next.RequestedByActor = by.userID, by.actorText()
		next.RequestedAt = now
		next.UpdatedAt = now
		if evidence != nil {
			next.EvidenceRef = evidence
		}
		if err := s.repo.reopenCapability(ctx, tx, next); err != nil {
			return err
		}
		out = next
		return audit.Record(ctx, tx, event.With(newCapabilityResponse(cur), newCapabilityResponse(next)))
	})
	return out, err
}

// listProducts returns every product row of an app.
func (s *service) listProducts(ctx context.Context, app model.App) ([]model.AppProduct, error) {
	return s.repo.products(ctx, s.db, app.AppID)
}

// setProduct switches a product on or off; switching on needs the matching capability to be active.
func (s *service) setProduct(ctx context.Context, app model.App, by caller, name string, enabled bool) (model.AppProduct, error) {
	if err := httpapi.RequireOpen(app); err != nil {
		return model.AppProduct{}, err
	}
	var out model.AppProduct
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		if err := s.requireCapability(ctx, tx, app.AppID, name, enabled); err != nil {
			return err
		}
		now := store.Now()
		row := model.AppProduct{AppID: app.AppID, Product: name, CreatedAt: now}
		cur, err := s.repo.product(ctx, tx, app.AppID, name, true)
		missing := errors.Is(err, store.ErrNotFound)
		if err != nil && !missing {
			return err
		}
		if !missing {
			row = cur
		}
		if !missing && cur.Enabled == enabled {
			out = cur
			return nil
		}
		row.Enabled = enabled
		row.UpdatedAt = now
		if enabled {
			row.EnabledAt = &now
			row.EnabledBy, row.EnabledByActor = by.userID, by.actorText()
		}
		if err := s.saveProduct(ctx, tx, row, missing); err != nil {
			return err
		}
		out = row
		action := actionProductDisabled
		if enabled {
			action = actionProductEnabled
		}
		event := audit.App(app.AppID, by.actor, action, targetProduct, name)
		if missing {
			return audit.Record(ctx, tx, event.With(nil, newProductResponse(row)))
		}
		return audit.Record(ctx, tx, event.With(newProductResponse(cur), newProductResponse(row)))
	})
	return out, err
}

// saveProduct writes a product row, as a new row when the app had none.
func (s *service) saveProduct(ctx context.Context, tx bun.IDB, row model.AppProduct, isNew bool) error {
	if !isNew {
		return s.repo.updateProduct(ctx, tx, row)
	}
	added, err := s.repo.insertProduct(ctx, tx, &row)
	if err != nil {
		return err
	}
	if !added {
		return httperror.Conflict("this product was changed at the same time; try again")
	}
	return nil
}

// listCatalog returns one page of the global market catalog.
func (s *service) listCatalog(ctx context.Context, f marketFilter, page store.Page) ([]model.Market, error) {
	return s.repo.catalog(ctx, s.db, f, page)
}

// listMarkets returns one page of the markets an app lists, together with their catalog rows.
func (s *service) listMarkets(ctx context.Context, app model.App, page store.Page) ([]model.AppMarket, map[uuid.UUID]model.Market, error) {
	rows, err := s.repo.appMarkets(ctx, s.db, app.AppID, page)
	if err != nil {
		return nil, nil, err
	}
	ids := make([]uuid.UUID, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.MarketID)
	}
	catalog, err := s.repo.marketsByID(ctx, s.db, ids)
	return rows, catalog, err
}

// setMarket lists or unlists a market in an app and sets the app's own leverage cap, which can only narrow what is allowed.
func (s *service) setMarket(ctx context.Context, app model.App, by caller, marketID uuid.UUID, req marketRequest) (model.AppMarket, model.Market, error) {
	var out model.AppMarket
	var market model.Market
	err := store.InTx(ctx, s.db, func(ctx context.Context, tx bun.Tx) error {
		var err error
		out, market, err = s.setMarketTx(ctx, tx, app, by.actor, marketID, req)
		return err
	})
	return out, market, err
}

// setMarketTx applies every rule of setting an app's market inside the caller's transaction and audits the change as actor.
func (s *service) setMarketTx(ctx context.Context, tx bun.IDB, app model.App, actor audit.Actor, marketID uuid.UUID, req marketRequest) (model.AppMarket, model.Market, error) {
	if err := httpapi.RequireOpen(app); err != nil {
		return model.AppMarket{}, model.Market{}, err
	}
	if err := checkLeverage(req.MaxLeverage); err != nil {
		return model.AppMarket{}, model.Market{}, err
	}
	enabled := *req.Enabled
	market, err := s.marketForApp(ctx, tx, app.AppID, marketID, req)
	if err != nil {
		return model.AppMarket{}, market, err
	}
	now := store.Now()
	row := model.AppMarket{AppID: app.AppID, MarketID: marketID, Product: market.Product, CreatedAt: now}
	cur, err := s.repo.appMarket(ctx, tx, app.AppID, marketID)
	missing := errors.Is(err, store.ErrNotFound)
	if err != nil && !missing {
		return model.AppMarket{}, market, err
	}
	if !missing {
		row = cur
	}
	if !missing && cur.Enabled == enabled && store.SameDecimal(cur.MaxLeverage, req.MaxLeverage) {
		return cur, market, nil
	}
	row.Enabled = enabled
	row.MaxLeverage = req.MaxLeverage
	row.UpdatedAt = now
	if err := s.saveMarket(ctx, tx, row, missing); err != nil {
		return model.AppMarket{}, market, err
	}
	event := audit.App(app.AppID, actor, actionMarketUpdated, targetMarket, marketID.String())
	if missing {
		return row, market, audit.Record(ctx, tx, event.With(nil, newAppMarketResponse(row, market)))
	}
	return row, market, audit.Record(ctx, tx, event.With(newAppMarketResponse(cur, market), newAppMarketResponse(row, market)))
}

// MarketEnabler lists catalog markets for apps through exactly the rules of PUT on an app market, for background workers.
type MarketEnabler struct {
	svc *service
}

// NewMarketEnabler returns a MarketEnabler over db.
func NewMarketEnabler(db *bun.DB) MarketEnabler {
	return MarketEnabler{svc: &service{db: db}}
}

// EnableTx lists the market for the app with the given leverage cap inside tx, audited as actor; a refusal is the same error PUT answers.
func (e MarketEnabler) EnableTx(ctx context.Context, tx bun.IDB, app model.App, actor audit.Actor, marketID uuid.UUID, maxLeverage *decimal.Decimal) (model.AppMarket, error) {
	enabled := true
	row, _, err := e.svc.setMarketTx(ctx, tx, app, actor, marketID, marketRequest{Enabled: &enabled, MaxLeverage: maxLeverage})
	return row, err
}

// marketForApp loads a catalog market and checks the app may list it with the asked leverage.
func (s *service) marketForApp(ctx context.Context, tx bun.IDB, appID int, marketID uuid.UUID, req marketRequest) (model.Market, error) {
	market, err := s.repo.market(ctx, tx, marketID)
	if errors.Is(err, store.ErrNotFound) {
		return market, httperror.NotFound("market not found")
	}
	if err != nil {
		return market, err
	}
	if *req.Enabled && market.Status == marketDelisted {
		return market, httperror.Unprocessable("this market is delisted and cannot be enabled")
	}
	_, err = s.repo.product(ctx, tx, appID, market.Product, true)
	if errors.Is(err, store.ErrNotFound) {
		return market, httperror.Unprocessable("the " + market.Product + " product has not been set up for this app; set it up first")
	}
	if err != nil {
		return market, err
	}
	if req.MaxLeverage == nil {
		return market, nil
	}
	if market.VenueMaxLeverage != nil && req.MaxLeverage.GreaterThan(*market.VenueMaxLeverage) {
		return market, httperror.Unprocessable("max_leverage is above what the venue allows on this market (" + market.VenueMaxLeverage.String() + ")")
	}
	return market, s.withinCeiling(ctx, tx, appID, market.Product, *req.MaxLeverage)
}

// saveMarket writes an app's market row, as a new row when the app did not list the market yet.
func (s *service) saveMarket(ctx context.Context, tx bun.IDB, row model.AppMarket, isNew bool) error {
	if !isNew {
		return s.repo.updateAppMarket(ctx, tx, row)
	}
	added, err := s.repo.insertAppMarket(ctx, tx, &row)
	if err != nil {
		return err
	}
	if !added {
		return httperror.Conflict("this market was changed at the same time; try again")
	}
	return nil
}

// trimmed returns the text without surrounding spaces, or nothing when it is absent or blank.
func trimmed(s *string) *string {
	if s == nil {
		return nil
	}
	t := strings.TrimSpace(*s)
	if t == "" {
		return nil
	}
	return &t
}
