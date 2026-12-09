// Holds the handlers every kind of caller shares: create, get, list, update, country, freeze and risk state. The app comes from the sign-in checks, or, for another backend service, from the app id in
// the URL. Each handler reads the id and body, calls the one shared service and writes the customer back.

package customer

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/store"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/walletapi"
)

// customerParam is the URL parameter name that carries the customer id.
const customerParam = "customer_id"

// handler serves the customer routes for every kind of caller on top of the one shared service, reading customer wallets through the wallet client.
type handler struct {
	d       httpapi.Deps
	svc     *Service
	wallets *upstream.Client
}

// transition is a customer change that needs nothing but the customer's id.
type transition func(ctx context.Context, app model.App, actor audit.Actor, id uuid.UUID) (model.Customer, error)

// app returns the app the request is about: the one the guards loaded, or the one a backend service named in the URL.
func (h handler) app(c *gin.Context) (model.App, error) {
	if app, ok := authn.App(c); ok {
		return app, nil
	}
	notFound := httperror.NotFound("app not found")
	publicID, err := uuid.Parse(c.Param(authn.AppParam))
	if err != nil {
		return model.App{}, notFound
	}
	app, err := h.svc.AppByPublicID(c.Request.Context(), publicID)
	if errors.Is(err, store.ErrNotFound) {
		return model.App{}, notFound
	}
	return app, err
}

// target returns the app the request is about and the row id named by the given URL parameter.
func (h handler) target(c *gin.Context, param string) (model.App, uuid.UUID, error) {
	app, err := h.app(c)
	if err != nil {
		return app, uuid.Nil, err
	}
	id, err := httpapi.ParamID(c, param)
	return app, id, err
}

// create registers a customer and replies 201, or 200 with the open customer that already has the reference.
func (h handler) create(c *gin.Context) {
	app, err := h.app(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	var req CreateRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	row, created, err := h.svc.Create(c.Request.Context(), app, authn.Actor(c), req)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(httpapi.CreatedStatus(created), toView(row))
}

// get replies with one customer, with its wallets when withWallets is set.
func (h handler) get(c *gin.Context, withWallets bool) {
	app, id, err := h.target(c, customerParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	view, err := h.one(c.Request.Context(), app, id, withWallets)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

// one returns one of the app's customers in its reply shape, with its wallets when withWallets is set.
func (h handler) one(ctx context.Context, app model.App, id uuid.UUID, withWallets bool) (CustomerView, error) {
	row, err := h.svc.Get(ctx, app, id)
	if err != nil {
		return CustomerView{}, err
	}
	views := []CustomerView{toView(row)}
	if withWallets {
		err = h.addWallets(ctx, app, views)
	}
	return views[0], err
}

// addWallets fills in each customer's active wallets from the wallet service, an empty list for a customer with none yet.
func (h handler) addWallets(ctx context.Context, app model.App, views []CustomerView) error {
	ids := make([]uuid.UUID, len(views))
	for i, v := range views {
		ids[i] = v.ID
	}
	wallets, err := walletapi.CustomerWallets(ctx, h.wallets, app.AppID, ids)
	if err != nil {
		return err
	}
	byCustomer := map[uuid.UUID][]WalletView{}
	for _, w := range wallets {
		byCustomer[w.CustomerID] = append(byCustomer[w.CustomerID], WalletView{ChainFamily: w.ChainFamily, Address: w.Address})
	}
	for i := range views {
		ws := byCustomer[views[i].ID]
		if ws == nil {
			ws = []WalletView{}
		}
		views[i].Wallets = &ws
	}
	return nil
}

// list replies with one page of customers, looking up by the business's reference only where byRef allows it, with their wallets when withWallets is set.
func (h handler) list(c *gin.Context, byRef, withWallets bool) {
	app, err := h.app(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	page, err := httpapi.PageOf(c)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	list, err := h.page(c.Request.Context(), app, filterOf(c, byRef), page, withWallets)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, list)
}

// page returns one page of the app's customers that match the filter, in their reply shape, with their wallets when withWallets is set.
func (h handler) page(ctx context.Context, app model.App, f Filter, page store.Page, withWallets bool) (httpapi.List[CustomerView], error) {
	rows, err := h.svc.List(ctx, app, f, page)
	if err != nil {
		return httpapi.List[CustomerView]{}, err
	}
	list := httpapi.NewList(rows, page, customerID, toView)
	if withWallets {
		err = h.addWallets(ctx, app, list.Items)
	}
	return list, err
}

// filterOf reads the status, risk state and, where byRef allows it, reference filters of a customer list.
func filterOf(q httpapi.Query, byRef bool) Filter {
	f := Filter{Status: q.Query("status"), RiskState: q.Query("risk_state")}
	if byRef {
		f.Ref = q.Query("ref")
	}
	return f
}

// update changes a customer's tier, country or both, refusing a request without a reason when one is needed.
func (h handler) update(c *gin.Context, needsReason bool) {
	var req UpdateRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if needsReason && req.Reason == "" {
		h.d.Fail(c, httperror.BadRequest("reason is required"))
		return
	}
	h.change(c, func(ctx context.Context, app model.App, actor audit.Actor, id uuid.UUID) (model.Customer, error) {
		return h.svc.Update(ctx, app, actor, id, req)
	})
}

// country sets or clears the country a customer is in.
func (h handler) country(c *gin.Context) {
	var req CountryRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	h.change(c, func(ctx context.Context, app model.App, actor audit.Actor, id uuid.UUID) (model.Customer, error) {
		update := UpdateRequest{Country: httpapi.Nullable[string]{Set: true, Value: req.Country}}
		return h.svc.Update(ctx, app, actor, id, update)
	})
}

// freeze freezes a customer for the reason in the request body.
func (h handler) freeze(c *gin.Context) {
	var req FreezeRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	h.change(c, func(ctx context.Context, app model.App, actor audit.Actor, id uuid.UUID) (model.Customer, error) {
		return h.svc.Freeze(ctx, app, actor, id, req.ReasonCode)
	})
}

// riskState sets a customer's risk state for the reason in the request body.
func (h handler) riskState(c *gin.Context) {
	var req RiskStateRequest
	if err := httpapi.Bind(c, &req); err != nil {
		h.d.Fail(c, err)
		return
	}
	h.change(c, func(ctx context.Context, app model.App, actor audit.Actor, id uuid.UUID) (model.Customer, error) {
		return h.svc.SetRiskState(ctx, app, actor, id, req)
	})
}

// change runs one customer change for the caller and replies with the customer as it is afterwards.
func (h handler) change(c *gin.Context, run transition) {
	app, id, err := h.target(c, customerParam)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	row, err := run(c.Request.Context(), app, authn.Actor(c), id)
	if err != nil {
		h.d.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, toView(row))
}
