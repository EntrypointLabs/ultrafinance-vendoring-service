// Wires the prediction routes: the venue switches under an organization's app, the switch itself limited to
// admins with a second factor and a retry key, the routing pass-through for any signed-in console user, and the
// internal venue read the wallet checks before signing a prediction order. API keys read the switches with
// markets:read and set them with a live secret server key, markets:write and a retry key.

package predictions

import (
	"github.com/EntrypointLabs/ultrafinance-kit/apikey"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// These are the URL parameter names the prediction routes read.
const (
	venueParam  = "venue"
	symbolParam = "symbol"
)

// Register returns the module that adds the prediction routes, calling routing through the given client.
func Register(routing *upstream.Client) httpapi.Module {
	return func(d httpapi.Deps, r httpapi.Routes) {
		h := &handler{d: d, svc: &service{db: d.DB.DB, routing: routing}}
		g := r.Guards
		r.OrgApp.GET("/prediction-venues", h.listVenues)
		r.OrgApp.PUT("/prediction-venues/:"+venueParam, g.Role(authn.RoleAdmin), g.MFA(), g.Idempotency(), h.setVenue)
		r.Console.GET("/routing/v1/:"+venueParam+"/markets", h.markets)
		r.Console.GET("/routing/v1/:"+venueParam+"/markets/:"+symbolParam+"/ticker", h.ticker)
		r.Internal.GET("/apps/:"+authn.AppParam+"/prediction-venues", g.ServiceApp(), h.internalVenues)
		r.API.GET("/prediction-venues", append(g.KeyRead(apikey.ScopeMarketsRead), h.keyListVenues)...)
		r.API.PUT("/prediction-venues/:"+venueParam, append(g.KeyWrite(apikey.ScopeMarketsWrite), h.keySetVenue)...)
	}
}
