// Package httpapi builds the web server and gives every part of the service
// the same routers, request helpers and error replies.
//
// # How it works
//
// NewEngine creates the server with what every request gets: a request id,
// crash recovery, request logging, compression of large replies and browser
// origin rules.
//
// Register adds the health check and the API reference pages, both rate
// limited, then builds one router per kind of caller. Every request to a
// router passes, in this order: a rate limit by address, a request timeout,
// a body size limit, the router's sign-in checks, and a second rate limit
// by signed-in caller. The first limit runs before sign-in so that guessing
// tokens is slowed down too. A request that runs out of time is answered
// with a JSON 504 error, unless a reply was already sent.
//
//   - Open: /console/v1 with no sign-in.
//   - Console: /console/v1 for a signed-in console user.
//   - Org: /console/v1/organizations/:org_id for a member of that
//     organization.
//   - OrgApp: the same path plus /apps/:app_id, for an app that belongs to
//     that organization.
//   - API: /v1 for an API key.
//   - Admin: /admin/v1 for platform staff.
//   - AdminApp: /admin/v1/apps/:app_id for staff managing the app itself.
//   - AdminData: /admin/v1/apps/:app_id/data for staff holding a live read
//     grant on that app.
//   - Internal: /internal/v1 for other backend services holding the
//     vendoring:read scope.
//
// Each domain package exposes a Module function, named Register. This
// package's Register calls it with the shared Deps (database, logger,
// sealer, settings, error mapping, identity provider) and the Routes, and
// the module adds its routes to the router that fits the caller. Deps.IDP is
// never nil inside a module: when none was given, Register puts in the
// disabled provider, whose every call fails with "not available".
// A module is never given the server itself, so it cannot add a route that
// skips these checks.
//
// The routers only do the checks that hold for every route in the group.
// Finer checks are added per route by the module from Routes.Guards: the
// role, a second factor, a key scope, a secret key, a staff role, a write
// grant, the vendoring:write scope, and a retry guard on every write.
//
// Handlers use Bind to read a JSON body, ParamID to read an id from the
// URL, PageOf to read paging parameters (50 rows by default, 200 at most)
// and NewList to build the reply from one row more than the page size. They
// report errors with Deps.Fail, which logs the error and turns the store
// errors into 404, 409 and 422 and anything unknown into a server error.
// The identity provider's errors are mapped too: a wrong or expired code or
// token is the same 401 "sign-in failed" as any other failed sign-in, values
// the provider refused are 422, its rate limit is 429, and a provider that
// is switched off or unreachable is 503 with the code sign_in_unavailable.
package httpapi
