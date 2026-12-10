# Implementation notes

## Console routes backed by the wallet and routing services

The business console talks only to this service. These routes call the wallet and routing services
server-side, for the signed-in member's organization and app only.

### Calling other services (`internal/upstream`)

- A `Client` knows one service's base address and sends with an HTTP client whose transport adds this
  service's own service token (signed with `AUTH_SIGNING_KEY`, the same signer the market catalog sync uses).
- A client built without an address refuses every call with `503` and the code `<service>_not_configured`
  (`wallet_not_configured`, `routing_not_configured`), so the console can tell a missing setting from a
  failure. No route ever answers made-up data.
- Upstream `400`, `404`, `409`, `422`, `423`, `501` and `503` keep their status, code and message, a `503`
  included (for example the wallet's `not_configured` while the platform wallets are not set up), because the
  service upstream wrote the message for the caller. Everything else, including the upstream's `401`, `403` and `429` (about this service's own token and
  allowance, never the console session), becomes `502 upstream_error`. Replies over 32 MiB are refused.
- `ForwardKey` derives the `Idempotency-Key` sent upstream as `sha256(caller \n app \n key)`, so a console
  retry is applied once here and once upstream, and two callers' keys never meet upstream.

### Wallet-backed routes (`internal/walletapi`)

- Settings: `WALLET_URL` (unset: every route answers `503 wallet_not_configured`), `WALLET_AUDIENCE`
  (default `ultrafinance-wallet-service`). `AUTH_SIGNING_KEY` is required when `WALLET_URL` is set.
- Calls go to the wallet's `/internal/v1/apps/{app_id}/...` with a service token holding `wallet:read`
  (reads) or `wallet:read wallet:write` (writes), as the wallet's PRODUCTION.md gives the vendoring service.
  The wallet's `/v1` routes are not used: they take one business's own secret API key, which this service
  never holds (and they check the app's trusted networks). Its `/admin/v1` routes take a staff token this
  service must not mint.
- Payout approvals: the wallet owns the rule (`payout-approval-policy`) and the decisions. This service adds
  the checks only it can make: who may save the rule (owners), who may decide (owners, and admins when the
  rule says so, else `403 approver_role`), and that saving a rule needing N approvals is refused (422) unless
  the organization has more than N people who may approve, since the wallet refuses a person approving a
  payout made with their own API key. Each write is audited here with the console user
  (`payout_approval_policy.updated`, `payout_approval.approved`, `payout_approval.rejected`).
- The wallet must serve these internal routes, `{app_id}` being the app's number:
  `GET /internal/v1/apps/{app_id}/payouts`, `GET .../payout-destinations`, `GET .../referral-rewards`
  (same filters and replies as its `/v1` routes), `GET .../treasury` (the `/v1/treasury` reply,
  `{"balances":[{"unit","treasury","fee_revenue","held_for_payouts"}]}`), and
  `POST .../referral-rewards/{id}/paid` and `POST .../referral-rewards/{id}/cancel` (needing `wallet:write`
  and an `Idempotency-Key`), and `POST .../payout-destinations` and `DELETE .../payout-destinations/{id}`
  (`wallet:write`, `Idempotency-Key`; the create body adds `requested_by`, the console user's id).
- Replies are decoded into this package's own shapes (the same fields as the wallet's `/v1` replies), so
  fields the wallet adds later never reach the browser unseen.
- Reads: any member. Reward writes: operator role, recent second factor, `Idempotency-Key`. After the wallet
  accepts one, this service records `referral_reward.marked_paid` or `referral_reward.cancelled` on the app's
  audit trail, since the wallet only sees this service as the caller.
- Payout destinations are added and removed only here, in the console:
  `POST /console/v1/organizations/{org_id}/apps/{app_id}/payout-destinations` (body `kind` bank or usdc,
  `label`, `chain_id`, `address`, `provider`, `provider_account_ref`) and `DELETE .../payout-destinations/{id}`.
  Both need the admin role, a recent second factor and an `Idempotency-Key`, because the wallet only checks that
  `requested_by` is a real user and cannot check membership. API keys may only list destinations and pay out to
  existing ones (on the wallet). The key sent to the wallet is `upstream.ForwardKey` of the caller, the app and
  the console's key, so a console retry repeats the same wallet call. Create answers 201 (also when the wallet
  already had it); delete answers 200, also for a removed destination, and passes the wallet's 409 while a payout
  to it is open. Audited as `payout_destination.created` and `payout_destination.removed`.
- There are no builder routes in the console. Builder fees are a platform matter: the wallet's one builder
  wallet, its balance and its sweeps stay staff-only (`/admin/v1/builder/sweeps` on the wallet).
- Analytics (`internal/dashboard`): `GET .../trading-analytics` and its three cards,
  `.../trading-analytics/open-interest`, `.../trading-analytics/liquidations` and `.../trading-analytics/cohorts`,
  each take `range` (7d, 30d, 90d or 365d) and read the wallet's `/internal/v1/apps/{app_id}/` `trading-activity`,
  `open-interest`, `liquidations` and `cohorts` over the UTC days of the range. This service only fills in every day
  (an open interest day the wallet did not read is `read: false` with zeros) and picks the cohort period (week, or
  month for 365d); the figures are the wallet's. Open interest comes from the wallet's open interest worker, never from
  a venue read on request.

### Prediction markets (`internal/predictions`)

- `Venues` (`world`, `jupiter_pm`) is the one list of prediction venues the console offers. The
  `app_prediction_venue` check constraint carries the same list, so adding a venue needs a migration too.
- `ComingSoon` (`world` today) is the one switch for a venue that is shown but closed. The venue views force
  `enabled` off and set `coming_soon`, so the wallet's read refuses new orders without a change there; turning it
  on answers `422 venue_coming_soon` and the pass-through refuses it. Saved rows are kept as they are. The market
  sync passes `rules.ComingSoon`, so `build` inserts no row for the venue and turns `listed` into `reduce_only`.
  The market sync reads the same list: every venue in it syncs its `prediction` markets into the catalog
  (it must also be in `MARKET_SYNC_VENUES`), so the wallet finds them listed and businesses can enable them.
- Venue switches live in `app_prediction_venue` (in the initial migration), one row per app and venue; no
  row means off. Reading is open to any member. Switching needs the admin role, a recent second factor and an
  `Idempotency-Key`; it runs under a per-app advisory lock, sending the value a venue already has writes
  nothing, and a change is audited as `app.prediction_venue_enabled` or `app.prediction_venue_disabled`.
  Turning a venue off never touches the app's market picks in `app_market`.
- Enforcement: the wallet reads `GET /internal/v1/apps/{app_id}/prediction-venues` before signing a
  prediction order and refuses a venue that is off. It answers `{"items":[{"venue","enabled"}]}` for every
  venue in `Venues`, a venue never set being off. `{app_id}` is the app's number or its public id; an unknown
  app is `404`. It needs a service token with `vendoring:read` (the `/internal/v1` group's guard), so this
  service's `AUTH_SERVICE_ISSUERS` must list the wallet.
- The pass-through (`GET /console/v1/routing/v1/{venue}/markets` and `.../markets/{symbol}/ticker`) calls
  routing with this service's service token, using `ROUTING_URL` and `ROUTING_AUDIENCE` (the market sync's
  settings; routing's read routes accept any valid service token). It replies with routing's JSON unchanged,
  after checking it is a JSON list or object, passes `limit`, `cursor` and `X-Next-Cursor` through, and is open
  to any signed-in console session for the venues in `Venues` only; the ticker also serves the perps and spot
  venues (`hyperliquid`, `phoenix`, `jupiter`), which the console's quickstart reads.

## Areas

Short design notes per package, moved here from the old `doc.go` files. The README covers behaviour seen from
outside; these are the rules the code relies on.

### Program (`cmd/vendoring`)

- `vendoring migrate` reads only the server and Postgres settings (`config.LoadDatabase`), applies pending
  migrations under the migration lock and exits. With no argument it reads every setting and serves.
- Serving builds, in order: the staff and service token keys (startup stops if they cannot be fetched), the
  sealer and the first platform admin, the identity provider (Stytch, or the disabled stand-in so email,
  Google and SSO answer 503), the retry key, sign-in limit and rate limit stores, the guards and every module,
  this service's token signer when `AUTH_SIGNING_KEY` is set, and the background workers (outbox dispatcher,
  API log writer and pruner, invite mailer, market sync, World market purge, market policy worker).
- On interrupt it stops taking requests, gives running ones the shutdown timeout and waits for the workers.
- The swag `// @...` general-info lines above the package clause in `main.go` must stay where they are.

### Settings (`internal/config`)

- Only this package reads the environment. `Load` fills every section and asks each to check itself, so a
  bad setting stops startup, never a request.
- Cross-setting rules: write timeout above request timeout, shutdown timeout at least as long; a service
  issuer may not reuse the staff issuer's name; RS256 only when listed in `AUTH_STAFF_ALGORITHMS` and only for
  the staff issuer; the seal key and customer reference keys are 32 bytes each, old reference key numbers stay
  listed; the first platform admin and the Stytch keys and pages are given in full or not at all.

### HTTP plumbing (`internal/httpapi`)

- One router per kind of caller (`Open`, `Console`, `Org`, `OrgApp`, `API`, `Admin`, `AdminApp`, `AdminData`,
  `Internal`). Each runs a rate limit by address, the lockout, a timeout and a body limit before its sign-in
  guard, then a rate limit by caller. A module never gets the engine itself, so no route can skip these.
- Finer checks (role, second factor, scope, staff role, grant, retry guard) are added per route from
  `Routes.Guards`.
- `Deps.Fail` maps store errors to 404/409/422 and identity provider errors to 401/422/429/503.

### Sign-in checks (`internal/authn`)

- Guards build on each other: `Session` then `Member` then `Role`/`OrgApp`/`MFA` for the console; `APIKey`
  then `Scope`/`SecretKey`/`ServerSecretKey` for keys (`KeyRead` and `KeyWrite` bundle them for settings); `Staff` then `StaffRole`/`StaffApp`/`Grant` for staff; `Service` for
  other services, with `ServiceApp` loading the app by number or public id.
- The app always comes from a guard, never from a body; handlers must filter every query by its `AppID`.
- Every failed sign-in is the same 401; another tenant's rows are 404.
- `MFAOrFirstFactor` lets a user with no factor add their first one on a fresh email or Google session; the
  write checks again under the user's row lock. `NoSSO` keeps SSO sessions off a person's own credentials.
- `Idempotency` stores replies in the shared store for console, admin and internal routes; `KeyIdempotency`
  stores them in the app's own rows and must follow `APIKey`. Both scope keys per caller. A `400`, `423`, `429`,
  `5xx` or a refusal marked transient (`Idempotent-Transient: true`, such as `approver_role` or a wallet refusal
  the upstream client passes on with its mark) is not stored, so the same key is checked again once it clears.
- `SecretKey` lets secret and agent keys through. `ServerSecretKey` (`RequireServerSecret` for MCP tools) lets
  only a live secret key that no agent holds through: agent and publishable keys answer
  `403 server_key_required`, test keys `403 test_key_read_only`. Settings writes use it.
- `ConsoleUserID` is the signed-in user's id or nil for a key, and `ActorText` writes an actor as `type:id` for
  the settings tables' `*_actor` columns. `KeyMode` reads live or test from a key id.
- `AttemptLimit` counts tries per hashed subject (email sign-in) and answers for the route instead of 429.
- Session limits (`org_session_limit`, read with `SessionLimitOf`): `Session` ends a session that sat unused
  past the shortest `idle_minutes` among its person's organizations, before it moves `last_seen_at` forward, so
  the first request after the wait is refused whichever route it is. `Member` ends one older than the
  organization's `max_hours`. Ending sets `revoked_at`, writes `console_session.ended` with the reason and
  answers `401 session_expired`. An organization with no row counts as `CONSOLE_SESSION_TTL` with no idle limit. A new session's
  `expires_at` comes from `SessionLifetime`: the longest maximum among the person's organizations.

### Sign-in and personal credentials (`internal/identity`)

- No passwords. A login exists only for an email proven by an emailed code or Google; user creation is an
  insert that does nothing on conflict, so races never make two.
- The first proof of an older, unproven login's email revokes its passkeys, authenticator app, recovery codes
  and other sessions in the same transaction (`console_user.credentials_reset`).
- Passkey ceremony state is sealed into the begin reply; the server keeps nothing between steps.
- Changes to a person's factors lock the user row and re-read the session, so an ended session changes
  nothing. The last passkey cannot be revoked; five wrong app codes pause checks for five minutes.
- `PATCH /passkeys/{passkey_id}` renames a live passkey (second factor needed, audited as
  `console_passkey.renamed`); the same label again writes nothing.

### Identity provider (`internal/idp`, `internal/idp/idptest`)

- Stytch B2B only proves who somebody is; users, seats, sessions and factors stay here. Callers see only the
  `Provider` interface and plain types.
- PKCE is always required for Google and SSO. `EnsureOrganization` and `SaveSSOConnection` are keyed by our
  own ids, so retries never create twins. Stytch's own SSO session is revoked straight away.
- Every failure is one of five errors (`ErrInvalidCredential`, `ErrRateLimited`, `ErrUnavailable`,
  `ErrRejected`, `ErrNotConfigured`). `idptest` is the in-memory stand-in for tests only.
- `ReadSSOConnection` lists the organization's connections at Stytch and compares one with the values we
  hold; it changes nothing. The connection test is built on it.

### Organizations, members, invites and SSO (`internal/organization`)

- Role changes, removals and leaving lock the organization row and count owners, so one owner always stays.
- Invite tokens are hashed; each email is numbered per invite in `org_invite_email` so a retried request never
  queues a second, and the token is sealed only until the email is sent or given up.
- SSO rows are stored first without a provider id, then saved at the provider under our row id while holding
  the row; a failure leaves the row not live and a retry or sync finishes it. Disable stops our row first,
  then deletes at the provider. Provider saves run one at a time service-wide, under which the connection
  limit and domain clashes are checked. The public mailbox domain list is in `sso_service.go`.
- SSO rules: only an active organization with an approved business check may create, update or sync (else
  422; disable always works). A domain must be on a verified email of an active member and on no other
  organization's live connection; public mailbox domains never. Enforcing needs a live connection somebody has
  signed in through, and owners are never locked out. Begin answers the same 404 whenever there is no single
  live connection; finish creates no user or seat and every refusal is the same 401.
- `POST .../sso-connections/{id}/test` (`sso_check.go`, owners) signs nobody in. It reports four checks, each
  passed or failed with the reason: switched on, certificate in date, held and active at the provider, and
  the provider's values equal to ours. A provider that cannot be reached fails its check, not the request.
  Each test is audited (`sso_connection.tested`).
- Session limits (`session_limit_service.go`): owners save `idle_minutes` (0 for none, else 5 to 1440) and
  `max_hours` (1 to 168) with `PUT .../session-limits`; the same values again write nothing. Package authn
  enforces them.

### Apps (`internal/application`)

- Every query filters by the guarded app. A closed app refuses every change (`RequireOpen`).
- A business switches a product on by itself and it takes effect at once: nothing waits for staff. The first
  switch creates the product's `app_capability` row as `active`. Staff can only restrict a capability, which
  switches the product off and refuses switching it on (422 with the reason) until they lift it. An app market's
  cap stays under the venue limit and the ceiling staff set. Tier limits and trading fees are versions, never edited; the newest started one is in force.
- A staff pause cannot be lifted from the console; a pause set by a console user or an API key can. Writes that
  move state check the current state first, so a repeat writes no second audit event.
- Changing the app (rename), switching a product and listing a market now also need a
  recent second factor in the console, like limits and fees.
- The trading policy (`app_trading_policy`) is one versioned row per save, written under the app lock. A save
  is compared with the newest version (country lists as sorted sets) and adds nothing when the terms match, so
  a repeat writes no version and no audit event. A pin is checked against the `market` table for a row of that
  venue and product. Reading with no version answers an empty policy at version 0 instead of 404, so the
  console needs no special case. The response lists countries blocked from everything first, then those
  blocked from perps, each sorted. The wallet and routing read the table themselves; this service only checks
  `blocked_countries` when a customer's country is set.
- Tier limits have no "same terms" check: every save is a new version, as before. `spot_enabled` and
  `perps_enabled` default to true when left out.

### Settings with an API key (group (a))

- The everyday console settings are also served on `/v1` for API keys, by the same handlers: each `key*`
  handler hands the request to the console one and only adds its own API docs. The routes sit next to the
  console ones in each package's `routes.go`. Group (b) (keys, webhook create and secret rotation, agent
  create/update/resume, trusted networks and websites, resume signing, the organization, members, invites,
  app creation, legal acceptance, org audit) and payout destination changes stay console-only.
- Reads need a secret key (agent keys included) with the scope; writes need `KeyWrite`: a live secret server key
  (`ServerSecretKey`), the scope and an `Idempotency-Key` (`KeyIdempotency`). A draft app serves only test keys,
  so its settings can be changed only in the console until it goes live.
- Scopes, added to the kit's `apikey.Scopes` (not `ReadScopes`, so publishable keys never hold them):
  `apps:read`/`apps:write` (the app, signing pause, capabilities, products, tier limits, the trading fee and
  usage; fees and limits sit under `apps:*` rather than scopes of their own), `markets:write` with the existing
  `markets:read` (app markets, catalog, prediction venues, new market policy, new markets), `webhooks:read`/
  `webhooks:write`, `agents:read`/`agents:write`, `logs:read` (logs, analytics), `audit:read` (app audit events,
  staff access grants), and the existing `customers:write` (risk state), `copy:read`/`copy:write` (copy settings,
  copy figures and trader decisions) and `referral:read`/`referral:write` (referral settings, referral approval).
  `GET /v1/trading-fee` now needs `apps:read` instead of `referral:read`.
- Routes: `GET/PATCH /v1/app`, `POST /v1/app/signing/pause`, `GET /v1/capabilities`, `GET /v1/products`, `PUT /v1/products/{product}`, `GET /v1/markets`,
  `GET /v1/markets/catalog`, `PUT /v1/markets/{market_id}`, `GET /v1/tier-limits`, `GET
  /v1/tier-limits/{tier}/versions`, `POST /v1/tier-limits/{tier}`, `GET /v1/trading-fee[/versions]`, `POST
  /v1/trading-fee`, `GET /v1/usage`, `GET /v1/access-grants`, `GET /v1/logs`, `GET /v1/analytics`, `GET
  /v1/audit-events`, `GET/PUT /v1/market-policy`, `GET /v1/markets/new`, `GET /v1/prediction-venues`, `PUT
  /v1/prediction-venues/{venue}`, `GET/PUT /v1/trading-policy`, `PUT /v1/customers/{id}/risk-state`, `PUT
  /v1/customers/{id}/country`, `GET /v1/copy/settings[/versions]`, `GET /v1/copy/stats`, `GET /v1/copy/stats/traders`,
  `POST /v1/copy/settings`, `POST /v1/copy/traders/{id}/{approve,reject,pause,resume,delist}`, `GET
  /v1/referral-settings/versions`, `POST /v1/referral-settings`, `POST /v1/referrals/{id}/approve`, `GET
  /v1/webhooks`, `GET /v1/webhooks/event-types`, `GET /v1/webhooks/{id}[/deliveries]`, `PATCH
  /v1/webhooks/{id}`, `POST /v1/webhooks/{id}/{disable,enable,delete,test}`, `POST
  /v1/webhooks/{id}/deliveries/{delivery_id}/resend`, `GET /v1/agents[/{id}]`, `POST
  /v1/agents/{id}/{pause,retire}`, `POST /v1/agents/pause-all`.
- Who changed it: callers carry an optional user id (`*uuid.UUID`, nil for a key, never `uuid.Nil`) and the
  audit actor. Settings rows keep `changed_by`/`requested_by`/`enabled_by`/`updated_by` for a console user and
  always fill the new `*_actor` column (`console_user:<id>` or `api_key:<id>`); replies show both. A signing
  pause names an `api_key` actor. Creating keys, webhooks and agents still needs a console user
  (`Caller.consoleUser`). Webhook test and resend dedupe on the actor instead of the user.
- Every transition these routes reach already checks the current state, so a repeat is a no-op even with a new
  retry key; settings saves of the same terms add no version.

### Console fixes in this change

- A second factor is now needed for webhook `PATCH`, market policy `PUT`, app `PATCH`, product and
  market `PUT`, agent create and update, and customer risk state. The SSO connection list is owner-only, like
  every other SSO route.

### Agents, API keys and webhook endpoints (`internal/credential`)

- Key secrets are hashed (compare only); webhook secrets are sealed (read back to sign). Neither, nor a key
  id, reaches the audit trail, and replies carrying a secret are `no-store`.
- Retiring an agent revokes its keys in the same transaction. A key rotates once; the old one may live for a
  grace time but never past its own expiry. A deleted endpoint keeps its delivery history and 404s otherwise.
- Scopes are checked against the kit's `apikey.Scopes`; publishable keys only get `apikey.ReadScopes`. So
  `markets:read`, `trading:read` and `trading:write` work on secret and agent keys, and a publishable key may
  hold `markets:read` but not the trading scopes. There is no default scope set: every key names its scopes.
- `POST /internal/v1/api-keys/verify` lets routing accept business keys directly. It runs `Guards.VerifyKey`,
  the same `apikey.Verifier.Verify` call the `/v1` guard makes (secret, expiry, revocation, app status, agent
  status, the caller's address or website), records last use, and records an address or website refusal with
  the caller's own address. Body `{token, ip, origin, bundle_id}`; replies `200 {key_id, app_id,
  app_public_id, kind, mode, scopes}`, `401 invalid_api_key` (unknown, wrong, expired or revoked key, an app
  that does not accept it, a paused agent) or `403 ip_not_allowed`/`origin_not_allowed`. It is read-only, so
  no `Idempotency-Key`.
- The route sits on its own `KeyCheck` group under `/internal/v1`: the same rate limits, timeout, body limit
  and service token check (`vendoring:read`), but no lockout. The lockout counts every 401 against the
  caller's address, and here the caller is routing, so bad keys sent by routing's clients would otherwise
  lock routing out of every internal route. Routing caches answers and runs its own limits per client.
- Routing must be listed in `AUTH_SERVICE_ISSUERS`. Its requests share the internal rate limit (by address,
  then by service), `RATE_LIMIT_RPS`/`RATE_LIMIT_BURST`; a busy routing with many cold keys may need more.
- Agent limits (`order_limit_usd`, `max_leverage`, `allowed_markets`, `access`, `expires_at`) are stored on
  the agent and only enforced where the order is: the key check returns them (left out when unset, `agent_access`
  always for an agent key) and routing applies them. `allowed_markets` is kept as given, trimmed, repeats
  dropped, 1 to 200 symbols; null means every market and an empty list is refused. A new `expires_at` must be
  ahead; sending the stored time again is not a change. The kit's verifier answers `ErrAgentExpired` (401
  `agent_expired`) on `/v1`, `/v1/mcp` and the key check alike.
- The channel check lives in `Guards.admitKey`, shared by the `/v1` and MCP guards: `apikey.Row.AllowsChannel`
  refuses an `api` agent on MCP and an `mcp` agent on REST with 403 `agent_access_denied`. The key check does
  not apply it, because routing knows its own channel: the MCP trading tools add `X-UF-Channel-Token`, a
  service token from this service's signer for `ROUTING_AUDIENCE`, and send nothing when no signing key is set.
- `spent_usd_today` is read from routing's `GET /v1/internal/agent-spend` for the agents on the page (at most
  200) with a 3 second limit, only on `GET` of one agent or the list. A failure is logged and leaves the field
  null, so the list never fails because routing is down; an agent routing leaves out shows `"0.00"`. Write
  replies, bulk pause replies and MCP tools leave it null.

### Customers (`internal/customer`)

- The business's reference is never stored, only a keyed HMAC with its key version; lookups try every
  version. One open customer per reference per app, so a repeat create returns it.
- Closed is final; each change locks the row and checks state. Erasing drops the fingerprint and the public
  trader name. The internal route names the app by its public id.
- The console changes a tier with `PATCH .../customers/{customer_id}` (admin, second factor, a reason, which
  the audit event keeps); API keys may send a reason too. The wallet reads `customer.tier` on every order, so
  the tier's limits apply at once. A change of tier or country queues `customer.updated` with the customer, keyed by the
  customer and its change time like the other customer events.
- `country` is optional jurisdiction data, upper-cased on input and checked against the newest trading
  policy's `blocked_countries` before the write (403 `region_blocked`); countries blocked from perps alone may
  still be customers. `PATCH /v1/customers/{id}` and the console's `PATCH` take `tier`, `country` or both (the console
  still needs its reason), and the `country` routes reuse the same update, so a repeat changes nothing. A create for a reference that already has an open
  customer returns it unchanged, country included. Erasing clears the country.

### Copy trading (`internal/copytrading`)

- Settings are versions. One trader row per customer and one live follow per trader and copier; inserts skip
  existing rows and status changes save only from the status read.
- Delisting a trader stops all its follows in the same transaction. Pausing, stopping and delisting still
  work after copy trading is switched off, so an app can always wind down. The trader's public name stays out
  of the audit trail.
- Engine exactly-once: the cursor moves only past fills whose legs were all written, and each pass reads
  `COPY_ENGINE_OVERLAP` back again; `copy_order (app_id, follow_id, leader_fill_ref, leg)` is unique, so a
  re-read writes nothing. Leg updates are guarded on `status = 'pending'`, so a crashed pass that resumes
  applies a fill once. Positions, P&L and fees change in the same transaction as the leg.
- Routing answers: 2xx filled or not, 202 unknown (asked again under the same key until the window ends, then
  `outcome_unknown`), 409 in flight (wait), 422 `rejected` not filled, other 4xx and 423 refused (skipped with
  routing's code), 5xx and 429 retried with the same key until the window ends (`venue_unavailable`).
- Copy figures: `copyTotals` and `traderOrderTotals` share `orderTotalsQuery`, so the app totals and the per
  trader figures count legs the same way. Per trader figures are three plain queries (a page of traders, live
  follows grouped by trader, legs joined to their follow grouped by trader) put together in Go.
- Shrinking legs are sized from the follow's own copied position, counting legs still pending, so a close
  never sells more than the copier holds. Phoenix, spot and prediction fills are skipped
  (`market_not_supported`) until the wallet records their start position.
- Open: routing must list this service in `AUTH_TRUSTED_SERVICE_ISSUERS` before copied orders can act on a
  copier's account; without it every leg is refused and skipped with routing's code.

### Referrals (`internal/referral`)

- One level only. This service keeps settings (versions), codes and links; the wallet reads these tables to
  pay rewards and give referees their discount.
- Codes are unique per app ignoring case and never reused. Inserts skip existing rows; status changes lock the
  row and save only from the status read, so a repeat writes nothing and sends no second webhook.
- The console reaches the same code writes as the API: `POST .../referral-codes` (admin, since a custom code
  carries its own rates), `.../referral-codes/auto`, `.../{code_id}/disable` and `.../enable` (operator), each
  with a recent second factor and an `Idempotency-Key`, audited as `referral_code.created`, `.disabled` and
  `.enabled`.

### Market sync and new market policy (`internal/marketsync`, `internal/marketpolicy`)

- The wallet signs only markets this catalog lists, so the sync must follow routing. One replica (advisory
  lock) syncs; each venue applies in its own transaction and a bad venue is rolled back whole.
- Staff-owned markets are never relisted or re-statused by the sync.
- The purge of ended World markets takes the sync's lock, so it never deletes a row a running sync holds, and
  deletes each batch in one transaction, children first; a rerun or a second replica finds nothing to delete.
- The policy worker claims `market_listed_event` rows with `SKIP LOCKED` and a lease and writes one
  `app_market_decision` per app, market and reason under a per-app lock. Auto-enabling reuses the app market
  `PUT` code path, so its rules exist once.

### Business check (`internal/businesscheck`)

- One `business_check` row per organization, made on the first write, and one `business_check_document` row
  per file. The organization row is locked first in every write, so a save, an upload, a send and a staff
  decision on the same organization run one after another.
- The upload is JSON with the file as base64 because the console's typed client only sends JSON; the route
  swaps the group's body limit for 8 MiB (`httpapi.LargeBody`) and the service refuses a decoded file over
  5 MB. The content type is `http.DetectContentType` on the bytes and must be PDF, PNG or JPEG.
- The object key is `<organization public id>/<kind>/<sha256>`, so the same file lands on the same object and
  a retry after a failed commit overwrites it with the same bytes. The object is written before the row is
  inserted; a removed document's object is deleted after the commit, and a failure there only logs.
- `organization.kyb_status` stays the four coarse values other code reads (SSO, go-live); the check holds the
  finer status. Staff outcomes reach the check through `RecordOutcome`, called from the platform package in
  the same transaction that changes the organization, so the two never disagree.
- An organization staff decided before any check existed has no row: reads derive the status from
  `kyb_status`, and an approved one is locked like any other.

### Staff admin (`internal/platform`)

- The staff role always comes from `platform_user`, never the token. Each write names its roles; admin passes
  all. Nobody changes their own role, and the last active admin stays.
- Data access needs a grant approved by another staff member, for at most eight hours. Tenant changes are
  written to the tenant's trail and copied to the platform trail. Replies use public ids only.
- Business check decisions (`service_check.go`) lock the organization, read its check and refuse a state the
  decision does not fit. Approve and reject go through `applyKYB`, the same code as the older
  `POST .../kyb`, which on an approval activates a pending organization and takes its draft apps live with
  `changeAppIn`, the transaction-bound half of `changeApp`.
- A document link is `secret.SealToken` over the document id and an expiry five minutes out. The download
  route is public on purpose, so a browser can open it without a staff token; the token cannot be forged or
  extended, and a removed document stops being served at once.

### Request logs (`internal/apilog`)

- A recorder on `/v1` hands each row to a buffered channel without waiting; a full buffer drops the row with
  a warning, so logging never slows a request. Inserts skip a repeated request id.
- The pruner deletes in small batches under an advisory lock. Analytics has no rollup.

### Webhooks (`internal/webhook`)

- The dispatcher claims due outbox rows with `SKIP LOCKED` and a lease and claims only topics it knows. Rows
  older than an hour with no reader in either service are closed as "no consumer" unless listed in
  `KeepTopics`.
- One `webhook_delivery` row per attempt; endpoints that already answered 2xx are skipped on retry. Only the
  lease holder finishes a row. Delivery is at least once; receivers drop repeats by `UltraFinance-Event-Id`.
- The dialer refuses private, loopback, link-local, NAT64 and 6to4-wrapped internal addresses at connect time.
- Auto-disable updates only an active endpoint, so exactly one replica queues the one notice email.
- Emails about an app are outbox rows under internal topics, queued next to the change with a key the change
  already has (the key id, the pause time, the decision time, the grant id), so a repeat queues nothing. Each
  payload lives in `credential/email_event.go`; `notify_events.go` fills the kit template from it. The retry key
  of a send is the topic, the row and the person.
- `app.status_changed` carries `appStatusEvent` (app, new and previous status, reason, time), built in
  `platform.changeApp`; `copy.trader.listed` carries the trader as the API returns it and is queued by
  `copytrading.announceListed`, keyed by the trader, so a trader is announced once however often they are resumed.
- Events with a payload of their own shape keep it next to the catalogue in `internal/credential`:
  `product_event.go` (`app.product_restricted`, `app.product_restored`, queued by the staff decision under the
  decision's key, only when the status changed) and `business_check_event.go`. A business check belongs to the
  organization and webhooks to apps, so `credential.QueueBusinessCheckEvent(ctx, tx, org, previousStatus)` queues
  `organization.business_check_changed` once per open app, keyed by the organization, the new status and the
  change time; call it in the transaction that saved the status, as the staff route does.
- `notify_payout.go` turns the wallet's `payout_approval.requested` and `payout_approval.decided` rows into the
  `payout_approval_requested` email (owners, plus admins when the app's rule lets them approve, never the person
  who asked) and the `payout_approved` or `payout_rejected` email to the person who asked.

### Console emails (`internal/notice`)

- `console_email` holds the emails that have no app: `ToUser` for a person's own account, `ToOwners` for an
  organization. The template data is stored on the row when it is queued, so a retry sends the same message
  and Resend's idempotency key (`console_email:<row>:<person>`) holds.
- The worker mirrors the invite email worker: lease, doubling wait, ten tries, then `failed_at`. A row whose
  organization has no active owner is retried and parked the same way.
- `Members` is the one query for who in an organization is emailed; the dispatcher uses it too.
- New sign-in: `startSession` reads the person's last 200 sessions before inserting the new one and queues the
  email when none matches; a first ever session never does. `console_session_user_all_idx` serves that read.

### MCP sign-in with OAuth (`internal/oauth`)

- The service is its own OAuth 2.1 authorization server for MCP clients (Claude, ChatGPT, Cursor, MCP Inspector),
  issuer `MCP_OAUTH_ISSUER` (`https://mcp.ultrafinance.xyz`), resource `MCP_RESOURCE_URL` (`.../mcp`). Root routes:
  `/.well-known/oauth-protected-resource` (also with `/mcp` appended), `/.well-known/oauth-authorization-server`
  (also as `openid-configuration`), `POST /oauth/register` (RFC 7591), `GET /oauth/authorize`, `POST /oauth/token`,
  `POST /oauth/revoke` (RFC 7009). Any website may call the metadata, registration, token and revocation endpoints
  (`oauth.BrowserOpen` in the CORS check).
- Registration makes public clients only (`token_endpoint_auth_method: none`); the client id is a hash of the name
  and redirect addresses, so a repeat adds nothing. Redirects: https, http on loopback (any port at authorize time)
  or an app's own scheme; authorize matches them exactly. PKCE S256 is required; `resource`, when sent, must be the
  MCP endpoint or its origin, and every token is bound to `MCP_RESOURCE_URL`.
- Authorize saves a request (hash of a random handle, `oauth_authorization`) and redirects to `MCP_CONSENT_URL`
  `?request=<handle>`. The console shows it (`GET /console/v1/oauth/requests/{handle}`) and an admin with a fresh
  second factor approves it for one app (`POST .../apps/{app_id}/oauth/requests/{handle}/approve`, `mode`
  live|test, `access` read|full) or anyone denies it. The first approval makes a secret API key labelled
  `MCP: <client>` with the scopes of the read-only MCP tools, or of all of them (`mcp.Scopes`), through
  `credential.CreateAPIKeyIn` in the same transaction, and seals its token with the service sealer. Approving again
  as the same user for the same app, until a code is used, hands out a fresh code and no second key; the reply is
  never cached, so no Idempotency-Key is taken.
- The code (`MCP_OAUTH_CODE_TTL`, 5m) works once. Token replies hold an access token (`ufoa_`,
  `MCP_OAUTH_ACCESS_TOKEN_TTL`, 1h) and a refresh token (`ufor_`, `MCP_OAUTH_REFRESH_TOKEN_TTL`, 720h); only SHA-256
  hashes are stored (`oauth_token`). A refresh token works once and is replaced. A code or refresh token shown a
  second time revokes the authorization and its API key (`api_key.revoked`). Refresh also fails once the key is
  revoked or expired, so revoking the key in the console disconnects the client.
- `POST /oauth/revoke` takes a form with `token` and `client_id` (public clients, so `client_id` alone, as at the
  token endpoint; the metadata lists `revocation_endpoint` and `revocation_endpoint_auth_methods_supported: none`).
  A live access or refresh token of that client ends the whole grant through the same code as a replay
  (`Service.revokeGrant`): the authorization is revoked, so every token of it stops at once, and its API key is
  revoked (`api_key.revoked`, reason "the MCP client revoked its access"). `token_type_hint` is ignored, since one
  lookup by hash finds either kind. An unknown, expired, already swapped or already revoked token, or another
  client's token, changes nothing and still answers 200 with an empty body, so a repeat is safe. A missing `token`
  is 400 `invalid_request`; a live token sent with no `client_id` is 401 `invalid_client`. As at the token
  endpoint, a `client_id` is not checked against the registrations: one nobody registered owns no token.
- On `/v1/mcp` an access token is looked up by hash, checked for expiry, revocation and resource, and its sealed key
  token is opened and checked exactly as an API key, so the connector has the key's scopes, mode and address limits
  and shows up under that key in logs and MCP sessions. Upstream calls carry the key token, never the access token.
  Access tokens work nowhere else: other `/v1` routes take only API keys.

### MCP (`internal/mcp`, `internal/trading`)

- `/v1/mcp` sits on its own router (`Routes.MCP`) whose guard (`Guards.MCP`) takes an API key or an MCP OAuth
  access token and adds `WWW-Authenticate: Bearer resource_metadata="<MCP_OAUTH_ISSUER>/.well-known/oauth-protected-resource"`
  to every 401 (RFC 9728). It runs no lockout: every OAuth client's first, unauthenticated probe is a 401, and
  clients such as Claude share a few egress addresses, so counting those would lock them all out.
- Its rate limit before sign-in (`Guards.MCPRateLimit`) is by address, like every other group, with one exception:
  a token the guard has let in on this replica has its own allowance from then on (a digest in a bounded in-memory
  set, dropped again when the token is refused). Clients behind a shared egress address so do not throttle each
  other, and a made-up token never gets an allowance of its own: it is counted against its address before any lookup.

- JSON-RPC 2.0 over Streamable HTTP at `POST /v1/mcp`, behind the `/v1` key checks. Customer, referral and
  copy trading read tools call each package's service in process with the scope the matching REST route needs.
- Settings tools (`mcp.Setting`, `mcp.OnID`) set `ServerSecret`, so only a live secret server key may call them,
  like the REST writes: `pause_signing` (`apps:write`), `set_customer_risk_state` (`customers:write`),
  `approve_copy_trader`, `pause_copy_trader`, `resume_copy_trader` (`copy:write`), `approve_referral`
  (`referral:write`), `disable_webhook`, `enable_webhook` (`webhooks:write`), `pause_agent`,
  `pause_all_agents` (`agents:write`). Reads: `get_app`, `get_trading_fee` (`apps:read`). They take no
  `idempotency_key`: each is a state change that does nothing on repeat, so a retry is safe without one.
  Each records its own audit event with the key as actor (`mcp.Actor`).
- A tool may be a write (`Tool.Write`): `tools/list` then shows `readOnlyHint: false` and
  `idempotentHint: true`. Arguments may list their allowed values (`enum`) for agents.
- Tool errors read `code: message`. Only plain internal errors (500) are hidden; upstream failures (502, 503,
  504) keep their code and message so an agent can tell an outage from a refusal.
- `internal/trading` offers `list_venues`, `list_markets`, `get_market`, `get_ticker`, `get_orderbook`,
  `get_trades`, `get_candles`, `list_route_instruments` (`markets:read`), `get_quote`, `get_route_quote`,
  `get_account`, `list_open_orders`, `list_fills` (`trading:read`), `place_order`, `place_routed_order`,
  `cancel_order`, `modify_order` and `claim_payout` (`trading:write`, secret or agent keys). Each calls routing's
  `/v1/{venue}/...`, or `/v1/route/...` for the routed tools, at `MCP_ROUTING_URL` (default
  `http://localhost:8080`, the compose address). The routed tools take `accounts` as one comma separated string
  and send it as a list. `modify_order` is routing's `PATCH /orders`; `claim_payout` posts only `symbol` to
  `/accounts/{account}/claim`, because routing refuses unknown body fields.
- The scope is checked here first, then routing checks it again with the caller's own credentials: the MCP
  handler saves the key's own token (never an MCP access token), `Origin`, `X-UF-Bundle-Id` and client address on the context
  (`mcp.WithCredentials`), and the trading client forwards them (the address as `X-Forwarded-For`). So routing
  enforces test-key limits (`test_key_read_only`) and that `account` belongs to one of the app's customers.
  Routing honours the forwarded address only when vendoring is in its `TRUSTED_PROXIES`; otherwise a key
  limited by `allowed_ips` passes here and is refused by routing.
- The client is `upstream.Forwarding`: unlike the console clients it passes every 4xx (401, 403, 429
  included) through with routing's status, code and message, since they are about the caller's own key.
  5xx still become `502 upstream_error`.
- Writes require `idempotency_key` (at most 255 bytes), sent as `Idempotency-Key` unchanged; routing scopes
  it per key holder (`apikey|<app_id>`). A call cut off by `REQUEST_TIMEOUT` (30s) is retried with the same
  key to read the first result. `get_quote` changes nothing and takes no key.
- Path values (`symbol`, `account`) are escaped, `:` included; `.` and `..` are refused. The venue must be one
  of `marketsync.Venues()`. `list_markets` asks for 100 markets unless told otherwise and returns
  `{markets, next_cursor}` from routing's `X-Next-Cursor`. Replies are routing's JSON unchanged.

### Shared helpers (`internal/store`, `internal/secret`, `internal/model`)

- `store`: time-ordered ids (sorting by id is sorting by age), UTC time cut to Postgres precision, `InTx` (a
  change, its audit event and its outbox row go in one call), paging with one extra row, and three errors
  (`ErrNotFound`, `ErrConflict`, `ErrInvalid`). Another tenant's row is `ErrNotFound`.
- `secret`: hash long random values (`Hash`, compare with `Equal`), seal values read back (`Seal`/`Open` with
  the key name stored), keyed-hash short or guessable ones (`MAC`). Callers depend on `Sealer`, so the key can
  move to a key service later.
- `model`: one struct per table, data only. Nullable columns are pointers, money is `decimal.Decimal`, columns
  with a database default are omitted when zero. There is no row level security, so every query on app data
  filters by `app_id`. Change the struct in the same change as its migration.

### Schema and tests (`migrations`, `internal/testdb`)

- Every `.sql` file is embedded and applied in name order by the bun migrator. Schema changes used to go into
  the initial migration; `20261208000000_settings_by_api_key.up.sql` is the first separate one (nullable
  `changed_by`, the `*_actor` columns, an `api_key` signing pause). Add new files from now on and never edit an
  applied one. Other services' fixtures that insert `changed_by` alone still pass its check.
  `20261209120000_console_email.up.sql` adds the `console_email` queue and an index on a person's sessions.
  `20261209190000_products_without_approval.up.sql` ends product approval: capabilities default to `active`,
  waiting requests are granted with their product switched on, and rejections become restrictions.
- Schema rules: the app is the tenant and app tables key on `(app_id, id)` with foreign keys carrying
  `app_id`; nothing is deleted; fixed lists are check constraints; no functions, triggers or row level security.
- `testdb.New` reads `POSTGRES_TEST_DSN` (skips without it), creates a randomly named, fully migrated database
  per test and drops it afterwards. Its row helpers are for tests only.
