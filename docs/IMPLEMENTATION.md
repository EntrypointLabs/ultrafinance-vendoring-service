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
- Upstream `400`, `404`, `409` and `422` keep their status, code and message; `501` and `503` keep their
  status. Everything else, including the upstream's `401`, `403` and `429` (about this service's own token and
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
- The wallet must serve these internal routes, `{app_id}` being the app's number:
  `GET /internal/v1/apps/{app_id}/payouts`, `GET .../payout-destinations`, `GET .../referral-rewards`
  (same filters and replies as its `/v1` routes), `GET .../treasury` (the `/v1/treasury` reply,
  `{"balances":[{"unit","treasury","fee_revenue","held_for_payouts"}]}`), and
  `POST .../referral-rewards/{id}/paid` and `POST .../referral-rewards/{id}/cancel` (needing `wallet:write`
  and an `Idempotency-Key`).
- Replies are decoded into this package's own shapes (the same fields as the wallet's `/v1` replies), so
  fields the wallet adds later never reach the browser unseen.
- Reads: any member. Reward writes: operator role, recent second factor, `Idempotency-Key`. After the wallet
  accepts one, this service records `referral_reward.marked_paid` or `referral_reward.cancelled` on the app's
  audit trail, since the wallet only sees this service as the caller.
- There are no builder routes in the console. Builder fees are a platform matter: the wallet's one builder
  wallet, its balance and its sweeps stay staff-only (`/admin/v1/builder/sweeps` on the wallet).

### Prediction markets (`internal/predictions`)

- `Venues` (`world`, `jupiter_pm`) is the one list of prediction venues the console offers. The
  `app_prediction_venue` check constraint carries the same list, so adding a venue needs a migration too.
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
  to any signed-in console session for the venues in `Venues` only.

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
  API log writer and pruner, invite mailer, market sync, market policy worker).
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
  then `Scope`/`SecretKey` for keys; `Staff` then `StaffRole`/`StaffApp`/`Grant` for staff; `Service` for
  other services, with `ServiceApp` loading the app by number or public id.
- The app always comes from a guard, never from a body; handlers must filter every query by its `AppID`.
- Every failed sign-in is the same 401; another tenant's rows are 404.
- `MFAOrFirstFactor` lets a user with no factor add their first one on a fresh email or Google session; the
  write checks again under the user's row lock. `NoSSO` keeps SSO sessions off a person's own credentials.
- `Idempotency` stores replies in the shared store for console, admin and internal routes; `KeyIdempotency`
  stores them in the app's own rows and must follow `APIKey`. Both scope keys per caller.
- `AttemptLimit` counts tries per hashed subject (email sign-in) and answers for the route instead of 429.

### Sign-in and personal credentials (`internal/identity`)

- No passwords. A login exists only for an email proven by an emailed code or Google; user creation is an
  insert that does nothing on conflict, so races never make two.
- The first proof of an older, unproven login's email revokes its passkeys, authenticator app, recovery codes
  and other sessions in the same transaction (`console_user.credentials_reset`).
- Passkey ceremony state is sealed into the begin reply; the server keeps nothing between steps.
- Changes to a person's factors lock the user row and re-read the session, so an ended session changes
  nothing. The last passkey cannot be revoked; five wrong app codes pause checks for five minutes.

### Identity provider (`internal/idp`, `internal/idp/idptest`)

- Stytch B2B only proves who somebody is; users, seats, sessions and factors stay here. Callers see only the
  `Provider` interface and plain types.
- PKCE is always required for Google and SSO. `EnsureOrganization` and `SaveSSOConnection` are keyed by our
  own ids, so retries never create twins. Stytch's own SSO session is revoked straight away.
- Every failure is one of five errors (`ErrInvalidCredential`, `ErrRateLimited`, `ErrUnavailable`,
  `ErrRejected`, `ErrNotConfigured`). `idptest` is the in-memory stand-in for tests only.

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

### Apps (`internal/application`)

- Every query filters by the guarded app. A closed app refuses every change (`RequireOpen`).
- A product is on only while its capability is active; an app market's cap stays under the venue limit and the
  approved ceiling. Tier limits and trading fees are versions, never edited; the newest started one is in force.
- A staff pause cannot be lifted from the console. Writes that move state check the current state first, so
  a repeat writes no second audit event.

### Agents, API keys and webhook endpoints (`internal/credential`)

- Key secrets are hashed (compare only); webhook secrets are sealed (read back to sign). Neither, nor a key
  id, reaches the audit trail, and replies carrying a secret are `no-store`.
- Retiring an agent revokes its keys in the same transaction. A key rotates once; the old one may live for a
  grace time but never past its own expiry. A deleted endpoint keeps its delivery history and 404s otherwise.

### Customers (`internal/customer`)

- The business's reference is never stored, only a keyed HMAC with its key version; lookups try every
  version. One open customer per reference per app, so a repeat create returns it.
- Closed is final; each change locks the row and checks state. Erasing drops the fingerprint and the public
  trader name. The internal route names the app by its public id.

### Copy trading (`internal/copytrading`)

- Settings are versions. One trader row per customer and one live follow per trader and copier; inserts skip
  existing rows and status changes save only from the status read.
- Delisting a trader stops all its follows in the same transaction. Pausing, stopping and delisting still
  work after copy trading is switched off, so an app can always wind down. The trader's public name stays out
  of the audit trail.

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
- The policy worker claims `market_listed_event` rows with `SKIP LOCKED` and a lease and writes one
  `app_market_decision` per app, market and reason under a per-app lock. Auto-enabling reuses the app market
  `PUT` code path, so its rules exist once.

### Staff admin (`internal/platform`)

- The staff role always comes from `platform_user`, never the token. Each write names its roles; admin passes
  all. Nobody changes their own role, and the last active admin stays.
- Data access needs a grant approved by another staff member, for at most eight hours. Tenant changes are
  written to the tenant's trail and copied to the platform trail. Replies use public ids only.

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

### MCP (`internal/mcp`)

- JSON-RPC 2.0 over Streamable HTTP at `POST /v1/mcp`, behind the `/v1` key checks. Tools are read-only and
  call each package's service in process with the scope the matching REST route needs.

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

- Every `.sql` file is embedded and applied in name order by the bun migrator. Nothing is deployed yet, so
  schema changes go into the one initial migration; after the first deploy, add a new file and never edit an
  applied one.
- Schema rules: the app is the tenant and app tables key on `(app_id, id)` with foreign keys carrying
  `app_id`; nothing is deleted; fixed lists are check constraints; no functions, triggers or row level security.
- `testdb.New` reads `POSTGRES_TEST_DSN` (skips without it), creates a randomly named, fully migrated database
  per test and drops it afterwards. Its row helpers are for tests only.
