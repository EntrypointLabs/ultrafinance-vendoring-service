# ultrafinance-vendoring-service

The business side of UltraFinance: organizations, console users, apps, API keys, customers, webhooks, fees and the staff admin API.

## About the Project

Vendoring is what a business signs up to. It runs the console's API, issues the API keys businesses build with, and keeps the end customers, webhooks, copy trading, trading fees and referrals for each app.

It also serves the platform staff admin API and the MCP server for AI agents, and keeps the market catalog in step with the routing service. The wallet service shares its Postgres database.

Built with Go, Gin, Postgres 18 (the schema uses `uuidv7()`), Redis, Stytch for sign-in and Resend for email.

## Features

- **Console sign-in.** Emailed codes, Google, SAML single sign-on and passkeys, with a second factor for sensitive changes.
- **Scoped API keys.** Secret, publishable and agent keys, each limited to its scopes, trusted networks and websites.
- **Webhooks through an outbox.** Events are queued in the same transaction as the change and delivered with retries.
- **Settings by API.** Most everyday console settings are open to secret server keys on `/v1`.
- **Staff access with approval.** Staff reach one app's data only with a grant a second staff member approved.
- **Hash-chained audit trail.** Every change is written to the trail in the same transaction.
- **Replay-safe writes.** Creates take an `Idempotency-Key`, and state changes are guarded on the current state.

## Getting Started

### Prerequisites

- Go 1.27.4 or later
- Postgres 18
- Redis, for shared rate limits and lockouts (optional locally)
- [`ultrafinance-kit`](https://github.com/EntrypointLabs/ultrafinance-kit) checked out in the same parent folder; `go.mod` points at `../ultrafinance-kit`
- A [Stytch](https://stytch.com) B2B project for email, Google and SSO sign-in, and a [Resend](https://resend.com) API key for email (both optional locally)

### Installation

```sh
cp .env.example .env    # fill in the required values
make migrate            # applies migrations/ (only needs the server and POSTGRES_* settings)
make run
```

Generate each secret key with `openssl rand -base64 32`.

`APP_ENV` is `development`, `sandbox` or `production`. In production the service refuses to start without `RESEND_API_KEY` or `REDIS_BUSINESS_ADDRS`. With `GIN_MODE=release` (the default) it refuses to start without `ROUTING_URL`, since the market catalog would otherwise silently freeze; in debug or test mode a missing `ROUTING_URL` only turns the sync off with a warning.

The wallet service shares this database. Run this service's `make migrate` first, then the wallet's. The wallet reads `app`, `customer`, `console_user`, `platform_user`, the market tables, `app_trading_fee` and the referral tables (`referral_settings`, `referral_code`, `referral`), and writes to the shared `outbox`, `idempotency_record` (namespaced `wallet:`), `provider_call`, `inbound_event` and `audit_event`.

#### Docker

`go.mod` replaces `ultrafinance-kit` with the sibling folder, so build from the folder holding both repos:

```sh
docker build -f ultrafinance-vendoring-service/Dockerfile -t ultrafinance-vendoring-service .
docker run --env-file ultrafinance-vendoring-service/.env ultrafinance-vendoring-service migrate
```

The image is distroless, runs as non-root and contains only the binary; `.env` files are never copied in. Probes: `/livez` (process up) and `/readyz` (dependencies answer).

## Usage

### Who Calls What

| Prefix | Caller | Credential (`Authorization: Bearer ...`) |
| --- | --- | --- |
| `/console/v1` | Business users in the console | Session token `ufs_...` from signing in by emailed code, Google, single sign-on or passkey (see below) |
| `/v1` | Business servers and apps | API key: `<key_id>.<secret>`, or `<key_id>` alone for publishable keys |
| `/admin/v1` | Platform staff | Staff JWT (`AUTH_STAFF_ISSUER`): a session JWT from the Stytch staff project in production (RS256, `AUTH_STAFF_ALGORITHMS=RS256`, `aud` = `AUTH_STAFF_AUDIENCE`, the project id), the dev issuer's ES256 locally. Its `sub` must equal an active `platform_user.subject` (the Stytch member id, or the row id for the dev issuer), otherwise `403`; the role always comes from that row |
| `/internal/v1` | Other UltraFinance services | Service JWT (`AUTH_SERVICE_ISSUERS`) with scope `vendoring:read`, plus `vendoring:write` for writes |

Staff reach one app's data (`/admin/v1/apps/{app_id}/data/...`) only while holding a live access grant approved by a second staff member, for at most eight hours.

Every write is safe to retry. Creates take an `Idempotency-Key` header; state changes are guarded on the current state. A refusal that rests on state that can change (a `423`, a `429`, or one sent with `Idempotent-Transient: true`) is not kept for the key, so the same key is checked again once it clears. Every change is written to a hash-chained audit trail in the same transaction.

### Where a Business's Keys Work

Each app can set two lists in the console (`GET`/`PUT /console/v1/organizations/{org_id}/apps/{app_id}/access`):

- **Trusted networks** (`allowed_ips`, CIDR, no wider than /8 for IPv4 or /32 for IPv6). Every secret and agent key of the app must call from one of them, in this service and in the wallet service. Console sign-ins are never limited by this list.
- **Websites** (`allowed_origins`, exact https origins, plus `http://localhost` for test keys). Every publishable key used in a browser must come from one of them. Mobile apps named by `X-UF-Bundle-Id` are matched by the key's own list only.

An empty list means no limit. A key's own `allowed_ips` or `allowed_origins` can only narrow the app's lists: creating a key with an entry outside them answers 422, and when the app's lists are tightened, existing keys work only for what both lists allow, from the next request on every replica. A refused request answers 403 with `ip_not_allowed` or `origin_not_allowed`, and is recorded as a throttled security event.

Changing the lists needs the admin role (owners included) and a recent second factor check. Each change is audited with before and after, sends the `app.access_changed` webhook, and emails every owner; sending the same lists again changes nothing.

CORS follows the same lists: a browser may call from `CORS_ALLOWED_ORIGINS` (our own websites) or from any website a live publishable key may be used on (the key's list narrowed by its app's). Each replica re-reads that list every `CORS_BUSINESS_REFRESH` (30s at most); the key check on the real request is exact and immediate.

### Business Check and Going Live

Nothing works live for a business until it has passed its business check; after that everything does, and only payouts keep their own approval rule. An app starts as a `draft`, which serves test keys only: a live key cannot be created for it (`409 business_not_verified`) and one that exists is refused on every service. UltraFinance staff review every check by hand; no outside verification service takes part. `organization.kyb_case_ref` keeps the case reference staff may record with a decision.

- The business fills the check in from the console under `/console/v1/organizations/{org_id}/business-check`. Anyone in the organization may read it; changing it needs the admin role (owners included). `PUT` saves the legal name, the country of registration and the owners and directors (the organization's own legal name and country are left alone); `POST .../documents` takes one file as JSON (`kind`, `file_name`, `content_base64`); `POST .../documents/{document_id}/remove` takes one away; `POST .../submit` sends the check for review.
- A check needs at least one owner or director, a `certificate_of_incorporation` and a `proof_of_address` before it can be sent (`missing` lists what is left; sending early answers 422). `other` is for anything staff ask for. A document is a PDF, PNG or JPEG of at most 5 MB, at most 20 per check. The type is worked out from the file's bytes, never from its name or a header; anything else answers `415 unsupported_document_type`, and a larger file `413 payload_too_large`.
- Statuses: `not_started`, `in_progress`, `submitted`, `documents_needed`, `approved`, `rejected`. The business may change the check until it is sent, again when staff ask for more documents, and again after a rejection (`editable`); in review and once approved every change answers 409. `organization.kyb_status` follows it: `in_review` while the check is `submitted` or `documents_needed`, then the outcome.
- Every write is safe to repeat: saving the same details, sending a sent check and removing a removed document change nothing and write no second audit event, and the same file for the same kind is stored once (matched by its SHA-256). The first upload answers 201, a repeat 200.
- Files go to a private S3 bucket (`DOCUMENTS_S3_BUCKET`, `DOCUMENTS_S3_REGION`, `DOCUMENTS_S3_PREFIX`, and for S3-compatible stores `DOCUMENTS_S3_ENDPOINT`, `DOCUMENTS_S3_PATH_STYLE`, `DOCUMENTS_S3_ACCESS_KEY_ID`, `DOCUMENTS_S3_SECRET_ACCESS_KEY`), encrypted at rest, under `<prefix>/<organization id>/<kind>/<sha256>`. No reply ever carries a bucket address, and the console cannot download a file back. Without `DOCUMENTS_S3_BUCKET` uploads and downloads answer `503 documents_not_configured`; the rest of the check still works.
- Staff review on `/admin/v1`: `GET /business-checks?status=submitted` is the queue and `GET /organizations/{org_id}/business-check` one check (any staff). The compliance role decides: `POST .../business-check/request-documents` (`needed`, optional `upload_by`) moves a check in review to `documents_needed`, shows the business what is needed and emails its owners; `POST .../approve` works on a `submitted` check; `POST .../reject` (`reason`) on a `submitted` or `documents_needed` one. A decision locks the organization, answers 409 from any other state and changes nothing when repeated.
- An approval does everything in one transaction: `kyb_status` becomes `approved`, a `pending` organization becomes `active`, and each of its `draft` apps goes `live` (`app.went_live`, `app.status_changed` on the outbox), so its live keys work from the next request. An app created later in a verified, active organization starts `live`. The older `POST /admin/v1/organizations/{org_id}/kyb` runs the same code, so recording `approved` there has the same effect; `POST /admin/v1/apps/{app_id}/go-live` remains for a single app.
- To read a document, compliance calls `POST .../business-check/documents/{document_id}/link`, which is audited (`business_check.document_opened`) and returns a link good for five minutes. The link holds a sealed token (document id and expiry, encrypted with the service's sealer) and is served by this service at `GET /business-check-documents/{token}` as a download with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`; the bucket is never exposed.
- Audit: `business_check.updated`, `.document_added`, `.document_removed`, `.submitted` (by the console user), `.documents_requested`, `.document_opened`, `organization.kyb_updated`, `organization.status_changed` and `app.went_live` (by staff, also copied to the platform trail). Owners' and directors' names are never written to the trail, only how many there are.
- No webhook is sent for a business check or for an app going live: the webhook catalogue has no such event.

### Settings with an API Key

The everyday console settings are also open to API keys on `/v1`: the app and its signing pause, capabilities, products, markets and the catalog, tier limits, the trading fee, usage, staff access grants, logs and analytics, the app audit trail, the new market policy and new markets, prediction venues, customer risk state, copy settings, copy figures and trader decisions, referral settings and approval, webhooks (read, update, disable, enable, delete, test, resend) and agents (read, pause, pause all, retire). Reads need a secret key with the scope. Changes need a live secret server key (agent, publishable and test keys answer `403 server_key_required` or `test_key_read_only`), the scope and an `Idempotency-Key`. New scopes: `apps:read`, `apps:write` (fees and limits included), `markets:write`, `webhooks:read`, `webhooks:write`, `agents:read`, `agents:write`, `logs:read`, `audit:read`. Settings rows record who changed them as `changed_by` (console users only) and `changed_by_actor` (`console_user:<id>` or `api_key:<id>`). Creating keys, webhooks or agents, rotating secrets, resuming agents or signing, trusted networks and websites, and everything about the organization stay in the console. The routes are listed in `docs/IMPLEMENTATION.md`.

### Trading Fee and Referrals

**Trading fee.** Each app sets the fee its customers pay on each trade: a Hyperliquid builder fee in tenths of a basis point (`perp_fee_tenth_bps` 0 to 100, at most 0.1%; `spot_fee_tenth_bps` 0 to 1000, at most 1%). `GET`/`POST /console/v1/organizations/{org_id}/apps/{app_id}/trading-fee` (and `/versions`). Each save is a new numbered version that is never edited and may start later (`effective_at`); the one in force is the newest that has started. Saving needs the admin role (owners included), a recent second factor and an `Idempotency-Key`; it is audited (`app.trading_fee_saved`), sends the `app.trading_fee_changed` webhook and emails every owner. Saving the fee already in place changes nothing. Business servers read it at `GET /v1/trading-fee` (`apps:read`). The wallet service puts the perp fee on each order and posts it to the business's fee revenue; the spot fee is stored but not charged yet, because the wallet signs no spot trades. Customers' accounts must approve our builder first, so a new account's first orders may carry no fee.

**Trading policy.** Each app also keeps one trading policy: a leverage cap for every market (`max_leverage`) and per asset class (`leverage_caps`: `crypto`, `stocks`, `commodities`, `forex`), blocked countries (`blocked_regions`, each a two-letter code with scope `all` or `perps`) and the venue each product is pinned to (`venue_pins`: `perps`, `spot`). `GET`/`PUT /console/v1/organizations/{org_id}/apps/{app_id}/trading-policy`; `GET /v1/trading-policy` (`apps:read`) and `PUT /v1/trading-policy` (`apps:write`). A save sends the whole policy and adds a numbered version that applies at once; anything left out or null is not limited. Reading always answers `200`, with `version: 0` and nothing set before the first save. Leverage is 1 to 100 with one decimal, a country is named once, and a pinned venue must list a market of that product; anything else answers `422`. Saving needs the admin role, a recent second factor and an `Idempotency-Key`, and is audited as `trading_policy.updated`; saving the terms already in place changes nothing. Tier limits carry `spot_enabled` and `perps_enabled` (left out means on). The wallet and routing services enforce the policy on orders and quotes.

**Customer country.** A customer may carry a `country` (two-letter code, stored in upper case): on `POST /v1/customers`, on `PATCH /v1/customers/{id}` and the console's `PATCH .../customers/{id}` (null clears it; the console still needs its `reason`) and on `PUT .../customers/{id}/country` in the console (operator, second factor, `Idempotency-Key`) and on `/v1` (`customers:write`). A country the policy blocks with scope `all` answers `403 region_blocked`. Erasing a customer clears it.

**Referrals.** One level only: the direct referrer earns, never their referrer. This service keeps the rules, the codes and who referred whom; the wallet service works out and pays the rewards.

- Settings (`/console/v1/.../referral-settings`, admin with a second factor; read at `GET /v1/referral-settings`) are versioned like the fee. They set whether referrals are on; `payout_mode` (`auto`: the wallet pays rewards into the customer's balance, from the app's fee revenue first and then its treasury; `business`: the app is told by webhook and pays its customers itself); `hold_days` before a reward is paid, during which the business can cancel it; the referrer's `fee_share_pct` of the fee each referee pays for `fee_share_days`; the referee's `referee_discount_pct` off that fee for `referee_discount_days`; fixed `signup_bonus_usd`, `deposit_bonus_usd` (first deposit of at least `deposit_bonus_min_usd`) and `trade_bonus_usd` paid to `bonus_recipient` (`referrer`, `referee` or `both`); and caps, `referrer_cap_usd` for a referrer's lifetime and `app_monthly_cap_usd` per calendar month (UTC). A reward left out is off.
- Codes (`/v1/referral-codes`, `referral:write`): `POST /v1/referral-codes/auto` returns a customer's 8 character auto code, making it once. `POST /v1/referral-codes` adds a custom code (4 to 32 of `A-Za-z0-9_-`), such as an influencer's vanity code, with its own rates and `max_uses`. Codes are unique per app ignoring case and never reused, even once disabled. `.../disable` and `.../enable` switch one off and on. The console has the same four writes under `/console/v1/organizations/{org_id}/apps/{app_id}/referral-codes`: a custom code needs the admin role, the others the operator role, each with a recent second factor and an `Idempotency-Key`.
- Referrals: `POST /v1/referrals` with `code` and `referee_customer_id` links the referee to the code's owner, once and for good; the same code again returns the link, another code answers `409`. Self-referral and two customers referring each other answer `422`. Pass `signup_ip` and `device_id` when you have them: if either was already seen with the same referrer (on the referrer or another of their referees), the referral waits in `review` and sends `referral.flagged` until an operator approves it (`referral.linked`) or voids it. A clean link sends `referral.linked` at once. Voiding (`/v1/referrals/{id}/void` or the console, operator) is final and sends `referral.voided`. The address and device are kept only as SHA-256 fingerprints and are cleared when the referee is erased.
- Webhook events: `referral.linked`, `referral.flagged`, `referral.voided`, plus `referral.reward.due`, `referral.reward.paid`, `referral.reward.cancelled` and `referral.reward.unfunded`, which the wallet service writes.

### Console Sign-in

The login screen has four methods. Each finish route answers with a `ufs_` session token, shown once and stored only as a hash; every failed sign-in is the same `401`.

| Method | Routes under `/console/v1/auth` | Creates the account? | Second factor passed at sign-in? |
| --- | --- | --- | --- |
| Emailed code | `POST email/begin` (always `204`), `POST email/finish` | Yes, on first sign-in | No |
| Google | `POST google/begin` (returns the address to open), `POST google/finish` | Yes, on first sign-in | No |
| Single sign-on (SAML) | `POST sso/begin` (by `organization_slug` or `email`), `POST sso/finish` | Never | Yes, the customer's identity provider owns it |
| Passkey | `POST login/begin`, `POST login/finish` | Never; add a passkey after signing in | Yes |

- An account exists only for an email somebody has proven by an emailed code or Google. There is no open passkey sign-up.
- A login made before that rule may have an email nobody proved. The first time its email is proven (emailed code or Google), the same transaction revokes all its passkeys, authenticator app, recovery codes and other sessions and writes `console_user.credentials_reset` to the audit trail. The owner of the mailbox then adds a first factor like any new user.
- Email sign-in is limited per email address, on top of the per-address rate limit: at most 5 codes sent and at most 10 wrong codes tried in any 15 minutes. Over the send limit `email/begin` still answers `204` but sends nothing; over the attempt limit `email/finish` answers the usual `401` without checking the code. The counters live in the shared `idempotency_key` table in Postgres, so every replica shares them whether or not Redis is up.
- Rate limits (`RATE_LIMIT_RPS`, `RATE_LIMIT_BURST`) and lockouts are kept on the business Redis when `REDIS_BUSINESS_ADDRS` is set, so every replica draws from one allowance per caller (the signed-in caller or API key, otherwise the client address). If Redis is unreachable every replica counts in the shared `limit_counter` table in Postgres instead, `/healthz` answers `{"status":"degraded"}` and an error is logged about once a minute; if Postgres fails too the request is refused with `503`, never let through. Without `REDIS_BUSINESS_ADDRS` they are counted in Postgres alone. `APP_ENV=production` refuses to start without `REDIS_BUSINESS_ADDRS`. The business Redis is set with `REDIS_BUSINESS_ADDRS`, `REDIS_BUSINESS_USERNAME`, `REDIS_BUSINESS_PASSWORD`, `REDIS_BUSINESS_DB` and `REDIS_BUSINESS_TLS`, the names the wallet and routing services use too. The old `REDIS_ADDRS`, `REDIS_USERNAME` and so on are still read when the new name is unset, with a warning at startup naming both; an old and a new name set to different values stop the service from starting.
- Wrong authenticator codes on `POST /console/v1/mfa/verify` are limited per user: after 5 within 5 minutes it answers `429 too_many_attempts`, while a recovery code still works. Each wrong or refused code is written to the platform trail as `security.mfa_failed` (at most once per user and address per window).
- Sessions record where they were made (address, user agent, `X-UF-Device-Id`) and when and from where they were last used (`last_seen_at`, `last_seen_ip`, updated at most once a minute); the session list returns `last_seen_at`, and the member list returns each person's `two_factor` (a live passkey or confirmed authenticator app) and `last_active_at` (the newest `last_seen_at` of their sessions). Signing out and ending a session are written to the trail as `console_session.ended`.
- An organization's owners may set session limits at `PUT /console/v1/organizations/{org_id}/session-limits` (second factor needed; any member may `GET` them): `idle_minutes` (0 for no idle limit, otherwise 5 to 1440) and `max_hours` (1 to 168). With none saved a session has no idle limit and lives for `CONSOLE_SESSION_TTL`. The maximum is checked on every request to the organization; the idle limit is checked on every console request the person makes, against the shortest idle limit among their organizations, so reloading the console after the wait does not revive the session. A session past either limit is ended for good, written to the trail as `console_session.ended` and answered `401 session_expired`. A shorter limit applies at once. A new session lives for the longest maximum among the person's organizations, so a longer maximum applies from the next sign-in.
- A person may rename a passkey with `PATCH /console/v1/passkeys/{passkey_id}` (`label`, second factor needed).
- Google and single sign-on are tied to the browser with PKCE: begin takes a `code_challenge`, finish requires the matching `code_verifier`. The console must refuse a returned token when it holds no verifier for it.
- Routes guarded by a second factor need a passkey sign-in, or `POST /console/v1/mfa/verify` with an authenticator app code or a recovery code. A person with no passkey and no confirmed authenticator app may add their first one on an email or Google session less than ten minutes old; that session then counts as checked.
- A single sign-on is accepted only for an existing, active user who holds an active seat in the organization whose own connection vouched, with an email on one of that connection's domains. The session is tied to that organization and to the connection for good: it cannot reach another organization, the person's passkeys, authenticator app, recovery codes, other sessions or invites, and it cannot create an organization. It ends when the connection is disabled.
- An owner sets single sign-on up under `/console/v1/organizations/{org_id}/sso-connections` (SAML only for now, one live connection per organization). Only a verified business may: the organization's `status` must be `active` and its `kyb_status` `approved`, otherwise create, update and sync answer `422`. Each domain must already belong to the verified email of an active member, no other organization's live connection may use it, and public mailbox providers (`gmail.com`, `outlook.com`, `yahoo.com` and the like) are refused with `422`. `GET .../sso-connections/{id}` is a plain read with no `setup`; the IT team's values (ACS URL, audience URI, attributes) come back in `setup` from create, update and `POST .../sso-connections/{id}/sync`, which saves the stored configuration at Stytch again and is safe to repeat. `POST .../sso-connections/{id}/test` checks a connection without signing anybody in and changes nothing: that it is switched on, that its certificate is in date, and that the identity provider holds it, active, with the same values; each check comes back passed or failed with the reason. Once somebody has signed in through it, `enforced` can be switched on: members must then come in through single sign-on; owners may still use their own sign-in so nobody is locked out.

#### Invites

Creating an invite emails the invited address a link, `CONSOLE_INVITE_URL?token=...` (the kit's `invitation` email, sent through Resend), and also returns the token once so the admin may pass it on. Resending gives the invite a new token, emails the new link and kills the old one; an older email not sent yet is dropped. The email is queued in `org_invite_email` in the same transaction as the invite (the shared `outbox` only holds app rows), numbered per invite, so a request retried with or without its `Idempotency-Key` never queues a second one. Every replica runs the invite email worker: it claims rows with a lease, sends with the row id as Resend's idempotency key, so a retried row never emails twice, retries a failure after a doubling wait (30 seconds to an hour) and gives up after ten tries, keeping the error on the row. The token is stored sealed with `SECRET_SEAL_KEY` only until then. Resending is limited per invite to once a minute (`429 invite_resent_recently`) and five emails in any 24 hours, the first included (`429 invite_send_limit`). Without `RESEND_API_KEY` (allowed outside production) invite emails are not sent and are given up after ten tries.

The invited person signs in with the invited email (emailed code or Google) and then either:

- opens their invite inbox, `GET /console/v1/invites`, and accepts one with `POST /console/v1/invites/{invite_id}/accept`, or
- accepts by token with `POST /console/v1/invites/accept` (`GET /console/v1/invites/lookup?token=...` shows what a token offers before signing in).

Only a person whose email is verified and equals the invite's email can see or accept it. An unverified account gets `403` `email_not_verified`; a token sent to another email gets `403`; another person's invite id gets `404`.

### API Request Logs

Every request a business's API key sends to `/v1` is logged in `api_request_logs` (method, path, status, time taken, key; no bodies or headers) and read by the console's Logs and Analytics pages. Rows are kept for `API_LOG_RETENTION` (default `720h`, 30 days). One replica at a time, the one holding a Postgres advisory lock, deletes older rows every hour, `API_LOG_DELETE_BATCH` (default 5000) of the oldest at a time with a short pause in between, so no delete holds locks for long. Analytics is worked out from these rows and there is no rollup, so it only covers the retention window: with the default, the days of the 90 day range older than 30 days show zero.

### Rate Limits, Lockouts and the Audit Trail's Caller

- Every request has its client address, `User-Agent` (cut to 512 bytes) and optional `X-UF-Device-Id` (letters, digits and `-_.:`, at most 128 characters; anything else is dropped) saved once by `middleware.ClientInfo`. Every audit event written during the request stores them in its erasable detail, which the chain digest covers.
- The address is only right when `TRUSTED_PROXIES` names the load balancer (its CIDRs). Without it every caller looks like the load balancer, so per-address limits, lockouts and the trail's addresses are all wrong. The load balancer must set `X-Forwarded-For` and replace, not append to, a value the client sent.
- Each group is rate limited by client address before sign-in and again by signed-in caller after it (`RATE_LIMIT_RPS`, `RATE_LIMIT_BURST`).
- Sign-in (email, Google, passkey, single sign-on), second factor checks and enrolment, and API key creation and rotation carry a second, tighter pair of limits, by address and by caller, named per kind of route so one never uses up another's allowance (`SENSITIVE_RATE_LIMIT_RPS`, default 0.2, and `SENSITIVE_RATE_LIMIT_BURST`, default 10).
- Every `401` counts as a failed sign-in against the client address and, when the bearer token names one, the API key id. Past `AUTH_LOCKOUT_IP_FAILURES` (50) or `AUTH_LOCKOUT_KEY_FAILURES` (10) inside `AUTH_LOCKOUT_WINDOW` (15m) the caller gets `429 locked_out` with `Retry-After`, the same answer whether or not the key or account exists. Counts live in Redis, so every replica agrees; if Redis is down each replica counts alone and logs it.
- Every `429` carries `Retry-After`. Failed sign-ins, lockouts, rate limit refusals and wrong second factor codes are logged and written to the platform audit trail as `security.*` events, at most once per kind, route or key, and address per window, so an attacker cannot flood the trail.
- `cmd/vendoring` has a test that walks every changing route and fails unless it writes a named audit event or sits on a reviewed list with its reason.

### Webhooks and the Outbox

Every change a business may hear about is written to the shared `outbox` in the same transaction as the change, by this service and by the wallet service. The dispatcher in `internal/webhook` runs on every replica:

- It claims a batch with `FOR UPDATE SKIP LOCKED` and a lease (`WEBHOOK_LEASE`), renews the lease before each row and each send, and leaves a row alone once another replica has taken it, so a slow endpoint never causes a double send. On shutdown it finishes the current row and hands the rest back.
- Each POST carries `UltraFinance-Signature: t=<unix>,v1=<hmac-sha256 of "t.body">` with the endpoint's secret; during `WEBHOOK_SECRET_ROTATION_GRACE` both the old and new secrets sign. Redirects are not followed and private, loopback, link-local, NAT64 and 6to4-wrapped internal addresses are refused when the connection is made.
- Failures retry with backoff up to `WEBHOOK_MAX_ATTEMPTS`. After `WEBHOOK_DISABLE_AFTER_FAILURES` failures in a row an endpoint is switched off once, and its owners and admins get one email.
- `payout_destination.added` (written by the wallet) emails the organization's owners, so a new payout address never goes unnoticed during its 24-hour wait. The internal rows `app_access.changed` and `app_trading_fee.changed`, written next to the `app.access_changed` and `app.trading_fee_changed` webhooks, email every owner when an app's trusted networks or websites change or a new trading fee is saved; businesses never receive these internal topics.
- `customer.updated` follows a tier change. `copy.trader.listed` is sent once when a trader becomes listed, on approval or at registration when traders are listed without review. Staff taking an app live, suspending it, restoring it or closing it sends `app.status_changed` with the new and previous status. Staff restricting a product or lifting the restriction sends `app.product_restricted` or `app.product_restored`, and a change of the organization's business check status sends `organization.business_check_changed` to each of its open apps. The wallet service queues `payout.approval_requested`, `payout.approved` and `payout.rejected` for a payout that waits for the team, next to the internal rows `payout_approval.requested` and `payout_approval.decided`, which become the approval emails.
- Rows older than an hour whose topic no service handles are closed as "no consumer"; list a topic in `OUTBOX_KEEP_TOPICS` to keep it for a future consumer.

### Emails

Every email is one of the kit's templates (`ultrafinance-kit/email`), sent through Resend. Each is queued in the transaction of the change that caused it and sent afterwards by a worker, so a request never waits on Resend and a failed send never fails it. Each send carries a retry key made of the queued row and the person, so a retried or replayed row never emails anyone twice.

| Email | Sent when | To |
|---|---|---|
| `invitation` | An admin creates or resends an invite | The invited address |
| `new_sign_in` | A person signs in from a browser or network none of their earlier sessions used (never on their first sign-in) | That person |
| `sign_in_method_added`, `sign_in_method_removed` | A passkey is added or revoked, or an authenticator app is confirmed or removed | That person |
| `business_submitted` | A business sends its business check for review | Owners |
| `business_documents_needed` | Staff ask for more documents on a business check in review (what is needed, and the day to upload by when one is given, are in the email) | Owners |
| `business_verified`, `business_rejected` | Staff record a business check as newly `approved` or `rejected` (a rejection needs a `reason`, which is in the email) | Owners |
| `capability_restricted`, `capability_restored` | Staff restrict a product for an app (the reason is in the email) or lift the restriction; copy trading has its own restored email. Products need no approval, so nothing is sent when a business switches one on | Owners and admins |
| `app_suspended` | Staff suspend an app | Owners and admins |
| `signing_paused`, `signing_resumed` | The signing kill switch is flipped from the console, with an API key or by staff | Owners and admins |
| `api_key_created`, `api_key_revoked` | A secret key is created, revoked, or rotated (the new key, and the old one when it stops at once); publishable and agent keys send nothing | Owners and admins |
| `staff_access` | Staff approve a time-limited access grant to the app's data | Owners |
| `payout_destination_added` | The wallet service adds a payout destination | Owners |
| `app_access_changed`, `app_trading_fee_changed` | An app's trusted networks or websites change, or a new trading fee is saved | Owners |
| `payout_approval_requested` | The wallet service holds a payout for the team's approval | Owners, and admins when the app's rule lets them approve; never the person who asked |
| `payout_approved`, `payout_rejected` | The last needed approval comes in, or someone rejects the payout | The person whose API key made the payout |
| `webhook_endpoint_disabled` | A failing endpoint is switched off | Owners and admins |

- Emails about an app ride the `outbox` under internal topics (`api_key.created`, `api_key.revoked`, `app_signing.paused`, `app_signing.resumed`, `app_status.suspended`, `app_capability.decided`, `staff_access.opened`, next to the ones above); the dispatcher sends them and businesses never receive these topics as webhooks.
- Emails that belong to no app (a person's own account, an organization's business check) are queued in `console_email`, once per email name and key, and sent by the console email worker in `internal/notice`, which every replica runs: it claims rows with a lease, retries a failure after a doubling wait (30 seconds to an hour) and parks the row after ten tries with the error kept on it.
- Without an `X-UF-Device-Id` header a sign-in is compared by browser and system (from the user agent) and network (the IPv4 address, or the first 64 bits of an IPv6 one) with the person's last 200 sessions.
- Not sent by this service: `verify_email` (Stytch emails the sign-in code) and `account_recovery` (there is no recovery link; a person signs in by emailed code or Google and adds a new passkey). `reconciliation_mismatch` is not sent either: the wallet service pauses only UltraFinance's own wallets on a mismatch, never a business's signing, which is what that email announces.
- Settings: `RESEND_API_KEY`, `UF_EMAIL_FROM`, `UF_EMAIL_SECURITY_FROM` (security emails), `UF_EMAIL_REPLY_TO`, `UF_EMAIL_ASSET_URL` (where the logo files are served) and `UF_APP_URL` (the console, which every button links to). Empty ones fall back to the kit's defaults. On start the service logs `emails are sent through Resend` with the addresses in use, or a warning that emails are off when the key is missing.

### Market Catalog Sync

The wallet signer only signs a trade on a market listed in the `market` table for that venue and product and enabled for the app. `internal/marketsync` keeps that table in step with the routing service's live lists (`GET /v1/{venue}/markets`) for Jupiter spot, Phoenix perps, Hyperliquid perps and spot, and predictions on every venue in `predictions.Venues` (World and Jupiter, `jupiter_pm`), so businesses can list them. World is coming soon (see Prediction Venues below), so the sync adds none of its markets:

- Every `MARKET_SYNC_INTERVAL` (1m) the replica holding a Postgres advisory lock fetches every venue at once, each under `MARKET_SYNC_TIMEOUT` (15s), and applies each venue in its own transaction. Markets are keyed by venue, product and symbol and added with `insert ... on conflict do nothing`, so reruns and races add nothing twice.
- New markets come in with `status_source = sync` and one `market_listed_event` row. Seen markets get `last_seen_at` and routing's figures (`volume_24h_usd`, `liquidity_usd`, `open_interest_usd`, `provider_listed_at`; `first_seen_at` is set once) and, when routing names one in `extra.assetClass`, its lowercase `asset_class` (for example `equities` for Phoenix stock perps), which the catalog returns. A sync owned market follows routing's status (active is `listed`; `reduce_only`, paused and unknown statuses and a prediction past its closing time are `reduce_only`; closed and resolved are `delisted`) and leverage (routing's highest tier for perps, 1 for spot, none for predictions). When a limit falls, app caps above it are lowered to it so they stay valid, with an `app.market_leverage_lowered` event on each app's trail.
- A sync owned market missing from `MARKET_SYNC_DELIST_AFTER` (3) successful lists in a row is delisted. A run that would delist more than `MARKET_SYNC_MAX_DELIST_PCT` (20%, at least one) of a venue's open sync markets is refused; prediction markets that were already reduce_only do not count toward it.
- World lists short-term rolling prediction markets that resolve within hours. Every hour, under the same advisory lock, World markets the sync delisted more than 7 days ago are deleted with their `app_market`, `app_market_decision` and `market_listed_event` rows; staff owned rows and other venues are kept.
- A failed fetch, timeout, non-200, unreadable list, or empty list for a venue with markets leaves that venue untouched, is saved in `market_sync_state`, and is retried after a doubling wait of at most 10 minutes. Other venues go on.
- Any staff `POST` or `PATCH /admin/v1/markets` sets `status_source = staff`; the sync then only marks the row seen and refreshes its figures, and never relists it. `PATCH` with `"status_source":"sync"` hands it back.
- `GET /admin/v1/markets/sync` shows each venue's state; `POST /admin/v1/markets/sync` (engineer or risk, `Idempotency-Key`, audited as `market_sync.triggered`) runs now, optionally for one `venue` with `force` to lift the delist guard. `/healthz` answers `degraded` once a venue has failed for longer than `MARKET_SYNC_STALE_AFTER` (15m).
- Each venue's first successful sync, and any run adding more than `MARKET_POLICY_BULK_THRESHOLD` (25) markets, marks its `market_listed_event` rows `bulk`, so the new market policy sends digests instead of one webhook per market.
- Calls to routing carry this service's own service token: set `AUTH_SIGNING_KEY` and `AUTH_SIGNING_KEY_ID`, and add `ultrafinance-vendoring-service=<vendoring>/.well-known/jwks.json` to routing's `AUTH_SERVICE_ISSUERS`. Routing's read routes accept any valid service token for its audience, so no scope is needed.

### Prediction Venues

`predictions.Venues` (`world`, `jupiter_pm`) are the prediction venues a business can switch on, per app, at `PUT .../prediction-venues/{venue}`. World is coming soon. The one switch is `ComingSoon` in `internal/predictions/dto.go`; while a venue is in it:

- Every list of venue switches shows it with `coming_soon: true` and `enabled: false`, even for an app that switched it on before, and switching it on answers `422 venue_coming_soon`. The wallet reads the same list, so it refuses every new World order; selling a position that is already open still works.
- The market sync adds none of its markets and turns its listed sync markets `reduce_only`, so nothing on it is live; they still follow routing to `delisted` and the hourly purge. Staff owned rows are left alone.
- The console's market and ticker pass-through answers `422 venue_coming_soon` for it.

To open World, take `"world"` out of `ComingSoon`. The first sync then lists its markets again; apps that had it switched on before are on again at once. The console and the website keep their own `comingSoon` flag on World in the frontend repo (`apps/platform/src/domain/venues.ts`, `apps/web/src/content/venues.ts`); remove it there too.

### Copy Trading Engine

The engine (`internal/copytrading/engine*.go`) runs on every replica and holds one app at a time with a lease on `copy_engine_cursor`. It is off for an app until the business picks `failure_handling` (`skip` or `retry`) on its copy settings; that choice also needs `max_slippage_bps` and `max_leverage`, and `retry` needs `retry_window_seconds`. Nothing is chosen for the business.

- Leader fills come from the wallet's fill feed (`/internal/v1/apps/{app_id}/fills`, built on `venue_fill`). Each fill becomes up to two legs per live follow: one that shrinks the follower's copied position and one that grows it. A leg is a `copy_order` row, unique per follow, fill and leg, so a replay or a second replica adds nothing.
- Each leg is an IOC limit order at the leader's price moved by the slippage band, placed through routing's normal `POST /v1/{venue}/orders` with `Idempotency-Key: copy:<order id>:<attempt>`. A lost answer is asked about again with the same key; a new attempt starts only after routing says nothing filled. A refusal (`signing_paused`, limits, risk) is skipped with routing's code and never sent again. With `skip` an unfilled order is skipped at once; with `retry` it is tried again inside the window and the band, then skipped. Skips emit `copy.order.skipped` with the reason; fills emit `copy.order.placed`.
- Growing legs are sized by the follow's mode, then cut to the follow's amount times leverage, `max_alloc_pct` of the copier's equity and `trader_capacity_usd` across every copier. Product switches, `min_equity_usd` on the leader and paused traders or follows skip growing legs; shrinking legs are always copied so a copier can get out.
- Per follow the engine keeps copied fills and volume, realised P&L, its peak, drawdown, the high-water mark and fees accrued and settled. Passing `stop_loss_pct` stops the follow (`copy.follow.stopped`). Trader figures (equity, 30-day return and volume, drawdown, products) come from the wallet every `COPY_ENGINE_STATS_EVERY`; a listed trader below `min_equity_usd` or `min_volume_30d_usd`, or past `pause_drawdown_pct`, is paused.
- Fees use the settings version the follow started under. The performance fee is charged only above the high-water mark: per closed position with `per_trade`, otherwise on the week's or month's result once it ends. Subscriptions are charged per calendar month and the management fee daily. Each fee is accrued in the wallet ledger (copier to `copy_fee_payable`) and settled on the schedule, split between the trader and the business by `trader_share_pct`. A copier without the funds leaves the fee `unfunded`; it is not retried.
- `GET /v1/copy/orders` and the console's `/copy/orders` list legs. The console's `/copy/stats` and `GET /v1/copy/stats` give the app's 30-day copied volume, fills, skips and unknown legs, the copy fees so far and whether the engine is on. The console's `/copy/stats/traders` and `GET /v1/copy/stats/traders` (paged, optional `status`) give each trader's live copiers, the dollar amount they copy with, what was copied from the trader in 30 days, and the trader's return, drawdown and fees earned. Copied volume comes only from the engine's filled legs. With an API key both need a secret key with `copy:read`.

### Console Routes Backed by the Wallet and Routing

The console reaches wallet and routing data only through this service. An app's owners set which payouts wait for the team's approval at `PUT .../apps/{app_id}/payout-approval-policy` (`threshold_usd`, `approvals_required` 0 to 3, `admins_may_approve`); a waiting payout is approved or rejected at `POST .../payouts/{payout_id}/approve` and `/reject` by an owner, or an admin when the rule allows it, never by the person whose API key made it. The wallet service stores the rule and holds the payout until enough members approved. An admin changes a customer's tier at `PATCH .../customers/{customer_id}` with a reason. Payouts, payout destinations, referral rewards and treasury balances call the wallet's `/internal/v1/apps/{app_id}/...` routes, and the prediction market pages call routing's `GET /v1/{venue}/markets` and ticker, each with this service's own service token. Set `WALLET_URL` and `WALLET_AUDIENCE` (default `ultrafinance-wallet-service`) for the wallet; routing reuses `ROUTING_URL` and `ROUTING_AUDIENCE`. Both need `AUTH_SIGNING_KEY`, and the wallet's `AUTH_SERVICE_ISSUERS` must list this service. An unset address makes those routes answer `503 wallet_not_configured` or `503 routing_not_configured`. The wallet reads an app's prediction venue switches at `GET /internal/v1/apps/{app_id}/prediction-venues` (`vendoring:read`) before signing a prediction order; a venue never set is off. For that, this service's `AUTH_SERVICE_ISSUERS` must list the wallet (`ultrafinance-wallet-service=<wallet>/.well-known/jwks.json`). Details are in `docs/IMPLEMENTATION.md`.

Routing accepts business API keys directly and checks each one at `POST /internal/v1/api-keys/verify` (`vendoring:read`), which runs the same checks as the `/v1` key guard and answers `200` with the key id, app, kind, mode and scopes, `401 invalid_api_key`, or `403 ip_not_allowed`/`origin_not_allowed`. List routing in `AUTH_SERVICE_ISSUERS` (`ultrafinance-routing-service=<routing>/.well-known/jwks.json`). Failed checks on that route never lock routing out.

Agents carry their own limits: `order_limit_usd`, `max_leverage`, `allowed_markets` (null means every market), `access` (`api`, `mcp` or `both`) and `expires_at`, next to the daily spend limit. The key check returns them as `agent_order_limit_usd`, `agent_max_leverage`, `agent_allowed_markets` and `agent_access` for routing to enforce. An agent past `expires_at` answers `401 agent_expired` everywhere. An agent limited to `api` is refused on `/v1/mcp`, and one limited to `mcp` on every other `/v1` route, with `403 agent_access_denied`. The MCP trading tools send routing this service's own token in `X-UF-Channel-Token`, so routing can tell an MCP call from a direct one. Reading agents shows `spent_usd_today` from routing, null when routing does not answer.

Payout destinations are added and removed only in the console: `POST /console/v1/organizations/{org_id}/apps/{app_id}/payout-destinations` and `DELETE .../payout-destinations/{destination_id}`, for admins with a recent second factor and an `Idempotency-Key`. They call the wallet's internal routes with `wallet:write`, the console user as `requested_by`, and a retry key derived from the console's. API keys may only list destinations and pay out to them.

MCP clients such as Claude and ChatGPT can sign in with OAuth instead of an API key: they discover the server from `/.well-known/oauth-protected-resource`, register at `/oauth/register`, send the user to the console consent page (`MCP_CONSENT_URL`) and get short access tokens at `/oauth/token`; approving makes an API key the connector acts as (see `docs/IMPLEMENTATION.md`). A client disconnects by posting any of its tokens to `/oauth/revoke`, which ends the grant and revokes that key. The MCP endpoint (`POST /v1/mcp`) also offers trading tools: `list_venues`, `list_markets`, `get_market`, `get_ticker`, `get_orderbook`, `get_trades`, `get_candles`, `get_quote`, `get_account`, `list_open_orders`, `list_fills`, `place_order`, `cancel_order`, `modify_order` and `claim_payout`, plus the routed `list_route_instruments`, `get_route_quote` and `place_routed_order`, which price one order on every venue and place it on the best one. They call routing at `MCP_ROUTING_URL` (default `http://localhost:8080`) with the caller's own API key, so routing enforces `markets:read`, `trading:read`, `trading:write`, test-key limits and account ownership. Writes take an `idempotency_key` argument, sent as `Idempotency-Key`. Settings tools need a live secret server key, like the REST changes: `pause_signing`, `set_customer_risk_state`, `approve_copy_trader`, `pause_copy_trader`, `resume_copy_trader`, `approve_referral`, `disable_webhook`, `enable_webhook`, `pause_agent` and `pause_all_agents`, plus the reads `get_app` and `get_trading_fee`.

### New Market Policy

`internal/marketpolicy` tells businesses about new markets and, when they ask, lists them for their apps on their own.

- Policy per app and product (`perps`, `spot`, `predictions`): `GET`/`PUT /console/v1/organizations/{org_id}/apps/{app_id}/market-policy`. Reading is open to any member; saving needs the admin role (like the app's market settings) and an `Idempotency-Key`, is audited as `app.market_policy_updated`, and saving the same policy again changes nothing. App settings have no `/v1` API key routes today, so neither does the policy.
- `mode`: `notify` (the default with no saved row: tell the app, never list), `auto_all` (list every new market), `auto_threshold` (list when it meets every `min_volume_24h_usd`, `min_liquidity_usd` and, perps only, `min_open_interest_usd` given; at least one is required) or `off` (nothing). `venues` limits the policy to those venues (empty means all). `notify` holds the same three thresholds as a filter on which markets the app is told about. A figure the venue did not send never meets a threshold, not even zero.
- The worker runs on every replica. It claims `market_listed_event` rows with `FOR UPDATE SKIP LOCKED` and a lease, and for every open app that has set the market's product up records one `app_market_decision` per app, market and reason (`listed` or `trending`): `enabled`, `notified` or `skipped` with the reason (`product_off`, `capability_not_active`, `policy_off`, `venue_not_selected`, `below_threshold`, `already_set_by_app`, or the refusal `PUT` on the app market would answer). The row is written under a per-app advisory lock and is unique, so retries and racing replicas act once.
- Auto-enabling goes through the same code as `PUT .../apps/{app_id}/markets/{market_id}`, as the system actor, so its rules (delisted markets, product set up, venue limit, staff ceiling) are never duplicated, and it writes the same `app.market_updated` audit event. No per-product default leverage exists, so the cap is the venue's limit lowered to the capability's ceiling. A market the app already has its own row for is never changed.
- Webhooks: `market.listed` per decision that lists or tells (an auto-enabled market is always told about unless the mode is `off`), `market.trending` when a market first seen in the last `MARKET_POLICY_WATCH_DAYS` (7) later meets an app's auto threshold or notify filter (checked after every sync, once per app and market), and `market.listed_digest`. Bulk events and anything past `MARKET_POLICY_MAX_NOTIFY_PER_HOUR` (50, counting all three) wait for the app's next digest, which goes out once no listed event is waiting (or after an hour) and the app is under its limit, naming the top `MARKET_POLICY_DIGEST_TOP` (20) markets by 24h volume, then liquidity.
- `GET .../apps/{app_id}/markets/new` lists markets the sync listed in the last `days` (default 7, at most 30), ranked by volume, then liquidity, then recency, filtered by `venue`, `product` and `min_volume_24h_usd`, each with its figures, the app's decisions, its own setting and `enable`: the `PUT` on the app market ready to send.
- A failing event is retried after a doubling wait and parked with `last_error` after `MARKET_POLICY_MAX_ATTEMPTS` (10); staff read them at `GET /admin/v1/markets/listed-events?status=failed` (also `pending` and `done`). `/healthz` answers `degraded` while an event has waited longer than `MARKET_POLICY_STALE_AFTER` (15m). On shutdown the event in hand finishes and claimed ones are handed back.

Webhook payloads (each is the `data` of the usual envelope `{id, type, created_at, data}`):

```jsonc
// market.listed and market.trending
{"app_id": "<app public id>", "reason": "listed|trending", "auto_enabled": true, "max_leverage": "20", "detail": "only when something was refused",
 "market": {"id": "...", "venue": "hyperliquid", "product": "perps", "symbol": "BTC", "status": "listed", "venue_max_leverage": "40",
            "volume_24h_usd": "1250000.5", "liquidity_usd": null, "open_interest_usd": "5000", "provider_listed_at": null,
            "first_seen_at": "...", "metrics_updated_at": "...", "metrics_estimated": false}}
// metrics_estimated is true when routing marked the dollar figures as estimates (extra.usdEstimated, World today:
// worked out from contracts at the mid price); the sync sets it on every refresh. /markets/new and the staff catalog show it too.
// market.listed_digest
{"app_id": "<app public id>", "total": 312, "markets": [{"reason": "listed", "auto_enabled": false, "market": {...}}]}
```

### Stytch Settings

Email-code, Google and single sign-on use [Stytch](https://stytch.com) (B2B product) only to prove who somebody is. Console users, organizations, seats, roles, sessions, passkeys and second factors stay in this service's database.

| Setting | Meaning |
| --- | --- |
| `STYTCH_ENV` | `test` (default) or `live`. Must match the project id. |
| `STYTCH_PROJECT_ID`, `STYTCH_SECRET` | API keys from the Stytch dashboard. The secret is never logged. |
| `STYTCH_PUBLIC_TOKEN` | Public token from the dashboard; it appears in the sign-in addresses the browser opens. |
| `STYTCH_GOOGLE_REDIRECT_URL` | Console page Stytch returns to after Google. |
| `STYTCH_SSO_REDIRECT_URL` | Console page Stytch returns to after single sign-on. |
| `SSO_CONNECTION_LIMIT` | Most SSO connections that may exist at Stytch across all organizations. Default 5, the free plan's allowance. |

Set the five `STYTCH_*` keys and URLs together or leave them all empty. Left empty, the service starts normally, passkey sign-in works, and the email, Google and SSO routes answer `503` with the code `sign_in_unavailable`. Redirect URLs must be `https`, or `http://localhost` for local work.

Set up in the Stytch dashboard, once per environment (test and live are separate projects):

1. Create a **B2B** project and copy the project id, secret and public token into the settings above.
2. Under Redirect URLs, add `STYTCH_GOOGLE_REDIRECT_URL` with type **Discovery**, and `STYTCH_SSO_REDIRECT_URL` with types **Login** and **Sign-up**.
3. Enable **Email OTP** (the emailed code; Stytch sends the email).
4. Enable **Google** as an OAuth provider and enter the Google client id and secret. Leave other OAuth providers off: this service refuses tokens from any provider but Google.
5. Enable **SSO** (SAML). Organizations and connections are created by this service when an owner saves a connection; do not create them by hand. Each customer's IT team gets the ACS URL and audience URI from the create, update or sync reply and must send the email as the SAML `NameID`.

Stytch returns the browser to the redirect URL with `token` and `stytch_token_type` (`discovery_oauth` for Google, `sso` for single sign-on) in the query string. The console posts the token, with the PKCE code verifier it kept, to the matching finish route.

### API Docs

```sh
make init   # installs the pinned swag, gofumpt, goimports and gci into $(go env GOPATH)/bin
make docs   # regenerates docs/docs.go and docs/swagger.yaml from the handler annotations
```

The running service serves the API reference at `/docs` and the spec at `/docs/openapi.json`.

### Tests

Tests need a Postgres 18 server; each test creates and drops its own database.

```sh
docker run -d --name uf-vendoring-pg18 -e POSTGRES_PASSWORD=postgres -p 127.0.0.1:55432:5432 postgres:18
export POSTGRES_TEST_DSN='postgres://postgres:postgres@127.0.0.1:55432/postgres?sslmode=disable'
make test
```

Without `POSTGRES_TEST_DSN` the database tests are skipped.

### Layout

- `cmd/vendoring` — entrypoint: `vendoring` serves, `vendoring migrate` applies migrations.
- `migrations` — SQL migrations embedded in the binary.
- `internal/authn` — sign-in checks for the four kinds of caller.
- `internal/httpapi` — router groups, shared request and response helpers.
- `internal/secret`, `internal/store` — shared building blocks. Audit, outbox, retry keys and API key checks come from `ultrafinance-kit` (`audit`, `outbox`, `idempotency`, `apikey`), which the wallet service uses too.
- `internal/webhook` — the outbox dispatcher: webhook delivery, endpoint auto-disable and the emails about an app.
- `internal/notice` — the queue and worker for emails that belong to no app, and the lookup of who in an organization is emailed.
- `internal/marketsync` — the market catalog sync from routing's market lists, and its admin routes.
- `internal/marketpolicy` — the new market policy: per-app policies, the listed event worker, trending checks, digests and the new markets list.
- `internal/idp` — the outside identity provider (Stytch) behind email, Google and single sign-on; `internal/idp/idptest` is its in-memory stand-in for tests.
- `internal/identity`, `organization`, `businesscheck`, `application`, `credential`, `customer`, `copytrading`, `referral`, `platform` — one package per area; design notes for each are in `docs/IMPLEMENTATION.md`.
- `internal/upstream`, `internal/walletapi`, `internal/predictions` — console routes backed by the wallet and routing services, and the prediction venue switches.

## Contributing

This is a private EntrypointLabs repository and does not take outside contributions.

Team members push to `main` only after the checks CI runs pass locally. Run them from this folder, with `ultrafinance-kit` beside it:

```sh
make swagger                 # docs/ must be unchanged afterwards
go build ./...
go vet ./...
POSTGRES_TEST_DSN='postgres://postgres:postgres@127.0.0.1:55432/postgres?sslmode=disable' go test -count=1 -p 1 ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
(cd .. && docker build -f ultrafinance-vendoring-service/Dockerfile -t ultrafinance-vendoring-service:ci .)
```

## License

Proprietary. Copyright (c) 2026 EntrypointLabs. All rights reserved.

UltraFinance is a commercial product. You may not copy, modify, distribute or reuse this code, in whole or in part, without written permission from EntrypointLabs. See [LICENSE](LICENSE) for the full terms.
