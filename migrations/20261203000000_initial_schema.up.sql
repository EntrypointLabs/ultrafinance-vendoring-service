-- =============================================================================
-- UltraFinance vendoring service: initial schema (001)
-- Businesses and their people, sign-in, apps and what each may offer, markets
-- and limits, API keys, webhooks, agents, end customers, copy trading,
-- referrals, and shared plumbing (queue, retry keys, rate limits, audit log,
-- staff access, usage, request logs). Holds no money and no wallets: the
-- wallet service's own migrations add those to the same database.
-- Postgres 18. Tables, constraints, indexes and the Jupiter market seed only.
-- No functions, triggers, roles, row level security or grants.
--
-- Conventions
--   Singular snake_case names. Indexes are {table}_{column}_idx.
--   Fixed value lists are CHECK constraints, not enum types. Times are timestamptz.
--   Row ids are UUIDv7. Tenant keys (organization.id, app.app_id) are int.
--   Every app-scoped table has primary key (app_id, id), and its foreign keys
--   carry app_id, so a row can never point at another app's data.
--   Nothing is deleted: closed, revoked and retired are timestamps.
--   Money is numeric with the unit in the column name.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- Organizations and console people
-- -----------------------------------------------------------------------------
create table organization (
  id                      int generated always as identity primary key,
  public_id               uuid not null default uuidv7() unique,
  slug                    text not null unique check (slug ~ '^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$'),
  legal_name              text not null,
  display_name            text not null,
  country_of_registration char(2) not null check (country_of_registration ~ '^[A-Z]{2}$'),
  status                  text not null default 'pending' check (status in ('pending','active','suspended','closed')),
  kyb_status              text not null default 'not_started' check (kyb_status in ('not_started','in_review','approved','rejected')),
  kyb_case_ref            text,
  created_at              timestamptz not null default now(),
  updated_at              timestamptz not null default now(),
  stytch_organization_id  text unique
);
comment on table organization is 'The company that signed up. No director or personal data; KYB detail stays with the vendor behind kyb_case_ref.';
comment on column organization.stytch_organization_id is 'Id of the matching organization at Stytch, created the first time the organization saves an SSO connection. Null until then.';

create table console_user (
  id                uuid primary key default uuidv7(),
  email             text not null check (email = lower(email) and position('@' in email) > 1),
  full_name         text not null,
  status            text not null default 'active' check (status in ('active','locked')),
  last_login_at     timestamptz,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now(),
  email_verified_at timestamptz
);
comment on table console_user is 'One human login for the console, shared across every organization they belong to. Not an end customer.';
comment on column console_user.email_verified_at is 'When the person last proved they control the email, by an emailed code or Google. Null for accounts that have never proved it.';

create table console_passkey (
  id              uuid primary key default uuidv7(),
  console_user_id uuid not null references console_user (id),
  credential_id   bytea not null unique,
  public_key      bytea not null,
  sign_count      bigint not null default 0 check (sign_count >= 0),
  label           text not null,
  last_used_at    timestamptz,
  revoked_at      timestamptz,
  created_at      timestamptz not null default now()
);

create table console_mfa (
  id              uuid primary key default uuidv7(),
  console_user_id uuid not null references console_user (id),
  kind            text not null check (kind in ('totp','recovery_codes')),
  secret_enc      bytea not null,
  kms_key_ref     text not null,
  confirmed_at    timestamptz,
  revoked_at      timestamptz,
  created_at      timestamptz not null default now()
);

create table sso_connection (
  organization_id      int not null references organization (id),
  id                   uuid not null default uuidv7(),
  protocol             text not null check (protocol in ('saml','oidc')),
  entity_id            text not null,
  sso_url              text not null check (sso_url ~ '^https://'),
  certificate          text not null,
  domains              text[] not null check (cardinality(domains) > 0),
  enforced             boolean not null default false,
  disabled_at          timestamptz,
  created_at           timestamptz not null default now(),
  updated_at           timestamptz not null default now(),
  stytch_connection_id text unique,
  primary key (organization_id, id)
);
comment on column sso_connection.stytch_connection_id is 'Id of the matching connection at Stytch. Null while the connection is not stored there, for example after it is disabled.';

-- A single sign-on session always names its connection and its organization,
-- and the connection must belong to that organization.
create table console_session (
  id                uuid primary key default uuidv7(),
  console_user_id   uuid not null references console_user (id),
  organization_id   int references organization (id),
  token_hash        bytea not null unique,
  ip                inet,
  user_agent        text,
  device_id         text check (length(device_id) <= 128),
  last_seen_at      timestamptz,
  last_seen_ip      inet,
  mfa_satisfied_at  timestamptz,
  expires_at        timestamptz not null,
  revoked_at        timestamptz,
  revoked_reason    text,
  created_at        timestamptz not null default now(),
  auth_method       text not null default 'passkey' check (auth_method in ('passkey','email_code','google','sso')),
  sso_connection_id uuid,
  constraint console_session_expires_after_created check (expires_at > created_at),
  constraint console_session_sso_has_connection check ((auth_method = 'sso') = (sso_connection_id is not null)),
  constraint console_session_sso_has_organization check (sso_connection_id is null or organization_id is not null),
  constraint console_session_sso_connection_fk foreign key (organization_id, sso_connection_id) references sso_connection (organization_id, id)
) with (fillfactor = 80);
comment on table console_session is 'A signed-in browser. Looked up by token before any tenant is known, so it is user scoped, not organization scoped.';
comment on column console_session.auth_method is 'How the session was started. Sessions that existed before this column are passkey sessions.';
comment on column console_session.sso_connection_id is 'The sso_connection.id the person signed in through, set only when auth_method is sso. Such a session stays tied to its organization_id.';

create table org_member (
  organization_id int not null references organization (id),
  id              uuid not null default uuidv7(),
  console_user_id uuid not null references console_user (id),
  role            text not null check (role in ('owner','admin','operator','viewer')),
  status          text not null default 'active' check (status in ('active','removed')),
  invited_by      uuid references console_user (id),
  removed_at      timestamptz,
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now(),
  primary key (organization_id, id),
  constraint org_member_removed_has_timestamp check ((status = 'removed') = (removed_at is not null))
);
comment on table org_member is 'A seat in one organization.';

create table org_invite (
  organization_id int not null references organization (id),
  id              uuid not null default uuidv7(),
  email           text not null check (email = lower(email)),
  role            text not null check (role in ('admin','operator','viewer')),
  token_hash      bytea not null unique,
  invited_by      uuid not null references console_user (id),
  expires_at      timestamptz not null,
  accepted_at     timestamptz,
  revoked_at      timestamptz,
  created_at      timestamptz not null default now(),
  primary key (organization_id, id),
  constraint org_invite_not_accepted_and_revoked check (accepted_at is null or revoked_at is null)
);

create table org_invite_email (
  organization_id int not null,
  id              uuid not null default uuidv7(),
  invite_id       uuid not null,
  send_no         int not null check (send_no > 0),
  sent_by         uuid not null references console_user (id),
  token_sealed    bytea,
  token_key       text,
  available_at    timestamptz not null default now(),
  attempts        int not null default 0,
  leased_until    timestamptz,
  done_at         timestamptz,
  failed_at       timestamptz,
  last_error      text,
  created_at      timestamptz not null default now(),
  primary key (organization_id, id),
  unique (invite_id, send_no),
  foreign key (organization_id, invite_id) references org_invite (organization_id, id),
  constraint org_invite_email_token_whole check ((token_sealed is null) = (token_key is null))
);
comment on table org_invite_email is
  'One invite email to send: on create and on each resend. Claimed with a lease, sent once per row id, retried with a growing wait and parked in failed_at after the last attempt. The sealed token is erased once the row is finished.';

create table legal_acceptance (
  organization_id int not null references organization (id),
  id              uuid not null default uuidv7(),
  document        text not null check (document in ('terms','dpa','copy_trading_attestation','pooled_settlement_attestation')),
  version         text not null,
  accepted_by     uuid not null references console_user (id),
  accepted_at     timestamptz not null default now(),
  ip              inet,
  primary key (organization_id, id),
  unique (organization_id, document, version)
);
comment on table legal_acceptance is 'Which terms and attestations the organization accepted, which version, and who clicked. Append only.';

-- -----------------------------------------------------------------------------
-- Platform staff
-- -----------------------------------------------------------------------------
create table platform_user (
  id            uuid primary key default uuidv7(),
  email         text not null unique check (email = lower(email)),
  full_name     text not null,
  role          text not null check (role in ('support','risk','compliance','engineer','admin')),
  status        text not null default 'active' check (status in ('active','disabled')),
  last_login_at timestamptz,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now(),
  subject       text not null,
  constraint platform_user_subject_key unique (subject)
);
comment on column platform_user.subject is
  'The staff member''s id at the staff sign-in provider (the token sub): a Stytch member id, or the row id for the dev issuer. Unique; never an email.';

-- -----------------------------------------------------------------------------
-- Apps (the tenant) and what each offers
-- -----------------------------------------------------------------------------
create table app (
  app_id                      int generated always as identity primary key,
  organization_id             int not null references organization (id),
  public_id                   uuid not null default uuidv7() unique,
  name                        text not null,
  slug                        text not null check (slug ~ '^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$'),
  status                      text not null default 'draft' check (status in ('draft','live','suspended','closed')),
  privy_organization_id       text unique,
  signing_paused_at           timestamptz,
  signing_paused_actor_type   text check (signing_paused_actor_type in ('console_user','platform_user','system')),
  signing_paused_actor_id     uuid,
  signing_paused_reason       text,
  live_at                     timestamptz,
  allowed_ips                 cidr[],
  allowed_origins             text[],
  created_at                  timestamptz not null default now(),
  updated_at                  timestamptz not null default now(),
  unique (organization_id, slug),
  unique (organization_id, app_id),
  constraint app_pause_has_actor check ((signing_paused_at is null) = (signing_paused_actor_type is null)),
  constraint app_pause_has_reason check (signing_paused_at is null or signing_paused_reason is not null),
  constraint app_allowed_ips_size check (cardinality(allowed_ips) between 1 and 50),
  constraint app_allowed_origins_size check (cardinality(allowed_origins) between 1 and 50)
);
comment on table app is 'One trading product and the tenant boundary. signing_paused_at stops every movement for this app.';
comment on column app.allowed_ips is 'Networks every secret and agent key of this app must be called from. Null means no limit. A key list can only narrow it.';
comment on column app.allowed_origins is 'Websites every publishable key of this app may be used from. Null means no limit. A key list can only narrow it.';

create table app_capability (
  app_id               int not null references app (app_id),
  capability           text not null check (capability in ('perps','spot','predictions','copy_trading')),
  platform_status      text not null default 'pending' check (platform_status in ('pending','active','restricted','rejected')),
  max_leverage_ceiling numeric(5,1) check (max_leverage_ceiling > 0),
  jurisdictions        text[],
  evidence_ref         text,
  requested_by         uuid references console_user (id),
  requested_at         timestamptz not null default now(),
  decided_by           uuid references platform_user (id),
  decided_at           timestamptz,
  reason               text,
  created_at           timestamptz not null default now(),
  updated_at           timestamptz not null default now(),
  primary key (app_id, capability),
  constraint app_capability_pending_until_decided check ((platform_status = 'pending') = (decided_at is null)),
  constraint app_capability_decision_has_decider check (decided_at is null or decided_by is not null)
);
comment on table app_capability is
  'What we have approved this app to offer. The business can request a row; only platform staff can decide it.';

create table app_product (
  app_id     int not null,
  product    text not null check (product in ('perps','spot','predictions','copy_trading')),
  enabled    boolean not null default false,
  enabled_at timestamptz,
  enabled_by uuid references console_user (id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (app_id, product),
  foreign key (app_id, product) references app_capability (app_id, capability),
  constraint app_product_enabled_has_timestamp check (not enabled or enabled_at is not null)
);
comment on table app_product is 'What the business has switched on, within what app_capability allows.';

-- -----------------------------------------------------------------------------
-- Markets, market sync and limits
-- -----------------------------------------------------------------------------
create table market (
  id                  uuid primary key default uuidv7(),
  venue               text not null check (venue ~ '^[a-z0-9_]{2,32}$'),
  product             text not null check (product in ('perps','spot','predictions')),
  symbol              text not null,
  venue_max_leverage  numeric(5,1) check (venue_max_leverage > 0),
  status              text not null default 'listed' check (status in ('listed','reduce_only','delisted')),
  created_at          timestamptz not null default now(),
  updated_at          timestamptz not null default now(),
  status_source       text not null default 'staff' check (status_source in ('sync','staff')),
  missing_count       int not null default 0 check (missing_count >= 0),
  last_seen_at        timestamptz,
  first_seen_at       timestamptz,
  volume_24h_usd      numeric check (volume_24h_usd >= 0),
  liquidity_usd       numeric check (liquidity_usd >= 0),
  open_interest_usd   numeric check (open_interest_usd >= 0),
  provider_listed_at  timestamptz,
  metrics_updated_at  timestamptz,
  metrics_estimated   boolean not null default false,
  unique (venue, product, symbol),
  unique (id, product),
  constraint market_spot_leverage_is_one check (product <> 'spot' or venue_max_leverage = 1)
);
comment on table market is 'Global catalog of markets per venue. Maintained by us, readable by every app.';
comment on column market.status_source is 'sync: the catalog sync owns status and leverage. staff: a staff write set them and the sync leaves them alone.';
comment on column market.missing_count is 'Successful syncs in a row whose venue list did not include this market; it is delisted at MARKET_SYNC_DELIST_AFTER.';
comment on column market.metrics_estimated is 'True when routing marked the dollar figures as estimates (extra.usdEstimated); the catalog sync sets it on every refresh.';

create table app_market (
  app_id       int not null,
  market_id    uuid not null,
  product      text not null,
  enabled      boolean not null default true,
  max_leverage numeric(5,1) check (max_leverage > 0),
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now(),
  primary key (app_id, market_id),
  foreign key (app_id, product) references app_product (app_id, product),
  foreign key (market_id, product) references market (id, product),
  constraint app_market_spot_leverage_at_most_one check (product <> 'spot' or max_leverage <= 1)
);
comment on table app_market is 'Which markets this app lists and its own leverage cap per market. Narrows, never grants.';

create table app_prediction_venue (
  app_id     int not null references app (app_id),
  venue      text not null check (venue in ('world','jupiter_pm')),
  enabled    boolean not null,
  updated_by uuid references console_user (id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (app_id, venue)
);
comment on table app_prediction_venue is 'Which prediction venues the business has switched on for its app; no row means off. Turning one off leaves app_market alone.';

create table market_sync_state (
  venue                text primary key check (venue ~ '^[a-z0-9_]{2,32}$'),
  last_attempt_at      timestamptz,
  last_success_at      timestamptz,
  last_error_at        timestamptz,
  last_error           text,
  consecutive_failures int not null default 0 check (consecutive_failures >= 0),
  failing_since        timestamptz,
  next_attempt_at      timestamptz,
  added                int not null default 0,
  updated              int not null default 0,
  delisted             int not null default 0,
  updated_at           timestamptz not null default now()
);
comment on table market_sync_state is 'One row per venue: the latest market catalog sync outcome, the counts of its last successful run and the backoff after failures.';

create table market_listed_event (
  id                 uuid primary key default uuidv7(),
  market_id          uuid not null unique references market (id),
  venue              text not null,
  product            text not null,
  symbol             text not null,
  status             text not null,
  venue_max_leverage numeric(5,1),
  available_at       timestamptz not null default now(),
  attempts           int not null default 0,
  leased_until       timestamptz,
  done_at            timestamptz,
  last_error         text,
  created_at         timestamptz not null default now(),
  bulk               boolean not null default false,
  failed_at          timestamptz
);
comment on table market_listed_event is 'One row the first time the catalog sync adds a market, written in the same transaction. Consumers claim rows with a lease like the outbox and set done_at.';
comment on column market_listed_event.bulk is 'Written by a venue''s first sync or by a sync adding more than MARKET_POLICY_BULK_THRESHOLD markets; its notices go into one digest per app.';
comment on column market_listed_event.failed_at is 'Set when the event failed MARKET_POLICY_MAX_ATTEMPTS times; a parked event is never claimed again.';

create table app_market_policy (
  app_id                       int not null references app (app_id),
  product                      text not null check (product in ('perps','spot','predictions')),
  mode                         text not null default 'notify' check (mode in ('notify','auto_all','auto_threshold','off')),
  venues                       text[] not null default '{}',
  min_volume_24h_usd           numeric check (min_volume_24h_usd >= 0),
  min_liquidity_usd            numeric check (min_liquidity_usd >= 0),
  min_open_interest_usd        numeric check (min_open_interest_usd >= 0),
  notify_min_volume_24h_usd    numeric check (notify_min_volume_24h_usd >= 0),
  notify_min_liquidity_usd     numeric check (notify_min_liquidity_usd >= 0),
  notify_min_open_interest_usd numeric check (notify_min_open_interest_usd >= 0),
  updated_by                   uuid references console_user (id),
  created_at                   timestamptz not null default now(),
  updated_at                   timestamptz not null default now(),
  primary key (app_id, product),
  constraint app_market_policy_open_interest_on_perps check (product = 'perps' or (min_open_interest_usd is null and notify_min_open_interest_usd is null))
);
comment on table app_market_policy is 'What an app wants done when a new market of one product is listed. No row means notify with no filter.';
comment on column app_market_policy.venues is 'Only markets of these venues; empty means every venue.';

create table app_market_decision (
  app_id      int not null references app (app_id),
  market_id   uuid not null references market (id),
  reason      text not null check (reason in ('listed','trending')),
  outcome     text not null check (outcome in ('enabled','notified','skipped')),
  detail      text,
  notice      text not null default 'none' check (notice in ('none','sent','digest','digested')),
  created_at  timestamptz not null default now(),
  digested_at timestamptz,
  primary key (app_id, market_id, reason)
);
comment on table app_market_decision is 'What the new market policy did for one app and market, once per reason: enabled, notified or skipped with why, and how the app was told.';

create table tier_limit (
  app_id                    int not null references app (app_id),
  id                        uuid not null default uuidv7(),
  tier                      smallint not null check (tier between 0 and 9),
  version                   int not null check (version > 0),
  name                      text not null,
  deposit_limit_usd_day     numeric(20,2) check (deposit_limit_usd_day >= 0),
  withdrawal_limit_usd_day  numeric(20,2) check (withdrawal_limit_usd_day >= 0),
  max_leverage              numeric(5,1) check (max_leverage > 0),
  withdrawal_cooldown_hours int not null default 0 check (withdrawal_cooldown_hours >= 0),
  effective_at              timestamptz not null default now(),
  changed_by                uuid not null references console_user (id),
  created_at                timestamptz not null default now(),
  primary key (app_id, id),
  unique (app_id, tier, version)
);
comment on table tier_limit is 'Limits per KYC tier. One immutable row per saved version; the highest version at or before now applies. Null means no limit.';

-- -----------------------------------------------------------------------------
-- Keys, agents, webhooks, queue and retry keys
-- -----------------------------------------------------------------------------
create table agent (
  app_id              int not null references app (app_id),
  id                  uuid not null default uuidv7(),
  name                text not null,
  purpose             text,
  status              text not null default 'active' check (status in ('active','paused','retired')),
  allowed_tools       text[] not null default '{}',
  spend_limit_usd_day numeric(20,2) check (spend_limit_usd_day >= 0),
  created_by          uuid not null references console_user (id),
  paused_at           timestamptz,
  created_at          timestamptz not null default now(),
  updated_at          timestamptz not null default now(),
  primary key (app_id, id)
);

create table api_key (
  app_id             int not null references app (app_id),
  id                 uuid not null default uuidv7(),
  kind               text not null check (kind in ('secret','publishable','agent')),
  key_id             text not null unique check (key_id ~ '^uf_(sk|pk|ak)_(live|test)_[A-Za-z0-9]{16,}$'),
  secret_hash        bytea,
  agent_id           uuid,
  label              text not null,
  scopes             text[] not null default '{}',
  allowed_ips        cidr[],
  allowed_origins    text[],
  allowed_bundle_ids text[],
  created_by         uuid not null references console_user (id),
  rotated_from       uuid,
  last_used_at       timestamptz,
  last_used_ip       inet,
  expires_at         timestamptz,
  revoked_at         timestamptz,
  revoked_reason     text,
  created_at         timestamptz not null default now(),
  primary key (app_id, id),
  foreign key (app_id, agent_id) references agent (app_id, id),
  foreign key (app_id, rotated_from) references api_key (app_id, id),
  constraint api_key_publishable_has_no_secret check ((kind = 'publishable') = (secret_hash is null)),
  constraint api_key_agent_kind_has_agent check ((kind = 'agent') = (agent_id is not null)),
  constraint api_key_origins_only_on_publishable check (kind = 'publishable' or (allowed_origins is null and allowed_bundle_ids is null)),
  constraint api_key_ips_not_on_publishable check (kind <> 'publishable' or allowed_ips is null)
) with (fillfactor = 80);
comment on table api_key is
  'Secret keys (servers), publishable keys (browser and mobile, not secrets) and agent credentials. The secret is shown once and only its hash is stored.';

-- A deleted endpoint gets no deliveries and is hidden from the console, but its
-- row stays so its webhook_delivery history keeps pointing at it.
create table webhook_endpoint (
  app_id                 int not null references app (app_id),
  id                     uuid not null default uuidv7(),
  url                    text not null check (url ~ '^https://'),
  events                 text[] not null check (cardinality(events) > 0),
  secret_enc             bytea not null,
  secret_prev_enc        bytea,
  secret_prev_expires_at timestamptz,
  kms_key_ref            text not null,
  status                 text not null default 'active' check (status in ('active','disabled','deleted')),
  failure_streak         int not null default 0 check (failure_streak >= 0),
  last_success_at        timestamptz,
  last_failure_at        timestamptz,
  last_failure_code      text,
  created_by             uuid not null references console_user (id),
  disabled_at            timestamptz,
  created_at             timestamptz not null default now(),
  updated_at             timestamptz not null default now(),
  primary key (app_id, id),
  constraint webhook_endpoint_previous_secret_has_expiry check ((secret_prev_enc is null) = (secret_prev_expires_at is null))
) with (fillfactor = 80);
comment on table webhook_endpoint is
  'Where we send events. The signing secret is encrypted, not hashed, because we sign with it. Two secrets can be live during a rotation.';

create table outbox (
  app_id       int not null references app (app_id),
  id           uuid not null default uuidv7(),
  topic        text not null,
  dedupe_key   text not null,
  payload      jsonb not null,
  available_at timestamptz not null default now(),
  attempts     int not null default 0,
  leased_until timestamptz,
  done_at      timestamptz,
  last_error   text,
  created_at   timestamptz not null default now(),
  primary key (app_id, id),
  unique (app_id, topic, dedupe_key)
) with (fillfactor = 70, autovacuum_vacuum_scale_factor = 0.01, autovacuum_vacuum_threshold = 1000);
comment on table outbox is 'The queue. A row is written in the same transaction as the change that caused it; workers claim rows with a lease. dedupe_key makes enqueueing idempotent; delivery is at least once, so every handler must be safe to run twice.';

create table webhook_delivery (
  app_id              int not null,
  id                  uuid not null default uuidv7(),
  webhook_endpoint_id uuid not null,
  event_id            uuid not null,
  event_type          text not null,
  attempt             int not null check (attempt > 0),
  response_code       int,
  error               text,
  duration_ms         int,
  created_at          timestamptz not null default now(),
  primary key (app_id, id),
  foreign key (app_id, webhook_endpoint_id) references webhook_endpoint (app_id, id),
  unique (app_id, webhook_endpoint_id, event_id, attempt)
);
comment on table webhook_delivery is 'One row per attempt. event_id is sent to the business in a header so their side can drop duplicates.';

create table idempotency_record (
  app_id        int not null references app (app_id),
  key           text not null check (length(key) between 1 and 255),
  api_key_id    uuid,
  method        text not null,
  path          text not null,
  request_hash  bytea not null,
  status        text not null default 'in_progress' check (status in ('in_progress','done')),
  locked_until  timestamptz not null default now() + interval '60 seconds',
  response_code int,
  response_body jsonb,
  created_at    timestamptz not null default now(),
  expires_at    timestamptz not null default now() + interval '24 hours',
  primary key (app_id, key),
  foreign key (app_id, api_key_id) references api_key (app_id, id),
  constraint idempotency_record_done_has_response check ((status = 'done') = (response_code is not null))
) with (fillfactor = 70);
comment on table idempotency_record is
  'Safe retries for every POST, PATCH and DELETE on the API. Same key and same request: the stored response is replayed. Same key, different request: rejected. Still in progress and the lock is live: rejected as a conflict. Lock expired: the caller may take over. The row is written in the same transaction as the work it guards.';

create table idempotency_key (
  key           text not null primary key check (length(key) between 1 and 255),
  caller        text not null default '',
  request_hash  bytea not null,
  status        text not null default 'in_progress' check (status in ('in_progress','done')),
  locked_until  timestamptz not null,
  response_code int,
  response_body jsonb,
  created_at    timestamptz not null default now(),
  expires_at    timestamptz not null,
  constraint idempotency_key_done_has_response check ((status = 'done') = (response_code is not null))
) with (fillfactor = 70);
comment on table idempotency_key is
  'Safe retries for writes that belong to no app, with the same rules as idempotency_record. caller names who sent the key so a service can cap how many live keys one caller holds.';

create table limit_counter (
  key        text not null primary key check (length(key) between 1 and 255),
  hits       int not null check (hits >= 1),
  expires_at timestamptz not null
) with (fillfactor = 70);
comment on table limit_counter is
  'Hits per key inside a window that starts at the first hit. Rate limits and failed sign-in lockouts count here when the business Redis is down. Expired rows are deleted by the services.';

create table provider_call (
  app_id          int not null references app (app_id),
  id              uuid not null default uuidv7(),
  provider        text not null check (provider in ('privy','hyperliquid','kyb','kms','safe','squads','cctp','fiat','signer')),
  operation       text not null,
  idempotency_key text not null,
  request_hash    bytea not null,
  target_type     text,
  target_id       uuid,
  status          text not null default 'pending' check (status in ('pending','succeeded','failed','unknown')),
  provider_ref    text,
  attempts        int not null default 0,
  last_error      text,
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now(),
  primary key (app_id, id),
  unique (app_id, provider, idempotency_key),
  constraint provider_call_success_has_provider_ref check (status <> 'succeeded' or provider_ref is not null)
) with (fillfactor = 80);
comment on table provider_call is
  'Intent first. Before we call Privy or a venue to create or change something, this row is committed with the idempotency key we will send. A crash or timeout leaves it pending; the retry reuses the same key, and the reconciler resolves anything left open. Stops a retry creating a second wallet, quorum or agent key.';

create table inbound_event (
  provider    text not null check (provider in ('privy','kyb','hyperliquid','safe','squads','cctp','fiat','signer')),
  event_id    text not null,
  app_id      int references app (app_id),
  received_at timestamptz not null default now(),
  primary key (provider, event_id)
);
comment on table inbound_event is
  'Every webhook we receive, by the sender''s own event id. Written in the same transaction as the effect, so a redelivered event does nothing the second time.';

create table api_request_logs (
  app_id      int not null references app (app_id),
  id          uuid not null default uuidv7(),
  request_id  text not null check (length(request_id) between 1 and 64),
  api_key_id  uuid not null,
  key_id      text not null,
  method      text not null,
  path        text not null,
  route       text not null default '',
  status      smallint not null check (status between 100 and 599),
  latency_us  bigint not null check (latency_us >= 0),
  client_ip   inet,
  created_at  timestamptz not null default now(),
  primary key (app_id, id),
  unique (app_id, request_id)
);
comment on table api_request_logs is
  'One API request sent with a business''s key: method, path, status, time taken in microseconds and the key used. No bodies or headers. api_key_id has no foreign key so logging never waits on or fails over the key row.';

-- -----------------------------------------------------------------------------
-- Customers. No personal data. Their wallets and venue accounts are created by
-- the wallet service's migrations.
-- -----------------------------------------------------------------------------
create table customer (
  app_id             int not null references app (app_id),
  id                 uuid not null default uuidv7(),
  ref_hmac           bytea,
  hmac_key_version   smallint not null default 1,
  shredded_at        timestamptz,
  status             text not null default 'active' check (status in ('active','frozen','closed')),
  risk_state         text not null default 'clear' check (risk_state in ('clear','review','blocked')),
  tier               smallint not null default 0 check (tier between 0 and 9),
  first_seen_at      timestamptz not null default now(),
  frozen_at          timestamptz,
  frozen_reason_code text,
  closed_at          timestamptz,
  created_at         timestamptz not null default now(),
  updated_at         timestamptz not null default now(),
  primary key (app_id, id),
  constraint customer_shredded_has_no_ref check ((shredded_at is null) = (ref_hmac is not null)),
  constraint customer_frozen_has_timestamp check ((status = 'frozen') = (frozen_at is not null)),
  constraint customer_closed_has_timestamp check ((status = 'closed') = (closed_at is not null)),
  constraint customer_ref_hmac_is_32_bytes check (octet_length(ref_hmac) = 32)
);
comment on table customer is
  'An end customer of a business. They never hold funds with us directly: the business allocates to them. ref_hmac is a keyed hash of the business''s own customer id. Erasure sets it to null and stamps shredded_at; history survives with nothing to trace it back.';

-- -----------------------------------------------------------------------------
-- Copy trading. Within one app only. On or off lives in app_product.
-- -----------------------------------------------------------------------------
create table copy_settings (
  app_id               int not null references app (app_id),
  version              int not null check (version > 0),
  effective_at         timestamptz not null default now(),
  changed_by           uuid not null references console_user (id),
  -- fees
  performance_fee_pct  numeric(5,2) not null check (performance_fee_pct between 0 and 50),
  trader_share_pct     numeric(5,2) not null check (trader_share_pct between 0 and 100),
  subscription_usd     numeric(20,2) not null default 0 check (subscription_usd >= 0),
  management_fee_pct   numeric(5,2) not null default 0 check (management_fee_pct between 0 and 10),
  settlement           text not null check (settlement in ('per_trade','weekly','monthly')),
  traders_set_fee      boolean not null default false,
  trader_fee_max_pct   numeric(5,2) check (trader_fee_max_pct between 0 and 50),
  -- who can be copied
  min_tier             smallint not null default 0 check (min_tier between 0 and 9),
  min_account_age_days int not null default 0 check (min_account_age_days >= 0),
  min_equity_usd       numeric(20,2) not null default 0 check (min_equity_usd >= 0),
  min_volume_30d_usd   numeric(20,2) not null default 0 check (min_volume_30d_usd >= 0),
  pause_drawdown_pct   numeric(5,2) check (pause_drawdown_pct between 0 and 100),
  approval             text not null check (approval in ('auto','manual')),
  -- what can be copied and how
  copy_perps           boolean not null default true,
  copy_spot            boolean not null default true,
  copy_predictions     boolean not null default false,
  mode_proportional    boolean not null default true,
  mode_ratio           boolean not null default true,
  mode_fixed           boolean not null default false,
  -- copier protection
  min_copy_usd         numeric(20,2) not null default 0 check (min_copy_usd >= 0),
  max_alloc_pct        numeric(5,2) check (max_alloc_pct between 0 and 100),
  max_traders          int check (max_traders > 0),
  max_leverage         numeric(5,1) check (max_leverage > 0),
  max_slippage_bps     int check (max_slippage_bps >= 0),
  stop_loss_pct        numeric(5,2) check (stop_loss_pct between 0 and 100),
  trader_capacity_usd  numeric(20,2) check (trader_capacity_usd >= 0),
  created_at           timestamptz not null default now(),
  primary key (app_id, version),
  constraint copy_settings_one_mode_allowed check (mode_proportional or mode_ratio or mode_fixed),
  constraint copy_settings_one_product_allowed check (copy_perps or copy_spot or copy_predictions),
  constraint copy_settings_trader_fee_has_max check (not traders_set_fee or trader_fee_max_pct is not null)
);
comment on table copy_settings is 'The business''s copy trading rules. One immutable row per saved version, so the terms a follow started under can be proven.';

create table copy_trader (
  app_id              int not null,
  id                  uuid not null default uuidv7(),
  customer_id         uuid not null,
  public_name         text check (length(public_name) between 3 and 24),
  status              text not null default 'in_review' check (status in ('in_review','listed','paused','delisted')),
  performance_fee_pct numeric(5,2) check (performance_fee_pct between 0 and 50),
  listed_at           timestamptz,
  paused_at           timestamptz,
  pause_reason_code   text,
  created_at          timestamptz not null default now(),
  updated_at          timestamptz not null default now(),
  primary key (app_id, id),
  foreign key (app_id, customer_id) references customer (app_id, id),
  unique (app_id, customer_id),
  unique (app_id, id, customer_id)
);
comment on column copy_trader.public_name is 'Shown to copiers. Chosen by a person, so treated as personal data: set to null on erasure.';

create table copy_follow (
  app_id                       int not null,
  id                           uuid not null default uuidv7(),
  copier_customer_id           uuid not null,
  copy_trader_id               uuid not null,
  settings_version             int not null,
  mode                         text not null check (mode in ('proportional','ratio','fixed')),
  amount_usd                   numeric(20,2) check (amount_usd > 0),
  ratio                        numeric(8,4) check (ratio > 0),
  max_leverage                 numeric(5,1) check (max_leverage > 0),
  max_slippage_bps             int check (max_slippage_bps >= 0),
  stop_loss_pct                numeric(5,2) check (stop_loss_pct between 0 and 100),
  high_water_mark_usd          numeric(20,2) not null default 0,
  terms_version                text not null,
  risk_disclosure_accepted_at  timestamptz not null,
  status                       text not null default 'active' check (status in ('active','paused','stopped')),
  started_at                   timestamptz not null default now(),
  stopped_at                   timestamptz,
  stop_reason_code             text,
  created_at                   timestamptz not null default now(),
  updated_at                   timestamptz not null default now(),
  primary key (app_id, id),
  foreign key (app_id, copier_customer_id) references customer (app_id, id),
  foreign key (app_id, copy_trader_id) references copy_trader (app_id, id),
  foreign key (app_id, settings_version) references copy_settings (app_id, version),
  constraint copy_follow_stopped_has_timestamp check ((status = 'stopped') = (stopped_at is not null)),
  constraint copy_follow_ratio_mode_has_ratio check (mode <> 'ratio' or ratio is not null),
  constraint copy_follow_amount_mode_has_amount check (mode = 'ratio' or amount_usd is not null)
);

-- -----------------------------------------------------------------------------
-- Trading fees and referrals. The wallet service reads app_trading_fee,
-- referral_settings, referral_code and referral (its own migrations grant its
-- roles select on them), and pays the rewards.
-- -----------------------------------------------------------------------------
create table app_trading_fee (
  app_id             int not null references app (app_id),
  version            int not null check (version > 0),
  effective_at       timestamptz not null default now(),
  changed_by         uuid not null references console_user (id),
  perp_fee_tenth_bps int not null check (perp_fee_tenth_bps between 0 and 100),
  spot_fee_tenth_bps int not null check (spot_fee_tenth_bps between 0 and 1000),
  created_at         timestamptz not null default now(),
  primary key (app_id, version)
);
comment on table app_trading_fee is
  'The fee a business charges its customers on each trade, as a Hyperliquid builder fee in tenths of a basis point (perps at most 0.1% = 100, spot at most 1% = 1000). One immutable row per saved version; the one in force is the highest version whose effective_at has passed.';

create table referral_settings (
  app_id                int not null references app (app_id),
  version               int not null check (version > 0),
  effective_at          timestamptz not null default now(),
  changed_by            uuid not null references console_user (id),
  enabled               boolean not null,
  payout_mode           text not null check (payout_mode in ('auto','business')),
  hold_days             int not null default 0 check (hold_days between 0 and 90),
  fee_share_pct         numeric(5,2) check (fee_share_pct between 0 and 100),
  fee_share_days        int check (fee_share_days > 0),
  referee_discount_pct  numeric(5,2) check (referee_discount_pct between 0 and 100),
  referee_discount_days int check (referee_discount_days > 0),
  signup_bonus_usd      numeric(20,6) check (signup_bonus_usd > 0),
  deposit_bonus_usd     numeric(20,6) check (deposit_bonus_usd > 0),
  deposit_bonus_min_usd numeric(20,6) check (deposit_bonus_min_usd >= 0),
  trade_bonus_usd       numeric(20,6) check (trade_bonus_usd > 0),
  bonus_recipient       text not null default 'referrer' check (bonus_recipient in ('referrer','referee','both')),
  referrer_cap_usd      numeric(20,6) check (referrer_cap_usd > 0),
  app_monthly_cap_usd   numeric(20,6) check (app_monthly_cap_usd > 0),
  created_at            timestamptz not null default now(),
  primary key (app_id, version),
  constraint referral_settings_discount_has_days check ((referee_discount_pct is null) = (referee_discount_days is null)),
  constraint referral_settings_deposit_bonus_has_min check (deposit_bonus_usd is null or deposit_bonus_min_usd is not null),
  constraint referral_settings_share_days_need_share check (fee_share_days is null or fee_share_pct is not null)
);
comment on table referral_settings is
  'The business''s referral rules. One immutable row per saved version. A null reward is switched off. payout_mode auto means the wallet pays rewards into the customer''s balance (fee revenue first, then treasury); business means the business is told and pays its customers itself. Caps: referrer_cap_usd is per referrer for life, app_monthly_cap_usd per calendar month (UTC).';

create table referral_code (
  app_id               int not null references app (app_id),
  id                   uuid not null default uuidv7(),
  code                 text not null check (code ~ '^[A-Za-z0-9_-]{4,32}$'),
  code_lower           text generated always as (lower(code)) stored,
  customer_id          uuid not null,
  kind                 text not null check (kind in ('auto','custom')),
  status               text not null default 'active' check (status in ('active','disabled')),
  fee_share_pct        numeric(5,2) check (fee_share_pct between 0 and 100),
  referee_discount_pct numeric(5,2) check (referee_discount_pct between 0 and 100),
  signup_bonus_usd     numeric(20,6) check (signup_bonus_usd >= 0),
  deposit_bonus_usd    numeric(20,6) check (deposit_bonus_usd >= 0),
  trade_bonus_usd      numeric(20,6) check (trade_bonus_usd >= 0),
  max_uses             int check (max_uses > 0),
  uses                 int not null default 0 check (uses >= 0),
  created_at           timestamptz not null default now(),
  disabled_at          timestamptz,
  primary key (app_id, id),
  foreign key (app_id, customer_id) references customer (app_id, id),
  unique (app_id, code_lower),
  constraint referral_code_within_max_uses check (max_uses is null or uses <= max_uses),
  constraint referral_code_disabled_has_timestamp check ((status = 'disabled') = (disabled_at is not null)),
  constraint referral_code_auto_has_no_overrides check (kind = 'custom' or (fee_share_pct is null and referee_discount_pct is null
    and signup_bonus_usd is null and deposit_bonus_usd is null and trade_bonus_usd is null and max_uses is null))
);
comment on table referral_code is
  'A code a customer shares to refer others. Each customer has at most one auto code; the business may add custom codes with their own rates, where a null rate means the settings in force. Codes are unique per app ignoring case and are never reused, even once disabled.';

create table referral (
  app_id               int not null references app (app_id),
  id                   uuid not null default uuidv7(),
  referrer_customer_id uuid not null,
  referee_customer_id  uuid not null,
  code_id              uuid not null,
  settings_version     int not null,
  status               text not null default 'active' check (status in ('active','review','void')),
  review_reason        text check (length(review_reason) between 2 and 64),
  signup_ip_hash       bytea check (octet_length(signup_ip_hash) = 32),
  device_id_hash       bytea check (octet_length(device_id_hash) = 32),
  linked_at            timestamptz not null default now(),
  voided_at            timestamptz,
  void_reason          text check (length(void_reason) between 2 and 64),
  primary key (app_id, id),
  foreign key (app_id, referrer_customer_id) references customer (app_id, id),
  foreign key (app_id, referee_customer_id) references customer (app_id, id),
  foreign key (app_id, code_id) references referral_code (app_id, id),
  foreign key (app_id, settings_version) references referral_settings (app_id, version),
  unique (app_id, referee_customer_id),
  constraint referral_not_self check (referrer_customer_id <> referee_customer_id),
  constraint referral_void_has_timestamp check ((status = 'void') = (voided_at is not null)),
  constraint referral_review_has_reason check (status <> 'review' or review_reason is not null)
);
comment on table referral is
  'Who referred whom. Set once when the referee is attached and never moved to another referrer; one level only. review means a shared signal was seen and the business must decide; void is final and earns nothing. The signal hashes are SHA-256 of the sign-up address and device id the business passed, kept only to spot one person behind several accounts, and cleared when the referee is erased.';
comment on column referral.settings_version is 'The referral settings version in force when the link was made; the terms it earns under.';

-- -----------------------------------------------------------------------------
-- Staff access, audit, usage
-- -----------------------------------------------------------------------------
create table platform_access_grant (
  id               uuid primary key default uuidv7(),
  platform_user_id uuid not null references platform_user (id),
  app_id           int not null references app (app_id),
  scope            text not null check (scope in ('read','write')),
  reason           text not null,
  ticket_ref       text not null,
  approved_by      uuid not null references platform_user (id),
  approved_at      timestamptz not null default now(),
  expires_at       timestamptz not null,
  revoked_at       timestamptz,
  created_at       timestamptz not null default now(),
  constraint platform_access_grant_no_self_approval check (approved_by <> platform_user_id),
  constraint platform_access_grant_expires_within_8_hours check (expires_at > created_at and expires_at <= created_at + interval '8 hours')
);
comment on table platform_access_grant is
  'Break glass. Staff can touch one app''s data only through a live grant: a reason, a ticket, a second person, at most eight hours. The business can see every grant.';

create table audit_chain_head (
  scope_type text not null check (scope_type in ('platform','org','app')),
  scope_id   int not null,
  seq        bigint not null default 0,
  hash       bytea not null default '\x'::bytea,
  primary key (scope_type, scope_id)
) with (fillfactor = 50);

create table audit_event (
  scope_type    text not null check (scope_type in ('platform','org','app')),
  scope_id      int not null,
  seq           bigint not null,
  occurred_at   timestamptz not null default now(),
  actor_type    text not null check (actor_type in ('console_user','api_key','agent','platform_user','system')),
  actor_id      text,
  action        text not null,
  target_type   text,
  target_id     text,
  request_id    text,
  reason        text,
  detail_digest bytea not null,
  prev_hash     bytea not null,
  hash          bytea not null,
  primary key (scope_type, scope_id, seq)
);
comment on table audit_event is
  'Append only. One hash chain per scope, so writes queue behind each other inside one tenant only. The daily chain head is copied to write-once storage outside the database.';

create table audit_event_detail (
  scope_type text not null,
  scope_id   int not null,
  seq        bigint not null,
  before     jsonb,
  after      jsonb,
  ip         inet,
  user_agent text,
  device_id  text,
  erased_at  timestamptz,
  primary key (scope_type, scope_id, seq),
  foreign key (scope_type, scope_id, seq) references audit_event (scope_type, scope_id, seq)
);
comment on table audit_event_detail is 'The erasable part of an audit event: values before and after, and the address, user agent and device id of the request. The chain hashes only its digest, so erasing detail does not break the chain.';

create table usage_meter (
  app_id       int not null references app (app_id),
  period_start date not null check (extract(day from period_start) = 1),
  metric       text not null,
  quantity     numeric(30,6) not null default 0 check (quantity >= 0),
  sealed_at    timestamptz,
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now(),
  primary key (app_id, period_start, metric)
) with (fillfactor = 70);

-- -----------------------------------------------------------------------------
-- Indexes
--   Every foreign key that points at tenant data is indexed, and every list the
--   console or API pages through has an index that matches its filter and
--   order. Row ids are UUIDv7, which sort by creation time, so the primary key
--   (app_id, id) already serves "newest first" keyset pagination.
--   Not indexed on purpose: actor columns that point at console_user or
--   platform_user (created_by, changed_by and the like). Those parents are never
--   deleted and nothing filters by them; an index there would only slow writes.
--   Columns that change on every touch (last_used_at, attempts, leased_until,
--   failure_streak, updated_at) are never indexed, so those updates stay cheap.
-- -----------------------------------------------------------------------------
create unique index console_user_email_idx on console_user (email);
create index console_passkey_user_idx on console_passkey (console_user_id);
create unique index console_mfa_one_live_idx on console_mfa (console_user_id, kind) where revoked_at is null;
create index console_session_user_idx on console_session (console_user_id) where revoked_at is null;
create index console_session_organization_idx on console_session (organization_id) where organization_id is not null;
create unique index org_member_one_live_idx on org_member (organization_id, console_user_id) where removed_at is null;
create index org_member_user_idx on org_member (console_user_id) where removed_at is null;
create unique index org_invite_one_open_idx on org_invite (organization_id, email) where accepted_at is null and revoked_at is null;
create index org_invite_email_ready_idx on org_invite_email (available_at) where done_at is null and failed_at is null;
create index org_invite_email_recent_idx on org_invite_email (invite_id, created_at);
create index app_capability_pending_idx on app_capability (requested_at) where platform_status = 'pending';
create index app_market_product_idx on app_market (app_id, product);
create index app_market_market_idx on app_market (market_id, product);
create index market_listed_event_ready_idx on market_listed_event (available_at) where done_at is null;
create index app_market_decision_digest_idx on app_market_decision (app_id) where notice = 'digest';
create index api_key_app_live_idx on api_key (app_id) where revoked_at is null;
create index api_key_agent_idx on api_key (app_id, agent_id) where agent_id is not null;
create index api_key_rotated_from_idx on api_key (app_id, rotated_from) where rotated_from is not null;
create index outbox_ready_idx on outbox (available_at) where done_at is null;
create index webhook_delivery_event_idx on webhook_delivery (app_id, event_id);
create index idempotency_record_expires_idx on idempotency_record (expires_at);
create index idempotency_record_api_key_idx on idempotency_record (app_id, api_key_id) where api_key_id is not null;
create index idempotency_key_expires_idx on idempotency_key (expires_at);
create index idempotency_key_caller_idx on idempotency_key (caller, expires_at) where caller <> '';
create index limit_counter_expires_idx on limit_counter (expires_at);
create index provider_call_open_idx on provider_call (created_at) where status in ('pending','unknown');
create index provider_call_target_idx on provider_call (app_id, target_type, target_id);
create index inbound_event_app_idx on inbound_event (app_id) where app_id is not null;
create index api_request_logs_app_created_idx on api_request_logs (app_id, created_at desc);
create index api_request_logs_created_idx on api_request_logs (created_at);
create unique index customer_ref_hmac_idx on customer (app_id, ref_hmac) where closed_at is null;
create index customer_review_idx on customer (app_id, risk_state) where risk_state <> 'clear';
create unique index copy_trader_name_idx on copy_trader (app_id, lower(public_name)) where status <> 'delisted';
create unique index copy_follow_one_live_idx on copy_follow (app_id, copier_customer_id, copy_trader_id) where status <> 'stopped';
create index copy_follow_trader_idx on copy_follow (app_id, copy_trader_id);
create index copy_follow_copier_idx on copy_follow (app_id, copier_customer_id);
create index copy_follow_settings_idx on copy_follow (app_id, settings_version);
create unique index referral_code_one_auto_idx on referral_code (app_id, customer_id) where kind = 'auto';
create index referral_code_customer_idx on referral_code (app_id, customer_id, id);
create index referral_referrer_idx on referral (app_id, referrer_customer_id, id);
create index referral_signup_ip_idx on referral (app_id, signup_ip_hash) where signup_ip_hash is not null;
create index referral_device_idx on referral (app_id, device_id_hash) where device_id_hash is not null;
create index platform_access_grant_app_idx on platform_access_grant (app_id, expires_at);
create index platform_access_grant_staff_idx on platform_access_grant (platform_user_id);
create index audit_event_target_idx on audit_event (scope_type, scope_id, target_type, target_id);

-- -----------------------------------------------------------------------------
-- Seed: Jupiter spot markets. Every token the routing service's Jupiter catalog
-- trades against USDC, with the symbol written exactly as routing builds it
-- (<token>/USDC, case kept), so the wallet's signer finds them. Crypto and
-- tokenized stocks are the same product, spot, with venue leverage 1. The
-- catalog sync owns them from the start.
-- -----------------------------------------------------------------------------
insert into market (venue, product, symbol, venue_max_leverage, status_source) values
  -- Crypto
  ('jupiter', 'spot', 'SOL/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'cbBTC/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'ETH/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'JUP/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'BONK/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'JTO/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'PYTH/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'RAY/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'WIF/USDC', 1, 'sync'),
  -- Tokenized stocks (Backed xStocks)
  ('jupiter', 'spot', 'AAPLx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'NVDAx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'TSLAx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'MSFTx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'GOOGLx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'AMZNx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'METAx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'SPYx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'QQQx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'COINx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'MSTRx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'HOODx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'CRCLx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'AVGOx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'AMDx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'NFLXx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'PLTRx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'ORCLx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'JPMx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'LLYx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'Vx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'MAx/USDC', 1, 'sync'),
  ('jupiter', 'spot', 'GLDx/USDC', 1, 'sync');
