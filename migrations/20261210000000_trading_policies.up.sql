-- =============================================================================
-- Trading policies, agent allowances and customer countries
-- A business can now cap leverage, block countries, pin a product to one venue,
-- choose which products each KYC tier may trade, and give each agent a full
-- allowance. Everything here is additive: existing rows keep working with no
-- limit until the business saves one.
-- =============================================================================

-- The country the business gives for a customer, used by blocked regions. Empty means unknown.
alter table customer add column country text check (country ~ '^[A-Z]{2}$');
comment on column customer.country is 'ISO 3166-1 alpha-2 country the business gave for this customer. Null means unknown; blocked regions never match an unknown country.';

-- Which products a KYC tier may trade. Both default to on, so saved tiers keep trading as before.
alter table tier_limit add column spot_enabled boolean not null default true;
alter table tier_limit add column perps_enabled boolean not null default true;
comment on column tier_limit.spot_enabled is 'Whether customers on this tier may open spot orders.';
comment on column tier_limit.perps_enabled is 'Whether customers on this tier may open perps orders.';

-- One immutable row per saved version, like the other versioned settings; the highest version applies.
create table app_trading_policy (
  app_id                   int not null references app (app_id),
  version                  int not null check (version > 0),
  max_leverage             numeric(5,1) check (max_leverage > 0),
  max_leverage_crypto      numeric(5,1) check (max_leverage_crypto > 0),
  max_leverage_stocks      numeric(5,1) check (max_leverage_stocks > 0),
  max_leverage_commodities numeric(5,1) check (max_leverage_commodities > 0),
  max_leverage_forex       numeric(5,1) check (max_leverage_forex > 0),
  blocked_countries        text[] not null default '{}',
  blocked_perps_countries  text[] not null default '{}',
  pinned_perps_venue       text check (pinned_perps_venue ~ '^[a-z0-9_]{2,32}$'),
  pinned_spot_venue        text check (pinned_spot_venue ~ '^[a-z0-9_]{2,32}$'),
  changed_by               uuid references console_user (id),
  changed_by_actor         text not null,
  created_at               timestamptz not null default now(),
  primary key (app_id, version),
  constraint app_trading_policy_blocked_size check (cardinality(blocked_countries) <= 250 and cardinality(blocked_perps_countries) <= 250)
);
comment on table app_trading_policy is
  'The business''s trading policy: leverage caps for every market and per asset class, blocked countries and the venue each product is pinned to. One immutable row per saved version; the highest version applies. Null means no limit or no pin.';
comment on column app_trading_policy.blocked_countries is 'ISO 3166-1 alpha-2 countries whose customers may not be created or open any order.';
comment on column app_trading_policy.blocked_perps_countries is 'ISO 3166-1 alpha-2 countries whose customers may not open perps orders.';
comment on column app_trading_policy.changed_by_actor is 'Who saved this version, as type:id (console_user or api_key). changed_by is set only for a console user.';

-- The rest of an agent's allowance. Null means no limit; access says which channels its keys work on.
alter table agent add column order_limit_usd numeric(20,2) check (order_limit_usd > 0);
alter table agent add column max_leverage numeric(5,1) check (max_leverage > 0);
alter table agent add column allowed_markets text[];
alter table agent add column access text not null default 'both' check (access in ('api','mcp','both'));
alter table agent add column expires_at timestamptz;
alter table agent add constraint agent_allowed_markets_size check (cardinality(allowed_markets) between 1 and 200);
comment on column agent.order_limit_usd is 'The most USD one order of this agent may move. Null means no limit.';
comment on column agent.max_leverage is 'The highest leverage an order of this agent may ask for. Null means no limit of its own.';
comment on column agent.allowed_markets is 'Market symbols this agent may trade. Null means every market the app lists.';
comment on column agent.access is 'Where the agent''s keys work: the REST API, MCP or both.';
comment on column agent.expires_at is 'When the agent''s keys stop working. Null means never.';
