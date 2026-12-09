-- =============================================================================
-- Copy trading engine
-- The business now chooses how a copy that cannot be placed is handled, and the
-- engine keeps what it copied: one row per copied order leg, each follow's open
-- copied positions, the fees it charged and its own place in the fill feed.
-- Everything is additive. A settings version without failure_handling keeps the
-- engine off for that business, so nothing is copied until it chooses.
-- =============================================================================

alter table copy_settings add column failure_handling text check (failure_handling in ('skip','retry'));
alter table copy_settings add column retry_window_seconds int check (retry_window_seconds between 1 and 3600);
alter table copy_settings add constraint copy_settings_retry_has_window check (failure_handling is distinct from 'retry' or retry_window_seconds is not null);
alter table copy_settings add constraint copy_settings_engine_has_limits check (failure_handling is null or (max_slippage_bps is not null and max_leverage is not null));
comment on column copy_settings.failure_handling is 'What the engine does with a copy the venue does not fill: skip and report it, or retry it inside the slippage band until retry_window_seconds pass. Null keeps the engine off for the business.';
comment on column copy_settings.retry_window_seconds is 'How long a copy is retried inside the slippage band when failure_handling is retry.';

alter table copy_trader add column equity_usd numeric(20,2);
alter table copy_trader add column realized_pnl_usd numeric(20,2);
alter table copy_trader add column peak_pnl_usd numeric(20,2);
alter table copy_trader add column return_30d_pct numeric(12,2);
alter table copy_trader add column drawdown_pct numeric(5,2);
alter table copy_trader add column volume_30d_usd numeric(20,2);
alter table copy_trader add column products text[] not null default '{}';
alter table copy_trader add column fees_earned_usd numeric(20,6) not null default 0;
alter table copy_trader add column stats_at timestamptz;
comment on column copy_trader.drawdown_pct is 'How far the trader''s realised result has fallen from its best, as a share of their account at that best. Read from the wallet by the engine.';
comment on column copy_trader.stats_at is 'When the engine last read the trader''s figures from the wallet. Null means never.';

alter table copy_follow add column copied_fills int not null default 0;
alter table copy_follow add column copied_volume_usd numeric(20,2) not null default 0;
alter table copy_follow add column realized_pnl_usd numeric(20,6) not null default 0;
alter table copy_follow add column peak_pnl_usd numeric(20,6) not null default 0;
alter table copy_follow add column drawdown_pct numeric(5,2) not null default 0;
alter table copy_follow add column max_drawdown_pct numeric(5,2) not null default 0;
alter table copy_follow add column fees_accrued_usd numeric(20,6) not null default 0;
alter table copy_follow add column fees_settled_usd numeric(20,6) not null default 0;
alter table copy_follow add column fees_charged_through date;
comment on column copy_follow.high_water_mark_usd is 'The highest realised result a performance fee has been charged up to. A fee is only charged on result above it.';
comment on column copy_follow.fees_charged_through is 'The last UTC day whose management fee was charged. Null means none yet.';

-- The engine's place in the business's fill feed and the lease that keeps one replica on it at a time.
create table copy_engine_cursor (
  app_id       int primary key references app (app_id),
  after_at     timestamptz not null,
  after_ref    text not null default '',
  lease_owner  uuid,
  lease_until  timestamptz,
  updated_at   timestamptz not null default now()
);
comment on table copy_engine_cursor is 'Where the copy engine has read the business''s fills up to. It starts at the moment the engine first runs for the business, so older fills are never copied.';

-- One leg of a leader fill copied for one follow. The unique key makes each leg exist once however often a fill is read.
create table copy_order (
  app_id            int not null,
  id                uuid not null default uuidv7(),
  follow_id         uuid not null,
  leader_fill_ref   text not null,
  leg               smallint not null check (leg in (0, 1)),
  action            text not null check (action in ('open','increase','reduce','close')),
  venue             text not null,
  symbol            text not null,
  side              text not null check (side in ('buy','sell')),
  size              numeric(38,18) not null check (size >= 0),
  limit_price       numeric(38,18) not null check (limit_price > 0),
  reduce_only       boolean not null,
  status            text not null check (status in ('pending','filled','skipped','unknown')),
  reason_code       text,
  attempt           int not null default 1 check (attempt > 0),
  next_attempt_at   timestamptz not null default now(),
  retry_until       timestamptz not null,
  venue_order_id    text,
  filled_size       numeric(38,18) not null default 0,
  filled_price      numeric(38,18),
  realized_pnl_usd  numeric(20,6) not null default 0,
  filled_at         timestamptz,
  leader_filled_at  timestamptz not null,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now(),
  primary key (app_id, id),
  foreign key (app_id, follow_id) references copy_follow (app_id, id),
  unique (app_id, follow_id, leader_fill_ref, leg),
  constraint copy_order_skipped_has_reason check (status <> 'skipped' or reason_code is not null),
  constraint copy_order_filled_has_time check ((status = 'filled') = (filled_at is not null))
);
comment on table copy_order is 'Every copy the engine decided on: placed, filled, skipped with its reason, or sent with no answer (unknown). The routing order key is the row id and the attempt.';
create index copy_order_due on copy_order (app_id, next_attempt_at) where status = 'pending';
create index copy_order_follow on copy_order (app_id, follow_id, created_at);
create index copy_order_fill on copy_order (app_id, leader_fill_ref);

-- A follow's open copied position in one market, signed: positive is long.
create table copy_position (
  app_id       int not null,
  follow_id    uuid not null,
  venue        text not null,
  symbol       text not null,
  size         numeric(38,18) not null,
  entry_price  numeric(38,18) not null check (entry_price >= 0),
  updated_at   timestamptz not null default now(),
  primary key (app_id, follow_id, venue, symbol),
  foreign key (app_id, follow_id) references copy_follow (app_id, id)
);

-- One fee charged to a copier. The period says what it is for, so each is charged once.
create table copy_fee (
  app_id          int not null,
  id              uuid not null default uuidv7(),
  follow_id       uuid not null,
  kind            text not null check (kind in ('performance','subscription','management')),
  period          text not null,
  amount_usd      numeric(20,6) not null check (amount_usd > 0),
  trader_usd      numeric(20,6) not null check (trader_usd >= 0),
  status          text not null default 'accrued' check (status in ('accrued','settled','unfunded')),
  settle_after    timestamptz not null,
  settlement_ref  text,
  accrued_at      timestamptz,
  settled_at      timestamptz,
  created_at      timestamptz not null default now(),
  primary key (app_id, id),
  foreign key (app_id, follow_id) references copy_follow (app_id, id),
  unique (app_id, follow_id, kind, period),
  constraint copy_fee_trader_within_amount check (trader_usd <= amount_usd),
  constraint copy_fee_settled_has_ref check (status <> 'settled' or settlement_ref is not null)
);
comment on table copy_fee is 'Copy fees: posted to the wallet ledger when accrued, paid to the trader and the business on the settings'' schedule (settle_after). unfunded means the copier''s balance could not cover it.';
create index copy_fee_due on copy_fee (app_id, settle_after) where status = 'accrued';
