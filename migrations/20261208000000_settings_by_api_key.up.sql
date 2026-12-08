-- =============================================================================
-- Settings changed with a secret server API key (002)
-- A business may now change app settings with an API key, not only in the
-- console. Each settings row that named the console user who changed it keeps
-- that column, now empty for a key, and gains a *_actor column naming whoever
-- made the change as type:id (console_user:<id> or api_key:<id>), the same
-- actor the audit trail records. The app's signing pause may now name a key.
-- =============================================================================

-- Versioned settings: the user column becomes optional and a row must name a user or an actor. This service always
-- writes the actor; other services' fixtures that only name a user still insert.
alter table tier_limit alter column changed_by drop not null;
alter table tier_limit add column changed_by_actor text;
update tier_limit set changed_by_actor = 'console_user:' || changed_by;
alter table tier_limit add constraint tier_limit_names_who_changed check (changed_by is not null or changed_by_actor is not null);

alter table copy_settings alter column changed_by drop not null;
alter table copy_settings add column changed_by_actor text;
update copy_settings set changed_by_actor = 'console_user:' || changed_by;
alter table copy_settings add constraint copy_settings_names_who_changed check (changed_by is not null or changed_by_actor is not null);

alter table app_trading_fee alter column changed_by drop not null;
alter table app_trading_fee add column changed_by_actor text;
update app_trading_fee set changed_by_actor = 'console_user:' || changed_by;
alter table app_trading_fee add constraint app_trading_fee_names_who_changed check (changed_by is not null or changed_by_actor is not null);

alter table referral_settings alter column changed_by drop not null;
alter table referral_settings add column changed_by_actor text;
update referral_settings set changed_by_actor = 'console_user:' || changed_by;
alter table referral_settings add constraint referral_settings_names_who_changed check (changed_by is not null or changed_by_actor is not null);

-- Rows whose user column was already optional: the actor is set whenever the user column would be.
alter table app_capability add column requested_by_actor text;
update app_capability set requested_by_actor = 'console_user:' || requested_by where requested_by is not null;

alter table app_product add column enabled_by_actor text;
update app_product set enabled_by_actor = 'console_user:' || enabled_by where enabled_by is not null;

alter table app_prediction_venue add column updated_by_actor text;
update app_prediction_venue set updated_by_actor = 'console_user:' || updated_by where updated_by is not null;

alter table app_market_policy add column updated_by_actor text;
update app_market_policy set updated_by_actor = 'console_user:' || updated_by where updated_by is not null;

-- A signing pause may be set by an API key.
alter table app drop constraint app_signing_paused_actor_type_check;
alter table app add constraint app_signing_paused_actor_type_check
  check (signing_paused_actor_type in ('console_user','api_key','platform_user','system'));

comment on column tier_limit.changed_by_actor is 'Who saved this version, as type:id (console_user or api_key). changed_by is set only for a console user.';
comment on column copy_settings.changed_by_actor is 'Who saved this version, as type:id (console_user or api_key). changed_by is set only for a console user.';
comment on column app_trading_fee.changed_by_actor is 'Who saved this version, as type:id (console_user or api_key). changed_by is set only for a console user.';
comment on column referral_settings.changed_by_actor is 'Who saved this version, as type:id (console_user or api_key). changed_by is set only for a console user.';
comment on column app_capability.requested_by_actor is 'Who last asked for the capability, as type:id. requested_by is set only for a console user.';
comment on column app_product.enabled_by_actor is 'Who last switched the product on, as type:id. enabled_by is set only for a console user.';
comment on column app_prediction_venue.updated_by_actor is 'Who last set the venue switch, as type:id. updated_by is set only for a console user.';
comment on column app_market_policy.updated_by_actor is 'Who last saved the policy, as type:id. updated_by is set only for a console user.';
