-- =============================================================================
-- Products without approval (008)
-- A business switches a product on by itself; nothing waits for us any more.
-- A capability row is now active unless staff restrict it, so the rule that an
-- undecided row must be pending goes. Requests still waiting are granted and
-- their product is switched on, and a rejected row becomes a restriction, which
-- is the one block staff keep.
-- =============================================================================

alter table app_capability drop constraint if exists app_capability_pending_until_decided;
alter table app_capability alter column platform_status set default 'active';

insert into app_product (app_id, product, enabled, enabled_at, enabled_by, enabled_by_actor)
select c.app_id, c.capability, true, now(), c.requested_by, c.requested_by_actor
from app_capability as c
where c.platform_status = 'pending'
on conflict (app_id, product) do update
  set enabled = true,
      enabled_at = now(),
      enabled_by = excluded.enabled_by,
      enabled_by_actor = excluded.enabled_by_actor,
      updated_at = now()
  where not app_product.enabled;

update app_capability set platform_status = 'active', updated_at = now() where platform_status = 'pending';
update app_capability set platform_status = 'restricted', updated_at = now() where platform_status = 'rejected';

comment on table app_capability is
  'Our limits on what this app offers. A row is active unless platform staff restrict it; the business switches the product itself in app_product.';
comment on column app_capability.requested_by_actor is 'Who first switched the product on, as type:id. requested_by is set only for a console user.';
