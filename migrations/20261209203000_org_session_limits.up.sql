-- =============================================================================
-- Organization session limits (009)
-- An organization may set how long a console session may sit unused and how
-- long it may live before its members must sign in again. No row means no idle
-- limit and the platform's own session lifetime.
-- =============================================================================

create table org_session_limit (
  organization_id int primary key references organization (id),
  idle_minutes    int not null check (idle_minutes = 0 or idle_minutes between 5 and 1440),
  max_hours       int not null check (max_hours between 1 and 168),
  updated_by      uuid not null references console_user (id),
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now()
);
comment on table org_session_limit is 'How long a console session may use an organization. A session unused for longer than idle_minutes (0 means no idle limit), or older than max_hours, is ended the next time it is used on the organization.';
