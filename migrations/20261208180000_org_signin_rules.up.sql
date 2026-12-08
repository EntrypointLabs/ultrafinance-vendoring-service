-- =============================================================================
-- Organization sign-in rules (004)
-- An organization may limit how its members sign in to the console and may
-- require every session to have passed a second factor check. No row means
-- every way of signing in is allowed and no second factor is required for reads.
-- =============================================================================

create table org_signin_rule (
  organization_id  int primary key references organization (id),
  allow_email_code boolean not null,
  allow_google     boolean not null,
  allow_passkey    boolean not null,
  require_mfa      boolean not null,
  updated_by       uuid not null references console_user (id),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now(),
  constraint org_signin_rule_one_way_in check (allow_email_code or allow_google or allow_passkey)
);
comment on table org_signin_rule is 'How members of an organization may sign in to the console. A session started in a way that is not allowed cannot use the organization, owners excepted, and require_mfa keeps out any session that never passed a second factor check. Single sign-on sessions follow the single sign-on settings instead.';
