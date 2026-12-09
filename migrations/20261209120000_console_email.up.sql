-- =============================================================================
-- Console emails (006)
-- The queue of emails that belong to no app, so they cannot ride the outbox:
-- one to a console user about their own account (a new sign-in, a sign-in
-- method added or removed), or one to every owner of an organization (the
-- outcome of its business check).
-- =============================================================================

create table console_email (
  id              uuid primary key default uuidv7(),
  console_user_id uuid references console_user (id),
  organization_id int references organization (id),
  name            text not null,
  dedupe_key      text not null,
  data            jsonb not null,
  available_at    timestamptz not null default now(),
  attempts        int not null default 0,
  leased_until    timestamptz,
  done_at         timestamptz,
  failed_at       timestamptz,
  last_error      text,
  created_at      timestamptz not null default now(),
  unique (name, dedupe_key),
  constraint console_email_one_audience check ((console_user_id is null) <> (organization_id is null))
);
comment on table console_email is
  'One email to send to a console user, or to every active owner of an organization. Written in the same transaction as the change that caused it; name and dedupe_key make queueing idempotent. Claimed with a lease, sent once per row id and person, retried with a growing wait and parked in failed_at after the last attempt.';

create index console_email_ready_idx on console_email (available_at) where done_at is null and failed_at is null;

-- The new sign-in email compares a sign-in with the person's earlier sessions, ended ones included.
create index console_session_user_all_idx on console_session (console_user_id, id);
