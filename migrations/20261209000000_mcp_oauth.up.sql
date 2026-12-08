-- =============================================================================
-- MCP sign-in with OAuth (005)
-- MCP clients such as Claude and ChatGPT register themselves, send a console
-- user to approve them for one app, and then call the MCP endpoint with short
-- access tokens they refresh. Approving makes an API key for the connector, so
-- a connector has exactly the access a key has; only hashes of the request
-- handle, the code and the tokens are kept, and the key's token is sealed.
-- =============================================================================

create table oauth_client (
  client_id      text primary key check (client_id ~ '^ufc_[A-Za-z0-9_-]{16,64}$'),
  client_name    text not null check (length(client_name) between 1 and 100),
  redirect_uris  text[] not null check (cardinality(redirect_uris) between 1 and 10),
  created_at     timestamptz not null default now()
);
comment on table oauth_client is 'An MCP client that registered itself. The id is worked out from its name and redirect addresses, so the same registration sent twice gives the same client.';

create table oauth_authorization (
  id               uuid primary key default uuidv7(),
  request_hash     bytea not null unique,
  client_id        text not null references oauth_client (client_id),
  redirect_uri     text not null,
  state            text check (length(state) <= 500),
  code_challenge   text not null check (length(code_challenge) between 43 and 128),
  scope            text not null,
  resource         text not null,
  status           text not null default 'pending' check (status in ('pending','approved','denied')),
  expires_at       timestamptz not null,
  decided_by       uuid references console_user (id),
  decided_at       timestamptz,
  app_id           int,
  api_key_id       uuid,
  key_token_enc    bytea,
  key_token_ref    text,
  code_hash        bytea unique,
  code_expires_at  timestamptz,
  code_used_at     timestamptz,
  revoked_at       timestamptz,
  created_at       timestamptz not null default now(),
  foreign key (app_id, api_key_id) references api_key (app_id, id),
  constraint oauth_authorization_approved_has_key check (
    (status = 'approved') = (app_id is not null and api_key_id is not null and key_token_enc is not null and key_token_ref is not null and code_hash is not null and code_expires_at is not null)
  ),
  constraint oauth_authorization_decided check ((status = 'pending') = (decided_at is null))
);
comment on table oauth_authorization is 'One sign-in request from an MCP client and, once a console user approves it for an app, the grant its tokens hang off: the API key made for it with the key token sealed, and the hash of its one-time code.';

create index oauth_authorization_key_idx on oauth_authorization (app_id, api_key_id);

create table oauth_token (
  token_hash        bytea primary key,
  authorization_id  uuid not null references oauth_authorization (id),
  kind              text not null check (kind in ('access','refresh')),
  expires_at        timestamptz not null,
  used_at           timestamptz,
  created_at        timestamptz not null default now(),
  constraint oauth_token_only_refresh_is_used check (kind = 'refresh' or used_at is null)
);
comment on table oauth_token is 'Hashes of the access and refresh tokens given to an MCP client. A refresh token works once: used_at is set when it is swapped, and showing it again revokes the whole authorization.';

create index oauth_token_authorization_idx on oauth_token (authorization_id);
