-- =============================================================================
-- MCP tool switches and clients (003)
-- A business may switch single MCP tools off for its app; no row means on.
-- Each MCP client that initializes with one of the app's keys is recorded
-- once per key and client name, so the console can list who is connected.
-- =============================================================================

create table app_mcp_tool (
  app_id           int not null references app (app_id),
  tool             text not null check (tool ~ '^[a-z][a-z0-9_]{1,63}$'),
  enabled          boolean not null,
  updated_by       uuid references console_user (id),
  updated_by_actor text not null,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now(),
  primary key (app_id, tool)
);
comment on table app_mcp_tool is 'MCP tools the business switched on or off for its app; a tool with no row is on. A tool that is off is left out of tools/list and refused by tools/call.';
comment on column app_mcp_tool.updated_by_actor is 'Who last set the switch, as type:id. updated_by is set only for a console user.';

create table mcp_client (
  app_id          int not null references app (app_id),
  api_key_id      uuid not null,
  client_name     text not null check (length(client_name) between 1 and 200),
  client_version  text not null default '' check (length(client_version) <= 100),
  first_seen_at   timestamptz not null default now(),
  last_seen_at    timestamptz not null default now(),
  primary key (app_id, api_key_id, client_name)
);
comment on table mcp_client is 'One MCP client, by the name it sent in initialize, that connected with one of the app''s keys: when it first and last initialized and the version it last sent. api_key_id has no foreign key, like api_request_logs, so recording never waits on the key row.';
