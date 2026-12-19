-- +goose Up
-- Clouds, milestone C1 (SPEC §22, docs/design/clouds-azure.md): the Azure
-- connection, the subscriptions its identity reads and their inventory.
-- Nothing here holds a key, a secret or a connection string: Clouds never
-- reads one (docs/security-model.md › Clouds).

-- One connection per provider (one Azure tenant per install in v0.10).
-- The certificate of a service principal is sealed with the envelope (AAD
-- cloud_connections:<id>:certificate); there is no client secret column.
CREATE TABLE cloud_connections (
  id                       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  provider                 text NOT NULL UNIQUE CHECK (provider IN ('azure')),
  tenant_id                text NOT NULL CHECK (tenant_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
  tenant_domain            text NOT NULL DEFAULT '',
  identity_kind            text NOT NULL CHECK (identity_kind IN ('managed_identity', 'certificate', 'workload_identity')),
  client_id                text NOT NULL CHECK (client_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
  -- The token's oid claim, once a token was had.
  object_id                text NOT NULL DEFAULT '',
  certificate_ciphertext   bytea,
  certificate_wrapped_dek  bytea,
  certificate_kek_version  text,
  certificate_thumbprint   text NOT NULL DEFAULT '',
  certificate_expires_at   timestamptz,
  token_file               text NOT NULL DEFAULT '',
  -- [{role, role_definition_id, scope, actions}] on monitored subscriptions.
  write_roles              jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(write_roles) = 'array'),
  last_check_at            timestamptz,
  last_check_error         text NOT NULL DEFAULT '',
  updated_by               uuid,
  updated_at               timestamptz NOT NULL DEFAULT now(),
  CHECK ((identity_kind = 'certificate') = (certificate_ciphertext IS NOT NULL)),
  CHECK ((certificate_ciphertext IS NULL) = (certificate_wrapped_dek IS NULL))
);

-- Every subscription the identity can read. A subscription no longer
-- listed is kept as gone (gone_at) and deleted with its data after 90
-- days; one an admin unticks keeps no resources or runs.
CREATE TABLE cloud_subscriptions (
  id                     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  connection_id          uuid NOT NULL REFERENCES cloud_connections(id) ON DELETE CASCADE,
  subscription_id        text NOT NULL CHECK (subscription_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
  name                   text NOT NULL,
  state                  text NOT NULL DEFAULT '',
  tags                   jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(tags) = 'object'),
  monitored              boolean NOT NULL DEFAULT true,
  first_seen_at          timestamptz NOT NULL DEFAULT now(),
  gone_at                timestamptz,
  -- {reader, security_reader, cost_management_reader}
  roles                  jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(roles) = 'object'),
  write_roles            jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(write_roles) = 'array'),
  roles_error            text NOT NULL DEFAULT '',
  last_inventory_at      timestamptz,
  last_inventory_status  text NOT NULL DEFAULT '' CHECK (last_inventory_status IN ('', 'ok', 'partial', 'failed')),
  last_inventory_error   text NOT NULL DEFAULT '',
  -- Inventory runs that failed in a row; cloud.collection_failed at 3.
  failures               integer NOT NULL DEFAULT 0,
  UNIQUE (connection_id, subscription_id)
);

-- The inventory: one row per resource, with the positive list of SPEC
-- §22.5. A resource no complete run saw is marked deleted and kept 90 days.
CREATE TABLE cloud_resources (
  subscription_id uuid NOT NULL REFERENCES cloud_subscriptions(id) ON DELETE CASCADE,
  resource_id     text NOT NULL,
  type            text NOT NULL,
  name            text NOT NULL,
  resource_group  text NOT NULL DEFAULT '',
  location        text NOT NULL DEFAULT '',
  kind            text NOT NULL DEFAULT '',
  sku             text NOT NULL DEFAULT '',
  tags            jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(tags) = 'object'),
  props           jsonb,
  -- sha256 of the stored fields: a different hash is a change.
  hash            bytea NOT NULL,
  first_seen_at   timestamptz NOT NULL DEFAULT now(),
  last_seen_at    timestamptz NOT NULL DEFAULT now(),
  changed_at      timestamptz,
  deleted_at      timestamptz,
  PRIMARY KEY (subscription_id, resource_id)
);
CREATE INDEX cloud_resources_live ON cloud_resources (subscription_id, type) WHERE deleted_at IS NULL;
CREATE INDEX cloud_resources_deleted ON cloud_resources (deleted_at) WHERE deleted_at IS NOT NULL;

-- Each inventory run: its counts, not a copy of the inventory. 90 days.
CREATE TABLE cloud_inventory_runs (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  subscription_id uuid NOT NULL REFERENCES cloud_subscriptions(id) ON DELETE CASCADE,
  started_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz,
  status          text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'ok', 'partial', 'failed')),
  error           text NOT NULL DEFAULT '',
  resources       integer NOT NULL DEFAULT 0,
  added           integer NOT NULL DEFAULT 0,
  changed         integer NOT NULL DEFAULT 0,
  removed         integer NOT NULL DEFAULT 0,
  -- {type: count}
  counts          jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(counts) = 'object')
);
CREATE INDEX cloud_inventory_runs_sub ON cloud_inventory_runs (subscription_id, started_at DESC);

-- +goose Down
DROP TABLE cloud_inventory_runs;
DROP TABLE cloud_resources;
DROP TABLE cloud_subscriptions;
DROP TABLE cloud_connections;
DELETE FROM settings WHERE key = 'clouds_collection';
