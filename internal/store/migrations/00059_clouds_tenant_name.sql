-- +goose Up
-- Clouds (SPEC §22.4): the tenant's display name, shown when Azure's
-- /tenants answer has no default domain (a service principal's had neither
-- in the v0.10.0-rc.1 lab test; then the tenant ID is shown).
ALTER TABLE cloud_connections ADD COLUMN tenant_name text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE cloud_connections DROP COLUMN tenant_name;
