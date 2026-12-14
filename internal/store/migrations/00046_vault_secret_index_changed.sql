-- +goose Up
-- Vaults v2 (docs/design/vaults-v2.md): GET /vaults/{id}/secrets lists a
-- vault's secrets by last change, newest first, by default.
CREATE INDEX vault_secret_index_changed ON vault_secret_index (vault_id, updated_time DESC NULLS LAST);

-- +goose Down
DROP INDEX vault_secret_index_changed;
