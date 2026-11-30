-- Every runtime exception expires within 365 days (security review v0.5
-- #13): one saved without an expiry before this release now expires 365
-- days after the upgrade, and the column is required.

-- +goose Up
UPDATE runtime_exceptions SET expires_at = now() + interval '365 days' WHERE expires_at IS NULL;
ALTER TABLE runtime_exceptions ALTER COLUMN expires_at SET NOT NULL;

-- +goose Down
ALTER TABLE runtime_exceptions ALTER COLUMN expires_at DROP NOT NULL;
