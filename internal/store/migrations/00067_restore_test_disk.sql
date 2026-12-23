-- +goose Up
-- The disk quota a restore test got when it was placed on its runner
-- (docs/design/restore-tests.md): what the runner could give, not the
-- estimate. Placement books it. 0 for a test that is queued, and for tests
-- placed before this column, which book their estimate.
ALTER TABLE restore_test_runs ADD COLUMN disk_bytes bigint NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE restore_test_runs DROP COLUMN disk_bytes;
