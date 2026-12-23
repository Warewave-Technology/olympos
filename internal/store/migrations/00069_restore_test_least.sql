-- +goose Up
-- What a restore test needs, from what its databases held on disk when they
-- were backed up (docs/design/restore-test-source-size.md). estimate_bytes is
-- what it is thought to need; least_bytes is what it certainly needs, NULL
-- when that is the same; source_bytes is what the databases it restores held,
-- NULL when the backup did not record it. Tests queued before these columns
-- keep NULL and are placed by their estimate.
ALTER TABLE restore_test_runs ADD COLUMN least_bytes bigint, ADD COLUMN source_bytes bigint;

-- +goose Down
ALTER TABLE restore_test_runs DROP COLUMN least_bytes, DROP COLUMN source_bytes;
