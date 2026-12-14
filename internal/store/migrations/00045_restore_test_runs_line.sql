-- +goose Up
-- The version line a restore test ran (docs/design/restore-tests.md › Images):
-- the backup's server's, or for PostgreSQL the pg_dump's major when that is
-- newer, since a dump restores only into its pg_dump's major or newer.
-- server_version stays the version of the server the backup was taken from;
-- '' for tests that ran before this column, whose line is server_version's.
ALTER TABLE restore_test_runs ADD COLUMN line text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE restore_test_runs DROP COLUMN line;
