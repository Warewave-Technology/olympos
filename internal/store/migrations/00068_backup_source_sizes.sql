-- +goose Up
-- What each database of a backup held on disk when the run read it, by name
-- (docs/design/restore-test-source-size.md): {"shop": 2588400663}. NULL when
-- it is not known: a run from before this column, a dry run, a run that
-- failed before it was read, or a target that did not say it.
ALTER TABLE backup_runs ADD COLUMN source_sizes jsonb;

-- +goose Down
ALTER TABLE backup_runs DROP COLUMN source_sizes;
