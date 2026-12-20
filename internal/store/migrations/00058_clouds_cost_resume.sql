-- +goose Up
-- Clouds cost (SPEC §22.6): the six-month backfill resumes where a run
-- stopped (Cost Management throttled it in the v0.10.0-rc.1 lab test).
-- cost_backfill_from is the oldest month whose daily cost is stored, NULL
-- before the first; cost_backfilled is set once it is six months back.
ALTER TABLE cloud_subscriptions
  ADD COLUMN cost_backfill_from date CHECK (cost_backfill_from IS NULL OR extract(day FROM cost_backfill_from) = 1);

-- +goose Down
ALTER TABLE cloud_subscriptions DROP COLUMN cost_backfill_from;
