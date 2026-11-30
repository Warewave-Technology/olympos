-- +goose Up
-- Scheduled reports, milestone B (docs/design/scheduled-reports.md, issue
-- #105): the daily metrics that reports are computed from, and the fields
-- that the metric definitions need.

-- One row per day (UTC), cluster, metric and dimensions; cluster_id is NULL
-- for a metric of the whole install (grants). A leader job (internal/reports)
-- writes it every night and back-fills it on first start from what the raw
-- tables still hold. Rows are kept 25 months. Trends come from here, not from
-- the raw tables, so they outlive the raw retention (runs 30 days, events 30
-- days). There is no foreign key to clusters: the history of a removed
-- cluster stays until it ages out, as the reports that showed it do.
-- Dimension values are strings.
CREATE TABLE metrics_daily (
  day        date NOT NULL,
  cluster_id uuid,
  metric     text NOT NULL,
  value      numeric NOT NULL,
  dims       jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(dims) = 'object')
);
CREATE UNIQUE INDEX metrics_daily_key ON metrics_daily (day, metric, cluster_id, dims) NULLS NOT DISTINCT;

-- The days each source has been rolled up. A day without a row for a source
-- has no data, which is not the same as zero: a period before the back-fill
-- reaches shows "no data", never zeros (decision 11).
CREATE TABLE metrics_rollups (
  source    text NOT NULL,
  day       date NOT NULL,
  rolled_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (source, day)
);

-- The recovery point objective of a job: RPO met (spec §5) compares the
-- longest gap between a target's successful copies with it. NULL is the
-- default, 1.5 × the longest interval of the job's schedule, computed from
-- the cron expression (SQL cannot).
ALTER TABLE backup_jobs ADD COLUMN target_rpo interval CHECK (target_rpo > interval '0');

-- Availability (spec §5) counts customer-facing scenarios only; SLO met
-- compares a scenario's availability with its target, in percent.
ALTER TABLE scenarios ADD COLUMN tier text NOT NULL DEFAULT 'customer_facing' CHECK (tier IN ('customer_facing','internal'));
ALTER TABLE scenarios ADD COLUMN slo_target numeric(6,3) NOT NULL DEFAULT 99.9 CHECK (slo_target > 0 AND slo_target <= 100);

-- +goose Down
ALTER TABLE scenarios DROP COLUMN slo_target;
ALTER TABLE scenarios DROP COLUMN tier;
ALTER TABLE backup_jobs DROP COLUMN target_rpo;
DROP TABLE metrics_rollups;
DROP TABLE metrics_daily;
