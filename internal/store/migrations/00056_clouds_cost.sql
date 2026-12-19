-- +goose Up
-- Clouds, milestone C3 (SPEC §22.6, docs/design/clouds-azure.md): cost.
-- The daily cost is in metrics_daily (cluster_id NULL, metric
-- cloud.cost.actual or cloud.cost.amortized, dims subscription, service,
-- resource_group; 25 months, the reports rollup's retention).

-- An Olympos budget, for a subscription without an Azure budget, set by an
-- operator on its Cost tab. Monthly.
CREATE TABLE cloud_budgets (
  subscription_id  uuid PRIMARY KEY REFERENCES cloud_subscriptions(id) ON DELETE CASCADE,
  amount           numeric NOT NULL CHECK (amount > 0 AND amount <= 1000000000),
  currency         text NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
  updated_by       uuid,
  updated_at       timestamptz NOT NULL DEFAULT now()
);

-- Cost alert rules per subscription; no row is the rule's default.
CREATE TABLE cloud_cost_alert_rules (
  subscription_id  uuid NOT NULL REFERENCES cloud_subscriptions(id) ON DELETE CASCADE,
  rule             text NOT NULL CHECK (rule IN ('budget', 'forecast', 'daily_spike', 'new_costly_resource', 'idle_resource')),
  enabled          boolean NOT NULL DEFAULT true,
  params           jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(params) = 'object'),
  updated_by       uuid,
  updated_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (subscription_id, rule)
);

-- Each resource's actual cost of a month (the current month and the one
-- before), for idle and orphaned resources, new costly resources and the
-- cost of an AKS cluster.
CREATE TABLE cloud_resource_costs (
  subscription_id  uuid NOT NULL REFERENCES cloud_subscriptions(id) ON DELETE CASCADE,
  month            date NOT NULL CHECK (extract(day FROM month) = 1),
  resource_id      text NOT NULL,
  cost             numeric NOT NULL,
  PRIMARY KEY (subscription_id, month, resource_id)
);

-- cost_up_to: the last day with cost data. forecast: the rest of the
-- month by day. azure_budget: the Azure budget Clouds uses (name, amount,
-- current spend; never its notifications).
ALTER TABLE cloud_subscriptions
  ADD COLUMN cost_at          timestamptz,
  ADD COLUMN cost_status      text NOT NULL DEFAULT '' CHECK (cost_status IN ('', 'ok', 'partial', 'failed', 'forbidden')),
  ADD COLUMN cost_error       text NOT NULL DEFAULT '',
  ADD COLUMN cost_failures    integer NOT NULL DEFAULT 0,
  ADD COLUMN cost_currency    text NOT NULL DEFAULT '',
  ADD COLUMN cost_up_to       date,
  ADD COLUMN cost_backfilled  boolean NOT NULL DEFAULT false,
  ADD COLUMN forecast         jsonb CHECK (forecast IS NULL OR jsonb_typeof(forecast) = 'object'),
  ADD COLUMN azure_budget     jsonb CHECK (azure_budget IS NULL OR jsonb_typeof(azure_budget) = 'object');

-- +goose Down
DELETE FROM metrics_daily WHERE cluster_id IS NULL AND metric IN ('cloud.cost.actual', 'cloud.cost.amortized');
ALTER TABLE cloud_subscriptions
  DROP COLUMN cost_at,
  DROP COLUMN cost_status,
  DROP COLUMN cost_error,
  DROP COLUMN cost_failures,
  DROP COLUMN cost_currency,
  DROP COLUMN cost_up_to,
  DROP COLUMN cost_backfilled,
  DROP COLUMN forecast,
  DROP COLUMN azure_budget;
DROP TABLE cloud_resource_costs;
DROP TABLE cloud_cost_alert_rules;
DROP TABLE cloud_budgets;
