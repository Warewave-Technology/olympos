-- +goose Up
-- The Slack channels that may carry reports (security review v0.6, finding
-- 13). A report's Slack post holds its summary and its PDF, which then stay
-- in Slack under Slack's own retention, and a notification channel can be a
-- Slack Connect channel shared with another organisation. So an admin marks
-- the notification channels that may carry reports, as the allowed
-- recipient domains do for email (Settings › Notifications): a report-admin
-- sees and picks only those, and the mark is checked when a definition is
-- saved and again before each post. No channel carries reports until an
-- admin marks it.
ALTER TABLE notification_channels ADD COLUMN reports boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE notification_channels DROP COLUMN reports;
