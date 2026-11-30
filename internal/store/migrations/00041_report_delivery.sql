-- +goose Up
-- Scheduled reports, milestone G (docs/design/scheduled-reports.md, issue
-- #105, decisions 12 and 15): delivery by email over SMTP and to Slack,
-- through the notification outbox. An archived run is delivered once: its
-- recipients are fixed when it is queued for delivery (report_deliveries),
-- and each recipient ends accepted (by the mail server, or by Slack) or
-- failed, with the SMTP reply code. Bounces are not tracked.

-- What a definition delivers. recipients are email addresses, each in the
-- allowed recipient domains (email_settings), checked when the definition
-- is saved and again when a report is sent; email turns the email on and
-- attach_pdf attaches the archived PDF (up to the attachment limit).
-- slack_channel_id is a notification channel an admin made (Settings ›
-- Notifications): the summary and the PDF are posted there. A channel a
-- definition names cannot be deleted.
ALTER TABLE report_definitions
  ADD COLUMN recipients       text[] NOT NULL DEFAULT '{}' CHECK (cardinality(recipients) <= 50),
  ADD COLUMN email            boolean NOT NULL DEFAULT false,
  ADD COLUMN attach_pdf       boolean NOT NULL DEFAULT true,
  ADD COLUMN slack_channel_id uuid REFERENCES notification_channels(id);
CREATE INDEX report_definitions_slack_channel ON report_definitions (slack_channel_id) WHERE slack_channel_id IS NOT NULL;

-- A run's delivery: '' until it is archived and decided; none (nothing to
-- deliver), skipped (a late run with a newer run of its definition: only
-- the latest is delivered), pending (report_deliveries rows wait) or done
-- (every row ended; status is then sent, partial or failed). The runs made
-- before this migration are not delivered: none.
ALTER TABLE report_runs ADD COLUMN delivery text NOT NULL DEFAULT 'none'
  CHECK (delivery IN ('', 'none', 'skipped', 'pending', 'done'));
ALTER TABLE report_runs ALTER COLUMN delivery SET DEFAULT '';
CREATE INDEX report_runs_delivery_open ON report_runs (generated_at) WHERE delivery IN ('', 'pending');

-- One row per run, channel and recipient: an email address, or the name of
-- the Slack notification channel. code is the SMTP reply code of the last
-- answer (0: none, such as a connection that failed or a Slack call);
-- detail the reply's text or the reason, never message content. A row ends
-- once: an accepted or failed row never changes, and no row is deleted.
CREATE TABLE report_deliveries (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  run_id     uuid NOT NULL REFERENCES report_runs(id),
  channel    text NOT NULL CHECK (channel IN ('email','slack')),
  recipient  text NOT NULL CHECK (recipient <> '' AND length(recipient) <= 320),
  status     text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','accepted','failed')),
  code       int NOT NULL DEFAULT 0 CHECK (code = 0 OR code BETWEEN 200 AND 599),
  detail     text NOT NULL DEFAULT '' CHECK (length(detail) <= 500),
  attempts   int NOT NULL DEFAULT 0,
  at         timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (run_id, channel, recipient),
  CHECK ((status = 'pending') = (at IS NULL))
);
CREATE INDEX report_deliveries_pending ON report_deliveries (run_id) WHERE status = 'pending';

-- +goose StatementBegin
CREATE FUNCTION olympos_report_deliveries_freeze() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'report_deliveries rows cannot be deleted' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NEW.run_id <> OLD.run_id OR NEW.channel <> OLD.channel OR NEW.recipient <> OLD.recipient OR NEW.created_at <> OLD.created_at THEN
    RAISE EXCEPTION 'report_deliveries row %: run and recipient are append-only', OLD.id USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF OLD.status <> 'pending' THEN
    RAISE EXCEPTION 'report_deliveries row % ended and is append-only', OLD.id USING ERRCODE = 'insufficient_privilege';
  END IF;
  NEW.updated_at = now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd
CREATE TRIGGER report_deliveries_freeze BEFORE UPDATE OR DELETE ON report_deliveries
  FOR EACH ROW EXECUTE FUNCTION olympos_report_deliveries_freeze();

-- Outgoing email (Settings › Email), shared by everything that sends email.
-- One row; absent until an admin saves it. When the config file sets
-- email.smtp.host, the file wins and this row is not read. Plain SMTP is not
-- offered: encryption is STARTTLS or implicit TLS, and the certificate is
-- always verified (the system CAs plus ca_pem). The password is a
-- credentials row, envelope-encrypted with the KEK (AAD
-- smtp_password:<credential id>) and never shown again. The last test's
-- result is the settings key smtp_last_test, for either source.
CREATE TABLE email_settings (
  id                     boolean PRIMARY KEY DEFAULT true CHECK (id),
  host                   text NOT NULL CHECK (host <> '' AND length(host) <= 253),
  port                   int NOT NULL CHECK (port BETWEEN 1 AND 65535),
  encryption             text NOT NULL CHECK (encryption IN ('starttls','tls')),
  auth                   text NOT NULL CHECK (auth IN ('password','none')),
  username               text NOT NULL DEFAULT '',
  password_credential_id uuid REFERENCES credentials(id),
  from_name              text NOT NULL DEFAULT '',
  from_address           text NOT NULL CHECK (from_address <> ''),
  reply_to               text NOT NULL DEFAULT '',
  allowed_domains        text[] NOT NULL DEFAULT '{}',
  ca_pem                 text NOT NULL DEFAULT '',
  max_attachment_bytes   bigint NOT NULL DEFAULT 10485760 CHECK (max_attachment_bytes BETWEEN 0 AND 104857600),
  updated_by             uuid REFERENCES principals(id),
  created_at             timestamptz NOT NULL DEFAULT now(),
  updated_at             timestamptz NOT NULL DEFAULT now(),
  CHECK (auth = 'none' OR (username <> '' AND password_credential_id IS NOT NULL))
);
CREATE TRIGGER email_settings_touch BEFORE UPDATE ON email_settings
  FOR EACH ROW EXECUTE FUNCTION olympos_touch_updated_at();

-- A delivery event is handled, not routed; 'failed' is how one ends that
-- could not be delivered.
ALTER TABLE outbox DROP CONSTRAINT outbox_outcome_check;
ALTER TABLE outbox ADD CONSTRAINT outbox_outcome_check CHECK (outcome IN ('', 'delivered', 'no_route', 'failed'));

-- report.failed goes wherever backup.failed goes, like the other report
-- events; report.sent has no default route. smtp.config_changed goes
-- wherever grant.changed goes, like the other events of local accounts
-- (docs/design/local-auth.md §7).
INSERT INTO notification_routes (event_type, channel_id)
  SELECT 'report.failed', channel_id FROM notification_routes WHERE event_type = 'backup.failed'
  ON CONFLICT (event_type, channel_id) DO NOTHING;
INSERT INTO notification_routes (event_type, channel_id)
  SELECT 'smtp.config_changed', channel_id FROM notification_routes WHERE event_type = 'grant.changed'
  ON CONFLICT (event_type, channel_id) DO NOTHING;

-- +goose Down
-- Refused while report runs exist (down would drop their deliveries) or an
-- outbox event ended failed (the old schema cannot say so, and it must not
-- read as delivered).
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM report_runs) OR EXISTS (SELECT 1 FROM outbox WHERE outcome = 'failed') THEN
    RAISE EXCEPTION 'cannot migrate down: report runs or failed deliveries exist, and down would drop them';
  END IF;
END
$$;
-- +goose StatementEnd
DELETE FROM notification_routes WHERE event_type IN ('report.failed', 'report.sent', 'smtp.config_changed');
ALTER TABLE outbox DROP CONSTRAINT outbox_outcome_check;
ALTER TABLE outbox ADD CONSTRAINT outbox_outcome_check CHECK (outcome IN ('', 'delivered', 'no_route'));
-- The sealed SMTP password goes with the settings that name it, and so does
-- the last test's result.
WITH s AS (DELETE FROM email_settings RETURNING password_credential_id)
DELETE FROM credentials WHERE id IN (SELECT password_credential_id FROM s);
DELETE FROM settings WHERE key = 'smtp_last_test';
DROP TABLE email_settings;
DROP TABLE report_deliveries;
DROP FUNCTION olympos_report_deliveries_freeze();
DROP INDEX report_runs_delivery_open;
ALTER TABLE report_runs DROP COLUMN delivery;
DROP INDEX report_definitions_slack_channel;
ALTER TABLE report_definitions DROP COLUMN slack_channel_id, DROP COLUMN attach_pdf, DROP COLUMN email, DROP COLUMN recipients;
