-- Local accounts (docs/design/local-auth.md §3). A local user is a principal
-- with issuer 'local' and the user's ID as subject. No password, TOTP secret,
-- recovery code or one-time token is stored in a form that can be used:
-- passwords are argon2id hashes, TOTP secrets are envelope-encrypted (AAD
-- local_users:<id>), codes and tokens are HMACs with the server key.

-- +goose Up
CREATE TABLE local_users (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  principal_id        uuid NOT NULL UNIQUE REFERENCES principals(id),
  -- Lowercase, immutable and never reused: removed users stay disabled.
  username            text NOT NULL UNIQUE CHECK (username ~ '^[a-z][a-z0-9._-]{1,31}$'),
  display_name        text NOT NULL CHECK (display_name <> '' AND length(display_name) <= 128),
  email               text CHECK (email IS NULL OR (email = lower(email) AND email <> '')),
  password_hash       text,
  -- The hash replaced by the last reset or change: the new password must
  -- differ from it (§3.1).
  previous_password_hash text,
  password_changed_at timestamptz,
  totp_secret         bytea,
  totp_dek            bytea,
  totp_kek_version    text NOT NULL DEFAULT '',
  totp_last_step      bigint NOT NULL DEFAULT -1,
  totp_enrolled_at    timestamptz,
  -- locked is not a status: it is locked_until > now() (decision 21).
  status              text NOT NULL DEFAULT 'invited' CHECK (status IN ('invited','active','stale','disabled')),
  failed_count        int NOT NULL DEFAULT 0,
  lock_count          int NOT NULL DEFAULT 0,
  locked_until        timestamptz,
  last_login_at       timestamptz,
  activated_at        timestamptz,
  stale_at            timestamptz,
  created_by          uuid REFERENCES principals(id),
  created_at          timestamptz NOT NULL DEFAULT now(),
  disabled_by         uuid REFERENCES principals(id),
  disabled_at         timestamptz,
  updated_at          timestamptz NOT NULL DEFAULT now(),
  CHECK ((totp_secret IS NULL) = (totp_dek IS NULL)),
  CHECK (status <> 'disabled' OR disabled_at IS NOT NULL)
);
CREATE UNIQUE INDEX local_users_email ON local_users (email) WHERE email IS NOT NULL;
CREATE TRIGGER local_users_touch BEFORE UPDATE ON local_users FOR EACH ROW EXECUTE FUNCTION olympos_touch_updated_at();

-- The username is immutable.
-- +goose StatementBegin
CREATE FUNCTION olympos_local_users_freeze() RETURNS trigger AS $$
BEGIN
  IF NEW.username <> OLD.username OR NEW.principal_id <> OLD.principal_id THEN
    RAISE EXCEPTION 'username and principal of a local user never change' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$ LANGUAGE plpgsql;
-- +goose StatementEnd
CREATE TRIGGER olympos_local_users_freeze BEFORE UPDATE ON local_users FOR EACH ROW EXECUTE FUNCTION olympos_local_users_freeze();

-- Users are never deleted (usernames are never reused, history stays readable).
-- +goose StatementBegin
CREATE FUNCTION olympos_local_users_no_delete() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'local users are disabled, never deleted' USING ERRCODE = 'check_violation';
END
$$ LANGUAGE plpgsql;
-- +goose StatementEnd
CREATE TRIGGER olympos_local_users_no_delete BEFORE DELETE ON local_users FOR EACH ROW EXECUTE FUNCTION olympos_local_users_no_delete();

CREATE TABLE local_recovery_codes (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    uuid NOT NULL REFERENCES local_users(id),
  code_hmac  text NOT NULL,
  used_at    timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (user_id, code_hmac)
);

-- One-time links (§3.3). The first use claims a link for one browser (the
-- claim cookie's HMAC); it is used once its flow completes.
CREATE TABLE local_setup_tokens (
  token_hmac   text PRIMARY KEY,
  user_id      uuid NOT NULL REFERENCES local_users(id),
  purpose      text NOT NULL CHECK (purpose IN ('invite','password_reset','mfa_reset')),
  expires_at   timestamptz NOT NULL,
  claim_hmac   text UNIQUE,
  claimed_at   timestamptz,
  password_set boolean NOT NULL DEFAULT false,
  totp_secret  bytea,
  totp_dek     bytea,
  totp_kek_version text NOT NULL DEFAULT '',
  totp_confirmed boolean NOT NULL DEFAULT false,
  used_at      timestamptz,
  voided_at    timestamptz,
  created_by   uuid REFERENCES principals(id),
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX local_setup_tokens_user ON local_setup_tokens (user_id) WHERE used_at IS NULL AND voided_at IS NULL;

-- The pending sign-in between the password and the code (§3.4).
CREATE TABLE local_pending_auth (
  cookie_hmac text PRIMARY KEY,
  user_id     uuid NOT NULL REFERENCES local_users(id),
  attempts    int NOT NULL DEFAULT 0,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL
);

-- CLI actions (olympos-server user …) are activity rows of their own kind,
-- with details.actor = "cli@<hostname>" (decision 24).
ALTER TABLE activity_log DROP CONSTRAINT activity_log_actor_kind_check,
  ADD CONSTRAINT activity_log_actor_kind_check CHECK (actor_kind IN ('user','system','agent','cli'));

-- What the account page lists about a session.
ALTER TABLE sessions ADD COLUMN user_agent text NOT NULL DEFAULT '', ADD COLUMN ip text NOT NULL DEFAULT '';

-- The events of local accounts go wherever grant.changed goes (§7).
INSERT INTO notification_routes (event_type, channel_id)
  SELECT e.t, r.channel_id FROM notification_routes r
  CROSS JOIN unnest(ARRAY['auth.login','auth.login_failed','auth.locked','user.created','user.invite_reissued',
    'user.password_reset','user.mfa_reset','user.disabled','user.enabled','user.unlocked','user.stale',
    'user.recovery_codes_regenerated','user.recovery_code_used']) AS e(t)
  WHERE r.event_type = 'grant.changed'
  ON CONFLICT (event_type, channel_id) DO NOTHING;

-- +goose Down
-- Production never migrates down.
DELETE FROM notification_routes WHERE event_type LIKE 'auth.%' OR event_type LIKE 'user.%';
ALTER TABLE activity_log DROP CONSTRAINT activity_log_actor_kind_check,
  ADD CONSTRAINT activity_log_actor_kind_check CHECK (actor_kind IN ('user','system','agent'));
ALTER TABLE sessions DROP COLUMN ip, DROP COLUMN user_agent;
DROP TABLE local_pending_auth;
DROP TABLE local_setup_tokens;
DROP TABLE local_recovery_codes;
DROP TRIGGER olympos_local_users_no_delete ON local_users;
DROP FUNCTION olympos_local_users_no_delete();
DROP TRIGGER olympos_local_users_freeze ON local_users;
DROP FUNCTION olympos_local_users_freeze();
DROP TABLE local_users;
