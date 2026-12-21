-- +goose Up
-- Metrics, milestone M6 (SPEC §23.8): displays, screens paired once that
-- read their playlist without anyone signed in. A display is its own kind
-- of principal, never a user and never a session; only the SHA-256 of its
-- token is kept.
CREATE TABLE displays (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name             text NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
  -- [{dashboard, cluster, variables, range}], checked by the API.
  playlist         jsonb NOT NULL CHECK (jsonb_typeof(playlist) = 'array'),
  rotation_seconds int NOT NULL CHECK (rotation_seconds BETWEEN 10 AND 3600),
  -- A cluster label selector, or "all"; within the owner's operator grant.
  scope            text NOT NULL,
  ip_allowlist     cidr[] NOT NULL DEFAULT '{}',
  created_by       uuid NOT NULL REFERENCES principals(id),
  -- Whose operator grant the display reads under: its creator, or the
  -- admin who paired it again after a suspension.
  owner_id         uuid NOT NULL REFERENCES principals(id),
  token_hash       bytea UNIQUE,
  token_expires_at timestamptz,
  paired_at        timestamptz,
  paired_by        uuid REFERENCES principals(id),
  revoked_at       timestamptz,
  revoked_reason   text CHECK (revoked_reason IN ('operator', 'admin', 'owner_access')),
  last_seen_at     timestamptz,
  last_seen_ip     text,
  -- Set when display.offline was sent; cleared when the display is seen.
  offline_since    timestamptz,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX displays_owner ON displays (owner_id);

-- A pairing code a screen shows. The code and the claim secret are kept as
-- SHA-256 only and cleared once used; rows stay an hour, for the limit of
-- codes per address.
CREATE TABLE display_pairings (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  code_hash   bytea UNIQUE,
  claim_hash  bytea UNIQUE,
  created_ip  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  -- Set when an operator entered the code: the screen's next poll takes
  -- the token.
  display_id  uuid REFERENCES displays(id) ON DELETE CASCADE,
  token_ready boolean NOT NULL DEFAULT false
);
CREATE INDEX display_pairings_ip ON display_pairings (created_ip, created_at);

-- display.paired, display.revoked, display.renewed and display.offline
-- (new events, not opt-in) go wherever grant.changed goes today, as
-- synthetic.allowlist_changed did in 00024: a display is a way in that is
-- not a person, and the people who hear of grants want to hear of it.
INSERT INTO notification_routes (event_type, channel_id)
  SELECT e, channel_id FROM notification_routes,
    unnest(ARRAY['display.paired', 'display.revoked', 'display.renewed', 'display.offline']) AS e
  WHERE event_type = 'grant.changed'
  ON CONFLICT (event_type, channel_id) DO NOTHING;

-- +goose Down
DELETE FROM notification_routes WHERE event_type IN ('display.paired', 'display.revoked', 'display.renewed', 'display.offline');
DROP TABLE display_pairings;
DROP TABLE displays;
