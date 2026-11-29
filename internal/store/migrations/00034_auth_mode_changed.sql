-- auth.mode_changed (docs/design/local-auth.md §8): the server records it at
-- the first start in another sign-in mode. It goes wherever grant.changed
-- goes, like the other events of local accounts.

-- +goose Up
INSERT INTO notification_routes (event_type, channel_id)
  SELECT 'auth.mode_changed', channel_id FROM notification_routes WHERE event_type = 'grant.changed'
  ON CONFLICT (event_type, channel_id) DO NOTHING;

-- +goose Down
DELETE FROM notification_routes WHERE event_type = 'auth.mode_changed';
