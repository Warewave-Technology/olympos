-- backup.unlocked (security review v0.5 #11): a backup was written to an S3
-- bucket whose Object Lock configuration the key may not read, so Olympos
-- locked none of its objects. It goes wherever backup.failed goes: routes
-- are explicit rows with no default, so without this an install that routes
-- by event type would never hear of it.

-- +goose Up
INSERT INTO notification_routes (event_type, channel_id)
  SELECT 'backup.unlocked', channel_id FROM notification_routes WHERE event_type = 'backup.failed'
  ON CONFLICT (event_type, channel_id) DO NOTHING;

-- +goose Down
DELETE FROM notification_routes WHERE event_type = 'backup.unlocked';
