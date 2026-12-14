-- +goose Up
-- The form of change_items.hmac_fingerprint (docs/security-review-v0.8.md,
-- finding 1): 1 is HMAC(key, value), written before v0.8; 2 is bound to
-- where the value goes, HMAC(key, "change-item" ‖ 0 ‖ vault id ‖ 0 ‖ mount
-- ‖ 0 ‖ path ‖ 0 ‖ key ‖ 0 ‖ value). Olympos writes 2. The reuse checks
-- compare a new value with version-1 rows in the old form, in memory only.
-- Down and Up again marks every row 1, so the reuse checks no longer match
-- values written in between: a warning is lost, nothing is disclosed.
ALTER TABLE change_items ADD COLUMN fingerprint_version smallint NOT NULL DEFAULT 1
  CHECK (fingerprint_version IN (1, 2));

-- +goose Down
ALTER TABLE change_items DROP COLUMN fingerprint_version;
