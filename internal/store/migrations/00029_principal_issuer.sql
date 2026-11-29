-- Principals by (issuer, subject) (docs/design/local-auth.md §2, decision 8).
-- Entra: issuer 'entra:<tid>', subject the object ID. Local users: issuer
-- 'local', subject the local user's ID. Grants, change and restore requests,
-- sessions and activity reference principal_id and do not change.
--
-- tenant_id and object_id stay readable for one release (v0.5): filled for
-- Entra principals, NULL for local ones. A row inserted the old way, with
-- only tenant_id and object_id, gets its issuer and subject from them.

-- +goose Up
ALTER TABLE principals ADD COLUMN issuer text, ADD COLUMN subject text;
UPDATE principals SET issuer = 'entra:' || lower(tenant_id), subject = lower(object_id);
ALTER TABLE principals
  ALTER COLUMN issuer SET NOT NULL,
  ALTER COLUMN subject SET NOT NULL,
  ALTER COLUMN tenant_id DROP NOT NULL,
  ALTER COLUMN object_id DROP NOT NULL,
  ADD CONSTRAINT principals_issuer_subject UNIQUE (issuer, subject),
  ADD CONSTRAINT principals_issuer_shape CHECK (issuer = 'local' OR issuer LIKE 'entra:_%'),
  ADD CONSTRAINT principals_entra_ids CHECK (
    (issuer LIKE 'entra:%' AND tenant_id IS NOT NULL AND object_id IS NOT NULL
       AND issuer = 'entra:' || lower(tenant_id) AND subject = lower(object_id))
    OR (issuer = 'local' AND tenant_id IS NULL AND object_id IS NULL));

-- +goose StatementBegin
CREATE FUNCTION olympos_principals_fill_issuer() RETURNS trigger AS $$
BEGIN
  IF NEW.issuer IS NULL AND NEW.tenant_id IS NOT NULL THEN
    NEW.issuer := 'entra:' || lower(NEW.tenant_id);
    NEW.subject := lower(NEW.object_id);
  END IF;
  RETURN NEW;
END
$$ LANGUAGE plpgsql;
-- +goose StatementEnd
CREATE TRIGGER olympos_principals_fill_issuer BEFORE INSERT ON principals
  FOR EACH ROW EXECUTE FUNCTION olympos_principals_fill_issuer();

-- +goose Down
-- Production never migrates down. The old schema cannot hold local principals.
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM principals WHERE issuer = 'local') THEN
    RAISE EXCEPTION 'cannot migrate down: local principals exist';
  END IF;
END
$$;
-- +goose StatementEnd
DROP TRIGGER olympos_principals_fill_issuer ON principals;
DROP FUNCTION olympos_principals_fill_issuer();
ALTER TABLE principals
  DROP CONSTRAINT principals_entra_ids,
  DROP CONSTRAINT principals_issuer_shape,
  DROP CONSTRAINT principals_issuer_subject,
  ALTER COLUMN tenant_id SET NOT NULL,
  ALTER COLUMN object_id SET NOT NULL,
  DROP COLUMN subject,
  DROP COLUMN issuer;
