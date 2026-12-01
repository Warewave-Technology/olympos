-- A server role that owns no table (docs/install.md, "A server role that
-- owns no table"). Run as the owner role olympos, in the olympos database,
-- once the login role olympos_server exists; again after a restore.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO olympos_server;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO olympos_server;
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO olympos_server;
-- The same for what later migrations, run as olympos, create.
ALTER DEFAULT PRIVILEGES FOR ROLE olympos IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO olympos_server;
ALTER DEFAULT PRIVILEGES FOR ROLE olympos IN SCHEMA public
  GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO olympos_server;
