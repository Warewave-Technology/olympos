package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/backup"
)

var _ backup.TestServerPreparer = (*Engine)(nil)

// PrepareTestServer implements backup.TestServerPreparer: on a restore
// test's fresh server, with its admin credential, it creates the login the
// test restores as (docs/design/restore-tests.md, question 1): LOGIN
// CREATEDB and nothing more, so pg_restore runs with --no-owner
// --no-privileges as a non-superuser would. The login owns the server's
// postgres database and its public schema, which the dump's postgres
// database is restored into. The password is sent once, in the CREATE
// ROLE; errors never quote it.
func (e *Engine) PrepareTestServer(ctx context.Context, ec backup.EngineContext, p backup.TestServerPrep) (err error) {
	if p.User == "" {
		return nil
	}
	if len(p.Password) == 0 || strings.ContainsRune(string(p.Password), 0) {
		return errors.New("prepare the test server: the test user's password is not usable")
	}
	cred, err := ec.Credential(ctx)
	if err != nil {
		return fmt.Errorf("credential: %w", err)
	}
	scrub := &backup.SecretScrubber{}
	scrub.Track(cred)
	scrub.Track(backup.Credential{Secret: p.Password})
	defer func() {
		if err != nil {
			err = errors.New(scrub.Scrub(err.Error()))
		}
	}()
	s, err := e.open(ctx, ec)
	if err != nil {
		return err
	}
	s.cred = cred
	conn, err := s.connect(ctx, "postgres")
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer conn.Close(context.Background())
	user := pgx.Identifier{p.User}.Sanitize()
	// The dump's postgres database is restored into the server's own, so
	// the test user owns it and its public schema (PostgreSQL 15 and later
	// give nobody else CREATE there).
	for _, st := range []struct{ what, sql string }{
		{"create the test user " + p.User, "CREATE ROLE " + user + " LOGIN CREATEDB PASSWORD " + quoteLiteral(string(p.Password))},
		{"give the test user the postgres database", "ALTER DATABASE postgres OWNER TO " + user},
		{"give the test user the public schema of postgres", "ALTER SCHEMA public OWNER TO " + user},
	} {
		if err := execOne(ctx, conn, st.sql); err != nil {
			return fmt.Errorf("%s: %w", st.what, err)
		}
	}
	return nil
}

// quoteLiteral quotes s as a standard SQL string literal.
func quoteLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
