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
// --no-privileges as a non-superuser would. The password is sent once, in
// that statement; errors never quote it.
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
	conn, err := s.connectAny(ctx)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer conn.Close(context.Background())
	stmt := "CREATE ROLE " + pgx.Identifier{p.User}.Sanitize() + " LOGIN CREATEDB PASSWORD " + quoteLiteral(string(p.Password))
	if err := execOne(ctx, conn, stmt); err != nil {
		return fmt.Errorf("create the test user %s: %w", p.User, err)
	}
	return nil
}

// quoteLiteral quotes s as a standard SQL string literal.
func quoteLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
