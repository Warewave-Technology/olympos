package postgres

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/targettls"
)

func TestConnErrKind(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{targettls.ErrNoRoots, backup.ConnErrTLS},
		{fmt.Errorf("connect: %w", &pgconn.PgError{Code: "28P01"}), backup.ConnErrAuth},
		{&pgconn.PgError{Code: "28000"}, backup.ConnErrAuth},
		{&pgconn.PgError{Code: "3D000"}, ""},
		{errors.New("dial: connection refused"), ""},
	} {
		if got := connErrKind(c.err); got != c.want {
			t.Errorf("%v: %q, want %q", c.err, got, c.want)
		}
	}
}
