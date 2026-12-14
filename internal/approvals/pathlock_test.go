package approvals

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestIsPathLocked(t *testing.T) {
	lock := &pgconn.PgError{Code: "23505", ConstraintName: pathLockIndex}
	if !isPathLocked(lock) || !isPathLocked(fmt.Errorf("insert: %w", lock)) {
		t.Fatal("the path lock violation must be recognised, wrapped or not")
	}
	if isPathLocked(&pgconn.PgError{Code: "23505", ConstraintName: "other_key"}) ||
		isPathLocked(&pgconn.PgError{Code: "23503", ConstraintName: pathLockIndex}) ||
		isPathLocked(errors.New("boom")) || isPathLocked(nil) {
		t.Fatal("only 23505 on the path lock index counts")
	}
}
