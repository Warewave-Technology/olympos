package clickhouse

import (
	"context"
	"fmt"

	"github.com/Warewave-Technology/olympos/internal/backup"
)

var _ backup.TestServerPreparer = Engine{}

// PrepareTestServer implements backup.TestServerPreparer: on a restore
// test's fresh server, with its admin credential, it stops background
// merges (SYSTEM STOP MERGES) between the restore's two phases (after the
// structure, before the data), so the tables of merging engines
// (Replacing, Collapsing, Summing, Aggregating) are counted before a merge
// changes their rows (docs/design/restore-tests.md). A test
// user is a PostgreSQL thing: ClickHouse tests restore as the admin.
func (Engine) PrepareTestServer(ctx context.Context, ec backup.EngineContext, p backup.TestServerPrep) error {
	if !p.StopMerges {
		return nil
	}
	opts, err := ParseOptions(ec.Options)
	if err != nil {
		return err
	}
	s, err := connect(ctx, ec, opts)
	if err != nil {
		return err
	}
	defer s.close()
	if err := s.exec(ctx, "SYSTEM STOP MERGES"); err != nil {
		return fmt.Errorf("stop merges: %w", createError(err))
	}
	return nil
}
