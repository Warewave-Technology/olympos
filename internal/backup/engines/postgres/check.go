package postgres

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Warewave-Technology/olympos/internal/backup"
)

var _ backup.RestoreChecker = (*Engine)(nil)

// Reasons of the check's table results.
const (
	reasonMissing      = "not on the test server"
	reasonForeign      = "foreign table: not read on the test server"
	reasonNotPopulated = "materialized view not populated: not read"
	reasonTimeUp       = "not read: the test ran out of time"
	reasonRLS          = "row-level security applies to the role that counted it: the count may leave rows out"
)

// checkRelationsSQL lists the user relations the check reads: tables,
// partitioned tables, materialized views and foreign tables, with whether
// row-level security applies to the connected role as an owner would see
// it (relrowsecurity and relforcerowsecurity, and whether the role has the
// owner's privileges).
var checkRelationsSQL = `SELECT n.nspname, c.relname, c.relkind::text, c.relrowsecurity, c.relforcerowsecurity,
	pg_has_role(c.relowner, 'USAGE'), c.relispopulated
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p', 'm', 'f') AND ` + userNamespace

// checkRelation is a relation the check found.
type checkRelation struct {
	schema, name, kind            string
	rls, forced, owner, populated bool
}

// relationKinds are the backup.TableResult kinds of pg_class.relkind.
var relationKinds = map[string]string{
	"r": backup.TableKindTable,
	"p": backup.TableKindPartitioned,
	"m": backup.TableKindMaterializedView,
	"f": backup.TableKindForeign,
}

// CheckRestored implements backup.RestoreChecker: the check after a
// restore test. For each database, every relation of its table of contents
// (toc, RestoreResult.TOC) is looked up in pg_class: one that is missing
// is unreadable; tables, partitioned tables and materialized views are
// counted with SELECT count(*) until deadline (after it they are not read);
// foreign tables are listed, not read; a table whose row-level security
// applies to the connected role (enabled and the role is not its owner, or
// forced; not for a superuser or a role with BYPASSRLS) is marked, as its
// count may leave rows out; a count that fails is unreadable. The session
// is read-only and its statements end at deadline. Nothing is written.
func (e *Engine) CheckRestored(ctx context.Context, ec backup.EngineContext, databases []string, toc map[string][]string,
	deadline time.Time) (_ []backup.RestoreItem, err error) {
	cred, err := ec.Credential(ctx)
	if err != nil {
		return nil, fmt.Errorf("credential: %w", err)
	}
	// The caller zeroes the secret; the scrubber only reads it.
	scrub := &backup.SecretScrubber{}
	scrub.Track(cred)
	items := make([]backup.RestoreItem, 0, len(databases))
	defer func() {
		if err != nil {
			err = errors.New(scrub.Scrub(err.Error()))
		}
		for i := range items {
			items[i].Error = scrub.Scrub(items[i].Error)
			items[i].ScrubTableResults(scrub)
		}
	}()
	s, err := e.open(ctx, ec)
	if err != nil {
		return nil, err
	}
	s.cred = cred
	for _, db := range databases {
		items = append(items, s.checkRestoredDatabase(ctx, db, toc[db], deadline))
	}
	return items, nil
}

// checkRestoredDatabase is CheckRestored for one database.
func (s *session) checkRestoredDatabase(ctx context.Context, db string, names []string, deadline time.Time) backup.RestoreItem {
	start := time.Now()
	item := backup.RestoreItem{Name: db, Status: "succeeded", Tables: len(names)}
	all := func(status, reason string) {
		for _, n := range names {
			item.TableResults = append(item.TableResults, backup.TableResult{Name: n, Kind: backup.TableKindTable, Status: status, Reason: reason})
		}
	}
	finish := func() backup.RestoreItem {
		unreadable := 0
		for _, r := range item.TableResults {
			if r.Status == backup.TableUnreadable {
				unreadable++
			}
		}
		if unreadable > 0 && item.Error == "" {
			item.Status, item.Error = "failed", fmt.Sprintf("%d of %d tables unreadable", unreadable, len(names))
		}
		item.Duration = time.Since(start).Seconds()
		item.CapTableResults()
		return item
	}
	if !deadline.IsZero() {
		if !time.Now().Before(deadline) {
			all(backup.TableNotRead, reasonTimeUp)
			return finish()
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	timeUp := func() bool { return ctx.Err() != nil }

	c, err := s.connect(ctx, db)
	if err != nil {
		all(backup.TableUnreadable, "the check could not connect to the database")
		item.Status, item.Error = "failed", "connect: "+err.Error()
		return finish()
	}
	defer c.Close(context.Background())
	settings := []string{"SET default_transaction_read_only = on"}
	if !deadline.IsZero() {
		ms := time.Until(deadline).Milliseconds()
		settings = append(settings, "SET statement_timeout = "+strconv.FormatInt(max(ms, 1), 10))
	}
	for _, st := range settings {
		if err := execOne(ctx, c, st); err != nil {
			all(backup.TableUnreadable, "the check could not read the database")
			item.Status, item.Error = "failed", err.Error()
			return finish()
		}
	}
	rels, bypass, err := checkRelations(ctx, c, names)
	if err != nil {
		if timeUp() {
			all(backup.TableNotRead, reasonTimeUp)
			return finish()
		}
		all(backup.TableUnreadable, "the check could not list the database's tables")
		item.Status, item.Error = "failed", err.Error()
		return finish()
	}

	for _, n := range names {
		rel, ok := rels[n]
		if !ok {
			item.TableResults = append(item.TableResults, backup.TableResult{Name: n, Kind: backup.TableKindTable,
				Status: backup.TableUnreadable, Reason: reasonMissing})
			continue
		}
		r := backup.TableResult{Name: rel.schema + "." + rel.name, Kind: relationKinds[rel.kind]}
		switch {
		case rel.kind == "f":
			r.Status, r.Reason = backup.TableNotRead, reasonForeign
		case rel.kind == "m" && !rel.populated:
			r.Status, r.Reason = backup.TableNotRead, reasonNotPopulated
		case timeUp():
			r.Status, r.Reason = backup.TableNotRead, reasonTimeUp
		default:
			var count int64
			err := c.QueryRow(ctx, "SELECT count(*) FROM "+pgx.Identifier{rel.schema, rel.name}.Sanitize()).Scan(&count)
			switch {
			case err != nil && (timeUp() || isStatementTimeout(err)):
				r.Status, r.Reason = backup.TableNotRead, reasonTimeUp
			case err != nil:
				r.Status, r.Reason = backup.TableUnreadable, err.Error()
			default:
				r.Status, r.RowsRestored = backup.TableRead, &count
				if rel.kind != "p" { // its rows are its partitions'
					item.Rows += count
				}
				if rel.rls && !bypass && (rel.forced || !rel.owner) {
					r.Reason = reasonRLS
				}
			}
		}
		item.TableResults = append(item.TableResults, r)
	}
	return finish()
}

// checkRelations reads the relations of names (as tocScan names them) and
// whether row-level security is bypassed by the connected role (a superuser
// or BYPASSRLS).
func checkRelations(ctx context.Context, c *pgx.Conn, names []string) (map[string]checkRelation, bool, error) {
	var super, bypassRLS bool
	if err := c.QueryRow(ctx, `SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&super, &bypassRLS); err != nil {
		return nil, false, fmt.Errorf("read the role: %w", err)
	}
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[n] = true
	}
	rows, err := c.Query(ctx, checkRelationsSQL)
	if err != nil {
		return nil, false, fmt.Errorf("list the tables: %w", err)
	}
	defer rows.Close()
	out := map[string]checkRelation{}
	for rows.Next() {
		var r checkRelation
		if err := rows.Scan(&r.schema, &r.name, &r.kind, &r.rls, &r.forced, &r.owner, &r.populated); err != nil {
			return nil, false, fmt.Errorf("list the tables: %w", err)
		}
		// The key is the name as the table of contents gives it.
		if key, ok := tocName(r.schema + " " + r.name); ok && want[key] {
			out[key] = r
		}
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("list the tables: %w", err)
	}
	return out, super || bypassRLS, nil
}

// isStatementTimeout: the server ended the statement at statement_timeout
// (query_canceled).
func isStatementTimeout(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "57014"
}
