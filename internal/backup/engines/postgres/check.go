package postgres

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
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
	reasonAmbiguous    = "ambiguous name in the table of contents: not read"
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
// restore test. For each database, every entry of its table of contents
// (toc, RestoreResult.TOC) is matched with the relations in pg_class: a
// relation matches an entry of its kind when the entry's "<schema> <name>
// <owner>" starts with its schema, a space, its name and a space (names are
// not quoted there, and any of them may hold spaces). An entry that no
// relation matches is unreadable; one that more than one relation matches,
// or whose relation matches another entry too, is ambiguous and not read.
// Tables, partitioned tables and materialized views are counted with
// SELECT count(*) until deadline: after it, or when the server ended the
// count at it, they are not read (all of them when the connection or the
// listing ran into it). Foreign tables are listed, not read; a table whose
// row-level security applies to the connected role (enabled and the role
// is not its owner, or forced; not for a superuser or a role with
// BYPASSRLS) is marked, as its count may leave rows out; a count that
// fails is unreadable. The entries the table
// of contents did not keep are counted in Tables and TableResultsTruncated
// and named in Skipped. Each item's Checked counts what was read, and
// what was not and why, over all of its relations. The session is
// read-only and its statements end at deadline. Nothing is written.
func (e *Engine) CheckRestored(ctx context.Context, ec backup.EngineContext, databases []string, toc map[string]backup.RestoreTOC,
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

// tocEntry is a kept entry of the table of contents and the relations that
// match it.
type tocEntry struct {
	desc, rest string
	rels       []int // indexes of checkRelations' relations
}

// descRelkinds are the pg_class.relkind values an entry's desc matches;
// descKinds its backup.TableResult kind when no relation matched it.
var (
	descRelkinds = map[string]string{"TABLE": "rp", "MATERIALIZED VIEW": "m", "FOREIGN TABLE": "f"}
	descKinds    = map[string]string{"TABLE": backup.TableKindTable, "MATERIALIZED VIEW": backup.TableKindMaterializedView,
		"FOREIGN TABLE": backup.TableKindForeign}
)

// checkRestoredDatabase is CheckRestored for one database.
func (s *session) checkRestoredDatabase(ctx context.Context, db string, toc backup.RestoreTOC, deadline time.Time) backup.RestoreItem {
	start := time.Now()
	var entries []*tocEntry
	for _, raw := range toc.Entries {
		if desc, rest, ok := splitTOCEntry(raw); ok {
			entries = append(entries, &tocEntry{desc: desc, rest: rest})
		}
	}
	notKept := toc.TooMany + toc.TooLong
	item := backup.RestoreItem{Name: db, Status: "succeeded", Tables: len(entries) + notKept}
	unmatched := func(e *tocEntry, status, reason string) backup.TableResult {
		return backup.TableResult{Name: tocEntryName(e.rest), Kind: descKinds[e.desc], Status: status, Reason: reason}
	}
	all := func(status, reason string) {
		for _, e := range entries {
			item.TableResults = append(item.TableResults, unmatched(e, status, reason))
		}
	}
	finish := func() backup.RestoreItem {
		unreadable := 0
		counts := &backup.CheckCounts{ToRead: notKept}
		for _, r := range item.TableResults {
			switch {
			case r.Status == backup.TableUnreadable:
				unreadable++
			case r.Status == backup.TableRead:
				counts.Read++
			case r.Reason == reasonTimeUp:
				counts.TimeUp++
			case r.Reason == reasonAmbiguous:
				counts.Ambiguous++
			}
			if r.Kind != backup.TableKindForeign && r.Reason != reasonNotPopulated {
				counts.ToRead++
			}
		}
		item.Checked = counts
		if unreadable > 0 && item.Error == "" {
			item.Status, item.Error = "failed", fmt.Sprintf("%d of %d tables unreadable", unreadable, item.Tables)
		}
		if toc.TooMany > 0 {
			item.Skipped = append(item.Skipped, fmt.Sprintf("%d relations not checked: more than %d in the dump's table of contents",
				toc.TooMany, maxTOCCands))
		}
		if toc.TooLong > 0 {
			item.Skipped = append(item.Skipped, fmt.Sprintf("%d relations not checked: an entry longer than %d bytes in the dump's table of contents",
				toc.TooLong, maxTOCEntry))
		}
		item.Duration = time.Since(start).Seconds()
		item.CapTableResults()
		item.TableResultsTruncated += notKept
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
	if err != nil && timeUp() {
		all(backup.TableNotRead, reasonTimeUp)
		return finish()
	}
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
	rels, bypass, err := checkRelations(ctx, c, entries)
	if err != nil {
		if timeUp() || isStatementTimeout(err) {
			all(backup.TableNotRead, reasonTimeUp)
			return finish()
		}
		all(backup.TableUnreadable, "the check could not list the database's tables")
		item.Status, item.Error = "failed", err.Error()
		return finish()
	}
	matches := make([]int, len(rels)) // entries matched by each relation
	for _, e := range entries {
		for _, i := range e.rels {
			matches[i]++
		}
	}

	for _, e := range entries {
		switch {
		case len(e.rels) == 0:
			item.TableResults = append(item.TableResults, unmatched(e, backup.TableUnreadable, reasonMissing))
			continue
		case len(e.rels) > 1 || matches[e.rels[0]] > 1:
			item.TableResults = append(item.TableResults, unmatched(e, backup.TableNotRead, reasonAmbiguous))
			continue
		}
		rel := rels[e.rels[0]]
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

// checkRelations reads the user relations, sets the relations that match
// each entry (their indexes in the result), and tells whether row-level
// security is bypassed by the connected role (a superuser or BYPASSRLS).
// An entry is matched by trying each prefix of its rest that ends before a
// space as "<schema> <name>", schema first.
func checkRelations(ctx context.Context, c *pgx.Conn, entries []*tocEntry) ([]checkRelation, bool, error) {
	var super, bypassRLS bool
	if err := c.QueryRow(ctx, `SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&super, &bypassRLS); err != nil {
		return nil, false, fmt.Errorf("read the role: %w", err)
	}
	rows, err := c.Query(ctx, checkRelationsSQL)
	if err != nil {
		return nil, false, fmt.Errorf("list the tables: %w", err)
	}
	defer rows.Close()
	var rels []checkRelation
	bySchema := map[string]map[string][]int{} // schema -> name -> relations
	for rows.Next() {
		var r checkRelation
		if err := rows.Scan(&r.schema, &r.name, &r.kind, &r.rls, &r.forced, &r.owner, &r.populated); err != nil {
			return nil, false, fmt.Errorf("list the tables: %w", err)
		}
		if bySchema[r.schema] == nil {
			bySchema[r.schema] = map[string][]int{}
		}
		bySchema[r.schema][r.name] = append(bySchema[r.schema][r.name], len(rels))
		rels = append(rels, r)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("list the tables: %w", err)
	}
	for _, e := range entries {
		var spaces []int
		for i := 0; i < len(e.rest); i++ {
			if e.rest[i] == ' ' {
				spaces = append(spaces, i)
			}
		}
		for a, sa := range spaces {
			names, ok := bySchema[e.rest[:sa]]
			if !ok {
				continue
			}
			for _, sb := range spaces[a+1:] {
				for _, i := range names[e.rest[sa+1:sb]] {
					if strings.Contains(descRelkinds[e.desc], rels[i].kind) {
						e.rels = append(e.rels, i)
					}
				}
			}
		}
	}
	return rels, super || bypassRLS, nil
}

// isStatementTimeout: the server ended the statement at statement_timeout
// (query_canceled).
func isStatementTimeout(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "57014"
}
