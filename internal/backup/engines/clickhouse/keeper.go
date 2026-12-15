package clickhouse

// The Keeper paths of a native restore as in the backup
// (docs/design/clickhouse-replicated-databases.md): RESTORE creates every
// Replicated database and table on the path the backup has, so before it
// runs, every such path must be free on the target's Keeper, or the target
// would join a live replica set (spike 4). The paths are expanded as
// ClickHouse expands them, with the target's own macros.

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/Warewave-Technology/olympos/internal/backup"
)

// CheckNativeKeeperPaths implements restore.NativeKeeperChecker: it reads
// the target's macros and Keeper, and says which path of paths exists, or
// cannot be checked ("": none).
func (Engine) CheckNativeKeeperPaths(ctx context.Context, ec backup.EngineContext, paths []backup.NativeKeeperPath) (string, error) {
	if len(paths) == 0 {
		return "", nil
	}
	opts, err := ParseOptions(ec.Options)
	if err != nil {
		return "", err
	}
	s, err := connect(ctx, ec, opts)
	if err != nil {
		return "", err
	}
	defer s.close()
	k, err := s.keeperTarget(ctx)
	if err != nil {
		return "", err
	}
	if err := s.checkKeeperPathsFree(ctx, k, paths, "nothing was written"); err != nil {
		var used *keeperPathUsed
		if errors.Is(err, errKeeperPath) || errors.As(err, &used) {
			return err.Error(), nil
		}
		return "", err
	}
	return "", nil
}

// keeperPathUsed is a refusal of a restore as in the backup: a Keeper path
// it would use exists on the target's Keeper, or lies inside the node of a
// replicated table or database there.
type keeperPathUsed struct{ msg string }

func (e *keeperPathUsed) Error() string { return e.msg }

// keeperTarget is what the target says about Keeper paths: its macros, and
// the default path and replica name of a Replicated table whose engine names
// none (default_replica_path, default_replica_name).
type keeperTarget struct {
	macros                   map[string]string
	defaultPath, defaultName string
}

// ClickHouse's defaults of default_replica_path and default_replica_name.
const (
	clickhouseDefaultReplicaPath = "/clickhouse/tables/{uuid}/{shard}"
	clickhouseDefaultReplicaName = "{replica}"
)

// keeperTarget reads the target's macros and its default replica path and
// name (ClickHouse's when the server does not list them).
func (s *session) keeperTarget(ctx context.Context) (*keeperTarget, error) {
	k := &keeperTarget{macros: map[string]string{}, defaultPath: clickhouseDefaultReplicaPath, defaultName: clickhouseDefaultReplicaName}
	rows, err := s.queryStrings(ctx, "SELECT macro, substitution FROM system.macros")
	if err != nil {
		return nil, fmt.Errorf("read the target's macros: %w", err)
	}
	for _, r := range rows {
		k.macros[r[0]] = r[1]
	}
	rows, err = s.queryStrings(ctx, "SELECT name, value FROM system.server_settings WHERE name IN ('default_replica_path', 'default_replica_name')")
	if err != nil {
		return nil, fmt.Errorf("read the target's default replica path: %w", err)
	}
	for _, r := range rows {
		switch r[0] {
		case "default_replica_path":
			k.defaultPath = r[1]
		case "default_replica_name":
			k.defaultName = r[1]
		}
	}
	return k, nil
}

var macroRe = regexp.MustCompile(`\{([^{}]*)\}`)

// errKeeperPath: a Keeper path Olympos cannot expand or check exactly.
var errKeeperPath = errors.New("a Keeper path Olympos cannot check")

// expand expands path, a Keeper path as the backup has it ("" is the
// target's default_replica_path), for table of db ("" for the database's
// own path), as ClickHouse does: {database} and {table} are the names,
// {uuid} the table's UUID (uuid; "" when it is not known yet, which leaves
// {uuid} in the result and sets fresh), and every other {macro} the
// target's. A macro the target does not have, an auxiliary Keeper
// (name:/path), a path that is not absolute, and an empty component are
// errKeeperPath.
func (k *keeperTarget) expand(path, db, table, uuid string) (expanded string, fresh bool, err error) {
	if path == "" {
		if table == "" {
			return "", false, fmt.Errorf("%w: a database has no default path", errKeeperPath)
		}
		path = k.defaultPath
	}
	var bad error
	out := macroRe.ReplaceAllStringFunc(path, func(m string) string {
		name := m[1 : len(m)-1]
		switch name {
		case "database", "table", "uuid":
			// ClickHouse puts a macro the server defines in place of these
			// (security review v0.7.2, finding 2): which path it would use
			// is not one Olympos can check.
			if _, ok := k.macros[name]; ok && bad == nil {
				bad = fmt.Errorf("%w: the target defines the macro {%s}, which ClickHouse puts in the path in place of the %s",
					errKeeperPath, name, map[string]string{"database": "database's name", "table": "table's name", "uuid": "table's UUID"}[name])
				return m
			}
		}
		switch name {
		case "database":
			return db
		case "table":
			if table == "" && bad == nil {
				bad = fmt.Errorf("%w: {table} in a database's path", errKeeperPath)
			}
			return table
		case "uuid":
			if uuid == "" {
				fresh = true
				return m
			}
			return uuid
		}
		v, ok := k.macros[name]
		if !ok && bad == nil {
			if len(name) > 64 {
				name = name[:64] + "…"
			}
			bad = fmt.Errorf("%w: the target has no macro {%s}", errKeeperPath, printable(name))
		}
		return v
	})
	switch {
	case bad != nil:
		return "", false, bad
	case !strings.HasPrefix(out, "/"):
		// An auxiliary Keeper's path is "<zookeeper name>:/path": the restore
		// cannot look there.
		return "", false, fmt.Errorf("%w: %s is not a path on the target's own Keeper", errKeeperPath, clip(out))
	}
	out = strings.TrimSuffix(out, "/")
	if out == "" || strings.Contains(out, "//") || strings.ContainsAny(strings.ReplaceAll(out, "{uuid}", ""), "\x00{}") {
		return "", false, fmt.Errorf("%w: %s", errKeeperPath, clip(out))
	}
	for _, part := range strings.Split(out[1:], "/") {
		if part == "." || part == ".." {
			return "", false, fmt.Errorf("%w: %s", errKeeperPath, clip(out))
		}
	}
	return out, fresh, nil
}

// keeperPathExists reports whether path, an expanded absolute path, is a
// node on the target's Keeper. A parent that does not exist is not an
// error: the path does not exist either.
func (s *session) keeperPathExists(ctx context.Context, path string) (bool, error) {
	i := strings.LastIndex(path, "/")
	parent, name := path[:i], path[i+1:]
	if parent == "" {
		parent = "/"
	}
	n, err := s.queryValue(ctx, "SELECT toString(count()) FROM system.zookeeper WHERE path = "+quoteString(parent)+
		" AND name = "+quoteString(name))
	if err != nil {
		if noNode(err) {
			return false, nil
		}
		return false, fmt.Errorf("look for %s on the target's Keeper: %w", clip(path), err)
	}
	return n != "0", nil
}

// noNode reports whether err is Keeper's "no node": the path asked for does
// not exist.
func noNode(err error) bool {
	m := err.Error()
	return strings.Contains(m, "No node") || strings.Contains(m, "ZNONODE")
}

// checkKeeperPathsFree checks, before a restore as in the backup, that no
// path of paths is on the target's Keeper: each is expanded with k, and a
// {uuid} one is new (RESTORE gives each table a new UUID, which the restore
// checks after it ran). No path may lie inside the node of a replicated
// table or database either (security review v0.7.2, finding 1): there it
// would be one more replica of that live object. The first path found, or
// that cannot be checked, is the error (a *keeperPathUsed or an
// errKeeperPath), naming the object and the path; tail ends a refusal's
// message (what the restore wrote so far).
func (s *session) checkKeeperPathsFree(ctx context.Context, k *keeperTarget, paths []backup.NativeKeeperPath, tail string) error {
	roots := map[string]bool{}
	for _, p := range paths {
		what := "database " + clip(p.Database)
		if p.Table != "" {
			what = "table " + objRef{p.Database, p.Table}.String()
		}
		expanded, fresh, err := k.expand(p.Path, p.Database, p.Table, "")
		if err != nil {
			return fmt.Errorf("the Keeper path of %s: %w", what, err)
		}
		root, err := s.replicatedAncestor(ctx, expanded, roots)
		if err != nil {
			return err
		}
		if root != "" {
			return &keeperPathUsed{fmt.Sprintf("the Keeper path of %s, %s, is inside %s, the Keeper node of a replicated table or "+
				"database on the target's Keeper: a restore as in the backup would add a replica to it. Restore next to the source, or "+
				"onto a target with its own Keeper; %s", what, clip(expanded), clip(root), tail)}
		}
		if fresh {
			continue
		}
		found, err := s.keeperPathExists(ctx, expanded)
		if err != nil {
			return err
		}
		if found {
			return &keeperPathUsed{fmt.Sprintf("the Keeper path of %s, %s, exists on the target's Keeper: the target shares it with a "+
				"system that uses this path, and a restore as in the backup would join that system's replicas. Restore next to the "+
				"source, or onto a target with its own Keeper; %s", what, clip(expanded), tail)}
		}
	}
	return nil
}

// keeperAncestors are the nodes above path, an expanded absolute path,
// from the top: for a path with {uuid} (a new one), the part before its
// first {uuid} component and the nodes above that.
func keeperAncestors(path string) []string {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	last := len(parts) - 1
	for i, c := range parts {
		if strings.Contains(c, "{uuid}") {
			last = i
			break
		}
	}
	var out []string
	for i := 1; i <= last; i++ {
		out = append(out, "/"+strings.Join(parts[:i], "/"))
	}
	return out
}

// replicatedAncestor is the node above path that is the root of a
// replicated table or database on the target's Keeper (it has replicas,
// log and metadata children), "" when there is none. roots caches what was
// read.
func (s *session) replicatedAncestor(ctx context.Context, path string, roots map[string]bool) (string, error) {
	for _, a := range keeperAncestors(path) {
		is, seen := roots[a]
		if !seen {
			// A table's node and a Replicated database's both hold these
			// three; a node that merely has a child named replicas (a table
			// called so, on /<shard>/<database>/<table>) is not one.
			n, err := s.queryValue(ctx, "SELECT toString(count()) FROM system.zookeeper WHERE path = "+quoteString(a)+
				" AND name IN ('replicas', 'log', 'metadata')")
			switch {
			case err != nil && noNode(err):
				// Nothing below it exists either.
				return "", nil
			case err != nil:
				return "", fmt.Errorf("look for %s on the target's Keeper: %w", clip(a), err)
			}
			is = n == "3"
			roots[a] = is
		}
		if is {
			return a, nil
		}
	}
	return "", nil
}

// checkRestoredPaths, after a restore as in the backup, reads again the
// Keeper paths RESTORE used: every Replicated table of the restored
// databases (system.replicas) must be on the path of the layout, expanded
// with its UUID, and a {uuid} path must be of a UUID other than the
// backup's; every Replicated database (system.databases) on its own. found
// are the restored objects (system.tables). It returns the problems.
func (s *session) checkRestoredPaths(ctx context.Context, p *nativeRestorePlan, found []restoredObject) []string {
	var problems []string
	uuids := map[objRef]string{}
	for _, o := range found {
		uuids[objRef{o.db, o.name}] = o.uuid
	}
	want := map[objRef]backup.NativeKeeperPath{}
	dbPath := map[string]backup.NativeKeeperPath{}
	for _, kp := range p.keeperPaths {
		if kp.Table == "" {
			dbPath[kp.Database] = kp
			continue
		}
		want[objRef{kp.Database, kp.Table}] = kp
	}
	quoted := make([]string, len(p.databases))
	for i, db := range p.databases {
		quoted[i] = quoteString(db)
	}
	in := strings.Join(quoted, ", ")
	rows, err := s.queryStrings(ctx, "SELECT database, table, zookeeper_path FROM system.replicas WHERE database IN ("+in+")")
	if err != nil {
		return []string{"the Keeper paths of the restored tables could not be read (" + serverErrorSummary(err.Error(), 0, "") + ")"}
	}
	for _, r := range rows {
		ref, used := objRef{r[0], r[1]}, strings.TrimSuffix(r[2], "/")
		kp, ok := want[ref]
		if !ok {
			problems = append(problems, fmt.Sprintf("%s is on the Keeper path %s, which the check did not see", ref, clip(used)))
			continue
		}
		template := kp.Path
		if template == "" {
			template = p.keeper.defaultPath
		}
		expected, _, err := p.keeper.expand(template, ref.db, ref.name, uuids[ref])
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("the Keeper path of %s cannot be checked: %v", ref, err))
		case expected != used:
			problems = append(problems, fmt.Sprintf("%s is on the Keeper path %s, not %s", ref, clip(used), clip(expected)))
		case strings.Contains(template, "{uuid}") && uuids[ref] != "" && uuids[ref] == definitionUUID(ref, p.approved[ref]):
			problems = append(problems, fmt.Sprintf("%s kept the backup's UUID, so its Keeper path %s is the source's", ref, clip(used)))
		}
	}
	for db := range p.replicated {
		rows, err := s.queryStrings(ctx, "SELECT engine_full, toString(uuid) FROM system.databases WHERE name = "+quoteString(db))
		if err != nil {
			problems = append(problems, fmt.Sprintf("the engine of database %s could not be read (%s)", clip(db), serverErrorSummary(err.Error(), 0, "")))
			continue
		}
		if len(rows) == 0 { // not created: the RESTORE failed before it
			continue
		}
		// ClickHouse shows a database's engine as it was written, its
		// macros not expanded (security review v0.7.2, finding 4): the
		// restored database names the backup's path, which the check
		// expanded with the target's macros.
		kp, engine, uuid := dbPath[db], rows[0][0], rows[0][1]
		used, ok := replicatedEnginePath(engine)
		switch {
		case !ok || strings.TrimSuffix(used, "/") != strings.TrimSuffix(kp.Path, "/"):
			problems = append(problems, fmt.Sprintf("database %s is %s, not on the Keeper path %s", clip(db), clip(engine), clip(kp.Path)))
		case strings.Contains(kp.Path, "{uuid}") && kp.UUID != "" && uuid == kp.UUID:
			problems = append(problems, fmt.Sprintf("database %s kept the backup's UUID, so its Keeper path %s is the source's", clip(db), clip(kp.Path)))
		}
	}
	return problems
}

// replicatedEnginePath is the path of engine, a database's engine_full,
// when it is Replicated('<path>', …).
func replicatedEnginePath(engine string) (string, bool) {
	toks, err := lexSQL(engine)
	if err != nil || len(toks) < 4 || toks[0].val != "Replicated" || !toks[1].punct("(") || toks[2].kind != tokString {
		return "", false
	}
	return toks[2].val, true
}

// definitionUUID is the UUID of a CREATE TABLE db.name UUID '…' (""
// without one).
func definitionUUID(ref objRef, create string) string {
	toks, err := lexSQL(create)
	if err != nil || len(toks) < 7 || !toks[0].is("CREATE") || !toks[5].is("UUID") || toks[6].kind != tokString {
		return ""
	}
	return toks[6].val
}

// keepDropsOfLoneReplicas, after a restore as in the backup, keeps of drop
// the objects of databases where a drop reaches this target only: a drop
// in a Replicated database is replicated DDL, so the database's replica
// list on Keeper must hold one replica, this target's. Every object of
// another database stays, and the database is named in a problem.
func (s *session) keepDropsOfLoneReplicas(ctx context.Context, p *nativeRestorePlan, drop []restoredObject) (keep []restoredObject, problems []string) {
	alone := map[string]bool{}
	dbPath := map[string]string{}
	for _, kp := range p.keeperPaths {
		if kp.Table == "" {
			dbPath[kp.Database] = kp.Path
		}
	}
	for _, o := range drop {
		if !p.replicated[o.db] {
			keep = append(keep, o)
			continue
		}
		ok, seen := alone[o.db]
		if !seen {
			// A {uuid} in the database's path is the restored database's
			// (security review v0.7.2, finding 4).
			uuid, err := s.queryValue(ctx, "SELECT toString(uuid) FROM system.databases WHERE name = "+quoteString(o.db))
			path := dbPath[o.db]
			if err == nil {
				path, _, err = p.keeper.expand(path, o.db, "", uuid)
			}
			if err == nil {
				n, qerr := s.queryValue(ctx, "SELECT toString(count()) FROM system.zookeeper WHERE path = "+quoteString(path+"/replicas"))
				ok = qerr == nil && n == "1"
			}
			if !ok {
				problems = append(problems, fmt.Sprintf("database %s may have replicas other than this target's on its Keeper path %s: "+
					"nothing in it was dropped, as a drop there would reach them", clip(o.db), clip(path)))
			}
			alone[o.db] = ok
		}
		if ok {
			keep = append(keep, o)
		}
	}
	return keep, problems
}
