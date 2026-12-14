// The result of one restore test run (docs/design/restore-tests.html: "A test run that passed" / "…that failed").
import { useState } from 'react';
import type { RestoreItem, RestoreTestRun, TableResult } from '../api/types';
import { between, bytes, capitalize, dateTime, duration, ENGINE_LABEL, plural, shortDigest } from '../lib/format';
import { Badge, ClampedError, type Tone } from './kit';
import { backupAge, RestoreTestBadge, testSteps, type TestStep } from './restoreTest';

/**
 * Read rows shown before the rest collapses into "… N more tables, all read". A ClickHouse tail holds matching tables
 * and created objects (views, dictionaries, empty tables): "… N more objects, all restored".
 */
const SHOWN_READ = 10;
const PARTLY = 'partly tested: ';

const STEP_ICON: Record<TestStep['state'], { label: string; cls: string; path: string }> = {
  done: { label: 'Done', cls: 'ico-ok', path: 'M5 12l5 5 9-10' },
  failed: { label: 'Failed', cls: 'ico-crit', path: 'M6 6l12 12M18 6 6 18' },
  skipped: { label: 'Skipped', cls: 'ico-muted', path: 'M6 12h12' },
  pending: { label: 'Pending', cls: 'ico-muted', path: 'M12 8v4l3 2' },
  active: { label: 'Running', cls: 'ico-warn', path: 'M12 7v5l3 2' },
};

/**
 * The test server's version: the backup's server's, or the line the test ran when that is another (a PostgreSQL dump
 * of a newer pg_dump runs its pg_dump's major).
 */
export function testedVersion(run: Pick<RestoreTestRun, 'server_version' | 'line'>): string {
  const v = run.server_version;
  if (!run.line || v === run.line || v.startsWith(run.line + '.')) return v;
  return run.line;
}

function StepIcon({ state }: { state: TestStep['state'] }) {
  const i = STEP_ICON[state];
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" className={i.cls} role="img" aria-label={i.label}>
      <path d={i.path} />
    </svg>
  );
}

const TABLE_BADGE: Record<string, { label: string; tone: Tone }> = {
  match: { label: 'Match', tone: 'ok' },
  mismatch: { label: 'Mismatch', tone: 'crit' },
  read: { label: 'Read', tone: 'ok' },
  not_read: { label: 'Not read', tone: 'mute' },
  unreadable: { label: 'Not readable', tone: 'crit' },
  left_out: { label: 'Left out', tone: 'mute' },
  created: { label: 'Created', tone: 'ok' },
};

/** 0 failures, 1 left out or not read, 2 the rest: the order the list is shown in (stable within a group). */
const rank = (t: TableResult) => (t.status === 'mismatch' || t.status === 'unreadable' ? 0 : t.status === 'left_out' || t.status === 'not_read' ? 1 : 2);
const failing = (t: TableResult) => rank(t) === 0;
const num = (n: number | undefined) => (n === undefined ? '—' : n.toLocaleString('en-US'));
const kindLabel = (kind: string) => (kind && kind !== 'table' ? kind.replace(/_/g, ' ') : '');

function TableRow({ t, ch }: { t: TableResult; ch: boolean }) {
  const b = TABLE_BADGE[t.status] ?? { label: t.status, tone: 'mute' as Tone };
  const kind = kindLabel(t.kind);
  const name = (
    <td className="mono wrap break">
      {t.name}
      {kind && <> <span className="muted" style={{ fontSize: 12 }}>{kind}</span></>}
      {!ch && t.reason && t.status !== 'left_out' && <div className="muted wrap" style={{ fontSize: 12, fontFamily: 'inherit', whiteSpace: 'normal' }}>{t.reason}</div>}
    </td>
  );
  const result = (
    <td>
      <Badge tone={b.tone}>{b.label}</Badge>
    </td>
  );
  if (ch && t.status === 'left_out') {
    return (
      <tr>
        {name}
        <td colSpan={2} className="muted wrap">
          {t.reason}
        </td>
        {result}
      </tr>
    );
  }
  return (
    <tr>
      {name}
      {ch ? (
        <>
          <td className={`num${t.rows_backup === undefined ? ' muted' : ''}`}>{num(t.rows_backup)}</td>
          <td className={`num${t.rows_restored === undefined ? ' muted' : ''}`}>{num(t.rows_restored)}</td>
        </>
      ) : (
        <td className={`num${t.rows_restored === undefined ? ' muted' : ''}`}>{num(t.rows_restored)}</td>
      )}
      {result}
    </tr>
  );
}

function ItemSection({ item, ch, runError }: { item: RestoreItem; ch: boolean; runError: string }) {
  const [all, setAll] = useState(false);
  const list = (item.table_results ?? []).map((t, i) => ({ t, i })).sort((a, b) => rank(a.t) - rank(b.t) || a.i - b.i).map((x) => x.t);
  const truncated = item.table_results_truncated ?? 0;
  const total = list.length + truncated;
  const bad = list.filter(failing).length;
  // The always-visible rows (failures, left out, not read) and the first read ones; the rest folds away.
  const pinned = list.filter((t) => rank(t) < 2);
  const rest = list.filter((t) => rank(t) === 2);
  const hidden = all ? 0 : Math.max(0, rest.length - SHOWN_READ);
  const shown = [...pinned, ...rest.slice(0, rest.length - hidden)];
  const restored = list.filter((t) => rank(t) === 2).length + truncated;
  const ok = item.status === 'succeeded';
  const status: { label: string; tone: Tone } = bad > 0 ? { label: bad === 1 ? '1 table failed' : `${bad} tables failed`, tone: 'crit' } : ok ? { label: 'Restored', tone: 'ok' } : item.status === 'failed' ? { label: 'Failed', tone: 'crit' } : { label: capitalize(item.status), tone: 'mute' };
  const summary = ch ? `Restored ${restored} of ${total} objects` : plural(item.tables || total, 'table') + ' in the dump';
  const anyForeign = list.some((t) => t.kind === 'foreign');
  return (
    <div className="boxed tight">
      <div className="row" style={{ gap: 10, padding: '10px 14px', flexWrap: 'wrap', alignItems: 'center', fontSize: 13 }}>
        <span className="mono">{item.name}</span>
        <Badge tone={status.tone}>{status.label}</Badge>
        <span className="muted" style={{ fontSize: 12 }}>
          {summary} · {bytes(item.bytes)} · {duration(item.duration_seconds)}
        </span>
      </div>
      {item.error && item.error !== runError && (
        <div style={{ padding: '0 14px 10px' }}>
          <ClampedError text={item.error} />
        </div>
      )}
      {list.length > 0 && (
        <div className="table-wrap">
          <table className="t" aria-label={`Tables of ${item.name}`}>
            <thead>
              <tr>
                <th>Table</th>
                {ch ? (
                  <>
                    <th className="num">Rows in the backup</th>
                    <th className="num">Rows restored</th>
                  </>
                ) : (
                  <th className="num">Rows</th>
                )}
                <th>Result</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((t, i) => (
                <TableRow key={`${t.name}-${i}`} t={t} ch={ch} />
              ))}
              {hidden > 0 && (
                <tr>
                  <td colSpan={ch ? 4 : 3}>
                    <button type="button" className="link-btn small" onClick={() => setAll(true)}>
                      {ch ? `… ${hidden} more ${hidden === 1 ? 'object' : 'objects'}, all restored` : `… ${hidden} more ${hidden === 1 ? 'table' : 'tables'}, all read`}
                    </button>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
      <div className="muted" style={{ fontSize: 12, padding: '10px 14px', display: 'grid', gap: 4 }}>
        {truncated > 0 && <div>Only the first {list.length} tables are listed; the counts cover them all.</div>}
        {!ch && <div>PostgreSQL dumps do not record row counts: rows are reported, not compared with the backup.</div>}
        {!ch && anyForeign && <div>Foreign tables are not read: the test server has no network.</div>}
      </div>
    </div>
  );
}

function Removal({ run, steps }: { run: RestoreTestRun; steps: TestStep[] }) {
  const runner = <span className="mono">{run.runner_name || 'the runner'}</span>;
  let icon: TestStep['state'] = 'done';
  let body: React.ReactNode;
  const title = 'Removal';
  switch (run.cleanup_state) {
    case 'pending':
      icon = 'failed';
      body = <>{runner} has not confirmed the removal. Its data is still on the runner's disk; the runner removes it when it connects again, and takes no new test until then.</>;
      break;
    case 'abandoned':
      icon = 'failed';
      body = <>{runner} was revoked before it removed this test's data. The data stays on the VM until someone wipes it.</>;
      break;
    case 'done':
      body = <>The test server and its data were removed from {runner} at {dateTime(run.cleanup?.removed_at ?? run.finished_at)}.</>;
      break;
    default:
      // as the steps: a run that never started, or failed starting its server and recorded none
      if (!run.started_at || steps[4].state === 'skipped') {
        icon = 'skipped';
        body = <>No server was started.</>;
      } else if (run.status === 'starting' || run.status === 'running') {
        icon = 'pending';
        body = <>The test server is removed from {runner} when the test ends.</>;
      } else {
        body = <>The test server and its data were removed from {runner} at {dateTime(run.finished_at)}.</>;
      }
  }
  const bad = run.cleanup_state === 'pending' || run.cleanup_state === 'abandoned';
  return (
    <div className={bad ? 'note crit' : 'note'}>
      <div className="note-title">{title}</div>
      <div className="chk">
        <StepIcon state={icon} />
        <span>{body}</span>
      </div>
    </div>
  );
}

export function RestoreTestResult({ run }: { run: RestoreTestRun }) {
  const steps = testSteps(run);
  const ch = run.engine === 'clickhouse';
  const items = run.result?.items ?? [];
  const norm = (x: string) => x.trim().replace(/\.$/, '').toLowerCase();
  const rawNotes = run.result?.notes ?? [];
  const partly = run.partly_tested && run.error ? run.error.replace(new RegExp(`^${PARTLY}`, 'i'), '') : '';
  // The server records the reason both as the run's error and as a note: show it once.
  const notes = rawNotes.filter((n) => !partly || norm(n) !== norm(`Partly tested: ${partly}`));
  const secs = between(run.started_at, run.finished_at);
  const when = run.scheduled_for ?? run.started_at ?? run.created_at;
  const engine = ENGINE_LABEL[run.engine] ?? run.engine;
  const backupOld = backupAge(run);
  return (
    <section className="stack-sm" style={{ gap: 14 }} aria-label="Restore test result">
      <div>
        <div className="eyebrow">Restore test · {run.target_service}</div>
        <h2 className="title" style={{ margin: '6px 0 0', fontSize: 19, fontWeight: 600 }}>
          {dateTime(when)} <RestoreTestBadge run={run} />
        </h2>
        <div className="muted" style={{ fontSize: 13, marginTop: 6 }}>
          {[
            secs !== null ? duration(secs) : null,
            run.backup_started_at ? `backup of ${dateTime(run.backup_started_at)}${backupOld ? ` (${backupOld})` : ''}` : null,
            run.destination_name ? `on ${run.destination_name}` : null,
          ]
            .filter(Boolean)
            .join(' · ')}
          {run.runner_name && (
            <>
              {' · '}
              <span className="mono">{run.runner_name}</span>
            </>
          )}
          {run.image && (
            <>
              {' · '}
              <span className="mono" title={run.image}>
                {engine} {testedVersion(run)} ({shortDigest(run.image)})
              </span>
            </>
          )}
        </div>
      </div>
      {/* role: Safari drops the list semantics of a list without markers */}
      <ul role="list" aria-label="Steps" style={{ display: 'flex', flexWrap: 'wrap', gap: 8, listStyle: 'none', margin: 0, padding: 0 }}>
        {steps.map((s) => (
          <li key={s.key} className="chk" style={{ border: '1px solid var(--border)', borderRadius: 8, padding: '7px 12px', gap: 8 }}>
            <StepIcon state={s.state} />
            {s.label}
          </li>
        ))}
      </ul>
      {partly ? (
        <div className="note warn">Partly tested: {partly}</div>
      ) : (
        run.error && (
          <div className="note crit" role="alert">
            <ClampedError text={run.error} />
          </div>
        )
      )}
      {items.map((item) => (
        <ItemSection key={item.name} item={item} ch={ch} runError={run.error} />
      ))}
      {notes.length > 0 && (
        <ul className="muted note-list" style={{ fontSize: 12, margin: 0 }}>
          {notes.map((n) => (
            <li key={n}>{capitalize(n)}</li>
          ))}
        </ul>
      )}
      {items.some((i) => i.table_results?.some((t) => t.status === 'left_out')) && (
        <div className="note">
          <div className="note-title">Left out, as a real restore would</div>
          Objects left out do not fail a test: a restore request leaves out the same ones. They are re-applied by hand after a real restore.
        </div>
      )}
      <Removal run={run} steps={steps} />
    </section>
  );
}
