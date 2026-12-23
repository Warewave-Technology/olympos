// The Test restores section of the backup wizard's Destination & schedule step (docs/design/restore-tests.md › UI,
// docs/design/restore-tests.html): the job's restore_test option. The wizard owns the fields, their checks and the
// request body; this draws them, with whether the latest backup fits and which images the line has.
import { useQuery } from '@tanstack/react-query';
import { api, errorMessage } from '../api/client';
import type { RestoreTestFit, RestoreTestImages, Target } from '../api/types';
import { describeCron, normalize, validateCron } from '../lib/cron';
import { ENGINE_LABEL, ibytes, shortDigest } from '../lib/format';
import { Field, aria, sentence } from './kit';
import { Select, type SelectOption } from './Select';
import { TagInput, validateDatabaseName } from './TagInput';

/** The wizard's fields of the option. */
export interface RestoreTestForm {
  testOn: boolean;
  testCron: string;
  testCustom: boolean;
  testTimezone: string;
  testDatabases: string[];
  /** Only these databases (testDatabases); else all of the backup's. */
  testOnly: boolean;
  /** Maximum duration in hours, one of TEST_HOURS (or a saved value outside it). */
  testMaxHours: string;
  /** An approved image by digest; '' for the default image of the backup's version line. */
  testImage: string;
  testSuperuser: boolean;
}

export const TEST_PRESETS = [
  { label: 'Weekly, Sunday 04:00', cron: '0 4 * * 0' },
  { label: 'Daily 04:00', cron: '0 4 * * *' },
];
export const testPresetFor = (cron: string) => TEST_PRESETS.find((p) => p.cron === normalize(cron));
/** The maximum durations offered, in hours (the server takes 30 minutes to 24 hours). */
export const TEST_HOURS = ['0.5', '1', '2', '3', '6', '12', '24'];

/** The smallest disk a test needs (internal/restore minTestDisk). */
export const MIN_TEST_DISK = 2 ** 30;
/**
 * The disk a test of a backup with this estimate needs on a runner to start there (internal/restore diskNeed; it gets what the runner can give):
 * the estimate plus 10%, at least MIN_TEST_DISK. The fit line says this, not the estimate: a small backup's test still
 * needs a gibibyte, and a fit that does not fit names the same figure.
 */
export const testDiskBytes = (estimate: number) => Math.max(estimate + Math.floor(estimate / 10), MIN_TEST_DISK);
const hoursLabel = (h: string) => (h === '0.5' ? '30 minutes' : h === '1' ? '1 hour' : `${h} hours`);

/** Restore tests are for PostgreSQL and ClickHouse jobs, never Olympos's own backup. */
export const restoreTestable = (t: Target) => (t.engine === 'postgresql' || t.engine === 'clickhouse') && t.service !== 'olympos-self';

/** A database name for Only these: a plain name, and one of the job's when the job lists its databases. */
export function validateTestDatabase(name: string, jobDatabases: string[]): string | null {
  const e = validateDatabaseName(name);
  if (e) return e;
  return jobDatabases.length && !jobDatabases.includes(name) ? `"${name}" is not backed up by this job (${jobDatabases.join(', ')}).` : null;
}

/** The review's line: "Off", or "Weekly, Sunday 04:00 (Europe/Istanbul) · all databases · at most 6 h". */
export function restoreTestSummary(f: RestoreTestForm, engine: string): string {
  if (!f.testOn) return 'Off';
  const parts = [
    `${testPresetFor(f.testCron)?.label ?? describeCron(f.testCron)} (${f.testTimezone})`,
    f.testOnly ? f.testDatabases.join(', ') : 'all databases',
    `at most ${f.testMaxHours === '0.5' ? '30 min' : `${f.testMaxHours} h`}`,
  ];
  if (f.testImage) parts.push(`image ${shortDigest(f.testImage.split('@')[1])}`);
  if (engine === 'postgresql' && f.testSuperuser) parts.push('as a superuser');
  return parts.join(' · ');
}

export function RestoreTestSection({
  f,
  patch,
  fe,
  engine,
  native,
  jobId,
  jobDatabases,
  tzOptions,
  onDraftError,
}: {
  f: RestoreTestForm;
  patch: (p: Partial<RestoreTestForm>) => void;
  /** The field's error: the wizard's own check, else the server's. */
  fe: (name: string) => string | undefined;
  engine: string;
  /** A native ClickHouse job, whose test reaches the ingest endpoint. */
  native: boolean;
  /** A saved job (editing): its fit and its line's images can be asked for. */
  jobId?: string;
  /** The databases the job backs up; empty for all. */
  jobDatabases: string[];
  tzOptions: SelectOption[];
  onDraftError: (error: string | null) => void;
}) {
  const name = ENGINE_LABEL[engine] ?? engine;
  const fitQ = useQuery({
    queryKey: ['backup-jobs', jobId, 'restore-test-fit'],
    queryFn: () => api.get<RestoreTestFit>(`/backup/jobs/${jobId}/restore-test/fit`),
    enabled: !!jobId && f.testOn,
    staleTime: 30_000,
  });
  const imagesQ = useQuery({
    queryKey: ['backup-jobs', jobId, 'restore-test-images'],
    queryFn: () => api.get<RestoreTestImages>(`/backup/jobs/${jobId}/restore-test/images`),
    enabled: !!jobId,
    staleTime: 30_000,
  });
  const line = imagesQ.data?.line;
  const images = [...(imagesQ.data?.images ?? [])].sort((a, b) => Number(b.default) - Number(a.default));
  const digest = (image: string) => shortDigest(image.split('@')[1]);
  const def = images.find((i) => i.default);
  // '' is always there: the way back from a pinned image to the line's default
  const imageOptions: SelectOption[] = [
    { value: '', label: def ? `${def.label} · default` : "The line's default image", hint: def ? digest(def.image) : undefined },
    ...images.filter((i) => !i.default || i.image === f.testImage).map((i) => ({ value: i.image, label: i.label, hint: digest(i.image) })),
  ];
  // a pinned image the line no longer approves (revoked, or the line changed) stays visible, marked, until changed
  if (f.testImage && !images.some((i) => i.image === f.testImage)) {
    imageOptions.push({ value: f.testImage, label: imagesQ.isSuccess ? `${digest(f.testImage)} · not approved for this line` : digest(f.testImage), hint: f.testImage.split('@')[0] });
  }
  // a choice only when the line has more than one image, or the job is pinned to one
  const chooseImage = images.length > 1 || f.testImage !== '';
  const hourOptions = (TEST_HOURS.includes(f.testMaxHours) ? TEST_HOURS : [...TEST_HOURS, f.testMaxHours].sort((a, b) => Number(a) - Number(b))).map((h) => ({ value: h, label: hoursLabel(h) }));
  const custom = f.testCustom || !testPresetFor(f.testCron);
  const cronErr = fe('restore_test.cron');
  const localCronErr = validateCron(f.testCron);
  const dbErr = fe('restore_test.databases');
  const offered = jobDatabases.filter((d) => !f.testDatabases.includes(d));

  return (
    <div className="form-section" role="group" aria-labelledby="w-rt-h">
      <h3 id="w-rt-h">Test restores</h3>
      <p className="muted small" style={{ margin: 0 }}>
        Restore the latest backup on a restore runner, check it, remove it. A fresh {name} of the backup&apos;s version line{line ? ` (${line})` : ''} runs on a restore runner for each test. Nothing it restores can reach out
        {native ? '; a native test reaches only the Olympos ingest endpoint' : ''}.
      </p>
      <label className="opt">
        <input
          type="checkbox"
          checked={f.testOn}
          onChange={(e) => {
            patch({ testOn: e.target.checked });
            if (!e.target.checked) onDraftError(null); // the names field goes, and its unfinished text with it
          }}
          aria-describedby={fe('restore_test') ? 'w-rt-err' : undefined}
        />
        <span>Test restores of this job</span>
      </label>
      {fe('restore_test') && (
        <div className="field-error" id="w-rt-err" role="alert">
          {fe('restore_test')}
        </div>
      )}

      {f.testOn && (
        <>
          <div>
            <div className="lbl" id="w-rt-sched-l">
              Schedule
            </div>
            <div className="pills" role="group" aria-labelledby="w-rt-sched-l" aria-describedby="w-rt-sched-hint">
              {TEST_PRESETS.map((p) => (
                <button key={p.cron} type="button" className="pill" aria-pressed={!custom && normalize(f.testCron) === p.cron} onClick={() => patch({ testCron: p.cron, testCustom: false })}>
                  {p.label}
                </button>
              ))}
              <button type="button" className="pill" aria-pressed={custom} onClick={() => patch({ testCustom: true })}>
                Custom
              </button>
            </div>
            {custom && (
              <div style={{ marginTop: 12, maxWidth: 320 }}>
                <Field label="Cron" htmlFor="w-rt-cron" error={cronErr} hint={!localCronErr ? describeCron(f.testCron) : undefined}>
                  <input className="in mono" {...aria('w-rt-cron', cronErr, !localCronErr)} value={f.testCron} onChange={(e) => patch({ testCron: e.target.value, testCustom: true })} spellCheck={false} autoComplete="off" />
                </Field>
              </div>
            )}
            {!custom && cronErr && (
              <div className="field-error" role="alert">
                {cronErr}
              </div>
            )}
            <div className="field-hint" id="w-rt-sched-hint">
              At most once a day.
            </div>
          </div>
          <div className="grid-2">
            <Field label="Time zone" htmlFor="w-rt-tz" error={fe('restore_test.timezone')}>
              <Select {...aria('w-rt-tz', fe('restore_test.timezone'))} searchable searchLabel="Filter time zones" value={f.testTimezone} onChange={(v) => patch({ testTimezone: v })} options={tzOptions} />
            </Field>
            <Field label="Maximum duration" htmlFor="w-rt-max" error={fe('restore_test.max_duration_seconds')} hint="A test that takes longer is stopped and fails.">
              <Select
                {...aria('w-rt-max', fe('restore_test.max_duration_seconds'), true)}
                value={f.testMaxHours}
                onChange={(v) => patch({ testMaxHours: v })}
                options={hourOptions}
              />
            </Field>
          </div>

          <fieldset className="plain">
            <legend className="lbl">Databases</legend>
            <label className="chk">
              <input
                type="radio"
                name="w-rt-dbs-mode"
                checked={!f.testOnly}
                onChange={() => {
                  patch({ testOnly: false });
                  onDraftError(null); // the names field goes, and its unfinished text with it
                }}
              />
              All of the backup&apos;s databases
            </label>
            <label className="chk">
              <input type="radio" name="w-rt-dbs-mode" checked={f.testOnly} onChange={() => patch({ testOnly: true })} />
              Only these
            </label>
            {f.testOnly && (
              <Field label="Databases to test" htmlFor="w-rt-dbs" error={dbErr}>
                <TagInput
                  id="w-rt-dbs"
                  mode="values"
                  value={f.testDatabases}
                  onChange={(v) => patch({ testDatabases: v })}
                  validate={(v) => validateTestDatabase(v, jobDatabases)}
                  placeholder={f.testDatabases.length ? undefined : 'Type a database name, e.g. orders'}
                  listLabel="Databases to test"
                  onDraftError={onDraftError}
                  aria-invalid={dbErr ? true : undefined}
                  aria-describedby={dbErr ? 'w-rt-dbs-err' : 'w-rt-dbs-why'}
                />
              </Field>
            )}
            {f.testOnly && offered.length > 0 && (
              <div className="inline-sm small" style={{ marginTop: 8 }}>
                <span className="muted">Backed up by this job:</span>
                {offered.map((d) => (
                  <button key={d} type="button" className="pill mono" style={{ minHeight: 26, padding: '2px 10px' }} onClick={() => patch({ testDatabases: [...f.testDatabases, d] })} aria-label={`Test database ${d}`}>
                    + {d}
                  </button>
                ))}
              </div>
            )}
            <div className="field-hint" id="w-rt-dbs-why">
              Leave out a large database to keep a test short. Its backup is then not proven.
            </div>
          </fieldset>

          {jobId && imagesQ.isPending ? null : chooseImage ? (
            <Field label="Image" htmlFor="w-rt-img" error={fe('restore_test.image')} hint={line ? `Approved by an admin for ${name} ${line}.` : undefined}>
              <Select {...aria('w-rt-img', fe('restore_test.image'), true)} value={f.testImage} onChange={(v) => patch({ testImage: v })} options={imageOptions} />
            </Field>
          ) : (
            <div>
              <div className="lbl">Image</div>
              <div className="muted small">The default image for the backup&apos;s version line.</div>
              {fe('restore_test.image') && (
                <div className="field-error" role="alert">
                  {fe('restore_test.image')}
                </div>
              )}
            </div>
          )}
          {engine === 'postgresql' && (
            <label className="opt">
              <input type="checkbox" checked={f.testSuperuser} onChange={(e) => patch({ testSuperuser: e.target.checked })} />
              <span>
                Restore as a superuser <span className="muted">(tests roles, owners and privileges; needs an image an admin trusts)</span>
              </span>
            </label>
          )}

          {!jobId ? (
            <p className="muted small" style={{ margin: 0 }}>
              Whether it fits on a restore runner is checked after the first backup.
            </p>
          ) : fitQ.isPending ? (
            <p className="muted small" style={{ margin: 0 }}>
              Checking whether the latest backup fits on a restore runner…
            </p>
          ) : fitQ.isError ? (
            <p className="muted small" style={{ margin: 0 }}>
              Whether the latest backup fits on a restore runner could not be checked: {sentence(errorMessage(fitQ.error))}
            </p>
          ) : fitQ.data.fits && fitQ.data.hint ? (
            <div className="note warn">{sentence(fitQ.data.hint)}</div>
          ) : fitQ.data.fits ? (
            <div className="note">The latest backup fits on a restore runner: a test needs about {ibytes(testDiskBytes(fitQ.data.estimate_bytes))} of disk.</div>
          ) : (
            <div className="note warn">{sentence(fitQ.data.reason)}</div>
          )}
        </>
      )}
    </div>
  );
}
