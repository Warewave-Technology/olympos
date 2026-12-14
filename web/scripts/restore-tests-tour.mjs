// Restore tests tour: saves the screenshots of docs/restore.md (Restore tests) and docs/install-runner.md §6 from
// what TestM14RestoreTests leaves in the lab: lab-runner and the tests of orders-pg, metrics-ch and legacy-pg. It is
// also the restore tests UI's end-to-end check: a console error, an uncaught exception or a 5xx response on any page
// fails it (exit 1), after the screenshots.
//
//   E2E_RUNNER_MACHINE=olympos-runner-lab E2E_RUN='^(TestM1EnrollInventoryDiscovery|TestM2BackupsPostgresAndClickHouse|TestM14RestoreTests)$' ./test/e2e/run.sh
//   cd web && pnpm restore-tests-tour   # writes ../docs/images/restore-tests-0[1-6]-*.png
//
// RESTORE_TESTS_REPORT=1 adds restore-tests-07-report.png: the Restore tests section of the newest archived backups
// report, which TestM13ScheduledReports makes. It is off by default because M13's reports end on the last day rolled
// up (yesterday, UTC) and list only the tests that finished before that: they show M14's tests only in a lab where
// M14 ran a day or more before M13. In a lab built in one day every job is "Not tested yet", which misleads a reader
// of docs/reports.md.
//
// TestM14 stops its gateway port-forward when it ends, so lab-runner goes offline. The tour starts
// `kubectl port-forward svc/olympos-gateway <E2E_GATEWAY_PORT>:8443` again (KUBECONFIG, by default the lab's
// test/e2e/.work/kubeconfig), waits for the runner to reconnect, and stops the forward when it ends.
// RESTORE_RUNNER names another runner (default lab-runner). Needs Google Chrome (or CHROME=/path/to/chrome).
// Lab values only, and none of them secret.
import { spawn } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';
import { chromium } from 'playwright-core';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const URL = process.env.OLYMPOS_URL ?? 'http://127.0.0.1:28080';
const OUT = process.env.OUT ?? join(ROOT, 'docs', 'images');
const KUBECONFIG = process.env.KUBECONFIG ?? join(ROOT, 'test', 'e2e', '.work', 'kubeconfig');
const PORT = process.env.E2E_GATEWAY_PORT ?? '28443';
const MACHINE = process.env.E2E_RUNNER_MACHINE ?? 'olympos-runner-lab';
const RUNNER = process.env.RESTORE_RUNNER ?? 'lab-runner';
const JOBS = ['orders-pg', 'metrics-ch', 'legacy-pg'];
const DEV_LOGIN = `${URL}/auth/dev-login?oid=00000000-0000-0000-0000-00000000ad01&name=Lab%20Admin`;
const NO_RUNNER = `no online runner "${RUNNER}": run TestM14RestoreTests`;
const REPORT = process.env.RESTORE_TESTS_REPORT === '1';
// The forward's readiness and the runner's reconnection: the runner retries with a backoff, and goes offline 60 s
// after its last traffic, so 90 s covers one retry after a forward that came back.
const FORWARD_WAIT_MS = 30_000;
const ONLINE_WAIT_MS = 90_000;

/** The dialog focuses its close button when it opens; its focus ring is not part of what a page shows. */
const blur = (page) => page.evaluate(() => document.activeElement instanceof HTMLElement && document.activeElement.blur());

async function shot(page, name, target, clip) {
  await page.waitForLoadState('networkidle', { timeout: 5000 }).catch(() => {});
  await page.waitForTimeout(500);
  await (target ?? page).screenshot({ path: join(OUT, `${name}.png`), animations: 'disabled', clip });
  console.log(`  ${name}.png`);
}

/** The box of an element in the viewport, with a margin around it. */
async function around(locator, margin) {
  const b = await locator.boundingBox();
  if (!b) throw new Error('the element to take is not on the page');
  return { x: b.x - margin, y: b.y - margin, width: b.width + 2 * margin, height: b.height + 2 * margin };
}

/** The gateway port-forward through which lab-runner reaches the lab, ready once kubectl says it listens. */
async function startForward() {
  const p = spawn('kubectl', ['-n', 'olympos', 'port-forward', 'svc/olympos-gateway', `${PORT}:8443`], {
    env: { ...process.env, KUBECONFIG },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = '';
  let err = '';
  let exited = null;
  p.stdout.on('data', (d) => (out += d));
  p.stderr.on('data', (d) => (err += d));
  p.on('exit', (code) => (exited = code ?? 'a signal'));
  p.on('error', (e) => {
    exited = 'an error';
    err += e.message;
  });
  const until = Date.now() + FORWARD_WAIT_MS;
  // a dial could reach another program on the port: kubectl's own line says it bound it
  while (!out.includes('Forwarding from')) {
    if (exited !== null) throw new Error(`the gateway port-forward on 127.0.0.1:${PORT} stopped (exit ${exited}): ${err.trim()}`);
    if (Date.now() > until) {
      p.kill();
      throw new Error(`the gateway port-forward on 127.0.0.1:${PORT} did not listen in ${FORWARD_WAIT_MS / 1000} s (KUBECONFIG=${KUBECONFIG}): ${err.trim()}`);
    }
    await sleep(200);
  }
  return {
    check() {
      if (exited !== null) throw new Error(`the gateway port-forward on 127.0.0.1:${PORT} stopped (exit ${exited}): ${err.trim()}`);
    },
    stop() {
      if (exited === null) p.kill();
    },
  };
}

mkdirSync(OUT, { recursive: true });
let forward;
let browser;
const failures = [];
try {
  forward = await startForward();
  browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : { channel: 'chrome' });
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: 'dark', timezoneId: 'UTC', locale: 'en-US' });
  const page = await ctx.newPage();
  // The check: what a user would see go wrong on any page of the tour.
  page.on('console', (m) => {
    if (m.type() === 'error') failures.push(`console error on ${page.url()}: ${m.text()}`);
  });
  page.on('pageerror', (e) => failures.push(`uncaught exception on ${page.url()}: ${e.message}`));
  page.on('response', (r) => {
    if (r.status() >= 500) failures.push(`${r.status()} from ${r.request().method()} ${r.url()} on ${page.url()}`);
  });
  const api = async (path) => {
    const r = await page.request.get(`${URL}/api/v1${path}`);
    if (!r.ok()) throw new Error(`GET ${path}: ${r.status()}`);
    return r.json();
  };
  await page.goto(DEV_LOGIN);

  // --- Preconditions, through the API. ---
  // The runner: there (not revoked), then online once it reconnects through the forward.
  const runner = async () => (await api('/restore-runners')).items.find((r) => r.name === RUNNER && r.status !== 'revoked');
  if (!(await runner())) throw new Error(NO_RUNNER);
  const until = Date.now() + ONLINE_WAIT_MS;
  for (let r = await runner(); r?.status !== 'online'; r = await runner()) {
    forward.check();
    if (!r) throw new Error(NO_RUNNER);
    if (Date.now() > until) {
      throw new Error(
        `${RUNNER} is ${r.status}, not online, after ${ONLINE_WAIT_MS / 1000} s: check the gateway port-forward on 127.0.0.1:${PORT} ` +
          `and \`journalctl -u olympos-runner\` in ${MACHINE}`,
      );
    }
    await sleep(3000);
  }

  // The three jobs of TestM14 (on M2's lab-azurite destination), each with a test.
  const { items: jobList } = await api('/backup/jobs');
  const jobs = {};
  for (const name of JOBS) {
    const j = jobList.find((j) => j.target.service === name && j.target.cluster_name === 'lab' && j.destination?.name === 'lab-azurite');
    if (!j?.last_restore_test) throw new Error(NO_RUNNER);
    jobs[name] = j;
  }
  const pgRun = jobs['orders-pg'].last_restore_test;
  const legacyRun = jobs['legacy-pg'].last_restore_test;
  for (const [name, run, want] of [['orders-pg', pgRun, 'succeeded'], ['legacy-pg', legacyRun, 'failed']]) {
    if (run.status !== want) throw new Error(`${name}'s latest restore test is ${run.status}, not ${want}: run TestM14RestoreTests`);
  }

  // With RESTORE_TESTS_REPORT=1: an archived backups report, the newest.
  let archived;
  if (REPORT) {
    const { items: defs } = await api('/reports/definitions');
    for (const d of defs.filter((d) => d.type === 'backups').sort((a, b) => b.created_at.localeCompare(a.created_at))) {
      archived = (await api(`/reports/runs?definition=${d.id}`)).items.find((r) => r.archive_status === 'archived');
      if (archived) break;
    }
    if (!archived) throw new Error('no archived backups report: run TestM13ScheduledReports after TestM14RestoreTests');
  }

  // --- 01: Test restores in the wizard, as Edit opens orders-pg's job. ---
  await page.goto(`${URL}/backups/new?job=${jobs['orders-pg'].id}`);
  await page.getByRole('button', { name: /^Destination & schedule/ }).click();
  const section = page.getByRole('group', { name: 'Test restores' });
  await section.getByText('fits on a restore runner').waitFor();
  // the section alone: above it, the step's other fields would be cut at the window's top
  await section.evaluate((el) => el.scrollIntoView({ block: 'center' }));
  await shot(page, 'restore-tests-01-section', page, await around(section, 24));

  // --- 02: Backups › Jobs, the Restore test column. ---
  await page.goto(`${URL}/backups?tab=jobs`);
  await page.getByRole('columnheader', { name: 'Restore test' }).waitFor();
  for (const name of JOBS) {
    await page.getByRole('row').filter({ hasText: name }).getByText(/^(Passed|Failed)$/).first().waitFor();
  }
  await shot(page, 'restore-tests-02-jobs');

  // --- 03: orders-pg's test history; 04: a passed test's result. ---
  const history = `${URL}/backups/restore-tests?job=${jobs['orders-pg'].id}`;
  await page.goto(history);
  await page.getByRole('row').filter({ hasText: 'Passed' }).first().waitFor();
  await shot(page, 'restore-tests-03-history');
  await page.goto(`${history}&run=${pgRun.id}`);
  const dialog = page.getByRole('dialog');
  await dialog.getByText('public.restore_test_fixture').waitFor();
  await blur(page);
  await shot(page, 'restore-tests-04-result');

  // --- 05: legacy-pg's failed test: its job pinned to the image approved for PostgreSQL 15, its backup by pg_dump 16. ---
  await page.goto(`${URL}/backups/restore-tests?job=${jobs['legacy-pg'].id}&run=${legacyRun.id}`);
  await page.getByRole('dialog').getByText(/is not approved for PostgreSQL 16/).first().waitFor();
  await blur(page);
  await shot(page, 'restore-tests-05-failed');

  // --- 06: Settings › Restore runners. ---
  await page.goto(`${URL}/settings/restore-runners`);
  await page.getByRole('row').filter({ hasText: RUNNER }).getByText('Online').waitFor();
  await shot(page, 'restore-tests-06-runner');

  // --- 07 (RESTORE_TESTS_REPORT=1): the archived backups report, at its Restore tests section. ---
  if (REPORT) {
    await page.goto(`${URL}/reports/runs/${archived.id}`);
    await page.getByText('Signature verified').waitFor();
    const report = page.frameLocator('iframe.report-frame');
    const heading = report.getByText('Restore tests', { exact: true });
    await heading.waitFor();
    // the frame scrolls to the section; scrollIntoView scrolls the page too, so the page goes back to its top
    await heading.evaluate((el) => el.scrollIntoView({ block: 'start' }));
    await report.locator('body').evaluate(() => window.scrollBy(0, -24));
    await page.evaluate(() => window.scrollTo(0, 0));
    await shot(page, 'restore-tests-07-report');
  }
} catch (e) {
  failures.unshift(e instanceof Error ? e.message : String(e));
} finally {
  await browser?.close();
  forward?.stop();
}
if (failures.length) {
  console.error(`restore tests tour failed:\n${failures.map((f) => `  - ${f}`).join('\n')}`);
  process.exit(1);
}
