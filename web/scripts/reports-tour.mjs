// Scheduled reports tour: saves the screenshots of docs/reports.md from what TestM13ScheduledReports leaves in the
// lab: the monthly executive summary over all clusters, the backups report of a report-admin scoped to team=platform,
// both made for a shortened period, archived to the Object Lock bucket and sent to Mailpit and the fake Slack API.
//
//   ./test/e2e/run.sh            # every e2e test, so the reports have the lab's data; TestM13 runs last
//   cd web && pnpm reports-tour  # writes ../docs/images/reports-*.png
//
// Needs Google Chrome (or CHROME=/path/to/chrome). Lab values only, and none of them secret: Settings › Email shows
// that a password is set, never the password; the report pages hold names and numbers only.
import { mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const URL = process.env.OLYMPOS_URL ?? 'http://127.0.0.1:28080';
const OUT = process.env.OUT ?? join(ROOT, 'docs', 'images');
const DEV_LOGIN = `${URL}/auth/dev-login?oid=00000000-0000-0000-0000-00000000ad01&name=Lab%20Admin`;

async function shot(page, name, target) {
  await page.waitForLoadState('networkidle', { timeout: 5000 }).catch(() => {});
  await page.waitForTimeout(500);
  await (target ?? page).screenshot({ path: join(OUT, `${name}.png`), animations: 'disabled' });
  console.log(`  ${name}.png`);
}

mkdirSync(OUT, { recursive: true });
const browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : { channel: 'chrome' });
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: 'dark', timezoneId: 'UTC', locale: 'en-US' });
const page = await ctx.newPage();
const api = async (path) => {
  const r = await page.request.get(`${URL}/api/v1${path}`);
  if (!r.ok()) throw new Error(`GET ${path}: ${r.status()}`);
  return r.json();
};
try {
  await page.goto(DEV_LOGIN);

  // The newest executive summary that TestM13 made and sent.
  const { items: defs } = await api('/reports/definitions');
  const exec = defs.filter((d) => d.name === 'Monthly executive summary').sort((a, b) => b.created_at.localeCompare(a.created_at))[0];
  if (!exec) throw new Error('no "Monthly executive summary": run TestM13ScheduledReports first');
  const { items: runs } = await api(`/reports/runs?definition=${exec.id}`);
  const sent = runs.find((r) => r.archive_status === 'archived' && r.status === 'sent');
  if (!sent) throw new Error(`no archived and sent run of ${exec.id}`);

  // Schedules and Archive.
  await page.goto(`${URL}/reports`);
  await page.getByRole('heading', { name: 'Schedules' }).waitFor();
  await shot(page, 'reports-01-schedules');
  await page.goto(`${URL}/reports?tab=archive`);
  await page.getByRole('heading', { name: 'Recent reports' }).waitFor();
  await shot(page, 'reports-02-archive');

  // The editor of the executive summary: the top, then the recipients.
  await page.goto(`${URL}/reports/editor?definition=${exec.id}`);
  await page.getByRole('heading', { name: 'Thresholds' }).waitFor();
  await shot(page, 'reports-03-editor');
  const recipients = page.getByRole('heading', { name: 'Recipients' });
  await recipients.scrollIntoViewIfNeeded();
  await shot(page, 'reports-04-recipients', page.locator('section, .card').filter({ has: recipients }).first());

  // An archived report, shown once its signature and hashes verify.
  await page.goto(`${URL}/reports/runs/${sent.id}`);
  await page.getByText('Signature verified').waitFor();
  await page.frameLocator('iframe.report-frame').locator('body').waitFor();
  await shot(page, 'reports-05-view');

  // Settings › Email, with the last Send test.
  await page.goto(`${URL}/settings/email`);
  await page.getByRole('heading', { name: 'Email (SMTP)' }).waitFor();
  // The whole form in one image: a viewport as tall as the page (a full-page shot would cut the sidebar).
  await page.setViewportSize({ width: 1440, height: await page.evaluate(() => document.documentElement.scrollHeight) });
  await shot(page, 'reports-06-settings-email');
} finally {
  await browser.close();
}
